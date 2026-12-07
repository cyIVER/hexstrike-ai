"""Exercise the adapter against an inert loopback HTTP fixture."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import review_mcp


TOKEN = "b" * 48


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.requests.append((self.path, self.headers["Authorization"],
                                     self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(self.server.status_code)
        self.send_header("Content-Type", "application/json")
        if self.server.status_code == 302:
            self.send_header("Location", "/other")
        self.end_headers()
        self.wfile.write(self.server.payload)

    def log_message(self, *_):
        pass


class AdapterTest(unittest.TestCase):
    def setUp(self):
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.requests = []
        self.http.status_code = 200
        self.http.payload = b'{"findings":[]}'
        thread = threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": .01})
        thread.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.http.shutdown)
        self.env = {"HEXSTRIKE_REVIEW_PORT": str(self.http.server_port), "HEXSTRIKE_REVIEW_TOKEN": TOKEN}
        self.session = review_mcp.Session()
        self.call("initialize", {"protocolVersion": "2025-06-18"})
        self.session.dispatch({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, method, params):
        return self.session.dispatch({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})

    def test_stdio_negotiation_and_scan(self):
        def request(i, method, **params):
            return {"id": i, "method": method, "params": params, "jsonrpc": "2.0"}
        messages = [
            request(1, "initialize", protocolVersion="2025-06-18"),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request(2, "ping"), request(3, "tools/list"),
            request(4, "tools/call", name="scan_checkout", arguments={}),
        ]
        proc = subprocess.run([sys.executable, review_mcp.__file__], env=self.env,
                              input="".join(json.dumps(m) + "\n" for m in messages),
                              capture_output=True, text=True, check=True, timeout=5)
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual([t["name"] for t in replies[2]["result"]["tools"]], ["scan_checkout"])
        self.assertEqual(json.loads(replies[3]["result"]["content"][0]["text"]), {"findings": []})
        self.assertEqual(self.http.requests, [("/local/review/scan", "Bearer " + TOKEN, b"{}")])

    def test_no_target_override_or_other_tools(self):
        for params in ({"name": "other"}, {"name": "scan_checkout", "arguments": {"url": "unused"}}):
            with self.subTest(params=params):
                self.assertEqual(self.call("tools/call", params)["error"]["code"], -32602)
        self.assertEqual(self.http.requests, [])

    def test_redirect_and_oversize_results_fail_closed(self):
        with patch.dict(os.environ, self.env, clear=True), patch.object(review_mcp, "MAX_RESULT", 8):
            for code in (302, 200):
                self.http.status_code = code
                result = self.call("tools/call", {"name": "scan_checkout"})["result"]
                self.assertTrue(result["isError"])
                self.assertNotIn(TOKEN, json.dumps(result))
        self.assertEqual([r[0] for r in self.http.requests], ["/local/review/scan"] * 2)

    def test_client_secret_file_permissions_and_links(self):
        with tempfile.TemporaryDirectory() as root:
            token = Path(root) / "token"
            token.write_text(TOKEN + "\n")
            token.chmod(0o600)
            with patch.dict(os.environ, {"HEXSTRIKE_REVIEW_TOKEN_FILE": str(token)}, clear=True):
                self.assertEqual(review_mcp.credential(), TOKEN)
                token.chmod(0o644)
                with self.assertRaises(ValueError):
                    review_mcp.credential()
                token.rename(token.with_suffix(".orig"))
                token.symlink_to(token.with_suffix(".orig"))
                with self.assertRaises(OSError):
                    review_mcp.credential()

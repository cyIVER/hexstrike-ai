import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from werkzeug.serving import make_server

from review_service import create_review_app


class ReviewWorkflowTest(unittest.TestCase):
    def test_stdio_review_and_remediation_through_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "checkout"
            root.mkdir()
            sample = root / "sample.txt"
            marker = "<<<<<<< private-branch-canary"
            key_header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
            sample.write_text(f"{marker}\nordinary text\n{key_header}\n")
            for name in (".git", "node_modules", "target", ".venv", "__pycache__"):
                ignored = root / name
                ignored.mkdir()
                (ignored / "ignored.txt").write_text(marker)

            token = secrets.token_hex(32)
            token_file = Path(tmp) / "token"
            with os.fdopen(
                    os.open(token_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
                f.write(token)
            with patch.dict(os.environ, {"HEXSTRIKE_ARTEX_TOKEN": token,
                                        "HEXSTRIKE_ARTEX_ROLE": "reviewer"}, clear=True):
                app = create_review_app(root)
            with make_server("127.0.0.1", 0, app) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    def through_adapter():
                        requests = [
                            {"id": 1, "method": "initialize", "params": {
                                "protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "qa", "version": "1"}}},
                            {"method": "notifications/initialized"},
                            {"id": 2, "method": "tools/list"},
                            {"id": 3, "method": "tools/call", "params": {
                                "name": "scan_checkout", "arguments": {}}},
                        ]
                        messages = "".join(json.dumps({"jsonrpc": "2.0", **r}) + "\n" for r in requests)
                        adapter = Path(__file__).resolve().parents[1] / "review_mcp.py"
                        result = subprocess.run([sys.executable, "-I", str(adapter)], input=messages,
                            capture_output=True, text=True, timeout=10, check=True,
                            env={"HEXSTRIKE_REVIEW_TOKEN_FILE": str(token_file),
                                 "HEXSTRIKE_REVIEW_PORT": str(server.server_port)})
                        for private in (marker, key_header, token):
                            self.assertNotIn(private, result.stdout + result.stderr)
                        replies = [json.loads(line) for line in result.stdout.splitlines()]
                        self.assertEqual([r["id"] for r in replies], [1, 2, 3])
                        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
                        self.assertEqual([t["name"] for t in replies[1]["result"]["tools"]], ["scan_checkout"])
                        call = replies[2]["result"]
                        self.assertFalse(call.get("isError", False))
                        return json.loads(call["content"][0]["text"])

                    before = through_adapter()
                    self.assertEqual(before["findings"], [
                        {"file": "sample.txt", "line": 1, "rule": "merge-conflict-marker"},
                        {"file": "sample.txt", "line": 3, "rule": "private-key-header"},
                    ])
                    self.assertEqual(before["skipped"], {"git_metadata": 1, "generated_directory": 4})
                    self.assertFalse(before["truncated"])
                    sample.write_text("resolved\n")
                    after = through_adapter()
                    self.assertEqual(after["findings"], [])
                    self.assertEqual(after["scanned_files"], 1)
                    self.assertFalse(after["truncated"])
                finally:
                    server.shutdown()
                    thread.join(timeout=2)

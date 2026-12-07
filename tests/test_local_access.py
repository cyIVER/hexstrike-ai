import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from flask import Flask
from local_access import install_local_access, loopback_address, run_local_listener
from werkzeug.serving import BaseWSGIServer


class LocalAccessTest(unittest.TestCase):
    def test_clients_and_denials(self):
        app = Flask(__name__)
        calls = []
        with patch.dict(os.environ, {"HEXSTRIKE_OPENCODE_TOKEN": "a"*32, "HEXSTRIKE_ARTEX_TOKEN": "b"*32}, clear=True):
            install_local_access(app)

        @app.post("/job")
        def job():
            calls.append(True)
            return "ran"

        client = app.test_client()
        self.assertEqual(client.post("/job").status_code, 401)
        for role, token in [("opencode", "a"*32), ("artex", "b"*32)]:
            headers = {"Authorization": "Bearer " + token}
            self.assertEqual(client.get("/local/identity", headers=headers).json, {"client": role})
            self.assertEqual(client.post("/job", headers=headers).status_code, 403)
        self.assertEqual(calls, [])

    def test_invalid_authorization_cannot_disclose_identity(self):
        token = "a" * 32
        app = Flask(__name__)
        with patch.dict(os.environ, {"HEXSTRIKE_OPENCODE_TOKEN": token}, clear=True):
            install_local_access(app)
        client = app.test_client()
        for value in ("Bearer", "Bearer ", "Basic " + token, "Bearer " + "b" * 32):
            with self.subTest(value=value):
                response = client.get("/local/identity", headers={"Authorization": value})
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")
                self.assertEqual(response.json, {"error": "unauthorized"})

    def test_identity_is_get_only(self):
        token = "a" * 32
        app = Flask(__name__)
        with patch.dict(os.environ, {"HEXSTRIKE_OPENCODE_TOKEN": token}, clear=True):
            install_local_access(app)
        client = app.test_client()
        for method in ("HEAD", "OPTIONS", "POST"):
            with self.subTest(method=method):
                response = client.open("/local/identity", method=method,
                                       headers={"Authorization": "Bearer " + token})
                self.assertEqual(response.status_code, 403)

    def test_absent_credentials(self):
        app = Flask(__name__)
        with patch.dict(os.environ, {}, clear=True):
            install_local_access(app)
        self.assertEqual(app.test_client().get("/local/identity").status_code, 401)

    def test_authentication_tokens_are_not_inherited_by_children(self):
        tokens = {"opencode": "a" * 32, "artex": "b" * 32}
        env = {f"HEXSTRIKE_{role.upper()}_TOKEN": token for role, token in tokens.items()}
        with patch.dict(os.environ, env, clear=True):
            app = Flask(__name__)
            install_local_access(app)
            check = "import os, sys; sys.exit(int(any(k in os.environ for k in sys.argv[1:])))"
            subprocess.run([sys.executable, "-I", "-c", check, *env], check=True)
            for role, token in tokens.items():
                response = app.test_client().get("/local/identity",
                                                 headers={"Authorization": "Bearer " + token})
                self.assertEqual(response.json, {"client": role})

    def test_distinct_credentials(self):
        with patch.dict(os.environ, {"HEXSTRIKE_OPENCODE_TOKEN":"a"*32, "HEXSTRIKE_ARTEX_TOKEN":"a"*32}):
            with self.assertRaises(ValueError):
                install_local_access(Flask(__name__))

    def test_kernel_bind_and_debugger_under_debug_environment(self):
        app = Flask(__name__)
        observed = []

        def inspect_listener(server):
            self.addCleanup(server.server_close)
            observed.append((server.socket.getsockname(), server.app))

        with patch.dict(os.environ, {"FLASK_DEBUG": "1"}, clear=True), \
             patch.object(BaseWSGIServer, "serve_forever", inspect_listener), \
             patch("werkzeug._reloader.run_with_reloader") as reloader:
            run_local_listener(app, "127.0.0.1", 0)

        self.assertEqual(len(observed), 1)
        (address, port), wsgi_app = observed[0]
        self.assertEqual(address, "127.0.0.1")
        self.assertGreater(port, 0)
        self.assertIs(wsgi_app, app)
        self.assertFalse(app.debug)
        reloader.assert_not_called()

    def test_wildcard_rejected_before_flask_startup(self):
        app = Flask(__name__)
        with patch.object(app, "run") as run:
            for address in ("0.0.0.0", "::"):
                with self.subTest(address=address), self.assertRaises(ValueError):
                    run_local_listener(app, address, 0)
            run.assert_not_called()

    def test_loopback(self):
        for address in ("127.0.0.1", "::1"):
            self.assertEqual(loopback_address(address), address)
        with self.assertRaises(ValueError):
            loopback_address("0.0.0.0")

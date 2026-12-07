import os
import unittest
from unittest.mock import patch

from flask import Flask
from local_access import install_local_access


class RoleGrantTest(unittest.TestCase):
    def test_monitor_access_is_assigned_to_a_client_by_the_operator(self):
        for monitor, other in (("artex", "opencode"), ("opencode", "artex")):
            with self.subTest(monitor=monitor):
                app = Flask(__name__)
                with patch.dict(os.environ, {
                    f"HEXSTRIKE_{monitor.upper()}_TOKEN": "a" * 32,
                    f"HEXSTRIKE_{other.upper()}_TOKEN": "b" * 32,
                    f"HEXSTRIKE_{monitor.upper()}_ROLE": "monitor",
                }, clear=True):
                    install_local_access(app)
                app.add_url_rule("/api/cache/stats", "cache_stats", lambda: {"size": 0})
                app.add_url_rule("/api/cache/clear", "clear_cache", lambda: "cleared", methods=["POST"])
                client = app.test_client()
                headers = {"Authorization": "Bearer " + "a" * 32}
                self.assertEqual(client.get("/api/cache/stats", headers=headers).json, {"size": 0})
                for method, path in (("HEAD", "/api/cache/stats"), ("OPTIONS", "/api/cache/stats"),
                                     ("POST", "/api/cache/clear"), ("GET", "/unknown")):
                    self.assertEqual(client.open(path, method=method, headers=headers).status_code, 403)
                spoofed = {"Authorization": "Bearer " + "b" * 32, "X-Role": "monitor"}
                self.assertEqual(client.get("/api/cache/stats", headers=spoofed).status_code, 403)

    def test_unknown_role_rejected_at_startup(self):
        with patch.dict(os.environ, {"HEXSTRIKE_ARTEX_ROLE": "administrator"}, clear=True):
            with self.assertRaises(ValueError):
                install_local_access(Flask(__name__))

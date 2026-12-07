import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from review_service import create_review_app


class ReviewFlowTest(unittest.TestCase):
    def test_roles_scan_fix_and_rescan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / "sample.txt"
            file.write_text("<<<<<<< fixture\n")
            with patch.dict(os.environ, {"HEXSTRIKE_OPENCODE_TOKEN": "a"*32,
                                         "HEXSTRIKE_OPENCODE_ROLE": "reviewer",
                                         "HEXSTRIKE_ARTEX_TOKEN": "b"*32}, clear=True):
                api = create_review_app(root).test_client()
            auth = {"Authorization": "Bearer " + "a"*32}
            url = "/local/review/scan"
            self.assertEqual(api.post(url, json={}).status_code, 401)
            self.assertEqual(api.post(url, json={}, headers={"Authorization": "Bearer " + "b"*32}).status_code, 403)
            for extra in ({"path": "/"}, {"command": "anything"}):
                self.assertEqual(api.post(url, json=extra, headers=auth).status_code, 400)
            self.assertEqual(api.post(url+"?path=/", json={}, headers=auth).status_code, 400)
            findings = api.post(url, json={}, headers=auth).json["findings"]
            self.assertEqual([(f["file"], f["line"]) for f in findings], [("sample.txt", 1)])
            file.write_text("resolved\n")
            self.assertEqual(api.post(url, json={}, headers=auth).json["findings"], [])
            self.assertEqual(api.post("/api/command", json={}, headers=auth).status_code, 403)

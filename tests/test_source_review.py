import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import source_review


class SourceReviewTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "checkout"
        self.root.mkdir()

    def test_findings_are_ordered_and_redacted(self):
        (self.root / "z").write_text("safe\n<<<<<<< private branch name\n")
        (self.root / "src").mkdir()
        (self.root / "src/key").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret body\n")
        result = source_review.scan_checkout(self.root)
        self.assertEqual(result["findings"], [
            {"file": "src/key", "line": 1, "rule": "private-key-header"},
            {"file": "z", "line": 2, "rule": "merge-conflict-marker"},
        ])
        self.assertNotIn("private branch name", json.dumps(result))
        self.assertNotIn("secret body", json.dumps(result))
        self.assertFalse(result["truncated"])

    def test_non_source_and_links_are_skipped(self):
        outside = self.root.parent / "private"
        outside.write_text("<<<<<<< hidden\n")
        (self.root / "link").symlink_to(outside)
        (self.root / "dirlink").symlink_to(self.root.parent, target_is_directory=True)
        os.link(outside, self.root / "hard")
        os.mkfifo(self.root / "fifo")
        (self.root / ".git").mkdir()
        (self.root / ".git/ignored").write_text("<<<<<<< ignored")
        (self.root / "binary").write_bytes(b"\0<<<<<<< ignored")
        (self.root / "encoding").write_bytes(b"\xff")
        result = source_review.scan_checkout(self.root)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["skipped"], {"symlink": 2, "hardlink": 1, "special": 1,
                         "git_metadata": 1, "binary": 1, "non_utf8": 1})

    def test_symlink_in_root_path_refused(self):
        link = self.root.parent / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        (self.root / "src").mkdir()
        with self.assertRaises(OSError):
            source_review.scan_checkout(link / "src")

    def test_limits_are_reported(self):
        for name in ("z", "a", "b"):
            (self.root / name).write_text("<<<<<<< branch")
        for key, bound, reason in (("MAX_FINDINGS", 1, "finding_limit"),
                                   ("MAX_TOTAL_BYTES", 15, "byte_limit"),
                                   ("MAX_ENTRIES", 2, "entry_limit")):
            with self.subTest(key=key), patch.object(source_review, key, bound):
                result = source_review.scan_checkout(self.root)
                self.assertTrue(result["truncated"])
                self.assertEqual(result["skipped"][reason], 1)
                self.assertEqual([f["file"] for f in result["findings"]],
                                 [] if key == "MAX_ENTRIES" else ["a"])

    def test_depth_and_file_size_limits(self):
        (self.root / "dir").mkdir()
        (self.root / "large").write_text("xxxxx")
        with patch.object(source_review, "MAX_DEPTH", 0), patch.object(source_review, "MAX_FILE_BYTES", 4):
            result = source_review.scan_checkout(self.root)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["skipped"], {"oversize": 1, "depth_limit": 1})

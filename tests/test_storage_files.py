import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from storage_files import FileOperationsManager


class StorageFilesTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name)
        self.root = self.parent / "root"
        self.manager = FileOperationsManager(self.root)
        self.other = self.parent / "other"
        self.other.mkdir()
        self.fixture = self.other / "sample"
        self.fixture.write_text("fixture")

    def test_nested_operations_and_size_limit(self):
        manager = self.manager
        manager.max_file_size = 4
        self.assertTrue(manager.create_file("nested/file", "a")["success"])
        self.assertTrue(manager.modify_file("nested/file", "bc", append=True)["success"])
        self.assertFalse(manager.modify_file("nested/file", "de", append=True)["success"])
        self.assertEqual((self.root / "nested/file").read_bytes(), b"abc")
        self.assertTrue(manager.modify_file("nested/file", "d")["success"])
        self.assertTrue(manager.create_file("nested/file", b"\xff", binary=True)["success"])
        self.assertEqual(manager.list_files("nested")["files"][0]["size"], 1)
        self.assertTrue(manager.delete_file("nested")["success"])
        self.assertFalse((self.root / "nested").exists())
        self.assertFalse(manager.delete_file(".")["success"])

    def test_outside_references_and_linked_directory(self):
        (self.root / "linked").symlink_to(self.other, target_is_directory=True)
        for directory in (str(self.other), "../other", "linked"):
            filename = directory + "/sample"
            for operation in (lambda: self.manager.create_file(filename, "new"),
                              lambda: self.manager.modify_file(filename, "new", True),
                              lambda: self.manager.delete_file(filename),
                              lambda: self.manager.list_files(directory)):
                with self.subTest(directory=directory):
                    self.assertFalse(operation()["success"])
        self.assertEqual(self.fixture.read_text(), "fixture")
        item, = self.manager.list_files()["files"]
        self.assertEqual((item["name"], item["type"], item["size"]), ("linked", "symlink", 0))

    def test_leaf_symlink_hardlink_and_fifo_are_never_written(self):
        (self.root / "symbolic").symlink_to(self.fixture)
        os.link(self.fixture, self.root / "hard")
        os.mkfifo(self.root / "pipe")
        for name in ("symbolic", "hard", "pipe"):
            with self.subTest(name=name):
                self.assertFalse(self.manager.create_file(name, "new")["success"])
                self.assertFalse(self.manager.modify_file(name, "new", True)["success"])
        self.assertEqual(self.fixture.read_text(), "fixture")

    def test_recursive_removal_does_not_enter_link(self):
        (self.root / "nested").mkdir()
        (self.root / "nested/linked").symlink_to(self.other, target_is_directory=True)
        self.assertTrue(self.manager.delete_file("nested")["success"])
        self.assertEqual(self.fixture.read_text(), "fixture")

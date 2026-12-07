import stat
import tempfile
import unittest
from pathlib import Path

from private_storage import private_storage_root


class PrivateStorageTest(unittest.TestCase):
    def test_new_root_is_private_and_can_be_reused(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent) / "files"
            self.assertEqual(private_storage_root(root), root)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertEqual(private_storage_root(root), root)

    def test_insecure_existing_directory_is_rejected_without_modification(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent) / "files"
            root.mkdir()
            root.chmod(0o755)
            with self.assertRaises(PermissionError):
                private_storage_root(root)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o755)

    def test_directory_symlink_is_rejected_even_with_private_target(self):
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "target"
            target.mkdir(mode=0o700)
            root = Path(parent) / "files"
            root.symlink_to(target, target_is_directory=True)
            with self.assertRaises(OSError):
                private_storage_root(root)

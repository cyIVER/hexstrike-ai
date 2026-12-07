"""File operations rooted at a validated private Linux directory."""
from contextlib import contextmanager
from datetime import datetime
import fcntl
import os
from pathlib import Path
import secrets
import shutil
import stat

from private_storage import open_private_storage_root, private_storage_root


def _parts(relative):
    if not isinstance(relative, str) or not relative or relative.startswith("/"):
        raise ValueError("Expected a relative path")
    parts = relative.split("/")
    if ".." in parts:
        raise ValueError("Parent references are not allowed")
    return [part for part in parts if part not in ("", ".")]


class FileOperationsManager:
    def __init__(self, base_dir="/tmp/hexstrike_files"):
        self.base_dir = private_storage_root(Path(base_dir))
        self.max_file_size = 100 * 1024 * 1024

    @contextmanager
    def _directory(self, parts, create=False):
        root = open_private_storage_root(self.base_dir)
        directory = root
        try:
            fcntl.flock(root, fcntl.LOCK_EX)
            for part in parts:
                if create:
                    try:
                        os.mkdir(part, 0o700, dir_fd=directory)
                    except FileExistsError:
                        pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=directory)
                if directory != root:
                    os.close(directory)
                directory = child
            yield directory
        finally:
            if directory != root:
                os.close(directory)
            os.close(root)

    def _write(self, filename, data, *, create, append=False):
        parts = _parts(filename)
        if not parts:
            raise ValueError("Expected a filename")
        if len(data) > self.max_file_size:
            raise ValueError("File size exceeds limit")
        parent, name = parts[:-1], parts[-1]
        with self._directory(parent, create=create) as directory:
            # O_PATH pins the entry without opening FIFOs or devices for I/O.
            try:
                original = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
            except FileNotFoundError:
                if not create:
                    raise
                original = None
            try:
                if original is not None:
                    info = os.fstat(original)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("Expected a regular file with one link")
                    if append and info.st_size + len(data) > self.max_file_size:
                        raise ValueError("File size exceeds limit")
                temporary = ".write-" + secrets.token_hex(16)
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600, dir_fd=directory)
                try:
                    with os.fdopen(fd, "wb") as out:
                        if append:
                            with open(f"/proc/self/fd/{original}", "rb") as src:
                                shutil.copyfileobj(src, out)
                        out.write(data)
                    os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
                finally:
                    try:
                        os.unlink(temporary, dir_fd=directory)
                    except FileNotFoundError:
                        pass
            finally:
                if original is not None:
                    os.close(original)
        return str(self.base_dir.joinpath(*parts))

    def create_file(self, filename, content, binary=False):
        try:
            if binary and isinstance(content, bytes):
                data = content
            else:
                data = content.encode("utf-8")
            path = self._write(filename, data, create=True)
            return {"success": True, "path": path, "size": len(content)}
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            return {"success": False, "error": str(exc)}

    def modify_file(self, filename, content, append=False):
        try:
            path = self._write(filename, content.encode("utf-8"), create=False, append=append)
            return {"success": True, "path": path}
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            return {"success": False, "error": str(exc)}

    def delete_file(self, filename):
        try:
            parts = _parts(filename)
            if not parts:
                raise ValueError("Cannot delete storage root")
            with self._directory(parts[:-1]) as directory:
                name = parts[-1]
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if not shutil.rmtree.avoids_symlink_attacks:
                        raise ValueError("Safe directory removal unavailable")
                    shutil.rmtree(name, dir_fd=directory)
                else:
                    os.unlink(name, dir_fd=directory)
            return {"success": True}
        except (OSError, ValueError, TypeError) as exc:
            return {"success": False, "error": str(exc)}

    def list_files(self, directory="."):
        try:
            with self._directory(_parts(directory)) as fd:
                files = []
                for name in os.listdir(fd):
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        kind = "directory"
                    elif stat.S_ISREG(info.st_mode):
                        kind = "file"
                    elif stat.S_ISLNK(info.st_mode):
                        kind = "symlink"
                    else:
                        kind = "other"
                    files.append({"name": name, "type": kind,
                                  "size": info.st_size if kind == "file" else 0,
                                  "modified": datetime.fromtimestamp(info.st_mtime).isoformat()})
                return {"success": True, "files": files}
        except (OSError, ValueError, TypeError) as exc:
            return {"success": False, "error": str(exc)}

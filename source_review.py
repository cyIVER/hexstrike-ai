"""Bounded, read-only checks for an operator-selected local checkout on Linux."""

from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import re
import stat

MAX_ENTRIES = 20_000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 256
MAX_DEPTH = 32
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_GENERATED_DIRS = {"node_modules", "target", ".venv", "__pycache__"}
_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_CONFLICT = re.compile(r"^(?:<{7,}|>{7,})(?:[ \t]|$)")


def scan_checkout(root):
    """Scan a trusted root. Report only paths, line numbers, rule IDs and counters."""
    findings = []
    skipped = Counter()
    entries = size = scanned = 0
    truncated = False
    stopped = False

    def limit(reason):
        nonlocal truncated, stopped
        skipped[reason] += 1
        truncated = stopped = True

    def scan_file(fd, info, name):
        nonlocal size, scanned
        if info.st_nlink != 1:
            skipped["hardlink"] += 1
            return
        if info.st_size > MAX_FILE_BYTES:
            skipped["oversize"] += 1
            return
        # Reopen the pinned regular inode, never the user-controlled directory entry.
        available = MAX_TOTAL_BYTES - size
        if info.st_size > available:
            limit("byte_limit")
            return
        with open(f"/proc/self/fd/{fd}", "rb", buffering=0) as source:
            data = source.read(min(MAX_FILE_BYTES + 1, available + 1))
        size += len(data)
        if size > MAX_TOTAL_BYTES:
            limit("byte_limit")
            return
        if len(data) > MAX_FILE_BYTES:
            skipped["oversize"] += 1
            return
        if b"\0" in data:
            skipped["binary"] += 1
            return
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            skipped["non_utf8"] += 1
            return
        scanned += 1
        for line_no, line in enumerate(text.split("\n"), 1):
            rule = None
            if _CONFLICT.match(line.rstrip("\r")):
                rule = "merge-conflict-marker"
            elif _PEM.search(line):
                rule = "private-key-header"
            if rule:
                if len(findings) >= MAX_FINDINGS:
                    limit("finding_limit")
                    return
                findings.append({"file": name, "line": line_no, "rule": rule})

    def visit(directory, prefix, depth):
        nonlocal entries, truncated
        names = []
        with os.scandir(directory) as children:
            for child in children:
                if entries >= MAX_ENTRIES:
                    # Discard this unsorted directory so filesystem enumeration order
                    # cannot select which subset of its files gets scanned.
                    limit("entry_limit")
                    return
                entries += 1
                names.append(child.name)
        for name in sorted(names):
            if stopped:
                return
            if name == ".git":
                skipped["git_metadata"] += 1
                continue
            path = f"{prefix}/{name}" if prefix else name
            try:
                fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
                try:
                    info = os.fstat(fd)
                    if stat.S_ISREG(info.st_mode):
                        scan_file(fd, info, path)
                    elif stat.S_ISDIR(info.st_mode):
                        if name in _GENERATED_DIRS:
                            skipped["generated_directory"] += 1
                        elif depth >= MAX_DEPTH:
                            skipped["depth_limit"] += 1
                            truncated = True
                        else:
                            sub = os.open(".", _DIR, dir_fd=fd)
                            try:
                                visit(sub, path, depth + 1)
                            finally:
                                os.close(sub)
                    else:
                        skipped["symlink" if stat.S_ISLNK(info.st_mode) else "special"] += 1
                finally:
                    os.close(fd)
            except OSError:
                skipped["unreadable"] += 1

    root = Path(root)
    if not root.is_absolute() or ".." in root.parts:
        raise ValueError("checkout root must be an absolute path without parent traversal")
    with ExitStack() as stack:
        fd = os.open("/", _DIR)
        stack.callback(os.close, fd)
        for part in root.parts[1:]:
            fd = os.open(part, _DIR, dir_fd=fd)
            stack.callback(os.close, fd)
        visit(fd, "", 0)
    return {"findings": findings, "skipped": dict(sorted(skipped.items())),
            "scanned_files": scanned, "truncated": truncated}

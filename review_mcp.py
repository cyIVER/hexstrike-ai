"""Minimal Linux stdio MCP adapter for the local checkout review service."""

import http.client
import json
import os
import signal
import stat
import sys
from contextlib import closing


VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_REQUEST = 64 * 1024
MAX_RESULT = 2 * 1024 * 1024
TIMEOUT = 30
TOOL = {
    "name": "scan_checkout",
    "description": "Scan the checkout configured by the local review service and return its findings.",
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
}


def credential():
    path = os.environ.get("HEXSTRIKE_REVIEW_TOKEN_FILE")
    token = os.environ.get("HEXSTRIKE_REVIEW_TOKEN")
    if bool(path) == bool(token):
        raise ValueError("Configure exactly one client credential")
    if path:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > 1024):
                raise ValueError("Expected a private, owner-readable token file")
            token = stream.read(1025).decode("ascii").rstrip("\r\n")
    if not 32 <= len(token) <= 1024 or not token.isascii() or not token.isalnum():
        raise ValueError("Invalid client credential")
    return token


def deadline(_signal, _frame):
    raise TimeoutError("Local review timed out")


def scan():
    """One fixed request, no proxy discovery, redirect following, or user-supplied target."""
    port = int(os.environ.get("HEXSTRIKE_REVIEW_PORT", "8891"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid review port")
    token = credential()
    old_handler = signal.signal(signal.SIGALRM, deadline)
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT)
    try:
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT)) as client:
            client.request("POST", "/local/review/scan", body=b"{}", headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/json",
            })
            response = client.getresponse()
            if response.status != 200:
                raise ValueError(f"Review service returned HTTP {response.status}")
            data = response.read(MAX_RESULT + 1)
            if len(data) > MAX_RESULT:
                raise ValueError("Review result exceeds limit")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ValueError("Invalid review response")
            return {"content": [{"type": "text", "text": json.dumps(result, allow_nan=False)}]}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)


def error(identifier, code, message):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


class Session:
    def __init__(self):
        self.state = "new"

    def dispatch(self, msg):
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return error(None, -32600, "Invalid request")
        method = msg["method"]
        if "id" not in msg:
            if method == "notifications/initialized" and self.state == "initializing":
                self.state = "ready"
            return None
        identifier = msg["id"]
        if type(identifier) not in (int, str):
            return error(None, -32600, "Invalid request id")
        params = msg.get("params", {})
        if not isinstance(params, dict):
            return error(identifier, -32602, "Expected an object")
        if method == "ping":
            result = {}
        elif method == "initialize" and self.state == "new":
            requested = params.get("protocolVersion")
            if not isinstance(requested, str):
                return error(identifier, -32602, "Expected a protocol version")
            self.state = "initializing"
            result = {
                "protocolVersion": requested if requested in VERSIONS else VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "checkout-review", "version": "0.1.0"},
            }
        elif self.state != "ready":
            return error(identifier, -32002, "Session not initialized")
        elif method == "tools/list":
            result = {"tools": [TOOL]}
        elif method == "tools/call":
            if params.get("name") != TOOL["name"] or params.get("arguments", {}) != {}:
                return error(identifier, -32602, "Expected scan_checkout with no arguments")
            try:
                result = scan()
            except (OSError, ValueError, http.client.HTTPException, RecursionError):
                # Backend response bodies, filesystem paths, and credentials must stay out of errors.
                result = {"isError": True, "content": [{"type": "text", "text": "Local review unavailable"}]}
        else:
            return error(identifier, -32601, "Method not found")
        return {"jsonrpc": "2.0", "id": identifier, "result": result}


def main():
    session = Session()
    while line := sys.stdin.buffer.readline(MAX_REQUEST + 1):
        if len(line) > MAX_REQUEST:
            print(json.dumps(error(None, -32600, "Request exceeds limit")), flush=True)
            return
        try:
            response = session.dispatch(json.loads(line))
        except (ValueError, RecursionError):
            response = error(None, -32700, "Parse error")
        if response is not None:
            print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()

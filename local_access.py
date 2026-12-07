"""Local client identity and default-deny Flask route authorization."""

import hmac
import ipaddress
import os

from flask import g, jsonify, request


def loopback_address(value):
    address = ipaddress.ip_address(value)
    if not address.is_loopback:
        raise ValueError("HEXSTRIKE_HOST must be a loopback IP address")
    return str(address)


def run_local_listener(app, host, port):
    """Keep the development debugger and reloader disabled, even in debug environments."""
    app.run(host=loopback_address(host), port=port, debug=False,
            use_debugger=False, use_reloader=False, load_dotenv=False)


def install_local_access(app):
    tokens = {
        role: os.environ.get(f"HEXSTRIKE_{role.upper()}_TOKEN", "")
        for role in ("opencode", "artex")
    }
    configured = [token for token in tokens.values() if token]
    if len(set(configured)) != len(configured):
        raise ValueError("Each client needs a distinct token")
    if any(not token.isascii() or not token.isalnum() or len(token) < 32 for token in configured):
        raise ValueError("Use a random hexadecimal token of at least 32 characters per client")

    # Child processes should not inherit credentials for either API client.
    for role in tokens:
        os.environ.pop(f"HEXSTRIKE_{role.upper()}_TOKEN", None)

    @app.before_request
    def authorize():
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and token and token.isascii():
            for role, expected in tokens.items():
                if expected and hmac.compare_digest(token, expected):
                    if request.endpoint == "local_identity" and request.method == "GET":
                        g.local_client = role
                        return None
                    return jsonify(error="forbidden"), 403
        return jsonify(error="unauthorized"), 401, {"WWW-Authenticate": "Bearer"}

    @app.get("/local/identity")
    def local_identity():
        return jsonify(client=g.local_client)

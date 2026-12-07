"""Read-only source review service. No upstream execution handlers are imported."""
import os
from pathlib import Path
from threading import Lock

from flask import Flask, jsonify, request

from local_access import install_local_access
from source_review import scan_checkout


def create_review_app(checkout):
    root = Path(checkout)
    if not root.is_absolute() or not root.is_dir() or root.is_symlink():
        raise ValueError("Select an existing checkout by absolute directory path")
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 1024
    install_local_access(app)
    scanning = Lock()

    @app.post("/local/review/scan")
    def review_checkout():
        if request.args or not request.is_json or request.get_json(silent=True) != {}:
            return jsonify(error="Expected an empty JSON object with no query parameters"), 400
        if not scanning.acquire(blocking=False):
            return jsonify(error="Review already in progress"), 429
        try:
            return jsonify(scan_checkout(root))
        except OSError:
            app.logger.warning("Could not complete checkout review")
            return jsonify(error="Checkout unavailable"), 503
        finally:
            scanning.release()

    return app


if __name__ == "__main__":
    app = create_review_app(os.environ["HEXSTRIKE_REVIEW_CHECKOUT"])
    from waitress import serve
    serve(app, host="127.0.0.1", port=int(os.environ.get("HEXSTRIKE_REVIEW_PORT", "8891")),
          threads=4, max_request_body_size=1024, max_request_header_size=8192,
          channel_timeout=30, connection_limit=32)

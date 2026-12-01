"""Thin Flask layer for the public check routes. Results are the registry's
outcome only; colours, custody and the consumer page come in later sprints."""

import hmac

from flask import Flask, jsonify, request

from .codes import InvalidCode
from .digital_link import parse_fallback_path, parse_link
from .registry import Registry


def create_app(registry: Registry, domain: str, api_key: str = "") -> Flask:
    app = Flask(__name__)

    def respond(result):
        return jsonify(
            outcome=result.outcome.value,
            state=result.state.value if result.state else None,
        )

    @app.get("/01/<gtin>/10/<batch>/21/<code>")
    def digital_link_check(gtin, batch, code):
        try:
            parts = parse_link(f"https://{domain}/01/{gtin}/10/{batch}/21/{code}")
        except InvalidCode:
            return jsonify(outcome="not_found", state=None)
        return respond(registry.check(parts.code, parts.gtin, parts.batch))

    @app.get("/v/<code>")
    def fallback_check(code):
        try:
            clean = parse_fallback_path(f"/v/{code}")
        except InvalidCode:
            return jsonify(outcome="not_found", state=None)
        return respond(registry.check_by_code(clean))

    @app.post("/api/check")
    def api_check():
        """Server-to-server check for the website. Needs the shared API key."""
        if not api_key:
            return jsonify(error="api disabled"), 503
        sent = request.headers.get("X-API-Key", "")
        if not hmac.compare_digest(sent.encode(), api_key.encode()):
            return jsonify(error="unauthorised"), 401
        body = request.get_json(silent=True)
        code = body.get("code") if isinstance(body, dict) else None
        if not isinstance(code, str) or len(code) > 64:
            return jsonify(error="bad request"), 400
        try:
            clean = parse_fallback_path(f"/v/{code}")
        except InvalidCode:
            return jsonify(outcome="not_found", state=None)
        return respond(registry.check_by_code(clean))

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app

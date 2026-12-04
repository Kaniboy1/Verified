"""Thin Flask layer for the public check routes. Results are the registry's
outcome only; colours, custody and the consumer page come in later sprints."""

import hmac
from typing import Optional

from flask import Flask, jsonify, request

from .codes import InvalidCode
from .digital_link import parse_fallback_path, parse_link
from .ratelimit import AttemptLimiter
from .registry import Outcome, Registry, RegistryError


def create_app(registry: Registry, domain: str, api_key: str = "",
               limiter: Optional[AttemptLimiter] = None) -> Flask:
    app = Flask(__name__)
    limiter = limiter or AttemptLimiter()

    def respond(result):
        return jsonify(
            outcome=result.outcome.value,
            state=result.state.value if result.state else None,
            advisory=result.advisory,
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
        if isinstance(body, dict) and "short_code" in body:
            return short_code_check(body)
        code = body.get("code") if isinstance(body, dict) else None
        if not isinstance(code, str) or len(code) > 64:
            return jsonify(error="bad request"), 400
        try:
            clean = parse_fallback_path(f"/v/{code}")
        except InvalidCode:
            return jsonify(outcome="not_found", state=None)
        return respond(registry.check_by_code(clean))

    def short_code_check(body):
        """A short code typed by a consumer. Unsigned, so wrong tries are
        counted per client key (the website sends one) and limited."""
        short = body.get("short_code")
        if not isinstance(short, str) or len(short) > 64:
            return jsonify(error="bad request"), 400
        client = body.get("client")
        key = client if isinstance(client, str) and 0 < len(client) <= 64 else "anon"
        if limiter.blocked(key):
            return jsonify(error="too many attempts"), 429
        try:
            result = registry.check_by_short_code(short)
        except RegistryError:
            return jsonify(error="short codes disabled"), 503
        if result.outcome is Outcome.NOT_FOUND:
            limiter.record_failure(key)
        return respond(result)

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app

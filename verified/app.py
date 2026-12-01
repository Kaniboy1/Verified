"""Thin Flask layer for the public check routes. Results are the registry's
outcome only; colours, custody and the consumer page come in later sprints."""

from flask import Flask, jsonify

from .codes import InvalidCode
from .digital_link import parse_fallback_path, parse_link
from .registry import Registry


def create_app(registry: Registry, domain: str) -> Flask:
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

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app

"""Serves the staff, Trade app and maker pages (plain pages that call the routes). Each page
sends no data anywhere but this server, and the page's script is the only script allowed."""
import os

from flask import Blueprint, Response

_DIR = os.path.join(os.path.dirname(__file__), "static")
_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def ui_blueprint() -> Blueprint:
    bp = Blueprint("ui", __name__)

    def page(name):
        def view():
            with open(os.path.join(_DIR, name), "rb") as f:
                return Response(f.read(), mimetype="text/html", headers={
                    "Content-Security-Policy": _CSP, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
        view.__name__ = "page_" + name.split(".")[0]
        return view

    bp.add_url_rule("/staff", view_func=page("staff.html"))
    bp.add_url_rule("/trade", view_func=page("trade.html"))
    bp.add_url_rule("/maker", view_func=page("maker.html"))
    return bp

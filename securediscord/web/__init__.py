"""Flask app factory. The web tier authenticates against LDAP, acts as the CA's registration
authority, and shuttles opaque envelopes between browsers and RabbitMQ."""

from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass
from typing import Any

from flask import Flask, redirect, render_template, session, url_for

from ..config import WebSettings


@dataclass
class Services:
    directory: Any  # securediscord.directory.Directory
    broker: Any  # securediscord.broker.Broker


def create_app(settings: WebSettings | None = None, services: Services | None = None) -> Flask:
    app = Flask(__name__)

    if settings is None:
        settings = WebSettings.from_env()
    if services is None:
        from ..broker import Broker
        from ..directory import Directory

        services = Services(directory=Directory(settings.ldap), broker=Broker(settings.rabbitmq_url))

    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_NAME="sd_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=settings.cookie_secure,
        PERMANENT_SESSION_LIFETIME=dt.timedelta(hours=8),
        MAX_CONTENT_LENGTH=256 * 1024,
        JSON_SORT_KEYS=False,
    )
    app.extensions["securediscord"] = services

    from .api import bp as api_bp

    app.register_blueprint(api_bp)

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        return resp

    @app.get("/")
    def index():
        if "username" not in session:
            return redirect(url_for("login_page"))
        return render_template("app.html")

    @app.get("/login")
    def login_page():
        return render_template("login.html")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    logging.getLogger("securediscord").setLevel(logging.INFO)
    return app

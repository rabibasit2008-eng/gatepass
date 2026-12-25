import mimetypes
import os
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from flask import Flask, render_template, request

from app.extensions import csrf, limiter

mimetypes.add_type("image/svg+xml", ".svg")   # Windows does not always know this type

# Scripts may only come from this site. Styles allow inline styling because the camera library
# draws its own styled elements; images may be data: (the QR) or blob: (a picture chosen for scanning).
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def create_app(test_config=None):
    load_dotenv()
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        SETUP_CODE=os.environ.get("GATEPASS_SETUP_CODE"),   # needed only to create the first administrator
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # "python run.py --https" sets GATEPASS_HTTPS=1, which makes the session cookie HTTPS-only
        SESSION_COOKIE_SECURE=os.environ.get("GATEPASS_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=64 * 1024,   # refuse oversized requests (Availability)
        RATELIMIT_STORAGE_URI="memory://",
        RATELIMIT_HEADERS_ENABLED=True,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is missing. Add it to the .env file.")

    # Rate limiting and the CAPTCHA are ON for the real app, and OFF in tests unless a test turns them on
    app.config.setdefault("RATELIMIT_ENABLED", not app.config.get("TESTING", False))
    app.config.setdefault("CAPTCHA_ENABLED", not app.config.get("TESTING", False))

    csrf.init_app(app)
    limiter.init_app(app)

    from app.routes_auth import bp as auth_bp
    app.register_blueprint(auth_bp)

    from app.routes_admin import bp as admin_bp
    app.register_blueprint(admin_bp)

    from app.routes_guard import bp as guard_bp
    app.register_blueprint(guard_bp)

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # same-origin, NOT no-referrer: over HTTPS the CSRF check needs the Referer header on our own
        # forms, while nothing is ever sent to other sites
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if app.config.get("SESSION_COOKIE_SECURE"):
            # HTTPS mode only. Kept short (5 minutes) because this is a development certificate.
            response.headers["Strict-Transport-Security"] = "max-age=300"
        if response.mimetype == "text/html":
            response.headers.setdefault("Cache-Control", "no-store")   # no cached pages after logout
        return response

    @app.route("/")
    def home():
        from app.routes_auth import root_view
        return root_view()

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("403.html", title="Access denied"), 403

    @app.errorhandler(429)
    def too_many_requests(e):
        from app.audit import write_audit
        from app.db import get_connection

        ip = request.remote_addr or "unknown"
        since = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = get_connection()
        try:
            # Log at most once per IP per minute, so a flood can't flood the audit log
            seen = conn.execute(
                "SELECT 1 FROM audit_logs WHERE action = 'RATE_LIMITED' "
                "AND details LIKE ? AND timestamp > ? LIMIT 1",
                (f"ip={ip} %", since),
            ).fetchone()
            if not seen:
                write_audit(conn, "RATE_LIMITED", details=f"ip={ip} path={request.path[:200]}")
        finally:
            conn.close()
        return render_template("429.html", title="Too many requests"), 429

    return app
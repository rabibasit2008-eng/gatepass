import hmac
import math
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)

from app import captcha
from app.audit import write_audit
from app.auth import TIME_FORMAT, authenticate, create_user
from app.db import get_connection
from app.extensions import limiter
from app.pass_queries import FILTERS, list_passes
from app.validation import parse_cnic

bp = Blueprint("auth", __name__)

PORTALS = {
    "admin": {"title": "Administration Portal", "roles": ("manager", "admin")},
    "guard": {"title": "Guard Portal", "roles": ("guard",)},
}
GENERIC_ERROR = "Invalid username or password."
CAPTCHA_ERROR = "Type the characters from the picture exactly as shown, then try again."

# One shared counter for sign-in AND sign-up; only POST (real attempts) is counted
login_limit = limiter.shared_limit(
    "10 per minute;50 per hour",
    scope="login",
    exempt_when=lambda: request.method != "POST",
)


def _portal_for(role):
    return "guard" if role == "guard" else "admin"


def _admin_exists(conn):
    return conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone() is not None


def _locked_message(locked_until):
    until = datetime.strptime(locked_until, TIME_FORMAT).replace(tzinfo=timezone.utc)
    seconds = (until - datetime.now(timezone.utc)).total_seconds()
    minutes = max(1, math.ceil(seconds / 60))
    unit = "minute" if minutes == 1 else "minutes"
    return ("This account is temporarily locked after too many failed attempts. "
            f"Try again in {minutes} {unit}.")


# ---------- the human check ----------
def _captcha_enabled():
    return bool(current_app.config.get("CAPTCHA_ENABLED"))


def _new_captcha():
    """Make a fresh picture, keep only its keyed fingerprint in the session, return the image."""
    if not _captcha_enabled():
        return None
    state, picture = captcha.new_challenge(current_app.config["SECRET_KEY"])
    session["captcha"] = state
    return picture


def _captcha_ok():
    """True if the typed answer matches the pending picture. Every picture allows one guess."""
    if not _captcha_enabled():
        return True
    state = session.pop("captcha", None)
    return captcha.check(current_app.config["SECRET_KEY"], state, request.form.get("captcha"))


# ---------- sign in ----------
def _render_login(status=200, username=""):
    conn = get_connection()
    try:
        signup_open = not _admin_exists(conn)
    finally:
        conn.close()
    return render_template("login.html", title="Sign in", captcha_uri=_new_captcha(),
                           signup_open=signup_open, username=username), status


def login_view():
    """One sign-in page for everyone. The role decides which portal you land in."""
    if request.method == "GET":
        return _render_login()

    username = (request.form.get("username") or "").strip()[:100]
    password = request.form.get("password") or ""

    # The human check comes first: a failed check never reaches the password, so it cannot lock anyone out
    if not _captcha_ok():
        flash(CAPTCHA_ERROR, "error")
        return _render_login(400, username)

    info = {}
    conn = get_connection()
    try:
        user = authenticate(conn, username, password, info)
    finally:
        conn.close()

    if user is None:
        flash(_locked_message(info["locked_until"]) if info.get("locked_until") else GENERIC_ERROR, "error")
        return _render_login(401, username)

    session.clear()  # fresh session on every login (prevents session fixation)
    session.permanent = True
    session["user_id"] = user["id"]
    session["portal"] = _portal_for(user["role"])
    return redirect(url_for(f"auth.{session['portal']}_dashboard"))


# ---------- sign up (the first administrator only) ----------
def _render_signup(status=200, username=""):
    return render_template("signup.html", title="Sign up", captcha_uri=_new_captcha(), username=username,
                           code_configured=bool(current_app.config.get("SETUP_CODE"))), status


def signup_view():
    setup_code = current_app.config.get("SETUP_CODE") or ""
    conn = get_connection()
    try:
        if _admin_exists(conn):
            flash("Sign-up is closed. Ask your administrator to create your account.", "error")
            return redirect(url_for("auth.login"))

        if request.method == "GET":
            return _render_signup()

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""
        typed_code = request.form.get("setup_code") or ""

        error = None
        if not setup_code:
            error = "Sign-up is not available: the setup code has not been configured."
        elif not _captcha_ok():
            error = CAPTCHA_ERROR
        elif not hmac.compare_digest(typed_code.encode("utf-8"), setup_code.encode("utf-8")):
            error = "The setup code is not correct."
        elif password != confirm:
            error = "The two passwords do not match."

        if error is None:
            try:
                conn.execute("BEGIN IMMEDIATE")   # the write lock: two sign-ups cannot both become administrator
                if _admin_exists(conn):
                    conn.rollback()
                    flash("Sign-up is closed. Ask your administrator to create your account.", "error")
                    return redirect(url_for("auth.login"))
                new_id = create_user(conn, username, password, "admin")
            except ValueError as problem:
                conn.rollback()
                error = str(problem)
            else:
                write_audit(conn, "ADMIN_SIGNUP", user_id=new_id, username=username,
                            details="first administrator created")
                flash("Administrator account created. Sign in to continue.", "ok")
                return redirect(url_for("auth.login"))

        flash(error, "error")
        return _render_signup(400, username)
    finally:
        conn.close()


def root_view():
    """The home address: signed-in users go to their dashboard, everyone else sees the sign-in page."""
    portal = session.get("portal")
    if session.get("user_id") and portal in PORTALS:
        return redirect(url_for(f"auth.{portal}_dashboard"))
    return _render_login()


# The old addresses keep working: all of them show the same single sign-in page
_login_endpoint = login_limit(login_view)
bp.add_url_rule("/login", endpoint="login", view_func=_login_endpoint, methods=["GET", "POST"])
bp.add_url_rule("/admin/login", endpoint="admin_login", view_func=_login_endpoint, methods=["GET", "POST"])
bp.add_url_rule("/guard/login", endpoint="guard_login", view_func=_login_endpoint, methods=["GET", "POST"])
bp.add_url_rule("/signup", endpoint="signup", view_func=login_limit(signup_view), methods=["GET", "POST"])


# ---------- access control ----------
def _log_denied(conn, user_id, username, role):
    write_audit(conn, "UNAUTHORIZED_ACCESS", user_id=user_id, username=username,
                details=f"method={request.method} path={request.path[:200]} role={role}")


def login_required(portal):
    """Allow the view only for a signed-in user of this portal."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user_id = session.get("user_id")
            if user_id is None:
                return redirect(url_for(f"auth.{portal}_login"))

            session_portal = session.get("portal")
            conn = get_connection()
            try:
                row = conn.execute(
                    "SELECT id, username, role, is_active, venue_id FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()

                # Re-check the database on every request: a disabled account, or a role
                # that no longer fits the portal the session was opened in, loses access
                if (row is None or not row["is_active"] or session_portal not in PORTALS
                        or row["role"] not in PORTALS[session_portal]["roles"]):
                    session.clear()
                    return redirect(url_for(f"auth.{portal}_login"))

                # Valid session, but for the OTHER portal: refuse and record it
                if session_portal != portal:
                    _log_denied(conn, row["id"], row["username"], row["role"])
                    abort(403)
            finally:
                conn.close()

            g.user = {"id": row["id"], "username": row["username"], "role": row["role"],
                      "venue_id": row["venue_id"]}
            return view(*args, **kwargs)
        return wrapped
    return decorator


def role_required(*roles):
    """Use under @login_required: allow only these roles, else 403 + audit entry."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                conn = get_connection()
                try:
                    _log_denied(conn, g.user["id"], g.user["username"], g.user["role"])
                finally:
                    conn.close()
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def _dashboard(portal):
    """Greeting banner data: Pakistan time greeting, today's date and the user's hostel."""
    now = datetime.now(timezone(timedelta(hours=5)))
    greeting = "Good morning" if now.hour < 12 else "Good afternoon" if now.hour < 17 else "Good evening"
    hostel = None
    if g.user.get("venue_id"):
        conn = get_connection()
        try:
            row = conn.execute("SELECT name FROM venues WHERE id = ?", (g.user["venue_id"],)).fetchone()
        finally:
            conn.close()
        hostel = row["name"] if row else None
    return render_template("dashboard.html", title=PORTALS[portal]["title"], user=g.user, hostel=hostel,
                           greeting=greeting, today=now.strftime("%A, %d %B %Y"))


@bp.route("/admin/dashboard")
@login_required("admin")
def admin_dashboard():
    return _dashboard("admin")


@bp.route("/guard/dashboard")
@login_required("guard")
def guard_dashboard():
    return _dashboard("guard")


@bp.route("/logout", methods=["POST"])
def logout():
    user_id = session.get("user_id")
    if user_id:
        conn = get_connection()
        try:
            write_audit(conn, "LOGOUT", user_id=user_id)
        finally:
            conn.close()
    session.clear()
    flash("You have been signed out.", "ok")
    return redirect(url_for("auth.login"))


@bp.route("/admin/passes")
@login_required("admin")
@role_required("manager", "admin")
def admin_passes():
    status_filter = request.args.get("status", "all")
    if status_filter not in FILTERS:
        status_filter = "all"

    query = " ".join(request.args.get("q", "").split())[:60]
    if parse_cnic(query):
        # A CNIC in a GET request would end up in browser history and server logs
        flash("Search by pass number or guest name. A CNIC cannot be searched here.", "error")
        query = ""

    conn = get_connection()
    try:
        passes = list_passes(conn, g.user, query, status_filter)
    finally:
        conn.close()
    return render_template("passes.html", title="Passes", user=g.user, passes=passes,
                           q=query, status_filter=status_filter, filters=FILTERS)


@bp.route("/admin/users")
@login_required("admin")
@role_required("admin")
def admin_users():
    conn = get_connection()
    try:
        users = conn.execute(
            "SELECT u.id, u.username, u.role, u.is_active, u.failed_attempts, u.venue_id, "
            "v.name AS venue FROM users u LEFT JOIN venues v ON v.id = u.venue_id ORDER BY u.id"
        ).fetchall()  # note: password_hash is deliberately NOT selected
        venues = conn.execute("SELECT id, name, type FROM venues ORDER BY name").fetchall()
    finally:
        conn.close()
    return render_template("users.html", title="User management", user=g.user, users=users, venues=venues)
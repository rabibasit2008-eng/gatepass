import re
import sqlite3

from flask import (Blueprint, abort, flash, g, make_response, redirect,
                   render_template, request, session, url_for)

from app.audit import write_audit
from app.auth import create_user
from app.crypto.signing import load_keys_from_disk
from app.db import get_connection
from app.pass_queries import display_status, get_pass, revocation_reason, utc_now_text
from app.passes import issue_pass
from app.qr import make_qr_png, png_data_uri
from app.routes_auth import _log_denied, login_required, role_required
from app.validation import PURPOSE, clean_text, validate_pass_form

bp = Blueprint("admin", __name__)

VENUE_NAME = re.compile(r"^[A-Za-z0-9 .,'&()\-]{2,60}$")
VENUE_TYPES = ("hostel", "event")
PASS_ID = re.compile(r"^GP-[0-9A-F]{12}$")
DAILY_PASS_LIMIT = 20  # passes per user per day (Availability)
MAX_DB_ID = 2**63 - 1  # the largest whole number SQLite can store


@bp.route("/admin/venues")
@login_required("admin")
@role_required("manager", "admin")
def venues():
    conn = get_connection()
    try:
        if g.user["role"] == "admin":
            rows = conn.execute("SELECT id, name, type, created_at FROM venues ORDER BY name").fetchall()
        else:   # a manager sees only their own hostel
            rows = conn.execute("SELECT id, name, type, created_at FROM venues WHERE id = ?",
                                (g.user["venue_id"],)).fetchall()
    finally:
        conn.close()
    return render_template("venues.html", title="Venues", user=g.user, venues=rows)


@bp.route("/admin/venues/new", methods=["POST"])
@login_required("admin")
@role_required("admin")
def venue_create():
    name = " ".join(request.form.get("name", "").split())  # trim and collapse spaces
    venue_type = request.form.get("type", "")

    if not VENUE_NAME.match(name) or venue_type not in VENUE_TYPES:
        flash("Enter a venue name (2-60 letters, digits or . , ' & ( ) -) and choose hostel or event.", "error")
        return redirect(url_for("admin.venues"))

    conn = get_connection()
    try:
        try:
            conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", (name, venue_type))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()  # never leave a half-finished transaction behind
            flash("A venue with that name already exists.", "error")
            return redirect(url_for("admin.venues"))
        write_audit(conn, "VENUE_CREATED", user_id=g.user["id"], username=g.user["username"],
                    details=f"name={name} type={venue_type}")
    finally:
        conn.close()

    flash(f"Venue '{name}' created.", "ok")
    return redirect(url_for("admin.venues"))


@bp.route("/admin/passes/new", methods=["GET", "POST"])
@login_required("admin")
@role_required("manager", "admin")
def pass_new():
    conn = get_connection()
    try:
        if g.user["role"] == "admin":
            venues = conn.execute("SELECT id, name, type FROM venues ORDER BY name").fetchall()
        else:   # a manager may issue passes ONLY for the hostel the administrator allotted
            venues = conn.execute("SELECT id, name, type FROM venues WHERE id = ?",
                                  (g.user["venue_id"],)).fetchall()
            if not venues:
                flash("No hostel is allotted to your account yet. Ask the administrator.", "error")
                return redirect(url_for("auth.admin_dashboard"))

        if request.method == "POST":
            if g.user["role"] != "admin" and request.form.get("venue_id") != str(venues[0]["id"]):
                _log_denied(conn, g.user["id"], g.user["username"], g.user["role"])   # tampered form
            data, errors = validate_pass_form(request.form, {v["id"] for v in venues})

            if not errors:
                used_today = conn.execute(
                    "SELECT COUNT(*) FROM passes WHERE issued_by = ? AND created_at >= date('now')",
                    (g.user["id"],),
                ).fetchone()[0]
                if used_today >= DAILY_PASS_LIMIT:
                    errors.append(f"Daily limit reached: you can issue at most {DAILY_PASS_LIMIT} passes per day.")
                    write_audit(conn, "DAILY_LIMIT_REACHED", user_id=g.user["id"],
                                username=g.user["username"], details=f"limit={DAILY_PASS_LIMIT}")

            if not errors:
                try:
                    private_key, _ = load_keys_from_disk()
                    pass_id, payload, guest_name = issue_pass(conn, data, g.user, private_key)
                except (sqlite3.DatabaseError, RuntimeError):
                    errors.append("The pass could not be issued. Please try again or contact an administrator.")
                else:
                    venue_name = next(v["name"] for v in venues if v["id"] == data["venue_id"])
                    # Kept in the signed session for exactly one page view, then removed
                    session["issued"] = {
                        "pid": pass_id, "payload": payload, "name": guest_name,
                        "venue": venue_name, "nbf": data["valid_from"], "exp": data["expires_at"],
                    }
                    return redirect(url_for("admin.pass_issued"))

            for message in errors:
                flash(message, "error")
            return render_template("pass_new.html", title="New guest pass", user=g.user,
                                   form=request.form, venues=venues), 400

        return render_template("pass_new.html", title="New guest pass", user=g.user,
                               form={}, venues=venues)
    finally:
        conn.close()


@bp.route("/admin/passes/issued")
@login_required("admin")
@role_required("manager", "admin")
def pass_issued():
    issued = session.pop("issued", None)  # shown once, then gone
    if not issued:
        flash("A QR code is shown only once, right after the pass is issued.", "error")
        return redirect(url_for("auth.admin_passes"))

    qr_uri = png_data_uri(make_qr_png(issued["payload"]))
    response = make_response(render_template("pass_issued.html", title="Pass issued",
                                             user=g.user, issued=issued, qr_uri=qr_uri))
    response.headers["Cache-Control"] = "no-store"  # the Back button must not bring the QR back
    return response


def _load_pass(conn, pass_id):
    """Find the pass, and enforce ownership: a manager may only touch passes they issued."""
    if not PASS_ID.match(pass_id):
        abort(404)  # not even the right shape: never reaches the database
    row = get_pass(conn, pass_id)
    if row is None:
        abort(404)
    if g.user["role"] != "admin" and row["issued_by_id"] != g.user["id"]:
        _log_denied(conn, g.user["id"], g.user["username"], g.user["role"])
        abort(403)
    return row


@bp.route("/admin/passes/<pass_id>")
@login_required("admin")
@role_required("manager", "admin")
def pass_detail(pass_id):
    conn = get_connection()
    try:
        row = _load_pass(conn, pass_id)
        shown = display_status(row["status"], row["valid_from"], row["expires_at"], utc_now_text())
        reason = revocation_reason(conn, pass_id) if row["status"] == "REVOKED" else None
    finally:
        conn.close()
    return render_template("pass_detail.html", title="Pass details", user=g.user,
                           p=row, shown=shown, reason=reason)


@bp.route("/admin/passes/<pass_id>/revoke", methods=["POST"])
@login_required("admin")
@role_required("manager", "admin")
def pass_revoke(pass_id):
    reason = clean_text(request.form.get("reason"))
    conn = get_connection()
    try:
        _load_pass(conn, pass_id)  # 404 or 403 comes first, before anything else is looked at

        if not PURPOSE.match(reason):
            flash("Enter a reason (3-200 characters: letters, digits and . , ' ( ) # / & : - only).", "error")
            return redirect(url_for("admin.pass_detail", pass_id=pass_id))

        # Atomic: succeeds only if the pass is STILL issued at this very moment
        cur = conn.execute(
            "UPDATE passes SET status = 'REVOKED', revoked_at = ?, revoked_by = ? "
            "WHERE pass_id = ? AND status = 'ISSUED'",
            (utc_now_text(), g.user["id"], pass_id),
        )
        conn.commit()
        if cur.rowcount != 1:
            flash("Only an issued pass can be revoked. This one was already used or revoked.", "error")
            return redirect(url_for("admin.pass_detail", pass_id=pass_id))

        write_audit(conn, "PASS_REVOKED", user_id=g.user["id"], username=g.user["username"],
                    pass_id=pass_id, details=f"reason={reason}")
    finally:
        conn.close()

    flash("Pass revoked. It will be rejected at the gate.", "ok")
    return redirect(url_for("admin.pass_detail", pass_id=pass_id))


# ---------- user management (administrator only) ----------
def _hostel_id(conn, raw):
    """A valid venue id from the form, or None."""
    try:
        vid = int(raw)
    except (TypeError, ValueError):
        return None
    if not 0 < vid <= MAX_DB_ID:
        return None
    return vid if conn.execute("SELECT 1 FROM venues WHERE id = ?", (vid,)).fetchone() else None


def _staff_target(conn, uid):
    """The manager or guard being changed. Administrators can never be edited here."""
    if uid > MAX_DB_ID:
        abort(404)
    row = conn.execute("SELECT id, username, role, is_active FROM users WHERE id = ?", (uid,)).fetchone()
    if row is None or row["role"] not in ("manager", "guard"):
        abort(404)
    return row


@bp.route("/admin/users/new", methods=["POST"])
@login_required("admin")
@role_required("admin")
def user_create():
    username = (request.form.get("username") or "").strip()
    role = request.form.get("role", "")
    conn = get_connection()
    try:
        venue_id = _hostel_id(conn, request.form.get("venue_id"))
        if role not in ("manager", "guard") or venue_id is None:
            flash("Choose a role (manager or guard) and a hostel.", "error")
        else:
            try:
                create_user(conn, username, request.form.get("password") or "", role,
                            actor_id=g.user["id"], venue_id=venue_id)
                flash(f"{role.capitalize()} '{username}' created.", "ok")
            except ValueError as problem:
                flash(str(problem), "error")
    finally:
        conn.close()
    return redirect(url_for("auth.admin_users"))


@bp.route("/admin/users/<int:uid>/hostel", methods=["POST"])
@login_required("admin")
@role_required("admin")
def user_assign(uid):
    conn = get_connection()
    try:
        target = _staff_target(conn, uid)
        venue_id = _hostel_id(conn, request.form.get("venue_id"))
        if venue_id is None:
            flash("Choose a valid hostel.", "error")
        else:
            conn.execute("UPDATE users SET venue_id = ? WHERE id = ?", (venue_id, uid))
            conn.commit()
            write_audit(conn, "USER_HOSTEL_CHANGED", user_id=g.user["id"], username=g.user["username"],
                        details=f"user={target['username']} venue_id={venue_id}")
            flash(f"Hostel updated for {target['username']}.", "ok")
    finally:
        conn.close()
    return redirect(url_for("auth.admin_users"))


@bp.route("/admin/users/<int:uid>/active", methods=["POST"])
@login_required("admin")
@role_required("admin")
def user_toggle(uid):
    conn = get_connection()
    try:
        target = _staff_target(conn, uid)
        new_state = 0 if target["is_active"] else 1
        conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, uid))
        conn.commit()
        write_audit(conn, "USER_ENABLED" if new_state else "USER_DISABLED", user_id=g.user["id"],
                    username=g.user["username"], details=f"user={target['username']}")
        flash(f"{target['username']} {'enabled' if new_state else 'disabled'}.", "ok")
    finally:
        conn.close()
    return redirect(url_for("auth.admin_users"))

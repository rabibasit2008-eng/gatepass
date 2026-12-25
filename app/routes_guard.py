import re
import sqlite3
import time

from flask import (Blueprint, flash, g, make_response, redirect,
                   render_template, request, session, url_for)

from app.audit import write_audit
from app.crypto.signing import load_keys_from_disk
from app.db import get_connection
from app.entry import confirm_entry, decline_entry
from app.extensions import limiter
from app.routes_auth import _log_denied, login_required
from app.verify import verify_scan

bp = Blueprint("guard", __name__)

PASS_ID = re.compile(r"^GP-[0-9A-F]{12}$")
VERIFY_WINDOW_SECONDS = 300   # a green scan can be confirmed for 5 minutes


def _current_gate(conn):
    """The guard's gate is the hostel the administrator allotted, read from the database every time."""
    venue_id = g.user.get("venue_id")
    if venue_id is None:
        return None
    return conn.execute("SELECT id, name, type FROM venues WHERE id = ?", (venue_id,)).fetchone()


def _consume_verification(pass_id, gate_id):
    """True only if THIS session scanned exactly this pass, at this gate, in the last 5 minutes.

    The pending verification is always removed, so one scan allows at most one confirmation
    (even a failed attempt uses it up).
    """
    verified = session.pop("verified", None)
    if not isinstance(verified, dict) or not PASS_ID.match(pass_id or ""):
        return False
    try:
        age = time.time() - float(verified.get("at", 0))
    except (TypeError, ValueError):
        return False
    return (verified.get("pid") == pass_id and verified.get("gate") == gate_id
            and 0 <= age <= VERIFY_WINDOW_SECONDS)


def _log_not_verified(conn, pass_id):
    write_audit(conn, "ENTRY_NOT_VERIFIED", user_id=g.user["id"], username=g.user["username"],
                pass_id=pass_id if PASS_ID.match(pass_id) else None,
                details="reason=no_recent_scan_of_this_pass")


@bp.route("/guard/gate", methods=["GET", "POST"])
@login_required("guard")
def gate():
    conn = get_connection()
    try:
        current = _current_gate(conn)
        if request.method == "POST":
            if current is None or request.form.get("venue_id") != str(current["id"]):
                _log_denied(conn, g.user["id"], g.user["username"], g.user["role"])
                flash("You can only guard the gate you were allotted.", "error")
                return redirect(url_for("guard.gate"))
            session.pop("verified", None)
            write_audit(conn, "GATE_SELECTED", user_id=g.user["id"], username=g.user["username"],
                        details=f"venue_id={current['id']}")
            return redirect(url_for("guard.scan"))
    finally:
        conn.close()
    return render_template("guard_gate.html", title="My gate", user=g.user, current=current)


@bp.route("/guard/scan", methods=["GET", "POST"])
@login_required("guard")
@limiter.limit("60 per minute", methods=["POST"])
def scan():
    conn = get_connection()
    try:
        gate_row = _current_gate(conn)
        if gate_row is None:
            flash("No gate is allotted to your account. Ask the administrator.", "error")
            return redirect(url_for("guard.gate"))

        if request.method == "POST":
            payload = (request.form.get("payload") or "").strip()
            try:
                _, public_key = load_keys_from_disk()
            except RuntimeError:
                session.pop("verified", None)
                flash("Verification is not available right now. Do not admit anyone; call an administrator.", "error")
                return render_template("guard_scan.html", title="Scan a pass", user=g.user, gate=gate_row), 503

            result = verify_scan(conn, public_key, payload, g.user, gate_row["id"])
            if result["ok"]:
                # Remember what was just verified. Confirming is only possible for exactly this.
                session["verified"] = {"pid": result["details"]["pass_id"], "at": time.time(),
                                       "gate": gate_row["id"]}
            else:
                session.pop("verified", None)   # a red or yellow scan cancels any earlier green one

            response = make_response(render_template(
                "guard_result.html", title="Scan result", user=g.user, gate=gate_row, result=result))
            response.headers["Cache-Control"] = "no-store"   # a green result shows a full CNIC
            return response

        return render_template("guard_scan.html", title="Scan a pass", user=g.user, gate=gate_row)
    finally:
        conn.close()


@bp.route("/guard/confirm", methods=["POST"])
@login_required("guard")
@limiter.limit("60 per minute")
def confirm():
    pass_id = (request.form.get("pass_id") or "").strip()
    conn = get_connection()
    try:
        gate_row = _current_gate(conn)
        if gate_row is None:
            session.pop("verified", None)
            flash("No gate is allotted to your account. Ask the administrator.", "error")
            return redirect(url_for("guard.gate"))

        if not _consume_verification(pass_id, gate_row["id"]):
            _log_not_verified(conn, pass_id)
            flash("Scan the pass again before confirming entry.", "error")
            return redirect(url_for("guard.scan"))

        try:
            result = confirm_entry(conn, g.user, pass_id, gate_row["id"])
        except sqlite3.DatabaseError:
            flash("The entry could not be recorded, so the pass was NOT used. Do not admit; scan again.", "error")
            return redirect(url_for("guard.scan"))
    finally:
        conn.close()

    if result["admitted"]:
        flash(f"Entry confirmed for pass {pass_id}. The pass is now used.", "ok")
    else:
        flash(result["message"], "error")
    return redirect(url_for("guard.scan"))


@bp.route("/guard/decline", methods=["POST"])
@login_required("guard")
@limiter.limit("60 per minute")
def decline():
    pass_id = (request.form.get("pass_id") or "").strip()
    conn = get_connection()
    try:
        gate_row = _current_gate(conn)
        if gate_row is None:
            session.pop("verified", None)
            flash("No gate is allotted to your account. Ask the administrator.", "error")
            return redirect(url_for("guard.gate"))

        if not _consume_verification(pass_id, gate_row["id"]):
            _log_not_verified(conn, pass_id)
            flash("Scan the pass again before recording a decision.", "error")
            return redirect(url_for("guard.scan"))

        try:
            decline_entry(conn, g.user, pass_id)
        except sqlite3.DatabaseError:
            flash("The decision could not be recorded. Do not admit; scan again.", "error")
            return redirect(url_for("guard.scan"))
    finally:
        conn.close()

    flash("Entry declined and logged. The pass stays unused.", "ok")
    return redirect(url_for("guard.scan"))


@bp.route("/guard/history")
@login_required("guard")
def history():
    conn = get_connection()
    try:
        scans = conn.execute(
            "SELECT scanned_at, pass_id, result, reason FROM entry_scans "
            "WHERE guard_id = ? ORDER BY id DESC LIMIT 50",
            (g.user["id"],),
        ).fetchall()
    finally:
        conn.close()
    return render_template("guard_history.html", title="Scan history", user=g.user, scans=scans)
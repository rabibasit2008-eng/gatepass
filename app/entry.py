"""Confirming entry: the one-time-use step.

The check (is this pass still unused, valid, and for this gate?) and the change (mark it USED)
are ONE SQL statement, so two guards confirming at the same instant can never both win.
The status change, the scan record and the audit entry are saved in one transaction.
"""
from app.audit import write_audit
from app.pass_queries import utc_now_text
from app.verify import MESSAGES


def _refusal_code(conn, pass_id, gate_venue_id, now_text):
    """Why was the confirmation refused? (Runs inside the same transaction, so the answer is stable.)"""
    row = conn.execute(
        "SELECT status, venue_id, valid_from, expires_at FROM passes WHERE pass_id = ?",
        (pass_id,),
    ).fetchone()
    if row is None:
        return "UNKNOWN_PASS"
    if row["status"] == "USED":
        return "ALREADY_USED"
    if row["status"] == "REVOKED":
        return "REVOKED"
    if row["venue_id"] != gate_venue_id:
        return "WRONG_VENUE"
    if row["valid_from"] > now_text:
        return "NOT_YET_VALID"
    if row["expires_at"] <= now_text:
        return "EXPIRED"
    return "NEEDS_REVIEW"


def confirm_entry(conn, guard, pass_id, gate_venue_id, now=None):
    """Admit the visitor. Returns {'admitted': bool, 'code': str, 'message': str}."""
    now_text = utc_now_text(now)
    try:
        # The first statement is the write: it takes the lock, so competing guards queue up here.
        cursor = conn.execute(
            "UPDATE passes SET status = 'USED', used_at = ?, used_by = ? "
            "WHERE pass_id = ? AND status = 'ISSUED' AND venue_id = ? "
            "AND valid_from <= ? AND expires_at > ?",
            (now_text, guard["id"], pass_id, gate_venue_id, now_text, now_text),
        )

        if cursor.rowcount == 1:
            conn.execute(
                "INSERT INTO entry_scans (pass_id, guard_id, result, reason) "
                "VALUES (?, ?, 'ADMITTED', 'ENTRY_CONFIRMED')",
                (pass_id, guard["id"]),
            )
            write_audit(conn, "ENTRY_CONFIRMED", user_id=guard["id"], username=guard["username"],
                        pass_id=pass_id, details=f"venue_id={gate_venue_id}", join_transaction=True)
            conn.commit()
            return {"admitted": True, "code": "ENTRY_CONFIRMED",
                    "message": "Entry confirmed. The pass is now used."}

        code = _refusal_code(conn, pass_id, gate_venue_id, now_text)
        conn.execute(
            "INSERT INTO entry_scans (pass_id, guard_id, result, reason) VALUES (?, ?, 'REJECTED', ?)",
            (pass_id, guard["id"], code),
        )
        write_audit(conn, "REPLAY_ATTEMPT" if code == "ALREADY_USED" else "ENTRY_REFUSED",
                    user_id=guard["id"], username=guard["username"], pass_id=pass_id,
                    details=f"reason={code}", join_transaction=True)
        conn.commit()
        return {"admitted": False, "code": code, "message": MESSAGES[code]}
    except Exception:
        conn.rollback()   # nothing is half-done: the pass is not used up if recording failed
        raise


def decline_entry(conn, guard, pass_id):
    """The guard compared the details with the visitor's ID and did NOT admit. The pass stays unused."""
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO entry_scans (pass_id, guard_id, result, reason) "
            "VALUES (?, ?, 'REJECTED', 'DECLINED_BY_GUARD')",
            (pass_id, guard["id"]),
        )
        write_audit(conn, "ENTRY_DECLINED", user_id=guard["id"], username=guard["username"],
                    pass_id=pass_id, details="reason=details_do_not_match", join_transaction=True)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
import hashlib
import json
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64  # the "previous hash" of the very first entry


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_hash(prev_hash, timestamp, user_id, username, action, pass_id, details):
    # json.dumps gives an unambiguous encoding (no field can "bleed" into another)
    payload = json.dumps(
        [prev_hash, timestamp, user_id, username, action, pass_id, details],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _append(conn, action, user_id, username, pass_id, details):
    """Add one entry, linked to the previous entry's hash. The caller owns the transaction."""
    row = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = row[0] if row else GENESIS_HASH
    timestamp = _utc_now()
    entry_hash = _compute_hash(prev_hash, timestamp, user_id, username, action, pass_id, details)
    conn.execute(
        "INSERT INTO audit_logs "
        "(timestamp, user_id, username, action, pass_id, details, prev_hash, entry_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (timestamp, user_id, username, action, pass_id, details, prev_hash, entry_hash),
    )


def write_audit(conn, action, user_id=None, username=None, pass_id=None, details="",
                join_transaction=False):
    """Append one entry to the audit log.

    Normal use: needs a connection with no open transaction, and commits by itself.
    join_transaction=True: the caller already holds the write lock inside an open transaction
    (for example after an UPDATE). The entry is added to that transaction, so the change and its
    audit entry are saved together or not at all. The caller commits.
    """
    if join_transaction:
        if not conn.in_transaction:
            raise RuntimeError("join_transaction needs an open transaction that holds the write lock")
        _append(conn, action, user_id, username, pass_id, details)
        return

    if conn.in_transaction:
        raise RuntimeError("write_audit needs a connection with no open transaction")

    # BEGIN IMMEDIATE locks the DB for writing, so two requests can't both read
    # the same 'last hash' and fork the chain.
    conn.execute("BEGIN IMMEDIATE")
    try:
        _append(conn, action, user_id, username, pass_id, details)
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def verify_chain(conn):
    """Recompute every hash. Returns (True, None) or (False, id_of_first_bad_row)."""
    expected_prev = GENESIS_HASH
    rows = conn.execute(
        "SELECT id, timestamp, user_id, username, action, pass_id, details, "
        "prev_hash, entry_hash FROM audit_logs ORDER BY id"
    ).fetchall()
    for r in rows:
        row_id, ts, uid, uname, action, pid, details, prev_hash, entry_hash = r
        if prev_hash != expected_prev:
            return False, row_id  # link to the previous row is broken
        if _compute_hash(prev_hash, ts, uid, uname, action, pid, details) != entry_hash:
            return False, row_id  # this row's content was changed
        expected_prev = entry_hash
    return True, None
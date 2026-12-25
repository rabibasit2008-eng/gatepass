"""Reading passes: status labels, the filtered list, and the detail record."""
from datetime import datetime, timezone

STATUS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FILTERS = ("all", "valid", "upcoming", "expired", "used", "revoked")


def utc_now_text(now=None):
    return (now or datetime.now(timezone.utc)).strftime(STATUS_FORMAT)


def display_status(status, valid_from, expires_at, now_text):
    """The label staff see. UTC times in this fixed format compare correctly as plain text."""
    if status == "REVOKED":
        return "REVOKED"
    if status == "USED":
        return "USED"
    if expires_at <= now_text:
        return "EXPIRED"
    if valid_from > now_text:
        return "UPCOMING"
    return "VALID"


def _like(text):
    """Make search text safe for LIKE: % and _ are matched as ordinary characters."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def list_passes(conn, user, query="", status_filter="all", now_text=None, limit=100):
    now_text = now_text or utc_now_text()
    where, params = [], []

    if user["role"] != "admin":          # ownership: a manager sees only the passes they issued
        where.append("p.issued_by = ?")
        params.append(user["id"])

    query = " ".join((query or "").split())[:60]
    if query:
        pattern = _like(query)
        where.append("p.pass_id LIKE ? ESCAPE '\\' OR gu.full_name LIKE ? ESCAPE '\\'")
        params += [pattern, pattern]

    if status_filter == "valid":
        where.append("p.status = 'ISSUED' AND p.valid_from <= ? AND p.expires_at > ?")
        params += [now_text, now_text]
    elif status_filter == "upcoming":
        where.append("p.status = 'ISSUED' AND p.valid_from > ?")
        params.append(now_text)
    elif status_filter == "expired":
        where.append("p.status = 'ISSUED' AND p.expires_at <= ?")
        params.append(now_text)
    elif status_filter == "used":
        where.append("p.status = 'USED'")
    elif status_filter == "revoked":
        where.append("p.status = 'REVOKED'")

    sql = ("SELECT p.pass_id, gu.full_name, gu.cnic_last4, v.name AS venue, p.valid_from, "
           "p.expires_at, p.status, u.username AS issued_by "
           "FROM passes p "
           "JOIN guests gu ON gu.id = p.guest_id "
           "JOIN venues v ON v.id = p.venue_id "
           "JOIN users u ON u.id = p.issued_by ")
    if where:
        sql += "WHERE " + " AND ".join(f"({w})" for w in where) + " "
    sql += "ORDER BY p.id DESC LIMIT ?"
    params.append(limit)

    result = []
    for row in conn.execute(sql, params).fetchall():
        item = dict(row)
        item["shown"] = display_status(row["status"], row["valid_from"], row["expires_at"], now_text)
        result.append(item)
    return result


def get_pass(conn, pass_id):
    return conn.execute(
        "SELECT p.pass_id, p.purpose, p.resident_name, p.valid_from, p.expires_at, p.status, "
        "p.created_at, p.used_at, p.revoked_at, p.issued_by AS issued_by_id, "
        "gu.full_name, gu.cnic_last4, v.name AS venue, v.type AS venue_type, "
        "ui.username AS issued_by, uu.username AS used_by_name, ur.username AS revoked_by_name "
        "FROM passes p "
        "JOIN guests gu ON gu.id = p.guest_id "
        "JOIN venues v ON v.id = p.venue_id "
        "JOIN users ui ON ui.id = p.issued_by "
        "LEFT JOIN users uu ON uu.id = p.used_by "
        "LEFT JOIN users ur ON ur.id = p.revoked_by "
        "WHERE p.pass_id = ?",
        (pass_id,),
    ).fetchone()


def revocation_reason(conn, pass_id):
    row = conn.execute(
        "SELECT details FROM audit_logs WHERE pass_id = ? AND action = 'PASS_REVOKED' "
        "ORDER BY id DESC LIMIT 1",
        (pass_id,),
    ).fetchone()
    if row is None:
        return "not recorded"
    details = row["details"]
    return details[len("reason="):] if details.startswith("reason=") else details
"""Verifying a scanned QR code. Every outcome is logged, and no guard can override a red result."""
import hashlib
import hmac
import re
from datetime import datetime, timezone

from app.audit import write_audit
from app.crypto.feistel import DecryptionError
from app.crypto.signing import PayloadError, _b64e, parse_and_verify
from app.guest_crypto import decrypt_cnic
from app.pass_queries import STATUS_FORMAT, utc_now_text

PASS_ID = re.compile(r"^GP-[0-9A-F]{12}$")
TIME_TEXT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
SOON_MINUTES = 15

MESSAGES = {
    "VALID": "Valid pass. Compare the details below with the visitor's ID card.",
    "MALFORMED": "This is not a valid GatePass QR code.",
    "INVALID_SIGNATURE": "Invalid signature. This QR code was forged or altered.",
    "UNSUPPORTED_VERSION": "Unsupported QR code version.",
    "UNKNOWN_PASS": "Unknown pass. No such pass was issued.",
    "TOKEN_MISMATCH": "Invalid or altered token.",
    "DATA_MISMATCH": "The QR code does not match the issued pass.",
    "REVOKED": "Pass revoked. Do not admit.",
    "ALREADY_USED": "Pass already used. Do not admit.",
    "WRONG_VENUE": "This pass is for a different venue.",
    "NOT_YET_VALID": "Pass is not valid yet.",
    "EXPIRED": "Pass expired.",
    "NEEDS_REVIEW": "Verification could not be completed. Do not admit; call a warden or manager.",
}


def _result(code, details=None, warning=None):
    level = "green" if code == "VALID" else "yellow" if code == "NEEDS_REVIEW" else "red"
    return {"ok": code == "VALID", "level": level, "code": code,
            "message": MESSAGES[code], "warning": warning, "details": details}


def format_cnic(digits):
    return f"{digits[:5]}-{digits[5:12]}-{digits[12]}"


def _claims_look_right(c):
    return (isinstance(c.get("pid"), str) and bool(PASS_ID.match(c["pid"]))
            and isinstance(c.get("tok"), str) and 0 < len(c["tok"]) <= 64
            and isinstance(c.get("ven"), int) and not isinstance(c["ven"], bool)
            and isinstance(c.get("nbf"), str) and bool(TIME_TEXT.match(c["nbf"]))
            and isinstance(c.get("exp"), str) and bool(TIME_TEXT.match(c["exp"]))
            and isinstance(c.get("name"), str) and isinstance(c.get("cnic"), str))


def _finish(conn, guard, result, pass_id, payload):
    """Record the scan (scan history and audit log), then hand the result back."""
    code = result["code"]
    conn.execute(
        "INSERT INTO entry_scans (pass_id, guard_id, result, reason) VALUES (?, ?, ?, ?)",
        (pass_id, guard["id"], "VALID" if result["ok"] else "REJECTED", code),
    )
    conn.commit()

    text = payload if isinstance(payload, str) else ""
    digest = hashlib.sha256(text[:5000].encode("utf-8", "replace")).hexdigest()[:16]
    # Four groups of four: a short fingerprint so repeats of the same forged QR can be matched,
    # written so it can never contain a 13-digit run (which log scanners read as a CNIC)
    fingerprint = "-".join(digest[i:i + 4] for i in range(0, 16, 4))
    action = ("SCAN_VALID" if result["ok"]
              else "REPLAY_ATTEMPT" if code == "ALREADY_USED"
              else "SCAN_REJECTED")
    write_audit(conn, action, user_id=guard["id"], username=guard["username"], pass_id=pass_id,
                details=f"reason={code} payload_sha256={fingerprint}")
    return result


def verify_scan(conn, public_key, payload, guard, gate_venue_id, now=None):
    """Return a result dict: ok, level (green/red/yellow), code, message, warning, details."""
    now_dt = now or datetime.now(timezone.utc)
    now_text = utc_now_text(now_dt)

    # 1. Readable, correctly signed, known version. Nothing inside is trusted before this passes.
    try:
        claims = parse_and_verify(public_key, payload)
    except PayloadError as error:
        code = {"invalid signature": "INVALID_SIGNATURE",
                "unsupported version": "UNSUPPORTED_VERSION"}.get(str(error), "MALFORMED")
        return _finish(conn, guard, _result(code), None, payload)

    if not _claims_look_right(claims):
        return _finish(conn, guard, _result("MALFORMED"), None, payload)

    pass_id = claims["pid"]

    def done(code, details=None, warning=None):
        return _finish(conn, guard, _result(code, details, warning), pass_id, payload)

    # 2. Does the pass exist?
    row = conn.execute(
        "SELECT p.token_hash, p.status, p.venue_id, p.valid_from, p.expires_at, p.purpose, "
        "p.resident_name, p.used_at, p.revoked_at, gu.full_name, gu.cnic_encrypted, "
        "v.name AS venue, u.username AS issued_by "
        "FROM passes p "
        "JOIN guests gu ON gu.id = p.guest_id "
        "JOIN venues v ON v.id = p.venue_id "
        "JOIN users u ON u.id = p.issued_by "
        "WHERE p.pass_id = ?",
        (pass_id,),
    ).fetchone()
    if row is None:
        return done("UNKNOWN_PASS")

    # 3. Does the token match the one issued? (only its hash is stored)
    token_hash = hashlib.sha256(claims["tok"].encode("utf-8")).hexdigest()
    if not hmac.compare_digest(token_hash, row["token_hash"]):
        return done("TOKEN_MISMATCH")

    # 4. Does everything in the QR equal what was issued?
    blob = bytes(row["cnic_encrypted"])
    if (claims["ven"] != row["venue_id"] or claims["nbf"] != row["valid_from"]
            or claims["exp"] != row["expires_at"] or claims["name"] != row["full_name"]
            or claims["cnic"] != _b64e(blob)):
        return done("DATA_MISMATCH")

    # 5 and 6. Revoked? Already used? (nothing about the guest is shown)
    if row["status"] == "REVOKED":
        return done("REVOKED", {"pass_id": pass_id, "when": row["revoked_at"]})
    if row["status"] == "USED":
        return done("ALREADY_USED", {"pass_id": pass_id, "when": row["used_at"]})

    # 7. The right venue for this gate?
    if claims["ven"] != gate_venue_id:
        return done("WRONG_VENUE", {"pass_id": pass_id, "venue": row["venue"]})

    # 8. Inside the validity window?
    if row["valid_from"] > now_text:
        return done("NOT_YET_VALID", {"pass_id": pass_id, "valid_from": row["valid_from"]})
    if row["expires_at"] <= now_text:
        return done("EXPIRED", {"pass_id": pass_id, "expires_at": row["expires_at"]})

    # 9. Can the CNIC be read? If not, the guard must not admit and a manager must look at it.
    try:
        cnic = decrypt_cnic(blob)
    except DecryptionError:
        return done("NEEDS_REVIEW")

    expires_dt = datetime.strptime(row["expires_at"], STATUS_FORMAT).replace(tzinfo=timezone.utc)
    minutes_left = int((expires_dt - now_dt).total_seconds() // 60)
    warning = None
    if minutes_left < SOON_MINUTES:
        warning = f"This pass expires in {max(minutes_left, 0)} minute(s)."

    return done("VALID", {
        "pass_id": pass_id, "name": row["full_name"], "cnic": format_cnic(cnic),
        "resident_name": row["resident_name"], "purpose": row["purpose"], "venue": row["venue"],
        "valid_from": row["valid_from"], "expires_at": row["expires_at"],
        "issued_by": row["issued_by"],
    }, warning)
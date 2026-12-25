"""Issuing a pass: create or reuse the guest, create the pass, sign it. One transaction."""
import hashlib
import secrets

from app.audit import write_audit
from app.crypto.signing import _b64e, build_payload
from app.guest_crypto import blind_index, encrypt_cnic


def issue_pass(conn, data, user, private_key):
    """`data` is the cleaned output of validate_pass_form (plus venue_id and UTC times).

    Returns (pass_id, qr_payload, guest_name). The token exists only inside the QR payload:
    the database stores just its SHA-256 hash.
    """
    index = blind_index(data["cnic"])
    try:
        row = conn.execute(
            "SELECT id, full_name, cnic_encrypted FROM guests WHERE cnic_blind_index = ?", (index,)
        ).fetchone()
        if row is None:
            blob = encrypt_cnic(data["cnic"])
            guest_name = data["guest_name"]
            cur = conn.execute(
                "INSERT INTO guests (full_name, cnic_encrypted, cnic_blind_index, cnic_last4, created_by) "
                "VALUES (?, ?, ?, ?, ?)",
                (guest_name, blob, index, data["cnic"][-4:], user["id"]),
            )
            guest_id = cur.lastrowid
        else:
            # A CNIC belongs to one person: the stored name and encrypted CNIC are reused
            guest_id, guest_name, blob = row["id"], row["full_name"], bytes(row["cnic_encrypted"])

        pass_id = "GP-" + secrets.token_hex(6).upper()
        token = secrets.token_urlsafe(16)
        claims = {
            "v": 1, "pid": pass_id, "tok": token, "ven": data["venue_id"],
            "nbf": data["valid_from"], "exp": data["expires_at"],
            "name": guest_name, "cnic": _b64e(blob),
        }
        payload = build_payload(private_key, claims)
        signature = payload.split(".")[1]

        conn.execute(
            "INSERT INTO passes (pass_id, token_hash, guest_id, venue_id, issued_by, purpose, "
            "resident_name, valid_from, expires_at, status, signature) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ISSUED', ?)",
            (pass_id, hashlib.sha256(token.encode("ascii")).hexdigest(), guest_id, data["venue_id"],
             user["id"], data["purpose"], data["resident_name"], data["valid_from"],
             data["expires_at"], signature),
        )
        conn.commit()
    except Exception:
        conn.rollback()  # the guest and the pass are saved together or not at all
        raise

    # The token and the CNIC are deliberately NOT written to the audit log
    write_audit(conn, "PASS_ISSUED", user_id=user["id"], username=user["username"],
                pass_id=pass_id, details=f"venue_id={data['venue_id']}")
    return pass_id, payload, guest_name
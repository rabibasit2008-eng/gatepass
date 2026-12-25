"""Makes demo QR images for testing the guard portal. Test files only: saved in instance/demo."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.crypto.signing import (_b64e, build_payload, canonical_claims_bytes, generate_keypair,
                                load_keys_from_disk, load_private_key, parse_and_verify)
from app.db import get_connection
from app.pass_queries import STATUS_FORMAT
from app.passes import issue_pass
from app.qr import make_qr_png

OUT = Path(__file__).resolve().parent / "instance" / "demo"
OUT.mkdir(parents=True, exist_ok=True)

private, public = load_keys_from_disk()
conn = get_connection()
user = conn.execute(
    "SELECT id, username FROM users WHERE role IN ('manager', 'admin') AND is_active = 1 ORDER BY id LIMIT 1"
).fetchone()
venue = conn.execute("SELECT id, name FROM venues ORDER BY id LIMIT 1").fetchone()
if user is None or venue is None:
    conn.close()
    raise SystemExit("Create a manager or admin user and a venue first.")

now = datetime.now(timezone.utc)
data = {
    "guest_name": "Demo Visitor", "cnic": "3520211111111", "resident_name": "Demo Host (Room 1)",
    "purpose": "Demo visit", "venue_id": venue["id"],
    "valid_from": (now - timedelta(hours=1)).strftime(STATUS_FORMAT),
    "expires_at": (now + timedelta(hours=6)).strftime(STATUS_FORMAT),
}
pass_id, payload, _ = issue_pass(conn, data, {"id": user["id"], "username": user["username"]}, private)
conn.close()

claims = parse_and_verify(public, payload)
tampered = _b64e(canonical_claims_bytes(dict(claims, exp="2099-01-01T00:00:00Z"))) + "." + payload.split(".")[1]
attacker_pem, _ = generate_keypair(b"x")
forged = build_payload(load_private_key(attacker_pem, b"x"), claims)

for name, text in (("valid", payload), ("tampered", tampered), ("forged", forged)):
    (OUT / f"{name}.png").write_bytes(make_qr_png(text))
(OUT / "valid.txt").write_text(payload, encoding="ascii")

print("Created pass", pass_id, "for venue:", venue["name"])
print("Files in", OUT)
print("  valid.png     scan it: GREEN")
print("  tampered.png  expiry edited after signing: RED, invalid signature")
print("  forged.png    signed with an attacker's key: RED, invalid signature")
print("  valid.txt     the valid QR's text, for the paste box")
print("Scan them with a guard whose allotted hostel is:", venue["name"])
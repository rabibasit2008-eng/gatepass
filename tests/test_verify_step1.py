import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app.security as security

security.ITERATIONS = 1000  # fast hashing for this test only (the real app uses 600,000)

import app.db as dbmod

_tmp = tempfile.TemporaryDirectory()
dbmod.DB_PATH = Path(_tmp.name) / "test.db"
dbmod.init_db()

from app.audit import verify_chain
from app.auth import create_user
from app.crypto.signing import (_b64e, build_payload, canonical_claims_bytes, generate_keypair,
                                load_keys_from_disk, load_private_key, parse_and_verify)
from app.guest_crypto import encrypt_cnic
from app.passes import issue_pass
from app.verify import verify_scan

private, public = load_keys_from_disk()   # your real keys
H = timedelta(hours=1)
NOW = datetime.now(timezone.utc)


def ts(delta):
    return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


conn = dbmod.get_connection()
manager_id = create_user(conn, "manager1", "StrongPass#2026", "manager")
guard1_id = create_user(conn, "guard1", "StrongPass#2026", "guard")
guard2_id = create_user(conn, "guard2", "StrongPass#2026", "guard")
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Alpha", "hostel"))
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Beta", "hostel"))
conn.commit()
MANAGER = {"id": manager_id, "username": "manager1"}
GUARD1 = {"id": guard1_id, "username": "guard1"}
GUARD2 = {"id": guard2_id, "username": "guard2"}


def make(cnic, name, start, end, venue=1):
    data = {"guest_name": name, "cnic": cnic, "resident_name": "Host (Room 1)", "purpose": "Family visit",
            "venue_id": venue, "valid_from": ts(start), "expires_at": ts(end)}
    return issue_pass(conn, data, MANAGER, private)[:2]


CNIC1 = "3520212345671"
pid1, pay1 = make(CNIC1, "Ali Khan", -H, 4 * H)
pid_rev, pay_rev = make("3520212345672", "Revoked Visitor", -H, 4 * H)
pid_used, pay_used = make("3520212345673", "Used Visitor", -H, 4 * H)
pid_exp, pay_exp = make("3520212345674", "Expired Visitor", -5 * H, -H)
pid_up, pay_up = make("3520212345675", "Future Visitor", 24 * H, 48 * H)
pid_soon, pay_soon = make("3520212345676", "Late Visitor", -H, timedelta(minutes=10))
pid_rev2, pay_rev2 = make("3520212345679", "Review Visitor", -H, 4 * H)

conn.execute("UPDATE passes SET status='REVOKED', revoked_at=?, revoked_by=? WHERE pass_id=?",
             (ts(timedelta(0)), manager_id, pid_rev))
conn.execute("UPDATE passes SET status='USED', used_at=?, used_by=? WHERE pass_id=?",
             (ts(timedelta(0)), guard2_id, pid_used))
conn.commit()

scans = 0


def scan(payload, gate=1, now=None, guard=GUARD1):
    global scans
    scans += 1
    return verify_scan(conn, public, payload, guard, gate, now)


def one(sql, params=()):
    return conn.execute(sql, params).fetchone()


claims1 = parse_and_verify(public, pay1)
sig1 = pay1.split(".")[1]
signed = lambda **changes: build_payload(private, dict(claims1, **changes))   # a correctly signed QR with edited claims


def codes_for(payloads, **kw):
    return [scan(p, **kw)["code"] for p in payloads]


# ---- Test 1: a valid pass ----
r = scan(pay1)
d = r["details"] or {}
check("Test 1a a valid pass gives a green VALID result", r["ok"] and r["level"] == "green" and r["code"] == "VALID")
check("Test 1b the guard sees the name, full CNIC in the usual format, resident, purpose, venue and issuer",
      d.get("name") == "Ali Khan" and d.get("cnic") == "35202-1234567-1" and d.get("resident_name") == "Host (Room 1)"
      and d.get("purpose") == "Family visit" and d.get("venue") == "Hostel Alpha"
      and d.get("issued_by") == "manager1" and d.get("pass_id") == pid1)
again = scan(pay1)
check("Test 1c verifying does NOT use up the pass (entry is confirmed separately in the next phase)",
      again["ok"] and one("SELECT status FROM passes WHERE pass_id = ?", (pid1,))[0] == "ISSUED")

# ---- Test 2: forged and altered QR codes ----
edited = _b64e(canonical_claims_bytes(dict(claims1, exp="2099-01-01T00:00:00Z"))) + "." + sig1
attacker_pem, _ = generate_keypair(b"x")
attacker = load_private_key(attacker_pem, b"x")
r_edit, r_fake = scan(edited), scan(build_payload(attacker, claims1))
check("Test 2a an edited QR and a QR signed with someone else's key are both 'Invalid signature'",
      r_edit["code"] == "INVALID_SIGNATURE" and r_fake["code"] == "INVALID_SIGNATURE"
      and r_edit["level"] == "red" and "forged or altered" in r_edit["message"])
check("Test 2b a failed check reveals nothing about the guest",
      r_edit["details"] is None and "Ali Khan" not in repr(r_edit) and "5671" not in repr(r_edit))

# ---- Test 3: rubbish input never crashes ----
junk = ["", "abc", "a.b.c", "!!!.???", None, 123, "x" * 5000, pay1.replace(".", ""), pay1 + "AAAA", "." + sig1]
check(f"Test 3 {len(junk)} kinds of rubbish input all give a clean MALFORMED result", set(codes_for(junk)) == {"MALFORMED"})

# ---- Test 4: signed, but wrong ----
missing_cnic = build_payload(private, {k: v for k, v in claims1.items() if k != "cnic"})
check("Test 4a an unknown version, a missing field, a wrong field type and a malformed pass number are all refused",
      scan(signed(v=2))["code"] == "UNSUPPORTED_VERSION" and scan(missing_cnic)["code"] == "MALFORMED"
      and scan(signed(ven="1"))["code"] == "MALFORMED" and scan(signed(pid="GP-1'; DROP TABLE passes;--"))["code"] == "MALFORMED")
check("Test 4b a correctly signed QR for a pass that was never issued -> UNKNOWN_PASS",
      scan(signed(pid="GP-000000000000"))["code"] == "UNKNOWN_PASS")
check("Test 4c a wrong token -> TOKEN_MISMATCH", scan(signed(tok="not-the-real-token"))["code"] == "TOKEN_MISMATCH")
check("Test 4d a signed QR whose venue, expiry, name or CNIC differs from the issued pass -> DATA_MISMATCH",
      all(scan(signed(**change))["code"] == "DATA_MISMATCH" for change in (
          {"ven": 2}, {"exp": "2099-01-01T00:00:00Z"}, {"name": "Someone Else"},
          {"cnic": _b64e(encrypt_cnic("3520299999999"))})))

# ---- Test 5: revoked and used ----
r = scan(pay_rev)
check("Test 5a a revoked pass -> red REVOKED, with no guest details at all",
      r["code"] == "REVOKED" and r["level"] == "red" and not r["ok"]
      and "Revoked Visitor" not in repr(r) and "5672" not in repr(r))
r = scan(pay_used)
check("Test 5b an already-used pass -> red ALREADY_USED with the time, and no guest details",
      r["code"] == "ALREADY_USED" and r["level"] == "red" and r["details"]["when"] == ts(timedelta(0))
      and "Used Visitor" not in repr(r) and "5673" not in repr(r))

# ---- Test 6: venue and time ----
r = scan(pay1, gate=2)
check("Test 6a scanning at the wrong gate -> WRONG_VENUE (and it names the pass's venue)",
      r["code"] == "WRONG_VENUE" and r["details"]["venue"] == "Hostel Alpha" and "Ali Khan" not in repr(r))
check("Test 6b an expired pass -> EXPIRED, an upcoming pass -> NOT_YET_VALID",
      scan(pay_exp)["code"] == "EXPIRED" and scan(pay_up)["code"] == "NOT_YET_VALID")
check("Test 6c the same pass is judged by the clock: 10 hours later it is EXPIRED, 10 hours earlier NOT_YET_VALID",
      scan(pay1, now=NOW + 10 * H)["code"] == "EXPIRED" and scan(pay1, now=NOW - 10 * H)["code"] == "NOT_YET_VALID")

# ---- Test 7: expiring soon ----
r = scan(pay_soon)
check("Test 7 a pass that expires within 15 minutes is still GREEN, with a warning",
      r["ok"] and r["level"] == "green" and "expires in" in (r["warning"] or ""))

# ---- Test 8: yellow, manual review ----
blob = bytearray(bytes(one("SELECT gu.cnic_encrypted FROM guests gu JOIN passes p ON p.guest_id = gu.id "
                           "WHERE p.pass_id = ?", (pid_rev2,))[0]))
blob[20] ^= 1
conn.execute("UPDATE guests SET cnic_encrypted = ? WHERE id = (SELECT guest_id FROM passes WHERE pass_id = ?)",
             (bytes(blob), pid_rev2))
conn.commit()
claims_rev = parse_and_verify(public, pay_rev2)
r = scan(build_payload(private, dict(claims_rev, cnic=_b64e(bytes(blob)))))
check("Test 8a a genuine pass whose stored CNIC fails its integrity check -> YELLOW NEEDS_REVIEW, not admitted, no details",
      r["code"] == "NEEDS_REVIEW" and r["level"] == "yellow" and not r["ok"] and r["details"] is None
      and "manager" in r["message"])
check("Test 8b the original QR no longer matches the damaged record -> DATA_MISMATCH", scan(pay_rev2)["code"] == "DATA_MISMATCH")

# ---- Test 9: nothing but a VALID result lets a guard admit ----
codes = {scan(p)["code"] for p in (edited, pay_rev, pay_used, pay_exp, pay_up)}
check("Test 9 every failing result has ok = False (nothing for the screen to 'override')",
      all(not scan(p)["ok"] for p in (edited, pay_rev, pay_used, pay_exp, pay_up)) and "VALID" not in codes)

# ---- Test 10: the guard's second colleague ----
check("Test 10 a second guard scanning the same valid pass is also logged under their own name",
      scan(pay1, guard=GUARD2)["ok"] and one("SELECT COUNT(*) FROM entry_scans WHERE guard_id = ?", (guard2_id,))[0] >= 1)

# ---- Test 11: scan history and audit ----
history = conn.execute("SELECT pass_id, guard_id, result, reason FROM entry_scans").fetchall()
check(f"Test 11a all {scans} scans are in the scan history, only VALID or REJECTED, each with a reason",
      len(history) == scans and {h["result"] for h in history} <= {"VALID", "REJECTED"} and all(h["reason"] for h in history))
audit = conn.execute("SELECT action, pass_id, details FROM audit_logs WHERE action IN "
                     "('SCAN_VALID', 'SCAN_REJECTED', 'REPLAY_ATTEMPT')").fetchall()
check("Test 11b every scan is in the audit log, and the used-pass scans are marked REPLAY_ATTEMPT",
      len(audit) == scans and any(a["action"] == "REPLAY_ATTEMPT" and a["pass_id"] == pid_used for a in audit))
check("Test 11c forged and unreadable QR codes are logged with no pass number (nothing the attacker typed is stored)",
      all(a["pass_id"] is None for a in audit if "reason=INVALID_SIGNATURE" in a["details"] or "reason=MALFORMED" in a["details"]))
secrets_text = "\n".join(f"{h['pass_id']} {h['reason']}" for h in history) + "\n".join(a["details"] for a in audit)
check("Test 11d no CNIC, token or QR text is in the scan history or the audit log; only a short fingerprint",
      not re.search(r"[0-9]{13}", secrets_text) and claims1["tok"] not in secrets_text and pay1 not in secrets_text
      and sig1 not in secrets_text and "payload_sha256=" in secrets_text)
chain_ok, _ = verify_chain(conn)
check("Test 11e the audit chain is intact", chain_ok)
conn.close()
import hashlib
import re
import sqlite3
import sys
import tempfile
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
from app.crypto.feistel import BLOB_LEN
from app.crypto.signing import (PayloadError, _b64d, _b64e, canonical_claims_bytes,
                                load_keys_from_disk, parse_and_verify)
from app.guest_crypto import decrypt_cnic
from app.passes import issue_pass

private, public = load_keys_from_disk()   # your real keys
conn = dbmod.get_connection()
manager_id = create_user(conn, "manager1", "StrongPass#2026", "manager")
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Alpha", "hostel"))
conn.commit()
USER = {"id": manager_id, "username": "manager1"}
CNIC = "3520212345671"
issued = 0


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def data(**changes):
    d = {"guest_name": "Ali Khan", "cnic": CNIC, "resident_name": "Ahmed Raza (Room 12)",
         "purpose": "Family visit", "venue_id": 1,
         "valid_from": "2026-12-10T10:00:00Z", "expires_at": "2026-12-10T18:00:00Z"}
    d.update(changes)
    return d


def issue(**changes):
    global issued
    result = issue_pass(conn, data(**changes), USER, private)
    issued += 1
    return result


def blocked(sql, params=()):
    try:
        conn.execute(sql, params)
        conn.commit()
        return False
    except sqlite3.DatabaseError:
        conn.rollback()
        return True


def one(sql, params=()):
    return conn.execute(sql, params).fetchone()


def dump():
    return "\n".join(conn.iterdump())


# ---- Test 1: the issued payload ----
pid1, payload1, name1 = issue()
claims1 = parse_and_verify(public, payload1)
check("Test 1 the pass number looks right, and the signed QR carries the pass, venue, times, name and encrypted CNIC",
      re.fullmatch(r"GP-[0-9A-F]{12}", pid1) and claims1["pid"] == pid1 and claims1["ven"] == 1
      and claims1["nbf"] == "2026-12-10T10:00:00Z" and claims1["exp"] == "2026-12-10T18:00:00Z"
      and claims1["name"] == "Ali Khan" and name1 == "Ali Khan"
      and decrypt_cnic(_b64d(claims1["cnic"])) == CNIC)

# ---- Test 2: what the database keeps ----
row = one("SELECT * FROM passes WHERE pass_id = ?", (pid1,))
text = dump()
check("Test 2a the pass is saved as ISSUED with the hash of the token and the signature",
      row["status"] == "ISSUED"
      and row["token_hash"] == hashlib.sha256(claims1["tok"].encode()).hexdigest()
      and row["signature"] == payload1.split(".")[1])
check("Test 2b the plain token and the full QR payload are stored nowhere in the database",
      claims1["tok"] not in text and payload1 not in text and payload1.split(".")[0] not in text)

# ---- Test 3: the CNIC ----
guest = one("SELECT * FROM guests")
logs = " ".join(r[0] for r in conn.execute("SELECT details FROM audit_logs"))
check("Test 3 the CNIC is stored only as a 65-byte encrypted blob, and appears in no log or dump",
      len(bytes(guest["cnic_encrypted"])) == BLOB_LEN and decrypt_cnic(bytes(guest["cnic_encrypted"])) == CNIC
      and guest["cnic_last4"] == "5671" and CNIC not in text and not re.search(r"[0-9]{13}", logs))

# ---- Test 4: the same visitor again ----
pid2, payload2, name2 = issue(guest_name="Different Name", purpose="Second visit", resident_name="Other Host")
claims2 = parse_and_verify(public, payload2)
check("Test 4 the same CNIC reuses the guest: one guest, two passes, the stored name is used, new token and signature",
      one("SELECT COUNT(*) FROM guests")[0] == 1 and one("SELECT COUNT(*) FROM passes")[0] == 2
      and name2 == "Ali Khan" and claims2["name"] == "Ali Khan"
      and claims1["tok"] != claims2["tok"] and payload1.split(".")[1] != payload2.split(".")[1]
      and one("SELECT resident_name FROM passes WHERE pass_id = ?", (pid2,))[0] == "Other Host")

# ---- Test 5: uniqueness ----
extra = [issue() for _ in range(20)]
ids = {pid1, pid2} | {e[0] for e in extra}
tokens = {claims1["tok"], claims2["tok"]} | {parse_and_verify(public, e[1])["tok"] for e in extra}
check("Test 5 22 passes: every pass number and every token is different", len(ids) == 22 and len(tokens) == 22)

# ---- Test 6: tampering with an issued QR ----
sig_part = payload1.split(".")[1]
forged = _b64e(canonical_claims_bytes(dict(claims1, name="Someone Else"))) + "." + sig_part
try:
    parse_and_verify(public, forged)
    forged_rejected = False
except PayloadError as error:
    forged_rejected = str(error) == "invalid signature"
check("Test 6 editing the name inside an issued QR is rejected", forged_rejected)

# ---- Test 7: the database refuses bad passes ----
INS = ("INSERT INTO passes (pass_id, token_hash, guest_id, venue_id, issued_by, purpose, resident_name, "
       "valid_from, expires_at, status, signature, used_at, used_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")


def pass_row(pass_id="T1", token_hash="h", guest_id=1, status="ISSUED", signature="s",
             used_at=None, used_by=None, vf="2026-12-10T10:00:00Z", ex="2026-12-10T18:00:00Z"):
    return (pass_id, token_hash, guest_id, 1, manager_id, "x", "r", vf, ex, status, signature, used_at, used_by)


bad = {
    "the old PENDING status": pass_row(status="PENDING"),
    "a missing signature": pass_row(signature=None),
    "a missing token hash": pass_row(token_hash=None),
    "USED without who and when": pass_row(status="USED"),
    "expiry before start": pass_row(vf="2026-12-10T18:00:00Z", ex="2026-12-10T10:00:00Z"),
    "an unknown guest": pass_row(guest_id=999),
    "a duplicate pass number": pass_row(pass_id=pid1),
}
refused = {label: blocked(INS, params) for label, params in bad.items()}
check(f"Test 7 the database refuses {len(bad)} kinds of invalid pass", all(refused.values()))
if not all(refused.values()):
    print("   Not refused:", [k for k, v in refused.items() if not v])

# ---- Test 8: issued passes cannot be edited, and the status can only move forward ----
for label, sql in {
    "expiry": "UPDATE passes SET expires_at = '2030-01-01T00:00:00Z' WHERE pass_id = ?",
    "signature": "UPDATE passes SET signature = 'forged' WHERE pass_id = ?",
    "token hash": "UPDATE passes SET token_hash = 'forged' WHERE pass_id = ?",
    "purpose": "UPDATE passes SET purpose = 'changed' WHERE pass_id = ?",
}.items():
    check(f"Test 8a editing the {label} of an issued pass is refused", blocked(sql, (pid1,)))

use = "UPDATE passes SET status='USED', used_at='2026-12-10T12:00:00Z', used_by=? WHERE pass_id = ?"
revoke = "UPDATE passes SET status='REVOKED', revoked_at='2026-12-10T12:00:00Z', revoked_by=? WHERE pass_id = ?"
check("Test 8b ISSUED -> USED is allowed", not blocked(use, (manager_id, pid1)))
check("Test 8c a USED pass can never go back to ISSUED or become REVOKED",
      blocked("UPDATE passes SET status='ISSUED' WHERE pass_id = ?", (pid1,)) and blocked(revoke, (manager_id, pid1))
      and one("SELECT status FROM passes WHERE pass_id = ?", (pid1,))[0] == "USED")
check("Test 8d ISSUED -> REVOKED is allowed", not blocked(revoke, (manager_id, pid2)))
check("Test 8e a REVOKED pass can never become ISSUED or USED",
      blocked("UPDATE passes SET status='ISSUED' WHERE pass_id = ?", (pid2,)) and blocked(use, (manager_id, pid2))
      and one("SELECT status FROM passes WHERE pass_id = ?", (pid2,))[0] == "REVOKED")

# ---- Test 9: one-time use in a single statement ----
pid_once, _, _ = issue()
once = "UPDATE passes SET status='USED', used_at=?, used_by=? WHERE pass_id=? AND status='ISSUED'"
first = conn.execute(once, ("2026-12-10T12:00:00Z", manager_id, pid_once)).rowcount
second = conn.execute(once, ("2026-12-10T12:00:05Z", manager_id, pid_once)).rowcount
conn.commit()
check(f"Test 9 the first use changes {first} row and the second use changes {second} rows", (first, second) == (1, 0))

# ---- Test 10: a failed issue leaves nothing behind ----
guests_before = one("SELECT COUNT(*) FROM guests")[0]
passes_before = one("SELECT COUNT(*) FROM passes")[0]
try:
    issue_pass(conn, data(cnic="3520299999990", venue_id=999), USER, private)
    failed_cleanly = False
except sqlite3.IntegrityError:
    failed_cleanly = True
check("Test 10a an issue that fails (unknown venue) raises an error and saves nothing, not even the new guest",
      failed_cleanly and one("SELECT COUNT(*) FROM guests")[0] == guests_before
      and one("SELECT COUNT(*) FROM passes")[0] == passes_before)
pid_after, _, _ = issue()
check("Test 10b the next issue works normally afterwards (no half-finished transaction left)", bool(pid_after))

# ---- Test 11: audit trail ----
entries = conn.execute("SELECT username, pass_id, details FROM audit_logs WHERE action = 'PASS_ISSUED'").fetchall()
all_details = " ".join(r[0] for r in conn.execute("SELECT details FROM audit_logs"))
chain_ok, _ = verify_chain(conn)
check(f"Test 11 audit log: {issued} PASS_ISSUED entries by manager1, no token or CNIC logged, chain intact",
      len(entries) == issued and all(e["username"] == "manager1" for e in entries)
      and claims1["tok"] not in all_details and not re.search(r"[0-9]{13}", all_details) and chain_ok)
conn.close()
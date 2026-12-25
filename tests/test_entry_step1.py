import re
import sys
import tempfile
import threading
import time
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

import app.entry as entry_mod
from app.audit import verify_chain
from app.auth import create_user
from app.crypto.signing import load_keys_from_disk
from app.entry import confirm_entry, decline_entry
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
g1_id = create_user(conn, "guard1", "StrongPass#2026", "guard")
g2_id = create_user(conn, "guard2", "StrongPass#2026", "guard")
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Alpha", "hostel"))
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Beta", "hostel"))
conn.commit()
MANAGER = {"id": manager_id, "username": "manager1"}
GUARD1 = {"id": g1_id, "username": "guard1"}
GUARD2 = {"id": g2_id, "username": "guard2"}
counter = [0]


def make(name, start, end, venue=1):
    counter[0] += 1
    data = {"guest_name": name, "cnic": f"35202{counter[0]:08d}", "resident_name": "Host (Room 1)",
            "purpose": "Family visit", "venue_id": venue, "valid_from": ts(start), "expires_at": ts(end)}
    return issue_pass(conn, data, MANAGER, private)[:2]


def one(sql, params=()):
    return conn.execute(sql, params).fetchone()


def status_of(pass_id):
    return one("SELECT status FROM passes WHERE pass_id = ?", (pass_id,))[0]


# ---- Test 1: a normal entry ----
pid, pay = make("Ali Khan", -H, 4 * H)
r = confirm_entry(conn, GUARD1, pid, 1)
row = one("SELECT status, used_at, used_by FROM passes WHERE pass_id = ?", (pid,))
scan = one("SELECT reason, guard_id FROM entry_scans WHERE pass_id = ? AND result = 'ADMITTED'", (pid,))
audit = one("SELECT username FROM audit_logs WHERE action = 'ENTRY_CONFIRMED' AND pass_id = ?", (pid,))
check("Test 1 confirming entry marks the pass USED with the time and the guard, records an ADMITTED scan, and logs ENTRY_CONFIRMED",
      r["admitted"] and r["code"] == "ENTRY_CONFIRMED" and row["status"] == "USED" and row["used_by"] == g1_id
      and re.fullmatch(r"[0-9T:\-]+Z", row["used_at"]) and scan["reason"] == "ENTRY_CONFIRMED"
      and scan["guard_id"] == g1_id and audit["username"] == "guard1")

# ---- Test 2: replay ----
first_use = one("SELECT used_at, used_by FROM passes WHERE pass_id = ?", (pid,))
r2 = confirm_entry(conn, GUARD2, pid, 1)
after = one("SELECT used_at, used_by FROM passes WHERE pass_id = ?", (pid,))
rejected = one("SELECT reason FROM entry_scans WHERE pass_id = ? AND result = 'REJECTED'", (pid,))
replay = one("SELECT username FROM audit_logs WHERE action = 'REPLAY_ATTEMPT' AND pass_id = ?", (pid,))
check("Test 2 a second confirmation of the same pass is refused (ALREADY_USED), changes nothing, and is logged as REPLAY_ATTEMPT",
      not r2["admitted"] and r2["code"] == "ALREADY_USED" and tuple(after) == tuple(first_use)
      and rejected["reason"] == "ALREADY_USED" and replay["username"] == "guard2")

# ---- Test 3: the scanner agrees ----
v = verify_scan(conn, public, pay, GUARD2, 1)
check("Test 3 scanning a used pass now gives a red ALREADY_USED result",
      not v["ok"] and v["code"] == "ALREADY_USED" and v["level"] == "red")

# ---- Test 4: every refusal reason ----
p_rev, _ = make("Revoked Visitor", -H, 4 * H)
conn.execute("UPDATE passes SET status='REVOKED', revoked_at=?, revoked_by=? WHERE pass_id=?",
             (ts(timedelta(0)), manager_id, p_rev))
conn.commit()
p_exp, _ = make("Expired Visitor", -5 * H, -H)
p_up, _ = make("Future Visitor", 24 * H, 48 * H)
p_beta, _ = make("Beta Visitor", -H, 4 * H, venue=2)
results = {
    "REVOKED": confirm_entry(conn, GUARD1, p_rev, 1)["code"],
    "EXPIRED": confirm_entry(conn, GUARD1, p_exp, 1)["code"],
    "NOT_YET_VALID": confirm_entry(conn, GUARD1, p_up, 1)["code"],
    "WRONG_VENUE": confirm_entry(conn, GUARD1, p_beta, 1)["code"],
    "UNKNOWN_PASS": confirm_entry(conn, GUARD1, "GP-000000000000", 1)["code"],
}
check("Test 4 revoked, expired, not-yet-valid, wrong-venue and unknown passes are refused for the right reason, and none is changed",
      all(k == v for k, v in results.items())
      and [status_of(p) for p in (p_rev, p_exp, p_up, p_beta)] == ["REVOKED", "ISSUED", "ISSUED", "ISSUED"])

# ---- Test 5: the exact boundaries ----
p_b1, _ = make("Boundary One", H, 5 * H)
p_b2, _ = make("Boundary Two", -H, 2 * H)
p_b3, _ = make("Boundary Three", -H, 2 * H)
check("Test 5a a pass is accepted at the exact second its validity starts",
      confirm_entry(conn, GUARD1, p_b1, 1, now=NOW + H)["admitted"])
r_at = confirm_entry(conn, GUARD1, p_b2, 1, now=NOW + 2 * H)
r_before = confirm_entry(conn, GUARD1, p_b3, 1, now=NOW + 2 * H - timedelta(seconds=1))
check("Test 5b it is refused at the exact second it expires, and accepted one second earlier",
      not r_at["admitted"] and r_at["code"] == "EXPIRED" and r_before["admitted"])

# ---- Test 6: revoked between scanning and confirming ----
p_late, pay_late = make("Late Revoke", -H, 4 * H)
scanned_ok = verify_scan(conn, public, pay_late, GUARD1, 1)["ok"]
conn.execute("UPDATE passes SET status='REVOKED', revoked_at=?, revoked_by=? WHERE pass_id=?",
             (ts(timedelta(0)), manager_id, p_late))
conn.commit()
r = confirm_entry(conn, GUARD1, p_late, 1)
check("Test 6 a pass revoked between scanning and confirming is refused at confirmation",
      scanned_ok and not r["admitted"] and r["code"] == "REVOKED" and status_of(p_late) == "REVOKED")

# ---- Test 7: if recording fails, the pass is not used up ----
p_fail, _ = make("Failure Visitor", -H, 4 * H)
scans_before = one("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ?", (p_fail,))[0]
real_write_audit = entry_mod.write_audit


def broken_write_audit(*args, **kwargs):
    raise RuntimeError("simulated failure while writing the audit log")


entry_mod.write_audit = broken_write_audit
try:
    confirm_entry(conn, GUARD1, p_fail, 1)
    raised = False
except RuntimeError:
    raised = True
finally:
    entry_mod.write_audit = real_write_audit
row = one("SELECT status, used_at, used_by FROM passes WHERE pass_id = ?", (p_fail,))
check("Test 7a if recording the entry fails, an error is raised, the pass is NOT used up, and no scan was recorded",
      raised and row["status"] == "ISSUED" and row["used_at"] is None and row["used_by"] is None
      and one("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ?", (p_fail,))[0] == scans_before)
check("Test 7b the next attempt (with recording working) admits the visitor normally",
      confirm_entry(conn, GUARD1, p_fail, 1)["admitted"] and status_of(p_fail) == "USED")

# ---- Test 8: declining ----
p_dec, _ = make("Declined Visitor", -H, 4 * H)
decline_entry(conn, GUARD1, p_dec)
dec_scan = one("SELECT result, reason FROM entry_scans WHERE pass_id = ?", (p_dec,))
dec_audit = one("SELECT username FROM audit_logs WHERE action = 'ENTRY_DECLINED' AND pass_id = ?", (p_dec,))
check("Test 8 declining an entry is logged, and leaves the pass unused (it can still be confirmed later)",
      status_of(p_dec) == "ISSUED" and dec_scan["result"] == "REJECTED" and dec_scan["reason"] == "DECLINED_BY_GUARD"
      and dec_audit["username"] == "guard1" and confirm_entry(conn, GUARD2, p_dec, 1)["admitted"])

# ---- Test 9: BEFORE. 'Check the status, then update' lets two guards in ----
p_race, _ = make("Race Visitor", -H, 4 * H)
race_out = []


def naive_confirm(pass_id, guard_id, barrier):
    c = dbmod.get_connection()
    try:
        barrier.wait()
        status = c.execute("SELECT status FROM passes WHERE pass_id = ?", (pass_id,)).fetchone()[0]
        if status == "ISSUED":
            time.sleep(0.3)   # the gap between the check and the update
            c.execute("UPDATE passes SET status='USED', used_at=?, used_by=? WHERE pass_id=?",
                      (ts(timedelta(0)), guard_id, pass_id))
            c.commit()
            race_out.append("ADMITTED")
        else:
            race_out.append("REFUSED")
    except Exception as error:
        race_out.append("ERROR " + repr(error))
    finally:
        c.close()


barrier = threading.Barrier(2)
threads = [threading.Thread(target=naive_confirm, args=(p_race, gid, barrier)) for gid in (g1_id, g2_id)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check(f"Test 9 BEFORE (check, then update): two simultaneous guards result {race_out}, so BOTH are admitted on one pass",
      race_out.count("ADMITTED") == 2)

# ---- Test 10: AFTER. One atomic statement, 8 guards at once, 15 passes ----
PASSES, THREADS = 15, 8
race_passes = [make(f"Concurrent {i}", -H, 4 * H)[0] for i in range(PASSES)]
outcomes = {pid_: [] for pid_ in race_passes}


def attack(pass_id, guard, barrier):
    c = dbmod.get_connection()
    try:
        barrier.wait()
        result = confirm_entry(c, guard, pass_id, 1)
        outcomes[pass_id].append((guard["id"], result["admitted"], result["code"]))
    except Exception as error:
        outcomes[pass_id].append((guard["id"], False, "ERROR " + repr(error)))
    finally:
        c.close()


for pass_id in race_passes:
    barrier = threading.Barrier(THREADS)
    threads = [threading.Thread(target=attack, args=(pass_id, GUARD1 if i % 2 == 0 else GUARD2, barrier))
               for i in range(THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

winners = {p: [o for o in outs if o[1]] for p, outs in outcomes.items()}
check(f"Test 10a AFTER (one atomic statement): {THREADS} guards at once on each of {PASSES} passes, exactly one is admitted every time",
      all(len(w) == 1 for w in winners.values()))
codes = [o[2] for outs in outcomes.values() for o in outs if not o[1]]
check(f"Test 10b the other {PASSES * (THREADS - 1)} attempts are all refused as ALREADY_USED, and none crashed",
      len(codes) == PASSES * (THREADS - 1) and set(codes) == {"ALREADY_USED"})
marks = ",".join("?" * PASSES)
used_rows = conn.execute(f"SELECT pass_id, used_by FROM passes WHERE status = 'USED' AND pass_id IN ({marks})", race_passes).fetchall()
admitted_scans = one(f"SELECT COUNT(*) FROM entry_scans WHERE result = 'ADMITTED' AND pass_id IN ({marks})", race_passes)[0]
confirmed = one(f"SELECT COUNT(*) FROM audit_logs WHERE action = 'ENTRY_CONFIRMED' AND pass_id IN ({marks})", race_passes)[0]
replays = one(f"SELECT COUNT(*) FROM audit_logs WHERE action = 'REPLAY_ATTEMPT' AND pass_id IN ({marks})", race_passes)[0]
check(f"Test 10c the database agrees: {PASSES} used passes (each by the winning guard), {PASSES} ADMITTED scans, {PASSES} ENTRY_CONFIRMED and {PASSES * (THREADS - 1)} REPLAY_ATTEMPT entries",
      len(used_rows) == PASSES and all(r["used_by"] == winners[r["pass_id"]][0][0] for r in used_rows)
      and admitted_scans == PASSES and confirmed == PASSES and replays == PASSES * (THREADS - 1))

# ---- Test 11: privacy and the audit chain ----
details = " ".join(r[0] for r in conn.execute("SELECT details FROM audit_logs"))
chain_ok, bad = verify_chain(conn)
check("Test 11 no CNIC in any log, and the audit chain is intact after all the concurrent writes",
      not re.search(r"[0-9]{13}", details) and chain_ok)
conn.close()
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.audit import write_audit, verify_chain, GENESIS_HASH

schema = (ROOT / "app" / "schema.sql").read_text()


def make_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(schema)
    conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", ("manager1", "h", "manager"))
    conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", ("guard1", "h", "guard"))
    conn.commit()
    return conn


def expect_blocked(label, sql, params=()):
    try:
        conn.execute(sql, params)
        conn.rollback()
        print(f"{label}: FAIL (was allowed)")
    except sqlite3.DatabaseError as e:
        conn.rollback()  # clear the transaction left open by the blocked statement
        print(f"{label} blocked -> OK: {e}")


conn = make_db()

# Test 1: entry_scans accepts a valid record, including an unknown (forged) pass id
conn.execute("INSERT INTO entry_scans (pass_id, guard_id, result, reason) VALUES (?, ?, ?, ?)",
             ("FAKE-123", 2, "REJECTED", "Unknown pass"))
conn.commit()
print("Test 1 scan of unknown pass recorded -> OK")

# Test 2: invalid result value is rejected
expect_blocked("Test 2 invalid scan result",
               "INSERT INTO entry_scans (pass_id, guard_id, result, reason) VALUES (?, ?, ?, ?)",
               ("P1", 2, "MAYBE", "x"))

# Test 3: scan history cannot be edited or deleted
expect_blocked("Test 3a UPDATE on entry_scans", "UPDATE entry_scans SET result = 'ADMITTED'")
expect_blocked("Test 3b DELETE on entry_scans", "DELETE FROM entry_scans")

# Test 4: write audit entries (one with no user, like a failed login for an unknown name)
write_audit(conn, "LOGIN_SUCCESS", user_id=1, username="manager1", details="ip=127.0.0.1")
write_audit(conn, "PASS_CREATED", user_id=1, username="manager1", pass_id="P1", details="guest=Ali Khan")
write_audit(conn, "LOGIN_FAILED", user_id=None, username="ghost", details="unknown user")
first_prev = conn.execute("SELECT prev_hash FROM audit_logs WHERE id = 1").fetchone()[0]
ok, bad = verify_chain(conn)
print("Test 4 chain of 3 entries verifies ->", "OK" if ok and first_prev == GENESIS_HASH else "FAIL")

# Test 5: triggers block editing or deleting audit rows
expect_blocked("Test 5a UPDATE on audit_logs", "UPDATE audit_logs SET details = 'changed' WHERE id = 2")
expect_blocked("Test 5b DELETE on audit_logs", "DELETE FROM audit_logs WHERE id = 2")

# Test 6: attacker with file access drops the trigger and edits row 2.
# The trigger no longer helps, but the hash chain still catches it.
conn.execute("DROP TRIGGER audit_logs_no_update")
conn.execute("UPDATE audit_logs SET details = 'guest=Someone Else' WHERE id = 2")
conn.commit()
ok, bad = verify_chain(conn)
print(f"Test 6 edited row detected at id {bad} ->", "OK" if (not ok and bad == 2) else "FAIL")
conn.close()

# Test 7: attacker deletes a middle row from a fresh log
conn = make_db()
for i in range(4):
    write_audit(conn, "ACTION_" + str(i), user_id=1, username="manager1")
conn.execute("DROP TRIGGER audit_logs_no_delete")
conn.execute("DELETE FROM audit_logs WHERE id = 2")
conn.commit()
ok, bad = verify_chain(conn)
print(f"Test 7 deleted row detected at id {bad} ->", "OK" if (not ok and bad == 3) else "FAIL")
conn.close()
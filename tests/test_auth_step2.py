import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.audit import verify_chain
from app.auth import authenticate, create_user

conn = sqlite3.connect(":memory:")
conn.execute("PRAGMA foreign_keys = ON")
conn.executescript((ROOT / "app" / "schema.sql").read_text())

PW = "StrongPass#2026"


def expect_error(label, **kwargs):
    try:
        create_user(conn, **kwargs)
        print(f"{label}: FAIL (was accepted)")
    except ValueError as e:
        print(f"{label} rejected -> OK: {e}")


# Test 1: create a user; stored value must be a hash, not the password
uid = create_user(conn, "manager1", PW, "manager")
stored = conn.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()[0]
print("Test 1 user created, password stored as hash ->",
      "OK" if stored.startswith("pbkdf2_sha256$") and PW not in stored else "FAIL")

# Test 2: correct login
user = authenticate(conn, "manager1", PW)
print("Test 2 correct login ->", "OK" if user and user["role"] == "manager" else "FAIL")

# Test 3: wrong password
print("Test 3 wrong password ->", "OK" if authenticate(conn, "manager1", "nope12345") is None else "FAIL")

# Test 4: unknown user gives the same result (None) as a wrong password
t0 = time.perf_counter()
result = authenticate(conn, "ghost_user", PW)
t_unknown = time.perf_counter() - t0
print(f"Test 4 unknown user -> None, took {t_unknown:.2f}s (similar to a real check) ->",
      "OK" if result is None and t_unknown > 0.05 else "FAIL")

# Test 5: input validation and duplicate protection
expect_error("Test 5a duplicate username", username="manager1", password=PW, role="guard")
expect_error("Test 5b invalid role", username="hacker1", password=PW, role="superuser")
expect_error("Test 5c short password", username="shorty", password="abc", role="guard")
expect_error("Test 5d bad username characters", username="a b;DROP", password=PW, role="guard")

# Test 6: SQL injection in the login form
print("Test 6 SQL injection login ->",
      "OK" if authenticate(conn, "manager1' OR '1'='1' --", "anything") is None else "FAIL")

# Test 7: disabled account cannot log in even with the right password
gid = create_user(conn, "guard1", PW, "guard")
conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (gid,))
conn.commit()
print("Test 7 disabled account blocked ->", "OK" if authenticate(conn, "guard1", PW) is None else "FAIL")

# Test 8: audit log has the events, the chain is intact, no password leaked
actions = [r[0] for r in conn.execute("SELECT action FROM audit_logs ORDER BY id")]
ok, bad = verify_chain(conn)
leaked = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE details LIKE ?", (f"%{PW}%",)).fetchone()[0]
print("Test 8 audit actions:", sorted(set(actions)))
print("Test 8 chain intact and no password in logs ->", "OK" if ok and leaked == 0 else "FAIL")

conn.close()
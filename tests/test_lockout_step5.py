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

from app import create_app
from app.audit import verify_chain
from app.auth import MAX_FAILED_ATTEMPTS, authenticate, create_user
from app.security import verify_password


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def state(conn, username):
    row = conn.execute(
        "SELECT failed_attempts, locked_until FROM users WHERE username = ?", (username,)
    ).fetchone()
    return tuple(row)


PW = "StrongPass#2026"
conn = dbmod.get_connection()
for name in ("alice", "bob"):
    create_user(conn, name, PW, "manager")

# Test 1: 4 wrong attempts do not lock; a correct login resets the counter
for i in range(4):
    authenticate(conn, "alice", f"wrong-guess-{i}")
failed, locked = state(conn, "alice")
check("Test 1a 4 wrong attempts are counted but do not lock", failed == 4 and locked is None)
ok_login = authenticate(conn, "alice", PW)
check("Test 1b a correct login still works and resets the counter",
      ok_login is not None and state(conn, "alice") == (0, None))

# Test 2: 5 consecutive wrong attempts lock the account
for i in range(MAX_FAILED_ATTEMPTS):
    authenticate(conn, "alice", f"wrong-guess-{i}")
failed, locked = state(conn, "alice")
check("Test 2 five wrong attempts lock the account", failed == 5 and locked is not None)

# Test 3: while locked, even the CORRECT password is refused
check("Test 3 correct password refused while locked", authenticate(conn, "alice", PW) is None)

# Test 4: locking one user does not affect another
check("Test 4 other users are unaffected", authenticate(conn, "bob", PW) is not None)

# Test 5: after the lock expires, login works again
conn.execute("UPDATE users SET locked_until = ? WHERE username = ?", ("2020-01-01T00:00:00Z", "alice"))
conn.commit()
check("Test 5 after the lock expires the correct password works and the counter resets",
      authenticate(conn, "alice", PW) is not None and state(conn, "alice") == (0, None))

# Test 6: guessing at unknown usernames creates no lock state (rate limiting covers this in Step 6)
before = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
for i in range(8):
    authenticate(conn, "ghost_user", f"guess{i}")
after = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
check("Test 6 unknown usernames: no account is created or modified", before == after)

# Test 7: BEFORE and AFTER brute-force demo
secret = "Winter#2026"
create_user(conn, "victim", secret, "guard")
wordlist = [f"guess{i}" for i in range(1, 20)] + [secret] + [f"guess{i}" for i in range(20, 30)]


def naive_login(conn, username, password):
    """A login with NO lockout, like a vulnerable system."""
    row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
    return row is not None and verify_password(password, row[0])


cracked_at = next((i for i, w in enumerate(wordlist, 1) if naive_login(conn, "victim", w)), None)
check(f"Test 7 BEFORE: with no lockout, the wordlist cracks the password at guess {cracked_at}",
      cracked_at == 20)

successes = [w for w in wordlist if authenticate(conn, "victim", w)]
failed, locked = state(conn, "victim")
check("Test 7 AFTER: with lockout, the same wordlist gets in 0 times and the account is locked",
      successes == [] and locked is not None)

# Test 8: audit trail
actions = [r[0] for r in conn.execute("SELECT action FROM audit_logs")]
chain_ok, _ = verify_chain(conn)
leaked = conn.execute(
    "SELECT COUNT(*) FROM audit_logs WHERE details LIKE ? OR details LIKE ?",
    (f"%{PW}%", f"%{secret}%"),
).fetchone()[0]
check("Test 8 audit log has ACCOUNT_LOCKED and LOGIN_BLOCKED, chain intact, no passwords logged",
      "ACCOUNT_LOCKED" in actions and "LOGIN_BLOCKED" in actions and chain_ok and leaked == 0)

# Test 9: through the real web login form
create_user(conn, "guard2", PW, "guard")
conn.close()

flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})
c = flask_app.test_client()
rs = [c.post("/guard/login", data={"username": "guard2", "password": f"bad{i}"}) for i in range(5)]
check("Test 9a wrong attempts 1-4 show the generic message",
      all(r.status_code == 401 and b"Invalid username or password." in r.data for r in rs[:4]))
check("Test 9b the 5th wrong attempt reports the lock", b"temporarily locked" in rs[4].data)

r = c.post("/guard/login", data={"username": "guard2", "password": PW})
check("Test 9c the CORRECT password while locked still shows the lock message with minutes",
      r.status_code == 401 and b"temporarily locked" in r.data and b"15 minutes" in r.data)

r = c.post("/guard/login", data={"username": "ghost_user", "password": "whatever123"})
check("Test 9d an unknown username still gets the generic message",
      b"Invalid username or password." in r.data and b"locked" not in r.data)
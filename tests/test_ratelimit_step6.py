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
from app.auth import create_user


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


PW = "StrongPass#2026"
conn = dbmod.get_connection()
create_user(conn, "guard1", PW, "guard")
conn.close()

BASE = {"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False}


def guess(client, i, **kw):
    return client.post("/guard/login", data={"username": "ghost", "password": f"guess{i}"}, **kw)


# BEFORE: limiter switched off (like a system with no rate limiting)
app_off = create_app({**BASE, "RATELIMIT_ENABLED": False})
c = app_off.test_client()
codes = [guess(c, i).status_code for i in range(30)]
check("Test 1 BEFORE (no limiter): 30 rapid guesses all reach the login code", codes == [401] * 30)

# AFTER: limiter on (this is the real app's setting)
app_on = create_app({**BASE, "RATELIMIT_ENABLED": True})
c = app_on.test_client()
codes = [guess(c, i).status_code for i in range(15)]
check("Test 2 AFTER: first 10 guesses allowed, the next 5 get 429",
      codes[:10] == [401] * 10 and codes[10:] == [429] * 5)

r = c.post("/guard/login", data={"username": "guard1", "password": PW})
check("Test 3 once limited, even the CORRECT password is refused (429)",
      r.status_code == 429 and b"Too many requests" in r.data)

r = c.post("/admin/login", data={"username": "guard1", "password": PW})
check("Test 4 the limit is shared: switching to the other portal does not help", r.status_code == 429)

check("Test 5 only POST attempts are limited: the login page itself still loads",
      c.get("/guard/login").status_code == 200)

r = c.post("/guard/login", data={"username": "guard1", "password": PW},
           environ_overrides={"REMOTE_ADDR": "10.0.0.2"})
check("Test 6 a different IP address is unaffected and can log in", r.status_code == 302)

conn = dbmod.get_connection()
limited = conn.execute(
    "SELECT details FROM audit_logs WHERE action = 'RATE_LIMITED'"
).fetchall()
chain_ok, _ = verify_chain(conn)
check(f"Test 7 7 blocked requests produced {len(limited)} audit entry (once per minute), chain intact",
      len(limited) == 1 and "ip=127.0.0.1" in limited[0][0] and chain_ok)

failed = conn.execute(
    "SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGIN_FAILED' AND username = 'ghost'"
).fetchone()[0]
conn.close()
check("Test 8 blocked requests never reach the login code (30 + 10 attempts logged, not 45)",
      failed == 40)
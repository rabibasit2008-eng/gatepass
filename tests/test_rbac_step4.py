import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app.db as dbmod

_tmp = tempfile.TemporaryDirectory()
dbmod.DB_PATH = Path(_tmp.name) / "test.db"
dbmod.init_db()

from flask import Flask
from app import create_app
from app.audit import verify_chain
from app.auth import create_user

PW = "StrongPass#2026"
conn = dbmod.get_connection()
create_user(conn, "admin1", PW, "admin")
create_user(conn, "manager1", PW, "manager")
create_user(conn, "guard1", PW, "guard")
conn.close()

flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def login_client(path, username):
    c = flask_app.test_client()
    r = c.post(path, data={"username": username, "password": PW})
    assert r.status_code == 302, "login failed during test setup"
    return c


# Not logged in
anon = flask_app.test_client()
r = anon.get("/admin/users")
check("Test 1 anonymous visitor is sent to the login page",
      r.status_code == 302 and "/admin/login" in r.headers["Location"])

# Guard
guard = login_client("/guard/login", "guard1")
check("Test 2a guard can open the guard dashboard", guard.get("/guard/dashboard").status_code == 200)
check("Test 2b guard opening the manager dashboard -> 403",
      guard.get("/admin/dashboard").status_code == 403)
r = guard.get("/admin/users")
check("Test 2c guard opening user management -> 403, no user data leaked",
      r.status_code == 403 and b"admin1" not in r.data)
check("Test 2d guard opening passes -> 403", guard.get("/admin/passes").status_code == 403)

# Manager
manager = login_client("/admin/login", "manager1")
check("Test 3a manager can open passes", manager.get("/admin/passes").status_code == 200)
r = manager.get("/admin/users")
check("Test 3b manager opening admin-only user management -> 403, no data leaked",
      r.status_code == 403 and b"guard1" not in r.data)
check("Test 3c manager opening the guard dashboard -> 403",
      manager.get("/guard/dashboard").status_code == 403)

# Admin
admin = login_client("/admin/login", "admin1")
r = admin.get("/admin/users")
check("Test 4a admin sees the user list",
      r.status_code == 200 and b"manager1" in r.data and b"guard1" in r.data)
check("Test 4b password hashes never appear on the page", b"pbkdf2" not in r.data)
check("Test 4c admin can open passes", admin.get("/admin/passes").status_code == 200)

# Audit trail: 3 guard attempts + 2 manager attempts
conn = dbmod.get_connection()
rows = conn.execute(
    "SELECT username, details FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS'"
).fetchall()
ok, _ = verify_chain(conn)
conn.close()
logged_guard_users = any(u == "guard1" and "path=/admin/users" in d for u, d in rows)
check(f"Test 5 audit log recorded {len(rows)} unauthorized attempts, chain intact",
      len(rows) == 5 and logged_guard_users and ok)

# Role changed while logged in
conn = dbmod.get_connection()
conn.execute("UPDATE users SET role = 'guard' WHERE username = 'admin1'")
conn.commit()
conn.close()
r = admin.get("/admin/users")
check("Test 6 demoted admin loses access on the very next request",
      r.status_code == 302 and "/admin/login" in r.headers["Location"])

# Before and after demo for Broken Access Control
vulnerable = Flask(__name__)


@vulnerable.route("/admin/users")
def vulnerable_users():
    return "admin1, manager1, guard1"   # no server-side check at all


r = vulnerable.test_client().get("/admin/users")
check("Test 7 BEFORE: an app with no server-side check shows the user list to anyone",
      r.status_code == 200 and b"admin1" in r.data)
check("Test 7 AFTER: GatePass refuses the same anonymous request",
      anon.get("/admin/users").status_code in (302, 403))

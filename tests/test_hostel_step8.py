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
from app.auth import create_user

PW = "StrongPass#2026"
conn = dbmod.get_connection()
conn.execute("INSERT INTO venues (name, type) VALUES ('Hostel A', 'hostel'), ('Hostel B', 'hostel')")
conn.commit()
create_user(conn, "admin1", PW, "admin")
create_user(conn, "mgrA", PW, "manager", venue_id=1)
create_user(conn, "grdA", PW, "guard", venue_id=1)
create_user(conn, "mgrNone", PW, "manager")
conn.close()

flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def rows(sql, params=()):
    c = dbmod.get_connection()
    result = c.execute(sql, params).fetchall()
    c.close()
    return result


def login(username):
    c = flask_app.test_client()
    assert c.post("/login", data={"username": username, "password": PW}).status_code == 302
    return c


def hostel_of(username):
    return rows("SELECT venue_id FROM users WHERE username = ?", (username,))[0][0]


# ---- Administrator ----
admin = login("admin1")
for path in ("/admin/dashboard", "/admin/users", "/admin/venues", "/admin/passes/new"):
    check(f"Test 1 the administrator can open {path}", admin.get(path).status_code == 200)

r = admin.post("/admin/users/new", data={"username": "newg", "password": PW, "role": "guard", "venue_id": "2"})
check("Test 2a the administrator creates a guard, saved with the chosen hostel", r.status_code == 302 and hostel_of("newg") == 2)
uid = rows("SELECT id FROM users WHERE username = 'newg'")[0][0]
admin.post(f"/admin/users/{uid}/hostel", data={"venue_id": "1"})
check("Test 2b the administrator can move the guard to another hostel", hostel_of("newg") == 1)
r = admin.post("/admin/users/new", data={"username": "zz1", "password": PW, "role": "admin", "venue_id": "1"})
check("Test 2c the form cannot create another administrator",
      r.status_code == 302 and rows("SELECT COUNT(*) FROM users WHERE username = 'zz1'")[0][0] == 0)
codes = [admin.post(f"/admin/users/{uid}/hostel", data={"venue_id": bad}).status_code
         for bad in ("999", "0", "-1", "", "abc", "9" * 30)]
check("Test 2d unknown, empty, non-numeric and oversized hostel numbers are refused cleanly, and nothing changes",
      codes == [302] * 6 and hostel_of("newg") == 1)
check("Test 2e unknown and oversized user numbers give 404, not a crash",
      [admin.post(f"/admin/users/{n}/active").status_code for n in ("999", "9" * 30)] == [404, 404])

# ---- Manager ----
manager = login("mgrA")
html = manager.get("/admin/passes/new").get_data(as_text=True)
check("Test 3a the manager's issue form offers only their own hostel", "Hostel A" in html and "Hostel B" not in html)
check("Test 3b the manager cannot open user management (403)", manager.get("/admin/users").status_code == 403)
form = {"guest_name": "Ali Khan", "cnic": "3520212345671", "resident_name": "R1", "purpose": "Visit",
        "venue_id": "2", "valid_from": "2030-01-01T10:00", "expires_at": "2030-01-01T12:00"}
denied = "SELECT COUNT(*) FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS' AND username = ?"
before = rows(denied, ("mgrA",))[0][0]
r = manager.post("/admin/passes/new", data=form)
check("Test 3c a tampered form cannot issue a pass for another hostel (400), nothing is created, and it is logged",
      r.status_code == 400 and rows("SELECT COUNT(*) FROM passes")[0][0] == 0
      and rows(denied, ("mgrA",))[0][0] == before + 1)
check("Test 3d the same form for the manager's own hostel works",
      manager.post("/admin/passes/new", data=dict(form, venue_id="1")).status_code == 302
      and rows("SELECT COUNT(*) FROM passes")[0][0] == 1)
check("Test 3e a manager with no hostel is redirected instead of issuing",
      login("mgrNone").get("/admin/passes/new").status_code == 302)

# ---- Guard ----
guard = login("grdA")
check("Test 4a the guard dashboard and scan page open",
      guard.get("/guard/dashboard").status_code == 200 and guard.get("/guard/scan").status_code == 200)
check("Test 4b the gate page shows the allotted hostel", "Hostel A" in guard.get("/guard/gate").get_data(as_text=True))
r = guard.post("/guard/gate", data={"venue_id": "2"})
check("Test 4c the guard cannot switch to another hostel, and the attempt is logged",
      r.status_code == 302 and rows(denied, ("grdA",))[0][0] == 1 and hostel_of("grdA") == 1)

check("Test 5 an anonymous visitor is sent to sign in", flask_app.test_client().get("/admin/users").status_code == 302)

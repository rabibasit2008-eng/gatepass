import re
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

PW = "StrongPass#2026"
conn = dbmod.get_connection()
create_user(conn, "admin1", PW, "admin")
create_user(conn, "manager1", PW, "manager")
create_user(conn, "guard1", PW, "guard")
conn.close()

flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def venue_count():
    c = dbmod.get_connection()
    n = c.execute("SELECT COUNT(*) FROM venues").fetchone()[0]
    c.close()
    return n


def login(path, username):
    c = flask_app.test_client()
    r = c.post(path, data={"username": username, "password": PW})
    assert r.status_code == 302, "login failed during test setup"
    return c


admin = login("/admin/login", "admin1")
manager = login("/admin/login", "manager1")
guard = login("/guard/login", "guard1")

# Test 1: admin creates a venue and sees it listed
r = admin.post("/admin/venues/new", data={"name": "Hostel Alpha", "type": "hostel"}, follow_redirects=True)
check("Test 1 admin creates a venue and it appears in the list",
      r.status_code == 200 and b"Hostel Alpha" in r.data and venue_count() == 1)

# Test 2: manager can view their own hostel but not create
c = dbmod.get_connection()
c.execute("UPDATE users SET venue_id = 1 WHERE username = 'manager1'")   # the administrator allots Hostel Alpha
c.commit()
c.close()
r = manager.get("/admin/venues")
check("Test 2a manager can view their allotted hostel, without the add form",
      r.status_code == 200 and b"Hostel Alpha" in r.data and b"Add a venue" not in r.data)
r = manager.post("/admin/venues/new", data={"name": "Sneaky Venue", "type": "event"})
check("Test 2b manager trying to create a venue -> 403, nothing created",
      r.status_code == 403 and venue_count() == 1)

# Test 3: guard cannot reach venues at all
check("Test 3 guard opening venues -> 403", guard.get("/admin/venues").status_code == 403)

# Test 4: duplicate name is handled, not crashed
r = admin.post("/admin/venues/new", data={"name": "Hostel Alpha", "type": "hostel"}, follow_redirects=True)
check("Test 4 duplicate venue name gives a friendly message", b"already exists" in r.data and venue_count() == 1)

# Test 5: invalid input is refused
r = admin.post("/admin/venues/new", data={"name": "Casino Night", "type": "casino"}, follow_redirects=True)
check("Test 5a invalid venue type refused", b"Enter a venue name" in r.data and venue_count() == 1)
r = admin.post("/admin/venues/new", data={"name": "<script>alert(1)</script>", "type": "event"}, follow_redirects=True)
check("Test 5b script tags in a name refused", venue_count() == 1 and b"<script>alert" not in r.data)

# Test 6: SQL injection attempt is refused, and the table is intact
r = admin.post("/admin/venues/new", data={"name": "x'); DROP TABLE venues;--", "type": "event"}, follow_redirects=True)
check("Test 6 SQL injection in the venue name refused, venues table intact",
      venue_count() == 1 and admin.get("/admin/venues").status_code == 200)

# Test 7: CSRF protection (token required when CSRF is ON)
csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
cc = csrf_app.test_client()
page = cc.get("/admin/login").data.decode()
token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
cc.post("/admin/login", data={"username": "admin1", "password": PW, "csrf_token": token})
r = cc.post("/admin/venues/new", data={"name": "No Token Hostel", "type": "hostel"})
check("Test 7 creating a venue without a CSRF token is refused (400)",
      r.status_code == 400 and venue_count() == 1)

# Test 8: audit trail
c = dbmod.get_connection()
created = c.execute("SELECT username, details FROM audit_logs WHERE action = 'VENUE_CREATED'").fetchall()
denied = c.execute(
    "SELECT COUNT(*) FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS' AND username IN ('manager1', 'guard1')"
).fetchone()[0]
chain_ok, _ = verify_chain(c)
c.close()
check("Test 8 audit log: 1 VENUE_CREATED by admin1, denied attempts logged, chain intact",
      len(created) == 1 and created[0][0] == "admin1" and denied == 2 and chain_ok)
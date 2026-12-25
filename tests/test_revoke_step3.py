import re
import sqlite3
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

from app import create_app
from app.audit import verify_chain
from app.auth import create_user
from app.crypto.signing import load_keys_from_disk
from app.pass_queries import display_status
from app.passes import issue_pass

private, _ = load_keys_from_disk()   # your real keys
PW = "StrongPass#2026"
H = timedelta(hours=1)
NOW = datetime.now(timezone.utc)


def ts(delta):
    return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


conn = dbmod.get_connection()
ids = {}
for name, role in [("manager1", "manager"), ("manager2", "manager"), ("admin1", "admin"), ("guard1", "guard")]:
    ids[name] = create_user(conn, name, PW, role)
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Alpha", "hostel"))
conn.commit()

CNICS = ["3520212345671", "3520212345672", "3520212345673", "3520212345674", "3520212345675", "3520212345676"]


def make(owner, cnic, name, start, end):
    data = {"guest_name": name, "cnic": cnic, "resident_name": "Host (Room 1)", "purpose": "Family visit",
            "venue_id": 1, "valid_from": ts(start), "expires_at": ts(end)}
    return issue_pass(conn, data, {"id": ids[owner], "username": owner}, private)[0]


p_valid1 = make("manager1", CNICS[0], "Ali Khan", -H, 4 * H)
p_valid2 = make("manager2", CNICS[1], "Sara Ahmed", -H, 4 * H)
p_expired = make("manager1", CNICS[2], "Old Visitor", -5 * H, -H)
p_upcoming = make("manager1", CNICS[3], "Future Visitor", 24 * H, 48 * H)
p_used = make("manager1", CNICS[4], "Used Visitor", -H, 4 * H)
p_revoked = make("manager1", CNICS[5], "Revoked Visitor", -H, 4 * H)
conn.execute("UPDATE passes SET status='USED', used_at=?, used_by=? WHERE pass_id=?",
             (ts(timedelta(0)), ids["guard1"], p_used))
conn.execute("UPDATE passes SET status='REVOKED', revoked_at=?, revoked_by=? WHERE pass_id=?",
             (ts(timedelta(0)), ids["manager1"], p_revoked))
conn.commit()
conn.close()
ALL = {p_valid1, p_valid2, p_expired, p_upcoming, p_used, p_revoked}


def rows(sql, params=()):
    c = dbmod.get_connection()
    result = c.execute(sql, params).fetchall()
    c.close()
    return result


def status_of(pass_id):
    return rows("SELECT status FROM passes WHERE pass_id = ?", (pass_id,))[0]["status"]


flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def login(path, username):
    c = flask_app.test_client()
    assert c.post(path, data={"username": username, "password": PW}).status_code == 302
    return c


m1, m2 = login("/admin/login", "manager1"), login("/admin/login", "manager2")
admin = login("/admin/login", "admin1")
guard = login("/guard/login", "guard1")

ALL_PAGES = []


def get(client, url, **kw):
    r = client.get(url, **kw)
    ALL_PAGES.append(r.data)
    return r


def listed(client, **params):
    return set(re.findall(r"GP-[0-9A-F]{12}", get(client, "/admin/passes", query_string=params).data.decode()))


# ---- Status labels ----
now = ts(timedelta(0))
cases = [(("ISSUED", ts(-H), ts(4 * H)), "VALID"), (("ISSUED", ts(-5 * H), ts(-H)), "EXPIRED"),
         (("ISSUED", ts(24 * H), ts(48 * H)), "UPCOMING"), (("USED", ts(-5 * H), ts(-H)), "USED"),
         (("REVOKED", ts(-H), ts(4 * H)), "REVOKED")]
check("Test 1 status labels: valid, expired, upcoming, used (even if expired) and revoked are all worked out correctly",
      all(display_status(*args, now) == expected for args, expected in cases))

# ---- The list and ownership ----
check("Test 2a a manager sees only the passes they issued", listed(m1) == {p_valid1, p_expired, p_upcoming, p_used, p_revoked})
check("Test 2b the other manager sees only theirs", listed(m2) == {p_valid2})
check("Test 2c an admin sees every pass", listed(admin) == ALL)
check("Test 2d a guard cannot open the pass list (403)", guard.get("/admin/passes").status_code == 403)

page = get(admin, "/admin/passes").data
check("Test 3 the list shows a badge for every status, and the stored status as a tooltip",
      all(f"badge-{c}".encode() in page for c in ("valid", "expired", "upcoming", "used", "revoked"))
      and b"Stored status: ISSUED" in page)

# ---- Filters ----
expected_filters = {"valid": {p_valid1, p_valid2}, "upcoming": {p_upcoming}, "expired": {p_expired},
                    "used": {p_used}, "revoked": {p_revoked}, "all": ALL, "bogus": ALL}
check("Test 4 every status filter returns exactly the right passes (an unknown filter falls back to all)",
      all(listed(admin, status=name) == ids_ for name, ids_ in expected_filters.items()))

# ---- Search ----
check("Test 5a search by guest name works, and a manager cannot find another manager's guest",
      listed(admin, q="Sara") == {p_valid2} and listed(m1, q="Sara") == set())
check("Test 5b search by part of a pass number works, and combines with the status filter",
      listed(admin, q=p_valid1[3:9]) == {p_valid1} and listed(admin, status="valid", q="Ali") == {p_valid1})
check("Test 5c % and _ are matched as plain characters, so they do not return everything",
      listed(admin, q="%") == set() and listed(admin, q="_") == set())
r1 = get(admin, "/admin/passes", query_string={"q": "x' OR '1'='1"})
r2 = get(admin, "/admin/passes", query_string={"q": "'; DROP TABLE passes;--"})
check("Test 5d SQL injection in the search box finds nothing, causes no error, and the table is intact",
      r1.status_code == 200 and r2.status_code == 200 and not re.search(rb"GP-[0-9A-F]{12}", r1.data + r2.data)
      and len(rows("SELECT id FROM passes")) == 6)
r = get(admin, "/admin/passes", query_string={"q": CNICS[0]})
check("Test 6 a CNIC typed into the search box is refused, and is not echoed back into the page",
      r.status_code == 200 and b"cannot be searched" in r.data and CNICS[0].encode() not in r.data)

# ---- The detail page ----
r = get(m1, f"/admin/passes/{p_valid1}")
check("Test 7a the detail page shows the guest, masked CNIC, venue, VALID badge and the revoke form",
      r.status_code == 200 and b"Ali Khan" in r.data and b"*********5671" in r.data and b"Hostel Alpha" in r.data
      and b"badge-valid" in r.data and b"Revoke this pass" in r.data)
r = get(m1, f"/admin/passes/{p_used}")
check("Test 7b a used pass shows when and by which guard, and has no revoke form",
      b"verified by guard1" in r.data and b"badge-used" in r.data and b"Revoke this pass" not in r.data)
r = get(m1, f"/admin/passes/{p_revoked}")
check("Test 7c a revoked pass shows who revoked it, and has no revoke form",
      b"badge-revoked" in r.data and b"manager1" in r.data and b"Revoke this pass" not in r.data)

# ---- Ownership on detail and revoke ----
check("Test 8a a manager opening another manager's pass -> 403", m1.get(f"/admin/passes/{p_valid2}").status_code == 403)
r = m1.post(f"/admin/passes/{p_valid2}/revoke", data={"reason": "Not my pass"})
check("Test 8b a manager revoking another manager's pass -> 403, the pass stays ISSUED",
      r.status_code == 403 and status_of(p_valid2) == "ISSUED")
check("Test 8c an admin can open any pass", get(admin, f"/admin/passes/{p_valid2}").status_code == 200)
denied = rows("SELECT details FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS' AND username = 'manager1'")
check("Test 8d both attempts are in the audit log",
      sum(p_valid2 in d["details"] for d in denied) >= 2)

# ---- Roles ----
check("Test 9a a guard cannot open a pass (403) or revoke one (403)",
      guard.get(f"/admin/passes/{p_valid1}").status_code == 403
      and guard.post(f"/admin/passes/{p_valid1}/revoke", data={"reason": "Guard attempt"}).status_code == 403
      and status_of(p_valid1) == "ISSUED")
check("Test 9b an anonymous visitor is sent to login",
      flask_app.test_client().get(f"/admin/passes/{p_valid1}").status_code == 302
      and flask_app.test_client().post(f"/admin/passes/{p_valid1}/revoke", data={"reason": "Anonymous"}).status_code == 302)

# ---- Bad pass numbers ----
codes = [m1.get("/admin/passes/GP-123").status_code, m1.get("/admin/passes/GP-000000000000").status_code,
         m1.get("/admin/passes/GP-1'%20OR%20'1'='1").status_code,
         m1.post("/admin/passes/not-a-pass/revoke", data={"reason": "Test reason"}).status_code]
check("Test 10 malformed, unknown and injection-style pass numbers all give 404", codes == [404, 404, 404, 404])

# ---- Revoke: bad reasons ----
outcomes = []
for bad in ["", "ab", "<script>alert(1)</script>", "x'); DROP TABLE passes;--"]:
    r = m1.post(f"/admin/passes/{p_upcoming}/revoke", data={"reason": bad}, follow_redirects=True)
    outcomes.append(status_of(p_upcoming) == "ISSUED" and b"<script>alert" not in r.data)
check("Test 11 empty, too short, script-tag and SQL-injection reasons are refused, the pass stays ISSUED",
      all(outcomes) and len(rows("SELECT id FROM passes")) == 6)

# ---- Revoke: the real thing ----
r = m1.post(f"/admin/passes/{p_valid1}/revoke", data={"reason": "Visitor not allowed & QR lost"},
            follow_redirects=True)
row = rows("SELECT status, revoked_at, revoked_by FROM passes WHERE pass_id = ?", (p_valid1,))[0]
check("Test 12a the owner revokes a pass: REVOKED, with the time and who did it recorded",
      row["status"] == "REVOKED" and row["revoked_at"] and row["revoked_by"] == ids["manager1"])
check("Test 12b the page shows the reason (escaped), the REVOKED badge, and no revoke form",
      b"not allowed &amp; QR lost" in r.data and b"badge-revoked" in r.data and b"Revoke this pass" not in r.data)
check("Test 12c the list now shows it as REVOKED",
      listed(m1, status="revoked") == {p_revoked, p_valid1})

# ---- Revoke: cannot repeat or revoke the wrong thing ----
r = m1.post(f"/admin/passes/{p_valid1}/revoke", data={"reason": "Second attempt"}, follow_redirects=True)
count = rows("SELECT COUNT(*) FROM audit_logs WHERE action = 'PASS_REVOKED' AND pass_id = ?", (p_valid1,))[0][0]
check("Test 13a revoking twice is refused, and only one audit entry exists", b"Only an issued pass" in r.data and count == 1)
m1.post(f"/admin/passes/{p_used}/revoke", data={"reason": "Too late"})
m1.post(f"/admin/passes/{p_revoked}/revoke", data={"reason": "Again please"})
check("Test 13b a USED pass cannot be revoked, and a revoked pass cannot be revoked again",
      status_of(p_used) == "USED" and status_of(p_revoked) == "REVOKED")

# ---- Admin revokes someone else's pass ----
admin.post(f"/admin/passes/{p_valid2}/revoke", data={"reason": "Admin decision"})
row = rows("SELECT status, revoked_by FROM passes WHERE pass_id = ?", (p_valid2,))[0]
check("Test 14 an admin can revoke any manager's pass", row["status"] == "REVOKED" and row["revoked_by"] == ids["admin1"])

# ---- CSRF ----
csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
cc = csrf_app.test_client()
token = re.search(r'name="csrf_token" value="([^"]+)"', cc.get("/admin/login").data.decode()).group(1)
cc.post("/admin/login", data={"username": "manager1", "password": PW, "csrf_token": token})
r = cc.post(f"/admin/passes/{p_upcoming}/revoke", data={"reason": "No token sent"})
check("Test 15 revoking without a CSRF token is refused (400), the pass stays ISSUED",
      r.status_code == 400 and status_of(p_upcoming) == "ISSUED")

# ---- A revoked pass can never come back ----
db = dbmod.get_connection()
try:
    db.execute("UPDATE passes SET status = 'ISSUED' WHERE pass_id = ?", (p_valid1,))
    db.commit()
    undone = True
except sqlite3.DatabaseError:
    db.rollback()
    undone = False
db.close()
check("Test 16 even direct SQL cannot un-revoke a pass (database trigger)", not undone and status_of(p_valid1) == "REVOKED")

# ---- Audit and privacy ----
entries = rows("SELECT username, details FROM audit_logs WHERE action = 'PASS_REVOKED'")
all_details = " ".join(e["details"] for e in rows("SELECT details FROM audit_logs"))
c = dbmod.get_connection()
chain_ok, _ = verify_chain(c)
c.close()
check("Test 17 audit log: 2 PASS_REVOKED entries (manager1, admin1) with their reasons, no CNIC logged, chain intact",
      sorted(e["username"] for e in entries) == ["admin1", "manager1"]
      and any("reason=Visitor not allowed" in e["details"] for e in entries)
      and not re.search(r"[0-9]{13}", all_details) and chain_ok)
pages = b"".join(ALL_PAGES)
check("Test 18 no full CNIC appeared on any page that was fetched", not any(cn.encode() in pages for cn in CNICS))
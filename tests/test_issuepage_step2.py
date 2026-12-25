import base64
import re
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

import app.routes_admin as routes_admin
from app import create_app
from app.audit import verify_chain
from app.auth import create_user
from app.crypto.signing import _b64d, load_keys_from_disk, parse_and_verify
from app.guest_crypto import decrypt_cnic
from app.validation import FORM_FORMAT, LOCAL_TZ

_, public = load_keys_from_disk()   # your real keys
PW = "StrongPass#2026"
CNIC = "3520212345671"
conn = dbmod.get_connection()
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Alpha", "hostel"))
conn.commit()
create_user(conn, "manager1", PW, "manager", venue_id=1)
create_user(conn, "manager2", PW, "manager", venue_id=1)
create_user(conn, "guard1", PW, "guard", venue_id=1)
conn.close()

NOW = datetime.now(timezone.utc)


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def local(dt):
    return dt.astimezone(LOCAL_TZ).strftime(FORM_FORMAT)


def form(**changes):
    data = {"guest_name": "Ali Khan", "cnic": CNIC, "resident_name": "Ahmed Raza (Room 12)",
            "purpose": "Family visit", "venue_id": "1",
            "valid_from": local(NOW + timedelta(hours=1)), "expires_at": local(NOW + timedelta(hours=5))}
    data.update(changes)
    return data


def rows(sql, params=()):
    c = dbmod.get_connection()
    result = c.execute(sql, params).fetchall()
    c.close()
    return result


flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def login(path, username):
    c = flask_app.test_client()
    assert c.post(path, data={"username": username, "password": PW}).status_code == 302
    return c


m1 = login("/admin/login", "manager1")
guard = login("/guard/login", "guard1")

# ---- Issue a pass ----
r = m1.post("/admin/passes/new", data=form())
check("Test 1 a valid form issues the pass and redirects to the one-time QR page",
      r.status_code == 302 and r.headers["Location"].endswith("/admin/passes/issued"))
cookie_size = max(len(h) for h in r.headers.getlist("Set-Cookie"))
check(f"Test 2 the session cookie carrying the payload is {cookie_size} bytes (browsers allow about 4000)", cookie_size < 3900)

with m1.session_transaction() as s:
    issued = dict(s.get("issued", {}))
claims = parse_and_verify(public, issued["payload"])
expected_start = (NOW + timedelta(hours=1)).replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
check("Test 3 the payload is correctly signed and holds the pass, venue, UTC times, name and encrypted CNIC",
      claims["pid"] == issued["pid"] and claims["ven"] == 1 and claims["nbf"] == expected_start
      and claims["name"] == "Ali Khan" and decrypt_cnic(_b64d(claims["cnic"])) == CNIC and CNIC not in issued["payload"])

# ---- The QR page ----
r = m1.get("/admin/passes/issued")
page = r.data
match = re.search(rb'src="data:image/png;base64,([A-Za-z0-9+/=]+)"', page)
png = base64.b64decode(match.group(1)) if match else b""
check("Test 4a the page shows the guest, the pass number, a PNG QR image and a download link",
      r.status_code == 200 and b"Ali Khan" in page and issued["pid"].encode() in page
      and png.startswith(b"\x89PNG\r\n\x1a\n") and len(png) > 1000 and b"download=" in page)
check("Test 4b the page never contains the CNIC or the raw payload text",
      CNIC.encode() not in page and issued["payload"].encode() not in page and claims["tok"].encode() not in page)
check("Test 4c the response is marked no-store, so the Back button cannot bring the QR back",
      r.headers.get("Cache-Control") == "no-store")

# ---- Shown once ----
r = m1.get("/admin/passes/issued", follow_redirects=True)
check("Test 5a refreshing shows no QR, only a message that it is shown once",
      b"data:image/png" not in r.data and b"shown only once" in r.data)
check("Test 5b refreshing created no extra pass", rows("SELECT COUNT(*) FROM passes")[0][0] == 1)

# ---- The list and the database ----
listing = m1.get("/admin/passes").data
row = rows("SELECT status, token_hash FROM passes")[0]
check("Test 6 the pass list shows it as ISSUED with the CNIC masked, and the database agrees",
      b"ISSUED" in listing and b"*********5671" in listing and CNIC.encode() not in listing
      and row["status"] == "ISSUED" and len(row["token_hash"]) == 64)

# ---- Bad input ----
before = rows("SELECT COUNT(*) FROM passes")[0][0]
r1 = m1.post("/admin/passes/new", data=form(cnic="777777"))
r2 = m1.post("/admin/passes/new", data=form(purpose="<script>alert(1)</script>"))
r3 = m1.post("/admin/passes/new", data=form(guest_name="Robert'); DROP TABLE guests;--"))
check("Test 7 bad CNIC, script tag and SQL injection are all refused (400), nothing issued, CNIC not echoed",
      [r1.status_code, r2.status_code, r3.status_code] == [400, 400, 400]
      and rows("SELECT COUNT(*) FROM passes")[0][0] == before
      and b"777777" not in r1.data and b"<script>alert" not in r2.data)

codes = [m1.post("/admin/passes/new", data=form(valid_from=v)).status_code for v in ("0001-01-01T00:00", "", "tomorrow")]
check("Test 7b impossible, empty and non-date start times are refused cleanly (400), nothing issued",
      codes == [400, 400, 400] and rows("SELECT COUNT(*) FROM passes")[0][0] == before)

# ---- Access control ----
check("Test 8a a guard cannot open the form (403)", guard.get("/admin/passes/new").status_code == 403)
check("Test 8b a guard cannot issue a pass (403), nothing created",
      guard.post("/admin/passes/new", data=form(cnic="3520212345672")).status_code == 403
      and rows("SELECT COUNT(*) FROM passes")[0][0] == before)
check("Test 8c a guard cannot open the QR page (403)", guard.get("/admin/passes/issued").status_code == 403)
check("Test 8d an anonymous visitor is redirected to login",
      flask_app.test_client().post("/admin/passes/new", data=form()).status_code == 302
      and flask_app.test_client().get("/admin/passes/issued").status_code == 302)

# ---- Daily limit (lowered to 2 for the test) ----
routes_admin.DAILY_PASS_LIMIT = 2
m2 = login("/admin/login", "manager2")
codes = [m2.post("/admin/passes/new", data=form(cnic=f"352029999999{i}")).status_code for i in (1, 2, 3)]
r = m2.post("/admin/passes/new", data=form(cnic="3520299999994"))
check("Test 9 the daily limit blocks the 3rd pass (limit set to 2)",
      codes == [302, 302, 400] and b"Daily limit" in r.data
      and rows("SELECT COUNT(*) FROM passes p JOIN users u ON u.id = p.issued_by WHERE u.username = 'manager2'")[0][0] == 2)

# ---- CSRF ----
csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
cc = csrf_app.test_client()
token = re.search(r'name="csrf_token" value="([^"]+)"', cc.get("/admin/login").data.decode()).group(1)
cc.post("/admin/login", data={"username": "manager1", "password": PW, "csrf_token": token})
count = rows("SELECT COUNT(*) FROM passes")[0][0]
r = cc.post("/admin/passes/new", data=form(cnic="3520288888881"))
check("Test 10 issuing without a CSRF token is refused (400), nothing created",
      r.status_code == 400 and rows("SELECT COUNT(*) FROM passes")[0][0] == count)

# ---- Audit ----
c = dbmod.get_connection()
issued_logs = c.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'PASS_ISSUED'").fetchone()[0]
details = " ".join(x[0] for x in c.execute("SELECT details FROM audit_logs"))
chain_ok, _ = verify_chain(c)
c.close()
check(f"Test 11 audit log: {issued_logs} PASS_ISSUED entries, no CNIC or token logged, chain intact",
      issued_logs == 3 and CNIC not in details and claims["tok"] not in details
      and not re.search(r"[0-9]{13}", details) and chain_ok)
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

from app import create_app
from app.audit import verify_chain
from app.auth import create_user
from app.crypto.signing import (_b64e, build_payload, canonical_claims_bytes,
                                load_keys_from_disk, parse_and_verify)
from app.passes import issue_pass

private, public = load_keys_from_disk()   # your real keys
PW = "StrongPass#2026"
H = timedelta(hours=1)
NOW = datetime.now(timezone.utc)


def ts(delta):
    return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


conn = dbmod.get_connection()
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Alpha", "hostel"))
conn.execute("INSERT INTO venues (name, type) VALUES (?, ?)", ("Hostel Beta", "hostel"))
conn.commit()
manager_id = create_user(conn, "manager1", PW, "manager", venue_id=1)
create_user(conn, "guard1", PW, "guard", venue_id=1)
guard2_id = create_user(conn, "guard2", PW, "guard", venue_id=2)
create_user(conn, "guard3", PW, "guard")   # no hostel allotted yet
MANAGER = {"id": manager_id, "username": "manager1"}


def make(cnic, name, start, end, venue=1):
    data = {"guest_name": name, "cnic": cnic, "resident_name": "Host (Room 1)", "purpose": "Family visit",
            "venue_id": venue, "valid_from": ts(start), "expires_at": ts(end)}
    return issue_pass(conn, data, MANAGER, private)[:2]


CNIC = "3520212345671"
pid_ok, pay_ok = make(CNIC, "Ali Khan", -H, 4 * H)
pid_rev, pay_rev = make("3520212345672", "Revoked Visitor", -H, 4 * H)
pid_used, pay_used = make("3520212345673", "Used Visitor", -H, 4 * H)
pid_exp, pay_exp = make("3520212345674", "Expired Visitor", -5 * H, -H)
pid_beta, pay_beta = make("3520212345675", "Beta Visitor", -H, 4 * H, venue=2)
pid_y, pay_y = make("3520212345676", "Review Visitor", -H, 4 * H)

conn.execute("UPDATE passes SET status='REVOKED', revoked_at=?, revoked_by=? WHERE pass_id=?",
             (ts(timedelta(0)), manager_id, pid_rev))
conn.execute("UPDATE passes SET status='USED', used_at=?, used_by=? WHERE pass_id=?",
             (ts(timedelta(0)), guard2_id, pid_used))
claims_y = parse_and_verify(public, pay_y)
blob = bytearray(bytes(conn.execute(
    "SELECT gu.cnic_encrypted FROM guests gu JOIN passes p ON p.guest_id = gu.id WHERE p.pass_id = ?",
    (pid_y,)).fetchone()[0]))
blob[20] ^= 1
conn.execute("UPDATE guests SET cnic_encrypted = ? WHERE id = (SELECT guest_id FROM passes WHERE pass_id = ?)",
             (bytes(blob), pid_y))
conn.commit()
conn.close()
pay_y_damaged = build_payload(private, dict(claims_y, cnic=_b64e(bytes(blob))))

claims_ok = parse_and_verify(public, pay_ok)
edited = _b64e(canonical_claims_bytes(dict(claims_ok, exp="2099-01-01T00:00:00Z"))) + "." + pay_ok.split(".")[1]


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


def post_scan(client, payload):
    return client.post("/guard/scan", data={"payload": payload})


guard1 = login("/guard/login", "guard1")
guard2 = login("/guard/login", "guard2")
guard3 = login("/guard/login", "guard3")
manager = login("/admin/login", "manager1")

# ---- Dashboard and gate ----
r = guard1.get("/guard/dashboard")
check("Test 1 the guard dashboard links to Scan, My gate and History, and shows no administration links",
      r.status_code == 200 and b'href="/guard/scan"' in r.data and b'href="/guard/gate"' in r.data
      and b'href="/guard/history"' in r.data and b"/admin/" not in r.data)

r1, r2 = guard3.get("/guard/scan"), guard3.post("/guard/scan", data={"payload": pay_ok})
check("Test 2 a guard with no allotted hostel cannot scan and is redirected to the gate page (GET and POST)",
      r1.status_code == 302 and "/guard/gate" in r1.headers["Location"]
      and r2.status_code == 302 and "/guard/gate" in r2.headers["Location"])

r = guard1.get("/guard/gate")
check("Test 3a the gate page shows only the guard's own hostel",
      r.status_code == 200 and b"Hostel Alpha" in r.data and b"Hostel Beta" not in r.data)

bad_gates = ("2", "999", "1 OR 1=1", "", "abc")   # "2" is a real hostel, but not this guard's
refused = [b"only guard the gate you were allotted" in
           guard1.post("/guard/gate", data={"venue_id": bad}, follow_redirects=True).data for bad in bad_gates]
denied = rows("SELECT COUNT(*) FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS' AND username = 'guard1'")[0][0]
check("Test 3b another hostel's, unknown, injection-style, empty or non-numeric gate is refused and logged, and the gate is unchanged",
      all(refused) and denied == len(bad_gates) and b"Hostel Alpha" in guard1.get("/guard/scan").data
      and rows("SELECT COUNT(*) FROM audit_logs WHERE action = 'GATE_SELECTED'")[0][0] == 0)

r = guard1.post("/guard/gate", data={"venue_id": "1"})
logged = rows("SELECT username, details FROM audit_logs WHERE action = 'GATE_SELECTED'")
check("Test 3c starting at the allotted gate redirects to the scanner and is recorded in the audit log",
      r.status_code == 302 and r.headers["Location"].endswith("/guard/scan")
      and len(logged) == 1 and logged[0]["username"] == "guard1" and "venue_id=1" in logged[0]["details"])

r = guard1.get("/guard/scan")
check("Test 4 the scanner page shows the gate, the camera button, the paste box and loads both scripts from this site",
      r.status_code == 200 and b"Hostel Alpha" in r.data and b'id="start-camera"' in r.data
      and b'name="payload"' in r.data and b"/static/html5-qrcode.min.js" in r.data and b"/static/scan.js" in r.data)

# ---- Results ----
r = post_scan(guard1, pay_ok)
check("Test 5a a valid pass shows a GREEN result with the guest, the full CNIC, the venue and the issuer",
      r.status_code == 200 and b"result-green" in r.data and b"Ali Khan" in r.data
      and b"35202-1234567-1" in r.data and b"Hostel Alpha" in r.data and b"manager1" in r.data)
check("Test 5b the result page is marked no-store and never contains the QR text",
      r.headers.get("Cache-Control") == "no-store" and pay_ok.encode() not in r.data
      and pay_ok.split(".")[1].encode() not in r.data)
again = post_scan(guard1, pay_ok)
check("Test 5c verifying twice still works: the pass is not used up",
      b"result-green" in again.data and rows("SELECT status FROM passes WHERE pass_id = ?", (pid_ok,))[0][0] == "ISSUED")

r = post_scan(guard1, edited)
check("Test 6 an edited QR shows a RED forged-or-altered result with no guest details",
      b"result-red" in r.data and b"DO NOT ADMIT" in r.data and b"forged or altered" in r.data
      and b"Ali Khan" not in r.data and b"5671" not in r.data)

r = post_scan(guard1, pay_rev)
check("Test 7a a revoked pass is RED with no guest details",
      b"result-red" in r.data and b"Pass revoked" in r.data and b"Revoked Visitor" not in r.data and b"5672" not in r.data)
r = post_scan(guard1, pay_used)
check("Test 7b an already-used pass is RED with no guest details",
      b"result-red" in r.data and b"already used" in r.data and b"Used Visitor" not in r.data and b"5673" not in r.data)
r = post_scan(guard1, pay_exp)
check("Test 7c an expired pass is RED with no guest details",
      b"result-red" in r.data and b"Pass expired" in r.data and b"Expired Visitor" not in r.data)

guard2.post("/guard/gate", data={"venue_id": "2"})
r = post_scan(guard2, pay_ok)
check("Test 8a a guard at the Beta gate scanning an Alpha pass gets RED 'different venue' and no guest details",
      b"result-red" in r.data and b"different venue" in r.data and b"Hostel Alpha" in r.data and b"Ali Khan" not in r.data)
r = post_scan(guard2, pay_beta)
check("Test 8b the same guard scanning a Beta pass at the Beta gate gets GREEN",
      b"result-green" in r.data and b"Beta Visitor" in r.data)

rubbish_ok = []
for text in ("garbage", "", "a.b.c", "<script>alert(1)</script>"):
    page = post_scan(guard1, text)
    rubbish_ok.append(b"result-red" in page.data and b"not a valid GatePass QR" in page.data
                      and b"<script>alert(1)" not in page.data)
check("Test 9 rubbish, empty and script-tag input all give a clean RED result, and nothing typed is echoed back",
      all(rubbish_ok))

r = post_scan(guard1, pay_y_damaged)
check("Test 10 a genuine pass whose stored CNIC fails its integrity check shows YELLOW 'manual review' and no details",
      b"result-yellow" in r.data and b"MANUAL REVIEW" in r.data and b"warden" in r.data
      and b"Review Visitor" not in r.data and b"5676" not in r.data)

r = guard1.post("/guard/scan", data={"payload": "x" * 200000})
check("Test 11 an oversized request is refused (413)", r.status_code == 413)

# ---- History ----
h1, h2 = guard1.get("/guard/history").data, guard2.get("/guard/history").data
check("Test 12a a guard's history shows their own scans with the reasons, and no names or CNICs",
      all(code in h1 for code in (b"INVALID_SIGNATURE", b"REVOKED", b"ALREADY_USED", b"EXPIRED", b"MALFORMED", b"NEEDS_REVIEW"))
      and b"Ali Khan" not in h1 and b"5671" not in h1 and b"WRONG_VENUE" not in h1)
check("Test 12b another guard's scans are not shown (guard2 sees only their own)",
      b"WRONG_VENUE" in h2 and b"INVALID_SIGNATURE" not in h2)

# ---- Access control ----
denied = [manager.get("/guard/scan").status_code, manager.get("/guard/gate").status_code,
          manager.get("/guard/history").status_code, manager.post("/guard/scan", data={"payload": pay_ok}).status_code]
check("Test 13a a manager (administration portal) cannot open any guard page, or scan (all 403, nothing scanned)",
      denied == [403, 403, 403, 403] and rows("SELECT COUNT(*) FROM entry_scans WHERE guard_id = ?", (manager_id,))[0][0] == 0)
anon = flask_app.test_client().get("/guard/scan")
check("Test 13b an anonymous visitor is sent to the guard login", anon.status_code == 302 and "/guard/login" in anon.headers["Location"])
check("Test 13c a guard cannot open the administration pages (403)",
      guard1.get("/admin/passes").status_code == 403 and guard1.get("/admin/passes/new").status_code == 403
      and guard1.get("/admin/venues").status_code == 403)

# ---- CSRF ----
csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
cc = csrf_app.test_client()


def token(client, url):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(url).data.decode()).group(1)


cc.post("/guard/login", data={"username": "guard1", "password": PW, "csrf_token": token(cc, "/guard/login")})
cc.post("/guard/gate", data={"venue_id": "1", "csrf_token": token(cc, "/guard/gate")})
before = rows("SELECT COUNT(*) FROM entry_scans")[0][0]
r = cc.post("/guard/scan", data={"payload": pay_ok})
check("Test 14a a scan without a CSRF token is refused (400) and nothing is recorded",
      r.status_code == 400 and rows("SELECT COUNT(*) FROM entry_scans")[0][0] == before)
r = cc.post("/guard/scan", data={"payload": pay_ok, "csrf_token": token(cc, "/guard/scan")})
check("Test 14b the same scan with the token works", r.status_code == 200 and b"result-green" in r.data)

# ---- The gate always follows the administrator's allotment ----
c = dbmod.get_connection()
c.execute("UPDATE users SET venue_id = 2 WHERE username = 'guard1'")
c.commit()
c.close()
page = guard1.get("/guard/scan").data
r = post_scan(guard1, pay_ok)
check("Test 15 a guard moved to another hostel gets the new gate on the very next request, without signing in again",
      b"Hostel Beta" in page and b"Hostel Alpha" not in page and b"different venue" in r.data)

# ---- Audit and privacy ----
c = dbmod.get_connection()
actions = {row[0] for row in c.execute("SELECT action FROM audit_logs")}
details = " ".join(row[0] for row in c.execute("SELECT details FROM audit_logs"))
history_text = " ".join(f"{row['pass_id']} {row['reason']}" for row in c.execute("SELECT pass_id, reason FROM entry_scans"))
chain_ok, _ = verify_chain(c)
c.close()
check("Test 16 audit log: gate choices, valid, rejected and replay scans are logged; no CNIC or QR text anywhere; chain intact",
      {"GATE_SELECTED", "SCAN_VALID", "SCAN_REJECTED", "REPLAY_ATTEMPT"} <= actions
      and not re.search(r"[0-9]{13}", details + history_text) and pay_ok not in details and chain_ok)
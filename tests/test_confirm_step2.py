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
from app.crypto.signing import load_keys_from_disk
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
guard1_id = create_user(conn, "guard1", PW, "guard", venue_id=1)
guard2_id = create_user(conn, "guard2", PW, "guard", venue_id=1)
MANAGER = {"id": manager_id, "username": "manager1"}
counter = [0]


def make(name):
    counter[0] += 1
    data = {"guest_name": name, "cnic": f"35202{counter[0]:08d}", "resident_name": "Host (Room 1)",
            "purpose": "Family visit", "venue_id": 1, "valid_from": ts(-H), "expires_at": ts(4 * H)}
    return issue_pass(conn, data, MANAGER, private)[:2]


pid1, pay1 = make("Ali Khan")
pid_never, pay_never = make("Never Scanned")
pidA, payA = make("Visitor A")
pidB, payB = make("Visitor B")
pidS, payS = make("Session Expiry")
pidC, payC = make("Visitor C")
pidD, payD = make("Visitor D")
pidE, payE = make("Visitor E")
pidF, payF = make("Visitor F")
pidG, payG = make("Visitor G")
pidH, payH = make("Visitor H")
pidI, payI = make("Visitor I")
pidJ, payJ = make("Visitor J")
pidK, payK = make("Visitor K")
pidL, payL = make("Visitor L")
conn.close()
TOTAL = counter[0]


def rows(sql, params=()):
    c = dbmod.get_connection()
    result = c.execute(sql, params).fetchall()
    c.close()
    return result


def allot(username, venue_id):
    """What the administrator does on the user management page."""
    c = dbmod.get_connection()
    c.execute("UPDATE users SET venue_id = ? WHERE username = ?", (venue_id, username))
    c.commit()
    c.close()


def status_of(pass_id):
    return rows("SELECT status FROM passes WHERE pass_id = ?", (pass_id,))[0][0]


def audit_count(action, pass_id=None, username=None):
    sql, params = "SELECT COUNT(*) FROM audit_logs WHERE action = ?", [action]
    if pass_id:
        sql += " AND pass_id = ?"
        params.append(pass_id)
    if username:
        sql += " AND username = ?"
        params.append(username)
    return rows(sql, params)[0][0]


flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def login(path, username):
    c = flask_app.test_client()
    assert c.post(path, data={"username": username, "password": PW}).status_code == 302
    return c


def scan(client, payload):
    return client.post("/guard/scan", data={"payload": payload})


def confirm(client, pass_id, **kw):
    return client.post("/guard/confirm", data={"pass_id": pass_id}, **kw)


def decline(client, pass_id, **kw):
    return client.post("/guard/decline", data={"pass_id": pass_id}, **kw)


g1 = login("/guard/login", "guard1")
g1.post("/guard/gate", data={"venue_id": "1"})

AGAIN = b"Scan the pass again"

# ---- The buttons ----
r = scan(g1, pay1)
check("Test 1a a GREEN result shows the Confirm entry and Do not admit buttons, each carrying the pass number",
      b"Confirm entry" in r.data and b"Do not admit" in r.data
      and f'name="pass_id" value="{pid1}"'.encode() in r.data and r.data.count(b'name="pass_id"') == 2)
red = scan(g1, "garbage")
check("Test 1b a RED result shows no confirm or decline buttons at all",
      b"result-red" in red.data and b"Confirm entry" not in red.data and b"pass_id" not in red.data)

# ---- A normal entry ----
scan(g1, pay1)
r = confirm(g1, pid1, follow_redirects=True)
row = rows("SELECT status, used_by, used_at FROM passes WHERE pass_id = ?", (pid1,))[0]
check("Test 2a confirming after a scan admits the visitor: the pass is USED by guard1 and the scan page shows a success message",
      r.status_code == 200 and row["status"] == "USED" and row["used_by"] == guard1_id
      and b"Entry confirmed" in r.data and b'class="ok"' in r.data)
check("Test 2b an ADMITTED scan and an ENTRY_CONFIRMED audit entry are recorded, and the message shows no guest details",
      rows("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ? AND result = 'ADMITTED'", (pid1,))[0][0] == 1
      and audit_count("ENTRY_CONFIRMED", pid1) == 1 and b"Ali Khan" not in r.data and b"35202" not in r.data)
used_at = row["used_at"]

# ---- Replay ----
r = scan(g1, pay1)
check("Test 3a scanning the same QR again (a screenshot replay) is RED 'already used', with no guest details and no buttons",
      b"result-red" in r.data and b"already used" in r.data and b"Ali Khan" not in r.data and b"Confirm entry" not in r.data)
r = confirm(g1, pid1, follow_redirects=True)
check("Test 3b trying to confirm it anyway is refused, and the pass keeps its original use time",
      AGAIN in r.data and rows("SELECT used_at FROM passes WHERE pass_id = ?", (pid1,))[0][0] == used_at
      and rows("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ? AND result = 'ADMITTED'", (pid1,))[0][0] == 1)

# ---- Confirming without a scan ----
r = confirm(g1, pid_never, follow_redirects=True)
check("Test 4 confirming a pass that was never scanned is refused, logged as ENTRY_NOT_VERIFIED, and the pass stays ISSUED",
      AGAIN in r.data and status_of(pid_never) == "ISSUED" and audit_count("ENTRY_NOT_VERIFIED", pid_never) == 1)

# ---- Scan A, confirm B ----
scan(g1, payA)
r = confirm(g1, pidB, follow_redirects=True)
refused_b = AGAIN in r.data
r2 = confirm(g1, pidA, follow_redirects=True)   # the failed attempt used up A's verification
check("Test 5 a scan of pass A cannot be used to confirm pass B, and a failed attempt uses up the verification",
      refused_b and AGAIN in r2.data and status_of(pidA) == "ISSUED" and status_of(pidB) == "ISSUED")

# ---- Old verification ----
scan(g1, payS)
with g1.session_transaction() as s:
    pending = dict(s["verified"])
    pending["at"] = pending["at"] - 600   # pretend the scan was 10 minutes ago
    s["verified"] = pending
r = confirm(g1, pidS, follow_redirects=True)
check("Test 6 a verification older than 5 minutes cannot be used to confirm entry",
      AGAIN in r.data and status_of(pidS) == "ISSUED")

# ---- Only the latest scan ----
scan(g1, payC)
scan(g1, payD)
r = confirm(g1, pidC, follow_redirects=True)
refused_c = AGAIN in r.data
scan(g1, payD)
confirm(g1, pidD)
check("Test 7 only the most recent scan can be confirmed: C is refused after D was scanned, and D works after being scanned again",
      refused_c and status_of(pidC) == "ISSUED" and status_of(pidD) == "USED")

# ---- A red scan cancels a green one ----
scan(g1, payE)
scan(g1, "garbage")
r = confirm(g1, pidE, follow_redirects=True)
check("Test 8 a later red scan cancels an earlier green one", AGAIN in r.data and status_of(pidE) == "ISSUED")

# ---- One scan, one confirmation ----
scan(g1, payF)
confirm(g1, pidF)
r = confirm(g1, pidF, follow_redirects=True)
check("Test 9 one scan allows one confirmation: a second confirm is refused and the pass is used exactly once",
      AGAIN in r.data and status_of(pidF) == "USED"
      and rows("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ? AND result = 'ADMITTED'", (pidF,))[0][0] == 1)

# ---- The administrator moves the guard to another gate ----
scan(g1, payG)
allot("guard1", 2)
r = confirm(g1, pidG, follow_redirects=True)
allot("guard1", 1)
check("Test 10 a guard moved to another gate after scanning cannot confirm the earlier scan", AGAIN in r.data and status_of(pidG) == "ISSUED")

# ---- Declining ----
scan(g1, payH)
r = decline(g1, pidH, follow_redirects=True)
declined_status = status_of(pidH)
check("Test 11a declining shows a message, logs ENTRY_DECLINED, records DECLINED_BY_GUARD in the scan history, and leaves the pass unused",
      b"declined" in r.data and declined_status == "ISSUED" and audit_count("ENTRY_DECLINED", pidH) == 1
      and rows("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ? AND reason = 'DECLINED_BY_GUARD'", (pidH,))[0][0] == 1)
scan(g1, payH)
r = confirm(g1, pidH, follow_redirects=True)
check("Test 11b after a decline the pass can still be scanned and confirmed later",
      b"Entry confirmed" in r.data and status_of(pidH) == "USED")
r = decline(g1, pidH, follow_redirects=True)
check("Test 11c declining without a recent scan is refused too, and nothing extra is logged",
      AGAIN in r.data and audit_count("ENTRY_DECLINED", pidH) == 1)

# ---- Roles ----
manager = login("/admin/login", "manager1")
scan(g1, payI)
codes = [manager.post("/guard/confirm", data={"pass_id": pidI}).status_code,
         manager.post("/guard/decline", data={"pass_id": pidI}).status_code]
anon = [flask_app.test_client().post(path, data={"pass_id": pidI}) for path in ("/guard/confirm", "/guard/decline")]
check("Test 12 a manager gets 403 on confirm and decline, an anonymous visitor is sent to login, and the pass is unchanged",
      codes == [403, 403] and all(a.status_code == 302 and "/guard/login" in a.headers["Location"] for a in anon)
      and status_of(pidI) == "ISSUED")

# ---- CSRF ----
csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
cc = csrf_app.test_client()


def token(html):
    return re.search(rb'name="csrf_token" value="([^"]+)"', html).group(1).decode()


cc.post("/guard/login", data={"username": "guard1", "password": PW, "csrf_token": token(cc.get("/guard/login").data)})
cc.post("/guard/gate", data={"venue_id": "1", "csrf_token": token(cc.get("/guard/gate").data)})
page = cc.post("/guard/scan", data={"payload": payJ, "csrf_token": token(cc.get("/guard/scan").data)})
form_token = token(page.data)
r = cc.post("/guard/confirm", data={"pass_id": pidJ})
check("Test 13a confirming without a CSRF token is refused (400), and the pass stays ISSUED",
      r.status_code == 400 and status_of(pidJ) == "ISSUED")
r = cc.post("/guard/confirm", data={"pass_id": pidJ, "csrf_token": form_token})
check("Test 13b the same confirmation with the token works", r.status_code == 302 and status_of(pidJ) == "USED")

# ---- Two guards ----
g2 = login("/guard/login", "guard2")
g2.post("/guard/gate", data={"venue_id": "1"})
scan(g1, payK)
scan(g2, payK)
a = confirm(g1, pidK, follow_redirects=True)
b = confirm(g2, pidK, follow_redirects=True)
check("Test 14 two guards verify the same pass and both press Confirm: one is admitted, the other sees 'already used', logged as a replay",
      b"Entry confirmed" in a.data and b"already used" in b.data
      and rows("SELECT used_by FROM passes WHERE pass_id = ?", (pidK,))[0][0] == guard1_id
      and audit_count("REPLAY_ATTEMPT", pidK, "guard2") == 1
      and rows("SELECT COUNT(*) FROM entry_scans WHERE pass_id = ? AND result = 'ADMITTED'", (pidK,))[0][0] == 1)

# ---- Bad pass numbers ----
refused = []
for bad in ["", "GP-1'; DROP TABLE passes;--", "GP-000000000000", "x" * 500]:
    scan(g1, payL)
    refused.append(AGAIN in confirm(g1, bad, follow_redirects=True).data)
check("Test 15 an empty, injection-style, wrong or oversized pass number is refused, the pass stays ISSUED and the tables are intact",
      all(refused) and status_of(pidL) == "ISSUED" and rows("SELECT COUNT(*) FROM passes")[0][0] == TOTAL)

# ---- History ----
h = g1.get("/guard/history").data
check("Test 16 the guard's history shows ENTRY_CONFIRMED, DECLINED_BY_GUARD and ALREADY_USED, and no guest names",
      b"ENTRY_CONFIRMED" in h and b"DECLINED_BY_GUARD" in h and b"ALREADY_USED" in h and b"Ali Khan" not in h)

# ---- Audit and privacy ----
c = dbmod.get_connection()
actions = {x[0] for x in c.execute("SELECT action FROM audit_logs")}
details = " ".join(x[0] for x in c.execute("SELECT details FROM audit_logs"))
history_text = " ".join(f"{x['pass_id']} {x['reason']}" for x in c.execute("SELECT pass_id, reason FROM entry_scans"))
chain_ok, _ = verify_chain(c)
c.close()
check("Test 17 the audit log has ENTRY_CONFIRMED, ENTRY_DECLINED, ENTRY_NOT_VERIFIED and REPLAY_ATTEMPT, no CNIC anywhere, and the chain is intact",
      {"ENTRY_CONFIRMED", "ENTRY_DECLINED", "ENTRY_NOT_VERIFIED", "REPLAY_ATTEMPT"} <= actions
      and not re.search(r"[0-9]{13}", details + history_text) and chain_ok)
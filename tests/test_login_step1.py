import io
import json
import re
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app.security as security

security.ITERATIONS = 1000  # fast hashing for this test only (the real app uses 600,000)

import app.db as dbmod

_tmp = tempfile.TemporaryDirectory()


def use_database(name):
    dbmod.DB_PATH = Path(_tmp.name) / name
    dbmod.init_db()


use_database("signup.db")

from flask.sessions import SecureCookieSessionInterface
from PIL import Image

from app import captcha, create_app
from app.audit import verify_chain
from app.auth import create_user

PW = "StrongPass#2026"
SETUP = "SETUP-CODE-1"
ANSWER = "ABCDE"
real_random_text = captcha.random_text
captcha.random_text = lambda: ANSWER   # so the tests know the answer; the real generator is tested below


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def rows(sql, params=()):
    c = dbmod.get_connection()
    try:
        return c.execute(sql, params).fetchall()
    finally:
        c.close()


BASE = {"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False,
        "CAPTCHA_ENABLED": True, "SETUP_CODE": SETUP}
flask_app = create_app(dict(BASE))


def signup(client, **changes):
    client.get("/signup")   # every attempt needs a fresh picture
    data = {"username": "admin_one", "password": "Strong#Pass1", "confirm": "Strong#Pass1",
            "setup_code": SETUP, "captcha": ANSWER}
    data.update(changes)
    return client.post("/signup", data=data)


# ---- The page ----
page = flask_app.test_client().get("/login")
check("Test 1a the sign-in page shows the brand panel, the form, the CAPTCHA picture and a CSRF token",
      page.status_code == 200 and b"one pass at a time" in page.data and b"/static/logo" in page.data
      and b'name="username"' in page.data and b'name="password"' in page.data
      and b'name="captcha"' in page.data and b"data:image/png;base64," in page.data
      and b'name="csrf_token"' in page.data)
same = [flask_app.test_client().get(u) for u in ("/", "/admin/login", "/guard/login")]
check("Test 1b the old addresses (/, /admin/login, /guard/login) show the same single sign-in page",
      all(r.status_code == 200 and b'name="captcha"' in r.data and b"one pass at a time" in r.data for r in same))
check("Test 2 while no administrator exists, the page offers Sign up and says so",
      b'href="/signup"' in page.data and b"No administrator exists yet" in page.data)

# ---- Sign up: refusals ----
c = flask_app.test_client()
bad_cases = {
    "wrong CAPTCHA": {"captcha": "ZZZZZ"},
    "empty CAPTCHA": {"captcha": ""},
    "wrong setup code": {"setup_code": "wrong-code"},
    "empty setup code": {"setup_code": ""},
    "password too short": {"password": "short", "confirm": "short"},
    "passwords differ": {"confirm": "Different#Pass1"},
    "bad username": {"username": "a b;DROP"},
    "SQL injection as username": {"username": "x'); DROP TABLE users;--"},
}
refused = {label: signup(c, **changes).status_code == 400 for label, changes in bad_cases.items()}
no_picture = flask_app.test_client().post("/signup", data={
    "username": "admin_one", "password": "Strong#Pass1", "confirm": "Strong#Pass1",
    "setup_code": SETUP, "captcha": ANSWER})
check(f"Test 3a all {len(bad_cases)} bad sign-ups are refused (400) and no user is created",
      all(refused.values()) and rows("SELECT COUNT(*) FROM users")[0][0] == 0)
if not all(refused.values()):
    print("   Not refused:", [k for k, v in refused.items() if not v])
check("Test 3b a sign-up that never loaded a CAPTCHA picture is refused (400)", no_picture.status_code == 400)

# ---- Sign up: success ----
c = flask_app.test_client()
r = signup(c)
admins = rows("SELECT username, role, password_hash FROM users")
follow = c.get("/login")
logs = " ".join(x[0] for x in rows("SELECT details FROM audit_logs"))
actions = [x[0] for x in rows("SELECT action FROM audit_logs")]
check("Test 4 the first sign-up creates an administrator with a hashed password, logs ADMIN_SIGNUP, and shows a confirmation",
      r.status_code == 302 and r.headers["Location"].endswith("/login") and len(admins) == 1
      and admins[0]["role"] == "admin" and admins[0]["username"] == "admin_one"
      and admins[0]["password_hash"].startswith("pbkdf2_sha256$") and b"Administrator account created" in follow.data
      and "ADMIN_SIGNUP" in actions and "Strong#Pass1" not in logs and SETUP not in logs)

# ---- Sign up: closed afterwards ----
other = flask_app.test_client()
r_get = other.get("/signup")
r_post = signup(other, username="admin_two")
login_page = flask_app.test_client().get("/login")
check("Test 5 once an administrator exists, sign-up is closed: the page redirects, a new sign-up creates nothing, "
      "and the Sign up tab disappears",
      r_get.status_code == 302 and "/login" in r_get.headers["Location"] and r_post.status_code == 302
      and rows("SELECT COUNT(*) FROM users WHERE role = 'admin'")[0][0] == 1
      and b'href="/signup"' not in login_page.data and b"No administrator exists yet" not in login_page.data)

# ---- Sign up: six at the same instant ----
use_database("race.db")
barrier = threading.Barrier(6)


def racer(number):
    client = flask_app.test_client()
    client.get("/signup")
    barrier.wait()
    client.post("/signup", data={"username": f"racer{number}", "password": "Strong#Pass1",
                                 "confirm": "Strong#Pass1", "setup_code": SETUP, "captcha": ANSWER})


threads = [threading.Thread(target=racer, args=(i,)) for i in range(6)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("Test 6 six sign-ups at the same instant create exactly one administrator",
      rows("SELECT COUNT(*) FROM users WHERE role = 'admin'")[0][0] == 1
      and rows("SELECT COUNT(*) FROM audit_logs WHERE action = 'ADMIN_SIGNUP'")[0][0] == 1)

# ---- Sign in ----
use_database("main.db")
conn = dbmod.get_connection()
create_user(conn, "admin1", PW, "admin")
create_user(conn, "manager1", PW, "manager")
create_user(conn, "guard1", PW, "guard")
conn.close()


def signin(client, username, password, captcha_answer=ANSWER, url="/login"):
    client.get(url)   # a fresh picture goes into the session cookie
    return client.post(url, data={"username": username, "password": password, "captcha": captcha_answer})


def attempts(username):
    row = rows("SELECT failed_attempts, locked_until FROM users WHERE username = ?", (username,))[0]
    return row["failed_attempts"], row["locked_until"]


c = flask_app.test_client()
codes = [signin(c, "manager1", f"wrong-password-{i}", captcha_answer="").status_code for i in range(6)]
check("Test 7a without a CAPTCHA answer every sign-in is refused (400) and never reaches the password check: "
      "six tries do not count as failed logins, so a bot cannot lock an account",
      codes == [400] * 6 and attempts("manager1") == (0, None))

r = signin(c, "manager1", PW, captcha_answer="ZZZZZ")
check("Test 7b a wrong CAPTCHA with the CORRECT password is refused (400) and no session is started",
      r.status_code == 400 and c.get("/admin/dashboard").status_code == 302)

r = signin(c, "manager1", "wrong-password")
check("Test 7c the right CAPTCHA with a wrong password gives the generic error (401), counts as one failed login, "
      "and shows a new picture",
      r.status_code == 401 and b"Invalid username or password." in r.data
      and b"data:image/png;base64," in r.data and attempts("manager1") == (1, None))

targets = {"admin1": "/admin/dashboard", "manager1": "/admin/dashboard", "guard1": "/guard/dashboard"}
landed = {}
for name, expected in targets.items():
    client = flask_app.test_client()
    r = signin(client, name, PW)
    dashboard = client.get(expected)
    landed[name] = (r.status_code == 302 and r.headers["Location"].endswith(expected)
                    and dashboard.status_code == 200 and name.encode() in dashboard.data)
check("Test 7d one sign-in page for everyone: admin and manager land on the manager dashboard, a guard on the guard dashboard",
      all(landed.values()))
check("Test 7e a correct sign-in resets the failed-login counter", attempts("manager1") == (0, None))

# ---- One guess per picture ----
victim = flask_app.test_client()
first = victim.get("/login")
stale = [h for h in first.headers.getlist("Set-Cookie") if h.startswith("session=")][0].split(";")[0].split("=", 1)[1]
used = victim.post("/login", data={"username": "manager1", "password": "wrong-password", "captcha": ANSWER})
replay = flask_app.test_client()
replay.set_cookie("session", stale)
second = replay.post("/login", data={"username": "manager1", "password": PW, "captcha": ANSWER})
check("Test 8 a CAPTCHA picture allows only ONE guess: replaying the old cookie with the right answer is refused (400)",
      used.status_code == 401 and second.status_code == 400 and replay.get("/admin/dashboard").status_code == 302)

serializer = SecureCookieSessionInterface().get_signing_serializer(flask_app)
content = serializer.loads(stale)
check("Test 9 the session cookie never contains the CAPTCHA answer, only a challenge number, a keyed fingerprint and a time",
      set(content.get("captcha", {})) == {"n", "m", "t"} and ANSWER not in json.dumps(content))

# ---- The CAPTCHA module itself ----
secret = "unit-test-secret"
t0 = 1_000_000.0
make = lambda: captcha.make_state(secret, "ABCDE", now=t0)
check("Test 10a the CAPTCHA is accepted when fresh (any letter case, spaces ignored) and refused when late, early, "
      "wrong, or checked with a different secret",
      captcha.check(secret, make(), " a b c d e ", now=t0 + 299) is True
      and captcha.check(secret, make(), "ABCDE", now=t0 + 301) is False
      and captcha.check(secret, make(), "ABCDE", now=t0 - 5) is False
      and captcha.check(secret, make(), "ABCDF", now=t0 + 1) is False
      and captcha.check("other-secret", make(), "ABCDE", now=t0 + 1) is False)

junk_typed = [None, 123, "", "   ", "é", "ＡＢＣＤＥ", "A" * 500, "ABCDE\x00", ["ABCDE"]]
junk_states = [None, {}, {"n": "x"}, "text", 5, {"n": "a", "m": "b", "t": "soon"}, {"n": "a", "m": "b", "t": None}]
check("Test 10b rubbish answers and rubbish stored states are all refused cleanly, never a crash",
      all(captcha.check(secret, captcha.make_state(secret, "ABCDE"), t) is False for t in junk_typed)
      and all(captcha.check(secret, s, "ABCDE") is False for s in junk_states))

state = captcha.make_state(secret, "ABCDE")
check("Test 10c the stored state holds only a challenge number, a fingerprint and a time; a different secret gives a "
      "different fingerprint",
      set(state) == {"n", "m", "t"} and "ABCDE" not in json.dumps(state)
      and captcha._mac("a", "n", "ABCDE") != captcha._mac("b", "n", "ABCDE"))

png = captcha.render_png("ABCDE")
picture = Image.open(io.BytesIO(png))
check("Test 11a the picture is a real PNG of the expected size, and two pictures of the same text differ",
      picture.format == "PNG" and picture.size == (captcha.WIDTH, captcha.HEIGHT) and captcha.render_png("ABCDE") != png)
samples = [real_random_text() for _ in range(300)]
check("Test 11b random answers have 5 characters, use only the allowed alphabet (no I, O, 0, 1) and vary",
      all(len(s) == 5 and set(s) <= set(captcha.ALPHABET) for s in samples)
      and not set("IO01") & set(captcha.ALPHABET) and len(set(samples)) > 290)

# ---- Old addresses, home address, sign out ----
anon = flask_app.test_client()
r1, r2 = anon.get("/admin/dashboard"), anon.get("/guard/dashboard")
check("Test 12a opening a protected page without signing in sends you to the sign-in page (old addresses still work)",
      r1.status_code == 302 and "/admin/login" in r1.headers["Location"]
      and r2.status_code == 302 and "/guard/login" in r2.headers["Location"])

manager_client, guard_client = flask_app.test_client(), flask_app.test_client()
signin(manager_client, "manager1", PW)
signin(guard_client, "guard1", PW)
check("Test 12b a signed-in user who opens the home address goes straight to their own dashboard",
      manager_client.get("/").headers["Location"].endswith("/admin/dashboard")
      and guard_client.get("/").headers["Location"].endswith("/guard/dashboard"))
r = manager_client.post("/logout", follow_redirects=True)
check("Test 12c signing out returns to the sign-in page with a confirmation and closes the dashboard",
      b"You have been signed out" in r.data and b'name="username"' in r.data
      and manager_client.get("/admin/dashboard").status_code == 302)

# ---- CSRF and CAPTCHA together, like a real browser ----
csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "CAPTCHA_ENABLED": True, "SETUP_CODE": SETUP})
cc = csrf_app.test_client()
cc.get("/login")
no_token = cc.post("/login", data={"username": "manager1", "password": PW, "captcha": ANSWER})
page = cc.get("/login")
token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
good = cc.post("/login", data={"username": "manager1", "password": PW, "captcha": ANSWER, "csrf_token": token})
check("Test 13 with CSRF protection ON: a sign-in without the token is refused (400); with the token, the cookie and "
      "the CAPTCHA it succeeds",
      no_token.status_code == 400 and good.status_code == 302 and good.headers["Location"].endswith("/admin/dashboard"))

# ---- Static files ----
files = [flask_app.test_client().get(p) for p in ("/static/logo.svg", "/static/logo-light.svg", "/static/login.js")]
check("Test 14 the logos are served as SVG images and the sign-in script as JavaScript",
      all(f.status_code == 200 for f in files) and files[0].mimetype == "image/svg+xml"
      and files[1].mimetype == "image/svg+xml" and "javascript" in files[2].mimetype)

# ---- Audit and privacy ----
c = dbmod.get_connection()
details = " ".join(x[0] for x in c.execute("SELECT details FROM audit_logs"))
chain_ok, _ = verify_chain(c)
c.close()
check("Test 15 no password, CAPTCHA answer or setup code in the audit log, and the chain is intact",
      PW not in details and ANSWER not in details and SETUP not in details and chain_ok)

# ---- Rate limiting still protects sign-in and sign-up together ----
limited = create_app(dict(BASE, RATELIMIT_ENABLED=True))
lc = limited.test_client()
results = [lc.post("/login", data={"username": "x", "password": "y", "captcha": ""}).status_code for _ in range(12)]
signup_result = lc.post("/signup", data={"username": "x", "password": "y", "confirm": "y",
                                         "setup_code": "z", "captcha": ""})
check("Test 16 sign-in and sign-up share the rate limit: the first 10 attempts are answered, then 429 for both",
      results[:10] == [400] * 10 and results[10:] == [429, 429] and signup_result.status_code == 429)
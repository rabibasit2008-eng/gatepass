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
create_user(conn, "manager1", PW, "manager")
create_user(conn, "guard1", PW, "guard")
conn.close()

flask_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "WTF_CSRF_ENABLED": False})


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def login(client, path, username, password):
    return client.post(path, data={"username": username, "password": password})


c = flask_app.test_client()
check("Test 1 login page loads", c.get("/admin/login").status_code == 200)

r = c.get("/admin/dashboard")
check("Test 2 dashboard without login is redirected",
      r.status_code == 302 and "/admin/login" in r.headers["Location"])

r = login(flask_app.test_client(), "/admin/login", "manager1", "wrongpass1")
check("Test 3 wrong password -> 401 with generic message",
      r.status_code == 401 and b"Invalid username or password." in r.data)

c = flask_app.test_client()
r = login(c, "/admin/login", "manager1", PW)
cookie = " ".join(r.headers.getlist("Set-Cookie"))
check("Test 4a manager login redirects to dashboard",
      r.status_code == 302 and "/admin/dashboard" in r.headers["Location"])
check("Test 4b session cookie has HttpOnly and SameSite=Lax",
      "HttpOnly" in cookie and "SameSite=Lax" in cookie)
check("Test 4c dashboard shows the user", b"manager1" in c.get("/admin/dashboard").data)

r = login(flask_app.test_client(), "/admin/login", "guard1", PW)
check("Test 5a one sign-in page for everyone: a guard signing in at the old admin address lands on the guard dashboard",
      r.status_code == 302 and r.headers["Location"].endswith("/guard/dashboard"))
r = login(flask_app.test_client(), "/guard/login", "manager1", PW)
check("Test 5b a manager signing in at the old guard address lands on the manager dashboard",
      r.status_code == 302 and r.headers["Location"].endswith("/admin/dashboard"))

r = c.get("/guard/dashboard")
check("Test 6 manager session cannot open the guard dashboard (403)", r.status_code == 403)

c2 = flask_app.test_client()
login(c2, "/admin/login", "manager1", PW)
c2.post("/logout")
r = c2.get("/admin/dashboard")
check("Test 7 after logout the dashboard is closed", r.status_code == 302)

c3 = flask_app.test_client()
login(c3, "/admin/login", "manager1", PW)
conn = dbmod.get_connection()
conn.execute("UPDATE users SET is_active = 0 WHERE username = ?", ("manager1",))
conn.commit()
conn.close()
check("Test 8 disabling an account locks out its live session at once",
      c3.get("/admin/dashboard").status_code == 302)

c4 = flask_app.test_client()
c4.set_cookie("session", "tampered-cookie-value")
check("Test 9 tampered cookie is rejected", c4.get("/admin/dashboard").status_code == 302)

csrf_app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})  # CSRF stays ON
r = csrf_app.test_client().post("/admin/login", data={"username": "guard1", "password": PW})
check("Test 10 login POST without CSRF token is refused (400)", r.status_code == 400)

conn = dbmod.get_connection()
actions = {row[0] for row in conn.execute("SELECT action FROM audit_logs")}
ok, _ = verify_chain(conn)
conn.close()
needed = {"USER_CREATED", "LOGIN_SUCCESS", "LOGIN_FAILED", "LOGOUT"}
check("Test 11 audit log has the events and the chain is intact", needed <= actions and ok)
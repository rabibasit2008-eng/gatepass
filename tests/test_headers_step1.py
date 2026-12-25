import http.client
import ipaddress
import logging
import re
import ssl
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app.security as security

security.ITERATIONS = 1000  # fast hashing for this test only (the real app uses 600,000)

import app.db as dbmod

_tmp = tempfile.TemporaryDirectory()
dbmod.DB_PATH = Path(_tmp.name) / "test.db"
dbmod.init_db()

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from werkzeug.serving import make_server

from app import create_app
from app.auth import create_user
from make_cert import make_certificate

logging.getLogger("werkzeug").setLevel(logging.ERROR)
PW = "StrongPass#2026"
conn = dbmod.get_connection()
create_user(conn, "manager1", PW, "manager")
conn.close()


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


BASE = {"TESTING": True, "SECRET_KEY": "test-secret"}
http_app = create_app(dict(BASE, WTF_CSRF_ENABLED=False, SESSION_COOKIE_SECURE=False))
https_app = create_app(dict(BASE, SESSION_COOKIE_SECURE=True))   # CSRF stays ON, like the real app
c = http_app.test_client()

# ---- Headers ----
pages = [c.get("/"), c.get("/admin/login"), c.get("/no-such-page")]
h = pages[1].headers
required = ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
            "Permissions-Policy", "Cross-Origin-Opener-Policy")
check("Test 1 every page (home, login and a 404 error page) carries the security headers with the right values",
      [p.status_code for p in pages] == [200, 200, 404]
      and all(p.headers.get(name) for p in pages for name in required)
      and h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
      and h["Referrer-Policy"] == "same-origin" and "camera=(self)" in h["Permissions-Policy"]
      and "microphone=()" in h["Permissions-Policy"] and h["Cross-Origin-Opener-Policy"] == "same-origin")

csp = h["Content-Security-Policy"]
directives = {d.split()[0]: d.split()[1:] for d in (part.strip() for part in csp.split(";")) if d}
check("Test 2 the Content-Security-Policy allows scripts only from this site (no inline, no eval), no plugins, "
      "no framing, and forms only to this site",
      directives.get("script-src") == ["'self'"] and directives.get("default-src") == ["'self'"]
      and directives.get("object-src") == ["'none'"] and directives.get("frame-ancestors") == ["'none'"]
      and directives.get("base-uri") == ["'self'"] and directives.get("form-action") == ["'self'"]
      and "'unsafe-eval'" not in csp)

css = c.get("/static/style.css")
check("Test 3 every HTML page is no-store, but style sheets and scripts can still be cached",
      h.get("Cache-Control") == "no-store" and "no-store" not in css.headers.get("Cache-Control", ""))

check("Test 4a over plain HTTP no HSTS header is sent", "Strict-Transport-Security" not in h)
check("Test 4b in HTTPS mode (secure cookie setting on) the HSTS header is sent",
      https_app.test_client().get("/admin/login").headers.get("Strict-Transport-Security") == "max-age=300")

# ---- The pages must work under the strict script policy ----
problems = []
for path in sorted((ROOT / "app" / "templates").glob("*.html")):
    text = path.read_text(encoding="utf-8")
    if re.search(r"<script(?![^>]*\bsrc\s*=)", text, re.I):
        problems.append((path.name, "inline script"))
    if re.search(r"\son[a-z]+\s*=", text, re.I):
        problems.append((path.name, "inline event handler"))
    if re.search(r"javascript:", text, re.I):
        problems.append((path.name, "javascript: link"))
check("Test 5 no template uses inline scripts, inline event handlers or javascript: links, "
      "so the strict script policy cannot break a page", not problems)
if problems:
    print("   Found:", problems)

lib, scan_js = c.get("/static/html5-qrcode.min.js"), c.get("/static/scan.js")
check("Test 6 the scanner library and scan.js are served from this site, as JavaScript, with nosniff",
      lib.status_code == 200 and len(lib.data) > 100000 and scan_js.status_code == 200
      and "javascript" in scan_js.mimetype and scan_js.headers.get("X-Content-Type-Options") == "nosniff")

login_page = c.get("/admin/login")
check("Test 7 the login page still works under the headers",
      login_page.status_code == 200 and b'name="csrf_token"' in login_page.data and b'name="username"' in login_page.data)

# ---- The certificate ----
cert_pem, key_pem, addresses = make_certificate(extra_ips=["192.168.77.5"])
cert = x509.load_pem_x509_certificate(cert_pem)
san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
dns_names, ip_names = san.get_values_for_type(x509.DNSName), san.get_values_for_type(x509.IPAddress)
days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
check("Test 8a the certificate covers localhost, 127.0.0.1 and an added address, lasts at most 91 days, "
      "and is self-signed",
      "localhost" in dns_names and ipaddress.ip_address("127.0.0.1") in ip_names
      and ipaddress.ip_address("192.168.77.5") in ip_names and 0 < days <= 91 and cert.issuer == cert.subject)

cert_file, key_file = Path(_tmp.name) / "cert.pem", Path(_tmp.name) / "key.pem"
cert_file.write_bytes(cert_pem)
key_file.write_bytes(key_pem)
key = serialization.load_pem_private_key(key_pem, password=None)
try:
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert_file), str(key_file))
    loads = True
except ssl.SSLError:
    loads = False
check("Test 8b the private key matches the certificate, and Python's TLS library accepts the pair",
      cert.public_key().public_numbers() == key.public_key().public_numbers() and loads)


def refused(address):
    try:
        make_certificate(extra_ips=[address])
        return False
    except ValueError:
        return True


check("Test 8c invalid network addresses are refused", all(refused(a) for a in ("999.1.1.1", "not-an-ip", "")))

# ---- A real HTTPS connection ----
server = make_server("127.0.0.1", 0, https_app, threaded=True, ssl_context=(str(cert_file), str(key_file)))
port = server.server_port
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    trusting = ssl.create_default_context(cafile=str(cert_file))
    trusting.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)

    def https(method, path, body=None, headers=None):
        """One request over a verified TLS connection. Returns (response, body, TLS version)."""
        link = http.client.HTTPSConnection("127.0.0.1", port, context=trusting, timeout=10)
        try:
            link.request(method, path, body=body, headers=headers or {})
            version = link.sock.version()   # read it now: the connection may close once the reply is read
            response = link.getresponse()
            data = response.read()
            return response, data, version
        finally:
            link.close()

    response, body, version = https("GET", "/admin/login")
    check("Test 9a a real HTTPS connection works: the certificate is verified, TLS 1.2 or 1.3 is used, the login page "
          "loads, and the HSTS and CSP headers arrive",
          response.status == 200 and b'name="username"' in body and version in ("TLSv1.2", "TLSv1.3")
          and response.getheader("Strict-Transport-Security") == "max-age=300"
          and response.getheader("Content-Security-Policy") is not None)

    # A browser-style login: the page gives a CSRF token and a cookie, and the form post carries both
    # plus a Referer header (which the browser sends for our own forms because of Referrer-Policy: same-origin)
    session_cookie = (response.msg.get_all("Set-Cookie") or [""])[0].split(";")[0]
    token = re.search(rb'name="csrf_token" value="([^"]+)"', body).group(1).decode()
    form = urlencode({"username": "manager1", "password": PW, "csrf_token": token})
    form_headers = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": session_cookie}

    no_referer = https("POST", "/admin/login", form, form_headers)[0]
    with_referer = https("POST", "/admin/login", form,
                         dict(form_headers, Referer=f"https://127.0.0.1:{port}/admin/login"))[0]
    cookie = " ".join(with_referer.msg.get_all("Set-Cookie") or [])
    check("Test 9b a browser-style login over HTTPS (CSRF token, cookie and Referer) succeeds, and the session "
          "cookie is Secure, HttpOnly and SameSite=Lax",
          with_referer.status == 302 and "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie)
    check("Test 9c the same login without a Referer header is refused (400): this is why the referrer policy "
          "must be same-origin and not no-referrer",
          no_referer.status == 400)

    try:
        plain = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        plain.request("GET", "/")
        served = plain.getresponse().status == 200
    except Exception:
        served = False
    check("Test 9d a plain (unencrypted) HTTP request to the HTTPS port is not served", not served)

    try:
        stranger = http.client.HTTPSConnection("127.0.0.1", port, context=ssl.create_default_context(), timeout=10)
        stranger.request("GET", "/")
        stranger.getresponse()
        rejected = False
    except ssl.SSLError:
        rejected = True
    except Exception:
        rejected = False
    check("Test 9e a client that does not know our certificate refuses it (this is the browser warning you "
          "click through on the phone)", rejected)
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
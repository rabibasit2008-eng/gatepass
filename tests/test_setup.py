import flask
import cryptography
import flask_limiter
import flask_wtf
import qrcode
import dotenv
import hashlib
import hmac

print("Flask:", flask.__version__)
print("cryptography:", cryptography.__version__)
print("SHA-256 test:", hashlib.sha256(b"gatepass").hexdigest()[:16], "...")
print("HMAC test:", hmac.new(b"key", b"msg", hashlib.sha256).hexdigest()[:16], "...")
print("ALL IMPORTS OK")
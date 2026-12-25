import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CERT = ROOT / "instance" / "certs" / "gatepass-cert.pem"
KEY = ROOT / "instance" / "certs" / "gatepass-key.pem"
HTTPS_MODE = "--https" in sys.argv

if HTTPS_MODE:
    if not (CERT.exists() and KEY.exists()):
        raise SystemExit("No certificate found. Run this first:  python make_cert.py")
    os.environ["GATEPASS_HTTPS"] = "1"   # turns on the Secure cookie flag and HSTS

from app import create_app

app = create_app()

if __name__ == "__main__":
    if HTTPS_MODE:
        # Reachable from other devices on the network, so the debugger (which can run code) stays OFF
        app.run(host="0.0.0.0", port=5000, ssl_context=(str(CERT), str(KEY)), debug=False)
    else:
        app.run(debug=True)   # normal development: this computer only, over plain HTTP
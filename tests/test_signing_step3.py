import json
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import qrcode

from app.crypto.signing import (KEY_BITS, PRIVATE_PATH, SIG_LEN, PayloadError, _b64d, _b64e,
                                build_payload, canonical_claims_bytes, generate_keypair,
                                load_keys_from_disk, load_private_key, load_public_key,
                                parse_and_verify, sign, verify)
from app.guest_crypto import decrypt_cnic, encrypt_cnic


def check(label, condition):
    print(f"{label} ->", "OK" if condition else "FAIL")


def raises(exc, fn, *args):
    try:
        fn(*args)
    except exc:
        return True
    except Exception:
        return False
    return False


# ---- Your real keys ----
try:
    real_private, real_public = load_keys_from_disk()
    real_ok = real_public.key_size == KEY_BITS
except Exception as error:
    print("   Could not load the real keys:", error)
    real_ok = False
check("Test 1a your real keys load from instance/keys using the passphrase in .env (3072-bit)", real_ok)
check("Test 1b the private key file on disk is encrypted",
      PRIVATE_PATH.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))

saved = os.environ.get("GATEPASS_KEY_PASSPHRASE", "")
load_keys_from_disk.cache_clear()
os.environ["GATEPASS_KEY_PASSPHRASE"] = "wrong-passphrase"
wrong_is_clean = raises(RuntimeError, load_keys_from_disk)
os.environ["GATEPASS_KEY_PASSPHRASE"] = saved
load_keys_from_disk.cache_clear()
check("Test 1c a wrong passphrase in .env gives a clear error the pages can handle, not a crash", wrong_is_clean)

# ---- Throwaway keys for the unit tests ----
PASS = b"test-passphrase"
private_pem, public_pem = generate_keypair(PASS)
private = load_private_key(private_pem, PASS)
public = load_public_key(public_pem)

check("Test 2a the private key cannot be loaded with the wrong or a missing passphrase",
      raises((ValueError, TypeError), load_private_key, private_pem, b"wrong")
      and raises((ValueError, TypeError), load_private_key, private_pem, None))
check("Test 2b the public key file contains no private material",
      b"PRIVATE" not in public_pem and public_pem.startswith(b"-----BEGIN PUBLIC KEY-----"))

# ---- Signing ----
data = b"pass GP-AB12CD34EF56 valid until 2026-12-10T18:00:00Z"
sig = sign(private, data)
check(f"Test 3 a signature is {SIG_LEN} bytes and verifies with the public key",
      len(sig) == SIG_LEN and verify(public, data, sig))
sig2 = sign(private, data)
check("Test 4 signing the same data twice gives different signatures (PSS salt), both valid",
      sig != sig2 and verify(public, data, sig2))

wrong = sum(verify(public, data[:i // 8] + bytes([data[i // 8] ^ (1 << (i % 8))]) + data[i // 8 + 1:], sig)
            for i in range(len(data) * 8))
check(f"Test 5a changing any one bit of the data ({len(data) * 8} possibilities) always breaks the signature", wrong == 0)
wrong = sum(verify(public, data, sig[:i // 8] + bytes([sig[i // 8] ^ (1 << (i % 8))]) + sig[i // 8 + 1:])
            for i in range(len(sig) * 8))
check(f"Test 5b changing any one bit of the signature ({len(sig) * 8} possibilities) always breaks it", wrong == 0)

attacker_pem, _ = generate_keypair(b"x")
attacker = load_private_key(attacker_pem, b"x")
check("Test 6a a signature made with a different private key is rejected",
      not verify(public, data, sign(attacker, data)))
check("Test 6b truncated and extended signatures are rejected",
      not verify(public, data, sig[:-1]) and not verify(public, data, sig + b"\x00"))

# ---- The QR payload ----
CNIC = "3520212345671"
claims = {
    "v": 1, "pid": "GP-AB12CD34EF56", "tok": secrets.token_urlsafe(16), "ven": 1,
    "nbf": "2026-12-10T10:00:00Z", "exp": "2026-12-10T18:00:00Z",
    "name": "Ali Khan", "cnic": _b64e(encrypt_cnic(CNIC)),
}
payload = build_payload(private, claims)
claims_part, sig_part = payload.split(".")

check("Test 7a a payload verifies and gives back exactly the original claims",
      parse_and_verify(public, payload) == claims)
check("Test 7b the payload is plain URL-safe text",
      all(c.isalnum() or c in "-_." for c in payload))
decoded_json = _b64d(claims_part).decode("ascii")
check("Test 7c the CNIC is not readable in the payload; the server can still decrypt it after verifying",
      CNIC not in payload and CNIC not in decoded_json
      and decrypt_cnic(_b64d(parse_and_verify(public, payload)["cnic"])) == CNIC)


def forge(**changes):
    edited = dict(claims, **changes)
    return _b64e(canonical_claims_bytes(edited)) + "." + sig_part   # edited claims, old signature


def reason(fn, *args):
    try:
        fn(*args)
        return None
    except PayloadError as error:
        return str(error)


edits = [forge(exp="2027-01-01T00:00:00Z"), forge(name="Someone Else"), forge(pid="GP-000000000000"),
         forge(ven=2), forge(cnic=_b64e(encrypt_cnic("3520299999999"))), forge(tok="aaaa")]
check("Test 8 editing the expiry, name, pass number, venue, CNIC or token is rejected as 'invalid signature'",
      all(reason(parse_and_verify, public, e) == "invalid signature" for e in edits))

attacker3072_pem, _ = generate_keypair(b"x")
forged_payload = build_payload(load_private_key(attacker3072_pem, b"x"), claims)
check("Test 9 a payload signed by an attacker's own key is rejected",
      reason(parse_and_verify, public, forged_payload) == "invalid signature")

bad_inputs = ["", "abc", "a.b.c", "!!!.???", None, 123, "x" * 5000, claims_part + ".", "." + sig_part,
              payload.replace(".", ""), claims_part + "." + _b64e(b"short"), claims_part + "=." + sig_part]
check(f"Test 10 {len(bad_inputs)} malformed inputs all give a clean 'PayloadError', never a crash",
      all(raises(PayloadError, parse_and_verify, public, v) for v in bad_inputs))

future = build_payload(private, dict(claims, v=2))
check("Test 11 a correctly signed payload with an unknown version is refused",
      reason(parse_and_verify, public, future) == "unsupported version")

# ---- Before and after ----
unsigned = _b64e(canonical_claims_bytes(claims))
edited_unsigned = _b64e(canonical_claims_bytes(dict(claims, name="Someone Else", exp="2099-01-01T00:00:00Z")))
accepted = json.loads(_b64d(edited_unsigned).decode("ascii"))
check("Test 12a BEFORE (no signature): an edited QR is accepted with the attacker's name and expiry",
      accepted["name"] == "Someone Else" and accepted["exp"] == "2099-01-01T00:00:00Z")
check("Test 12b AFTER (signed): the same edit is rejected", reason(parse_and_verify, public, edits[1]) == "invalid signature")

# ---- QR size ----
try:
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(payload)
    qr.make(fit=True)
    fits, version = True, qr.version
except Exception:
    fits, version = False, None
check(f"Test 13 the signed payload ({len(payload)} characters) fits in a QR code (version {version} of 40, level M)", fits)
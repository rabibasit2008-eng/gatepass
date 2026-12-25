"""RSA-3072 digital signatures (PSS + SHA-256) and the signed QR payload format."""
import base64
import json
import os
import re
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
KEY_DIR = ROOT / "instance" / "keys"
PRIVATE_PATH = KEY_DIR / "private_key.pem"
PUBLIC_PATH = KEY_DIR / "public_key.pem"

KEY_BITS = 3072
SIG_LEN = KEY_BITS // 8        # 384 bytes
MAX_PAYLOAD_CHARS = 3000       # refuse oversized input before doing any work
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


class PayloadError(Exception):
    """A QR payload that is malformed, forged, altered, or the wrong version."""


# ---------- keys ----------
def generate_keypair(passphrase):
    """Return (private_pem, public_pem). The private PEM is encrypted with the passphrase (bytes)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_private_key(pem, passphrase):
    return serialization.load_pem_private_key(pem, password=passphrase)


def load_public_key(pem):
    return serialization.load_pem_public_key(pem)


@lru_cache(maxsize=1)
def load_keys_from_disk():
    """Load the real keys: the passphrase comes from .env, the files from instance/keys."""
    load_dotenv(ROOT / ".env")
    passphrase = os.environ.get("GATEPASS_KEY_PASSPHRASE")
    if not passphrase:
        raise RuntimeError("GATEPASS_KEY_PASSPHRASE is missing from .env. Run generate_keys.py.")
    if not PRIVATE_PATH.exists() or not PUBLIC_PATH.exists():
        raise RuntimeError("Key files are missing from instance/keys. Run generate_keys.py.")
    try:
        private = load_private_key(PRIVATE_PATH.read_bytes(), passphrase.encode("ascii"))
        public = load_public_key(PUBLIC_PATH.read_bytes())
    except (ValueError, TypeError) as error:   # wrong passphrase or a damaged file
        raise RuntimeError("The signing keys could not be loaded. Check GATEPASS_KEY_PASSPHRASE.") from error
    return private, public


# ---------- sign and verify ----------
def sign(private_key, data):
    return private_key.sign(data, _PSS, hashes.SHA256())


def verify(public_key, data, signature):
    try:
        public_key.verify(signature, data, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ---------- the QR payload ----------
def _b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text):
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise PayloadError("malformed")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical_claims_bytes(claims):
    """One fixed encoding of the claims (sorted keys, no spaces, ASCII only)."""
    return json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def build_payload(private_key, claims):
    claims_bytes = canonical_claims_bytes(claims)
    return _b64e(claims_bytes) + "." + _b64e(sign(private_key, claims_bytes))


def parse_and_verify(public_key, payload):
    """Return the claims dict, or raise PayloadError. Claims are parsed only AFTER the signature checks out."""
    if not isinstance(payload, str) or not payload or len(payload) > MAX_PAYLOAD_CHARS:
        raise PayloadError("malformed")
    parts = payload.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:   # both the claims and the signature must be present
        raise PayloadError("malformed")
    try:
        claims_bytes = _b64d(parts[0])
        signature = _b64d(parts[1])
    except ValueError:
        raise PayloadError("malformed")
    if len(signature) != SIG_LEN:
        raise PayloadError("malformed")
    if not verify(public_key, claims_bytes, signature):
        raise PayloadError("invalid signature")
    try:
        claims = json.loads(claims_bytes.decode("ascii"))
    except ValueError:
        raise PayloadError("malformed")
    if not isinstance(claims, dict) or claims.get("v") != 1:
        raise PayloadError("unsupported version")
    return claims
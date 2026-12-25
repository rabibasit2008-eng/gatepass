import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dotenv import load_dotenv

ENV_PATH = Path(__file__).resolve().parents[2] / ".env"


def master_key_from_hex(value):
    """Turn the hex text from .env into 32 bytes, or raise a clear error."""
    if not value:
        raise RuntimeError("GATEPASS_MASTER_KEY is missing. Add it to the .env file.")
    try:
        key = bytes.fromhex(value.strip())
    except ValueError:
        raise RuntimeError("GATEPASS_MASTER_KEY must be hexadecimal characters only.")
    if len(key) != 32:
        raise RuntimeError("GATEPASS_MASTER_KEY must be 32 bytes (64 hex characters).")
    return key


def load_master_key():
    load_dotenv(ENV_PATH)
    return master_key_from_hex(os.environ.get("GATEPASS_MASTER_KEY"))


def derive_key(master, purpose):
    """Derive a separate 32-byte key for one purpose (HKDF-SHA256)."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"gatepass/" + purpose,
    ).derive(master)
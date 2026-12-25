"""Guest data protection: the real GatePass-Feistel cipher and a keyed blind index.

Keys come from GATEPASS_MASTER_KEY in .env (never from the database or the code).
"""
import hashlib
import hmac
from functools import lru_cache

from app.crypto.feistel import decrypt, encrypt
from app.crypto.keys import derive_key, load_master_key


@lru_cache(maxsize=1)
def _keys():
    master = load_master_key()
    return (
        derive_key(master, b"cnic-encryption"),
        derive_key(master, b"cnic-mac"),
        derive_key(master, b"cnic-blind-index"),
    )


def encrypt_cnic(cnic):
    """Return the 65-byte encrypted blob for a CNIC string."""
    enc_key, mac_key, _ = _keys()
    return encrypt(cnic.encode("ascii"), enc_key, mac_key)


def decrypt_cnic(blob):
    """Return the CNIC string. Raises DecryptionError if the blob was altered."""
    enc_key, mac_key, _ = _keys()
    return decrypt(blob, enc_key, mac_key).decode("ascii")


def blind_index(cnic):
    """Keyed fingerprint for finding an existing guest without decrypting anything."""
    _, _, index_key = _keys()
    return hmac.new(index_key, cnic.encode("ascii"), hashlib.sha256).hexdigest()
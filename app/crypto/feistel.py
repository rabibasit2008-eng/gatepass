"""GatePass-Feistel: an educational cipher built from proven parts.

Structure: 8-round Feistel network, round function = HMAC-SHA256 (a keyed hash).
Per-record key: derived from the encryption key and a random 16-byte nonce.
Integrity: HMAC-SHA256 tag over version + nonce + ciphertext (encrypt-then-MAC).

It has NOT been publicly cryptanalysed, so it is for this project only.
"""
import hashlib
import hmac
import os

VERSION = b"\x01"
BLOCK = 16
HALF = 8
ROUNDS = 8
NONCE_LEN = 16
TAG_LEN = 32
MAX_PLAINTEXT = BLOCK - 1                         # at least 1 byte of padding
BLOB_LEN = 1 + NONCE_LEN + BLOCK + TAG_LEN        # 65 bytes


class DecryptionError(Exception):
    """Raised for any blob that is malformed, altered, or made with another key."""


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _pad(data):
    n = BLOCK - len(data)
    return data + bytes([n]) * n


def _unpad(block):
    n = block[-1]
    if not 1 <= n <= BLOCK or block[-n:] != bytes([n]) * n:
        raise DecryptionError("bad padding")
    return block[:-n]


def _round_keys(record_key):
    return [_hmac(record_key, b"round" + bytes([i])) for i in range(ROUNDS)]


def _record_round_keys(enc_key, nonce):
    """Each nonce gives a different record key, so the same CNIC encrypts differently."""
    return _round_keys(_hmac(enc_key, b"record" + nonce))


def _f(round_key, half):
    """The round function: HMAC-SHA256, cut to one half-block."""
    return _hmac(round_key, half)[:HALF]


def _encrypt_block(block, round_keys):
    left, right = block[:HALF], block[HALF:]
    for rk in round_keys:
        left, right = right, _xor(left, _f(rk, right))
    return left + right


def _decrypt_block(block, round_keys):
    # Same steps, run backwards. This works even though HMAC itself can't be reversed.
    left, right = block[:HALF], block[HALF:]
    for rk in reversed(round_keys):
        left, right = _xor(right, _f(rk, left)), left
    return left + right


def encrypt(plaintext, enc_key, mac_key):
    """Return a 65-byte blob: version + nonce + ciphertext + tag."""
    if not isinstance(plaintext, bytes) or len(plaintext) > MAX_PLAINTEXT:
        raise ValueError(f"plaintext must be bytes of at most {MAX_PLAINTEXT} bytes")
    nonce = os.urandom(NONCE_LEN)
    ciphertext = _encrypt_block(_pad(plaintext), _record_round_keys(enc_key, nonce))
    body = VERSION + nonce + ciphertext
    return body + _hmac(mac_key, body)


def decrypt(blob, enc_key, mac_key):
    """Check the tag FIRST; only then decrypt. Any problem raises DecryptionError."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) != BLOB_LEN:
        raise DecryptionError("malformed data")
    blob = bytes(blob)
    body, tag = blob[:-TAG_LEN], blob[-TAG_LEN:]
    if not hmac.compare_digest(_hmac(mac_key, body), tag):
        raise DecryptionError("authentication failed")
    if body[:1] != VERSION:
        raise DecryptionError("unknown version")
    nonce = body[1:1 + NONCE_LEN]
    ciphertext = body[1 + NONCE_LEN:]
    return _unpad(_decrypt_block(ciphertext, _record_round_keys(enc_key, nonce)))
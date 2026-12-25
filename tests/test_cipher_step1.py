import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.crypto.feistel import (BLOB_LEN, BLOCK, DecryptionError, _decrypt_block,
                                _encrypt_block, _record_round_keys, _round_keys,
                                decrypt, encrypt)
from app.crypto.keys import derive_key, load_master_key, master_key_from_hex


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


# ---- Keys ----
master = load_master_key()
k_enc = derive_key(master, b"cnic-encryption")
k_mac = derive_key(master, b"cnic-mac")
k_idx = derive_key(master, b"cnic-blind-index")
check("Test 1a master key loads from .env and is 32 bytes", len(master) == 32)
check("Test 1b three derived keys are 32 bytes and all different from each other and the master",
      len({master, k_enc, k_mac, k_idx}) == 4 and all(len(k) == 32 for k in (k_enc, k_mac, k_idx)))
check("Test 1c the same purpose always derives the same key", derive_key(master, b"cnic-mac") == k_mac)
bad_keys = [None, "", "zz", "abcd", "00" * 31, "00" * 33]
check("Test 1d missing, non-hex, too short and too long keys are refused",
      all(raises(RuntimeError, master_key_from_hex, v) for v in bad_keys))

# ---- Cipher ----
EK, MK = bytes(range(32)), bytes(range(32, 64))   # fixed keys used only by this test
cnic = b"3520212345671"
blob = encrypt(cnic, EK, MK)

check("Test 2a a CNIC encrypts and decrypts back to the same value", decrypt(blob, EK, MK) == cnic)
check("Test 2b every length from 0 to 15 bytes round-trips, phone numbers included",
      all(decrypt(encrypt(b"7" * n, EK, MK), EK, MK) == b"7" * n for n in range(16))
      and decrypt(encrypt(b"+923001234567", EK, MK), EK, MK) == b"+923001234567")
check("Test 2c it also works with the real keys derived from your master key",
      decrypt(encrypt(cnic, k_enc, k_mac), k_enc, k_mac) == cnic)

check(f"Test 3 the stored blob is {BLOB_LEN} bytes and the CNIC is not visible inside it",
      len(blob) == BLOB_LEN and cnic not in blob and b"352021" not in blob)

blobs = [encrypt(cnic, EK, MK) for _ in range(200)]
check("Test 4 the same CNIC encrypted 200 times gives 200 different blobs and 200 different nonces",
      len(set(blobs)) == 200 and len({b[1:17] for b in blobs}) == 200)

other_master = os.urandom(32)
check("Test 5a decrypting with a different master key fails",
      raises(DecryptionError, decrypt, blob, derive_key(other_master, b"cnic-encryption"),
             derive_key(other_master, b"cnic-mac")))
check("Test 5b decrypting with the wrong authentication key fails",
      raises(DecryptionError, decrypt, blob, EK, bytes(32)))

# Every single-bit change anywhere in the blob must be detected
caught = 0
for i in range(len(blob) * 8):
    tampered = bytearray(blob)
    tampered[i // 8] ^= 1 << (i % 8)
    caught += raises(DecryptionError, decrypt, bytes(tampered), EK, MK)
check(f"Test 6 all {len(blob) * 8} possible single-bit changes are detected", caught == len(blob) * 8)

check("Test 7 empty, truncated, extended, wrong-size and non-bytes input are refused cleanly",
      all(raises(DecryptionError, decrypt, v, EK, MK)
          for v in (b"", b"x" * 64, blob[:-1], blob + b"\x00", None, "text")))
check("Test 8 plaintext that is too long, or not bytes, is refused",
      raises(ValueError, encrypt, b"x" * 16, EK, MK) and raises(ValueError, encrypt, "3520212345671", EK, MK))

# ---- The Feistel structure itself ----
rks = _round_keys(os.urandom(32))
blocks = [os.urandom(BLOCK) for _ in range(500)]
check("Test 9 500 random blocks go through 8 rounds and come back exactly",
      all(_decrypt_block(_encrypt_block(b, rks), rks) == b for b in blocks))

total = 0
for bit in range(BLOCK * 8):
    changed = bytearray(blocks[0])
    changed[bit // 8] ^= 1 << (bit % 8)
    a, b = _encrypt_block(blocks[0], rks), _encrypt_block(bytes(changed), rks)
    total += sum(bin(x ^ y).count("1") for x, y in zip(a, b))
average = total / (BLOCK * 8)
check(f"Test 10 avalanche: flipping 1 input bit changes {average:.1f} of 128 output bits on average (ideal 64)",
      54 <= average <= 74)

# ---- Before and after: why the authentication tag matters ----
nonce, ciphertext = blob[1:17], blob[17:33]
record_rks = _record_round_keys(EK, nonce)
flipped = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
check("Test 11a BEFORE (no tag): a changed ciphertext decrypts to different data, with no error at all",
      _decrypt_block(flipped, record_rks) != _decrypt_block(ciphertext, record_rks))
check("Test 11b AFTER (with tag): the same change is refused",
      raises(DecryptionError, decrypt, blob[:17] + flipped + blob[33:], EK, MK))
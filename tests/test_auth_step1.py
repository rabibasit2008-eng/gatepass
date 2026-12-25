import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.security import hash_password, verify_password

pw = "CorrectHorse#2026"

h1 = hash_password(pw)
h2 = hash_password(pw)

print("Stored format:", h1[:40] + "...")
print("Test 1 correct password accepted ->", "OK" if verify_password(pw, h1) else "FAIL")
print("Test 2 wrong password rejected ->", "OK" if not verify_password("wrong", h1) else "FAIL")
print("Test 3 same password, different hashes (salt) ->", "OK" if h1 != h2 else "FAIL")
print("Test 4 password not visible in stored value ->", "OK" if pw not in h1 else "FAIL")
print("Test 5 garbage stored value is rejected, no crash ->",
      "OK" if not verify_password(pw, "not-a-hash") else "FAIL")

start = time.perf_counter()
verify_password(pw, h1)
elapsed = time.perf_counter() - start
print(f"Test 6 one verification takes {elapsed:.2f}s (slow on purpose) ->", "OK" if elapsed > 0.05 else "FAIL")
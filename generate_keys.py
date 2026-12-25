import secrets
from pathlib import Path

from app.crypto.signing import KEY_DIR, PRIVATE_PATH, PUBLIC_PATH, generate_keypair

ENV_PATH = Path(__file__).resolve().parent / ".env"

if PRIVATE_PATH.exists() or PUBLIC_PATH.exists():
    raise SystemExit("Keys already exist. Regenerating would break verification of every pass "
                     "already issued. Nothing was changed.")

text = ENV_PATH.read_text(encoding="ascii") if ENV_PATH.exists() else ""
passphrase = None
for line in text.splitlines():
    if line.startswith("GATEPASS_KEY_PASSPHRASE="):
        passphrase = line.split("=", 1)[1].strip()

if not passphrase:
    passphrase = secrets.token_hex(32)
    with open(ENV_PATH, "a", encoding="ascii") as f:
        if text and not text.endswith("\n"):
            f.write("\n")
        f.write(f"GATEPASS_KEY_PASSPHRASE={passphrase}\n")

print("Generating the RSA-3072 key pair (takes a few seconds)...")
private_pem, public_pem = generate_keypair(passphrase.encode("ascii"))
KEY_DIR.mkdir(parents=True, exist_ok=True)
PRIVATE_PATH.write_bytes(private_pem)
PUBLIC_PATH.write_bytes(public_pem)
print("Private key (encrypted):", PRIVATE_PATH)
print("Public key:", PUBLIC_PATH)
print("Passphrase saved in .env as GATEPASS_KEY_PASSPHRASE")
# GatePass

One-time, digitally signed QR guest passes for hostels and campus gates (CS-353 Information Security).

An administrator or manager issues a pass, a guard scans it and compares the details with the visitor's ID,
and confirming entry uses the pass up.

## Set up

Run these from this folder, in PowerShell. A `venv` folder copied from another computer will not work: make a new one.

```powershell
python -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
```

If you already have the project's `.env` and `instance` folder, skip to **Run**. For a fresh installation:

1. Copy `.env.example` to `.env` and fill in the three values.
2. `venv\Scripts\python generate_keys.py` makes the signing keys.
3. `venv\Scripts\python init_db.py` creates the database.

## Run

```powershell
venv\Scripts\python run.py
```

Open http://127.0.0.1:5000. On a fresh installation, choose **Sign up** and use the setup code to create the
administrator. Then add a hostel, and create managers and guards allotted to it.

To scan with a phone, the site needs HTTPS. Run `make_cert.py`, then `run.py --https`, and open the address it
prints. The certificate is self-signed, so the browser shows a warning.

## Test

```powershell
venv\Scripts\python run_all_tests.py
```

This runs every test file on temporary databases and rewrites `security_test_report.md`. It needs the signing keys.

## Where things are

| Path | What it does |
|---|---|
| `app/crypto/` | CNIC cipher, key derivation, RSA signatures |
| `app/passes.py`, `app/verify.py`, `app/entry.py` | Issue, check and use a pass |
| `app/auth.py`, `app/captcha.py`, `app/security.py` | Sign-in, lockout, human check, password hashing |
| `app/routes_*.py`, `app/templates/` | Pages for staff and guards |
| `app/audit.py`, `app/schema.sql` | Tamper-evident log and database rules |
| `demo_qr.py` | Issues a demo pass and makes valid, tampered and forged QR images |
| `create_user_cli.py` | Creates a user from the command line |
| `wipe_test_data.py` | Deletes all guests and passes |
| `upgrade_phase7.py`, `upgrade_phase8.py` | One-time upgrades for old databases; not needed for a new one |

## Before sharing this folder

Remove `.env`, `instance/` and `venv/`. They hold the secrets, private keys, the database and local packages.

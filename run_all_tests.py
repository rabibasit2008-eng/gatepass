"""Runs every test file, then writes security_test_report.md with expected-versus-actual tables."""
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TESTS = ROOT / "tests"
REPORT = ROOT / "security_test_report.md"
TIMEOUT = 900          # seconds allowed for one test file
WORKERS = min(4, os.cpu_count() or 1)   # files run side by side; each has its own temporary database
SKIP = {"test_setup.py"}   # only checks that the libraries import

SUITES = [
    ("test_db_step1.py", "Database constraints and parameterized queries"),
    ("test_db_step3.py", "Append-only scan history and tamper-evident audit log"),
    ("test_auth_step1.py", "Password hashing"),
    ("test_auth_step2.py", "User creation and login logic"),
    ("test_auth_step3.py", "Sessions, cookies and portal logins"),
    ("test_rbac_step4.py", "Role-based access control"),
    ("test_lockout_step5.py", "Account lockout"),
    ("test_ratelimit_step6.py", "Rate limiting"),
    ("test_venues_step1.py", "Venue management"),
    ("test_cipher_step1.py", "Custom cipher and key derivation"),
    ("test_signing_step3.py", "RSA signatures and the QR payload"),
    ("test_issue_step1.py", "Issuing signed passes and pass table rules"),
    ("test_issuepage_step2.py", "Issue form and the one-time QR page"),
    ("test_revoke_step3.py", "Pass list, detail page and revoke"),
    ("test_verify_step1.py", "QR verification engine"),
    ("test_guardportal_step2.py", "Guard portal pages"),
    ("test_entry_step1.py", "One-time use and concurrent guards"),
    ("test_confirm_step2.py", "Confirm and decline entry"),
    ("test_headers_step1.py", "Security headers, certificate and HTTPS"),
    ("test_login_step1.py", "Single sign-in page, sign-up and CAPTCHA"),
    ("test_hostel_step8.py", "Hostel allotment for managers and guards"),
]

# Each scenario: (title, expected result, [(test file, text that must appear in a check's line), ...])
SCENARIOS = [
    ("1. Fake QR code",
     "A QR that was never issued, or was signed with a different key, is refused as 'invalid signature' or "
     "'unknown pass'. No guest details are shown.",
     [("test_verify_step1.py", "signed with someone else's key"),
      ("test_verify_step1.py", "never issued -> UNKNOWN_PASS"),
      ("test_verify_step1.py", "a failed check reveals nothing about the guest"),
      ("test_signing_step3.py", "signed by an attacker's own key"),
      ("test_guardportal_step2.py", "an edited QR shows a RED forged-or-altered result")]),
    ("2. Modified QR payload",
     "Changing any field inside a signed QR (expiry, name, pass number, venue, CNIC, token) is detected. "
     "Even a one-bit change fails.",
     [("test_signing_step3.py", "changing any one bit of the data"),
      ("test_signing_step3.py", "editing the expiry, name, pass number, venue, CNIC or token"),
      ("test_signing_step3.py", "an edited QR is accepted with the attacker's name and expiry"),
      ("test_signing_step3.py", "the same edit is rejected"),
      ("test_verify_step1.py", "differs from the issued pass -> DATA_MISMATCH"),
      ("test_issue_step1.py", "editing the expiry of an issued pass is refused")]),
    ("3. Reused QR code (replay)",
     "A used pass is refused as 'already used' and the attempt is logged as REPLAY_ATTEMPT. "
     "The original use time never changes.",
     [("test_entry_step1.py", "a second confirmation of the same pass is refused"),
      ("test_confirm_step2.py", "(a screenshot replay)"),
      ("test_confirm_step2.py", "two guards verify the same pass and both press Confirm"),
      ("test_issue_step1.py", "the first use changes 1 row and the second use changes 0 rows")]),
    ("4. Expired QR code",
     "An expired pass is refused as 'expired', judged by the server's clock, including at the exact second "
     "it expires.",
     [("test_verify_step1.py", "an expired pass -> EXPIRED"),
      ("test_verify_step1.py", "10 hours later it is EXPIRED"),
      ("test_entry_step1.py", "it is refused at the exact second it expires"),
      ("test_guardportal_step2.py", "an expired pass is RED with no guest details")]),
    ("5. Revoked QR code",
     "A revoked pass is refused, even if it was revoked after the guard scanned it, and a revoked pass can "
     "never be revived.",
     [("test_verify_step1.py", "a revoked pass -> red REVOKED"),
      ("test_entry_step1.py", "revoked between scanning and confirming"),
      ("test_guardportal_step2.py", "a revoked pass is RED with no guest details"),
      ("test_revoke_step3.py", "even direct SQL cannot un-revoke a pass")]),
    ("6. Unauthorized access to the manager (administration) portal",
     "Guards and anonymous visitors get 403 or a redirect to login. Each attempt is recorded in the audit "
     "log. Managers cannot use admin-only pages.",
     [("test_rbac_step4.py", "guard opening the manager dashboard -> 403"),
      ("test_rbac_step4.py", "guard opening user management -> 403"),
      ("test_rbac_step4.py", "manager opening admin-only user management -> 403"),
      ("test_rbac_step4.py", "BEFORE: an app with no server-side check"),
      ("test_rbac_step4.py", "AFTER: GatePass refuses the same anonymous request"),
      ("test_rbac_step4.py", "unauthorized attempts, chain intact"),
      ("test_guardportal_step2.py", "a guard cannot open the administration pages (403)"),
      ("test_venues_step1.py", "manager trying to create a venue -> 403")]),
    ("7. Unauthorized access to the guard portal",
     "Managers and anonymous visitors cannot use guard pages, scan, or confirm entry. A confirmation without a "
     "matching recent scan is refused.",
     [("test_guardportal_step2.py", "a manager (administration portal) cannot open any guard page"),
      ("test_guardportal_step2.py", "an anonymous visitor is sent to the guard login"),
      ("test_confirm_step2.py", "a manager gets 403 on confirm and decline"),
      ("test_confirm_step2.py", "confirming a pass that was never scanned is refused"),
      ("test_auth_step3.py", "manager session cannot open the guard dashboard"),
      ("test_auth_step3.py", "tampered cookie is rejected")]),
    ("8. SQL injection attempts",
     "Injection text in login, search, names, reasons, gates, pass numbers and QR fields is treated as plain "
     "data: nothing executes and no table is damaged.",
     [("test_db_step1.py", "injection attempt matched 0 users"),
      ("test_auth_step2.py", "SQL injection login"),
      ("test_venues_step1.py", "SQL injection in the venue name refused"),
      ("test_issuepage_step2.py", "SQL injection are all refused"),
      ("test_revoke_step3.py", "SQL injection in the search box"),
      ("test_verify_step1.py", "a malformed pass number are all refused"),
      ("test_guardportal_step2.py", "injection-style, empty or non-numeric gate is refused"),
      ("test_confirm_step2.py", "injection-style, wrong or oversized pass number")]),
    ("9. Password brute-force attempts",
     "Without protection, a wordlist finds the password. With lockout and rate limiting it never does: the "
     "account locks after 5 failures and an IP is blocked after 10 attempts a minute.",
     [("test_lockout_step5.py", "with no lockout, the wordlist cracks the password"),
      ("test_lockout_step5.py", "with lockout, the same wordlist gets in 0 times"),
      ("test_lockout_step5.py", "five wrong attempts lock the account"),
      ("test_lockout_step5.py", "correct password refused while locked"),
      ("test_ratelimit_step6.py", "first 10 guesses allowed, the next 5 get 429"),
      ("test_auth_step1.py", "same password, different hashes (salt)"),
      ("test_auth_step2.py", "unknown user -> None")]),
    ("10. Sensitive data exposure",
     "No CNIC, password, token or QR text is readable in the database, pages, logs or scan history. Details "
     "appear only on a green guard result, and that page is never cached.",
     [("test_issue_step1.py", "the CNIC is stored only as"),
      ("test_issue_step1.py", "stored nowhere in the database"),
      ("test_cipher_step1.py", "the CNIC is not visible inside it"),
      ("test_auth_step1.py", "password not visible in stored value"),
      ("test_auth_step2.py", "no password in logs"),
      ("test_rbac_step4.py", "password hashes never appear on the page"),
      ("test_issuepage_step2.py", "the page never contains the CNIC or the raw payload text"),
      ("test_verify_step1.py", "no CNIC, token or QR text is in the scan history or the audit log"),
      ("test_guardportal_step2.py", "the result page is marked no-store")]),
    ("11. Concurrent QR scans",
     "With 8 guards confirming the same pass at the same instant, exactly one is admitted. A check-then-update "
     "design admits two. If recording fails, the pass is not used up.",
     [("test_entry_step1.py", "BEFORE (check, then update)"),
      ("test_entry_step1.py", "AFTER (one atomic statement)"),
      ("test_entry_step1.py", "are all refused as ALREADY_USED, and none crashed"),
      ("test_entry_step1.py", "the database agrees"),
      ("test_entry_step1.py", "if recording the entry fails"),
      ("test_entry_step1.py", "intact after all the concurrent writes"),
      ("test_confirm_step2.py", "two guards verify the same pass and both press Confirm")]),
]


def parse(output):
    """Turn a test's printed lines into [(label, 'OK' or 'FAIL')]."""
    checks = []
    for line in output.splitlines():
        line = line.rstrip()
        if not line.startswith("Test "):
            continue
        if re.search(r"\bFAIL\b", line):
            checks.append((line, "FAIL"))
        elif " -> OK" in line:
            checks.append((line, "OK"))
    return checks


def run_suite(name):
    path = TESTS / name
    started = time.perf_counter()
    try:
        done = subprocess.run(
            [sys.executable, str(path)], cwd=ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=TIMEOUT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        out, err, code = done.stdout, done.stderr, done.returncode
    except subprocess.TimeoutExpired:
        out, err, code = "", f"timed out after {TIMEOUT} seconds", -1
    checks = parse(out)
    if code != 0 or not checks:
        status = "CRASHED"
    elif any(s == "FAIL" for _, s in checks):
        status = "FAIL"
    else:
        status = "PASS"
    return {"name": name, "checks": checks, "stderr": err.strip(), "status": status,
            "seconds": time.perf_counter() - started}


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def short(line):
    """The check's label without the trailing '-> OK'."""
    return line.rsplit(" -> ", 1)[0] if " -> " in line else line


def evaluate(evidence, results):
    """For each (file, needle): find the matching checks and judge them."""
    rows, passed, failed, missing = [], 0, 0, 0
    for fname, needle in evidence:
        suite = results.get(fname)
        matches = [] if suite is None else [c for c in suite["checks"] if needle in c[0]]
        if not matches:
            rows.append((fname, f"(no check found containing: {needle})", "NOT FOUND"))
            missing += 1
            continue
        if all(s == "OK" for _, s in matches):
            passed += 1
        else:
            failed += 1
        rows.extend((fname, short(line), status) for line, status in matches)
    verdict = "FAIL" if failed else "INCOMPLETE" if missing else "PASS"
    return rows, passed, failed, missing, verdict


def main():
    present = {p.name for p in TESTS.glob("test_*.py")} - SKIP
    plan = [(n, d) for n, d in SUITES if n in present]
    absent = [n for n, _ in SUITES if n not in present]
    plan += [(n, "(other test file)") for n in sorted(present - {n for n, _ in SUITES})]

    print("GatePass security test run")
    print("=" * 26)
    results, total, ok_total, fail_total = {}, 0, 0, 0
    pool = ThreadPoolExecutor(max_workers=WORKERS)
    for name, suite in zip([n for n, _ in plan], pool.map(run_suite, [n for n, _ in plan])):
        results[name] = suite
        ok = sum(1 for _, s in suite["checks"] if s == "OK")
        bad = sum(1 for _, s in suite["checks"] if s == "FAIL")
        total, ok_total, fail_total = total + ok + bad, ok_total + ok, fail_total + bad
        print(f"{name}: {ok}/{ok + bad} passed  [{suite['status']}]  ({suite['seconds']:.1f} s)", flush=True)
    for name in absent:
        print(f"Skipped {name} (file not found)")

    scenario_results = [(title, expected, evaluate(evidence, results)) for title, expected, evidence in SCENARIOS]

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# GatePass security test report", "",
        f"Generated: {now}  |  Python {sys.version.split()[0]}  |  Tests run on temporary databases, "
        "with the project's real signing keys.", "",
        f"**Total: {total} checks, {ok_total} passed, {fail_total} failed.**", "",
        "## 1. Results by test file", "",
        "| Test file | What it covers | Checks | Passed | Failed | Seconds | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    descriptions = dict(SUITES)
    for name, _ in plan:
        s = results[name]
        n_ok = sum(1 for _, st in s["checks"] if st == "OK")
        n_bad = sum(1 for _, st in s["checks"] if st == "FAIL")
        lines.append(f"| {name} | {cell(descriptions.get(name, '(other test file)'))} | {n_ok + n_bad} | "
                     f"{n_ok} | {n_bad} | {s['seconds']:.1f} | {s['status']} |")
    for name in absent:
        lines.append(f"| {name} | {cell(descriptions.get(name, ''))} | - | - | - | - | NOT PRESENT |")

    lines += ["", "## 2. Required security scenarios: expected versus actual", "",
              "| Scenario | Expected result | Evidence checks | Actual result |", "|---|---|---|---|"]
    for title, expected, (rows, passed, failed, missing, verdict) in scenario_results:
        count = passed + failed + missing
        lines.append(f"| {cell(title)} | {cell(expected)} | {passed} of {count} passed | **{verdict}** |")

    lines += ["", "## 3. Evidence for each scenario", ""]
    for title, expected, (rows, passed, failed, missing, verdict) in scenario_results:
        lines += [f"### {title}", "", f"Expected: {expected}", "",
                  "| Test file | Check | Result |", "|---|---|---|"]
        lines += [f"| {f} | {cell(label)} | {status} |" for f, label, status in rows]
        lines.append("")

    lines += ["## 4. Before-and-after demonstrations", "",
              "Each pair first shows the weakness (BEFORE), then the same attack against GatePass (AFTER).", "",
              "| Test file | Check | Result |", "|---|---|---|"]
    for name, _ in plan:
        for line, status in results[name]["checks"]:
            if "BEFORE" in line or "AFTER" in line:
                lines.append(f"| {name} | {cell(short(line))} | {status} |")

    problems = [(n, s) for n, s in results.items() if s["status"] in ("FAIL", "CRASHED")]
    if problems:
        lines += ["", "## 5. Failures", ""]
        for name, s in problems:
            lines.append(f"### {name} ({s['status']})")
            lines += [f"- {cell(line)}" for line, st in s["checks"] if st == "FAIL"]
            if s["stderr"]:
                lines += ["", "```", *s["stderr"].splitlines()[-12:], "```"]
            lines.append("")

    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print()
    print(f"Total: {total} checks, {ok_total} passed, {fail_total} failed.")
    print()
    print("Required scenarios (expected versus actual):")
    for title, _, (rows, passed, failed, missing, verdict) in scenario_results:
        print(f"  {verdict:<10} {title}  ({passed} of {passed + failed + missing} evidence checks passed)")
    print()
    print("Report written to:", REPORT)
    all_good = (fail_total == 0 and not problems
                and all(r[2][4] == "PASS" for r in scenario_results))
    print("RESULT:", "ALL TESTS PASSED" if all_good else "SOMETHING NEEDS ATTENTION (see the report)")
    sys.exit(0 if all_good else 1)


if __name__ == "__main__":
    main()
# GatePass security test report

Generated: 2026-12-24 18:35 UTC  |  Python 3.13.14  |  Tests run on temporary databases, with the project's real signing keys.

**Total: 353 checks, 353 passed, 0 failed.**

## 1. Results by test file

| Test file | What it covers | Checks | Passed | Failed | Seconds | Status |
|---|---|---|---|---|---|---|
| test_db_step1.py | Database constraints and parameterized queries | 5 | 5 | 0 | 0.2 | PASS |
| test_db_step3.py | Append-only scan history and tamper-evident audit log | 9 | 9 | 0 | 0.8 | PASS |
| test_auth_step1.py | Password hashing | 6 | 6 | 0 | 3.3 | PASS |
| test_auth_step2.py | User creation and login logic | 11 | 11 | 0 | 5.7 | PASS |
| test_auth_step3.py | Sessions, cookies and portal logins | 14 | 14 | 0 | 1.2 | PASS |
| test_rbac_step4.py | Role-based access control | 15 | 15 | 0 | 5.3 | PASS |
| test_lockout_step5.py | Account lockout | 14 | 14 | 0 | 2.0 | PASS |
| test_ratelimit_step6.py | Rate limiting | 8 | 8 | 0 | 2.1 | PASS |
| test_venues_step1.py | Venue management | 10 | 10 | 0 | 1.6 | PASS |
| test_cipher_step1.py | Custom cipher and key derivation | 18 | 18 | 0 | 1.1 | PASS |
| test_signing_step3.py | RSA signatures and the QR payload | 21 | 21 | 0 | 3.5 | PASS |
| test_issue_step1.py | Issuing signed passes and pass table rules | 20 | 20 | 0 | 2.2 | PASS |
| test_issuepage_step2.py | Issue form and the one-time QR page | 18 | 18 | 0 | 2.3 | PASS |
| test_revoke_step3.py | Pass list, detail page and revoke | 33 | 33 | 0 | 2.5 | PASS |
| test_verify_step1.py | QR verification engine | 25 | 25 | 0 | 5.9 | PASS |
| test_guardportal_step2.py | Guard portal pages | 27 | 27 | 0 | 5.0 | PASS |
| test_entry_step1.py | One-time use and concurrent guards | 15 | 15 | 0 | 8.8 | PASS |
| test_confirm_step2.py | Confirm and decline entry | 23 | 23 | 0 | 6.5 | PASS |
| test_headers_step1.py | Security headers, certificate and HTTPS | 16 | 16 | 0 | 1.2 | PASS |
| test_login_step1.py | Single sign-in page, sign-up and CAPTCHA | 27 | 27 | 0 | 2.9 | PASS |
| test_hostel_step8.py | Hostel allotment for managers and guards | 18 | 18 | 0 | 1.7 | PASS |

## 2. Required security scenarios: expected versus actual

| Scenario | Expected result | Evidence checks | Actual result |
|---|---|---|---|
| 1. Fake QR code | A QR that was never issued, or was signed with a different key, is refused as 'invalid signature' or 'unknown pass'. No guest details are shown. | 5 of 5 passed | **PASS** |
| 2. Modified QR payload | Changing any field inside a signed QR (expiry, name, pass number, venue, CNIC, token) is detected. Even a one-bit change fails. | 6 of 6 passed | **PASS** |
| 3. Reused QR code (replay) | A used pass is refused as 'already used' and the attempt is logged as REPLAY_ATTEMPT. The original use time never changes. | 4 of 4 passed | **PASS** |
| 4. Expired QR code | An expired pass is refused as 'expired', judged by the server's clock, including at the exact second it expires. | 4 of 4 passed | **PASS** |
| 5. Revoked QR code | A revoked pass is refused, even if it was revoked after the guard scanned it, and a revoked pass can never be revived. | 4 of 4 passed | **PASS** |
| 6. Unauthorized access to the manager (administration) portal | Guards and anonymous visitors get 403 or a redirect to login. Each attempt is recorded in the audit log. Managers cannot use admin-only pages. | 8 of 8 passed | **PASS** |
| 7. Unauthorized access to the guard portal | Managers and anonymous visitors cannot use guard pages, scan, or confirm entry. A confirmation without a matching recent scan is refused. | 6 of 6 passed | **PASS** |
| 8. SQL injection attempts | Injection text in login, search, names, reasons, gates, pass numbers and QR fields is treated as plain data: nothing executes and no table is damaged. | 8 of 8 passed | **PASS** |
| 9. Password brute-force attempts | Without protection, a wordlist finds the password. With lockout and rate limiting it never does: the account locks after 5 failures and an IP is blocked after 10 attempts a minute. | 7 of 7 passed | **PASS** |
| 10. Sensitive data exposure | No CNIC, password, token or QR text is readable in the database, pages, logs or scan history. Details appear only on a green guard result, and that page is never cached. | 9 of 9 passed | **PASS** |
| 11. Concurrent QR scans | With 8 guards confirming the same pass at the same instant, exactly one is admitted. A check-then-update design admits two. If recording fails, the pass is not used up. | 7 of 7 passed | **PASS** |

## 3. Evidence for each scenario

### 1. Fake QR code

Expected: A QR that was never issued, or was signed with a different key, is refused as 'invalid signature' or 'unknown pass'. No guest details are shown.

| Test file | Check | Result |
|---|---|---|
| test_verify_step1.py | Test 2a an edited QR and a QR signed with someone else's key are both 'Invalid signature' | OK |
| test_verify_step1.py | Test 4b a correctly signed QR for a pass that was never issued -> UNKNOWN_PASS | OK |
| test_verify_step1.py | Test 2b a failed check reveals nothing about the guest | OK |
| test_signing_step3.py | Test 9 a payload signed by an attacker's own key is rejected | OK |
| test_guardportal_step2.py | Test 6 an edited QR shows a RED forged-or-altered result with no guest details | OK |

### 2. Modified QR payload

Expected: Changing any field inside a signed QR (expiry, name, pass number, venue, CNIC, token) is detected. Even a one-bit change fails.

| Test file | Check | Result |
|---|---|---|
| test_signing_step3.py | Test 5a changing any one bit of the data (424 possibilities) always breaks the signature | OK |
| test_signing_step3.py | Test 8 editing the expiry, name, pass number, venue, CNIC or token is rejected as 'invalid signature' | OK |
| test_signing_step3.py | Test 12a BEFORE (no signature): an edited QR is accepted with the attacker's name and expiry | OK |
| test_signing_step3.py | Test 12b AFTER (signed): the same edit is rejected | OK |
| test_verify_step1.py | Test 4d a signed QR whose venue, expiry, name or CNIC differs from the issued pass -> DATA_MISMATCH | OK |
| test_issue_step1.py | Test 8a editing the expiry of an issued pass is refused | OK |

### 3. Reused QR code (replay)

Expected: A used pass is refused as 'already used' and the attempt is logged as REPLAY_ATTEMPT. The original use time never changes.

| Test file | Check | Result |
|---|---|---|
| test_entry_step1.py | Test 2 a second confirmation of the same pass is refused (ALREADY_USED), changes nothing, and is logged as REPLAY_ATTEMPT | OK |
| test_confirm_step2.py | Test 3a scanning the same QR again (a screenshot replay) is RED 'already used', with no guest details and no buttons | OK |
| test_confirm_step2.py | Test 14 two guards verify the same pass and both press Confirm: one is admitted, the other sees 'already used', logged as a replay | OK |
| test_issue_step1.py | Test 9 the first use changes 1 row and the second use changes 0 rows | OK |

### 4. Expired QR code

Expected: An expired pass is refused as 'expired', judged by the server's clock, including at the exact second it expires.

| Test file | Check | Result |
|---|---|---|
| test_verify_step1.py | Test 6b an expired pass -> EXPIRED, an upcoming pass -> NOT_YET_VALID | OK |
| test_verify_step1.py | Test 6c the same pass is judged by the clock: 10 hours later it is EXPIRED, 10 hours earlier NOT_YET_VALID | OK |
| test_entry_step1.py | Test 5b it is refused at the exact second it expires, and accepted one second earlier | OK |
| test_guardportal_step2.py | Test 7c an expired pass is RED with no guest details | OK |

### 5. Revoked QR code

Expected: A revoked pass is refused, even if it was revoked after the guard scanned it, and a revoked pass can never be revived.

| Test file | Check | Result |
|---|---|---|
| test_verify_step1.py | Test 5a a revoked pass -> red REVOKED, with no guest details at all | OK |
| test_entry_step1.py | Test 6 a pass revoked between scanning and confirming is refused at confirmation | OK |
| test_guardportal_step2.py | Test 7a a revoked pass is RED with no guest details | OK |
| test_revoke_step3.py | Test 16 even direct SQL cannot un-revoke a pass (database trigger) | OK |

### 6. Unauthorized access to the manager (administration) portal

Expected: Guards and anonymous visitors get 403 or a redirect to login. Each attempt is recorded in the audit log. Managers cannot use admin-only pages.

| Test file | Check | Result |
|---|---|---|
| test_rbac_step4.py | Test 2b guard opening the manager dashboard -> 403 | OK |
| test_rbac_step4.py | Test 2c guard opening user management -> 403, no user data leaked | OK |
| test_rbac_step4.py | Test 3b manager opening admin-only user management -> 403, no data leaked | OK |
| test_rbac_step4.py | Test 7 BEFORE: an app with no server-side check shows the user list to anyone | OK |
| test_rbac_step4.py | Test 7 AFTER: GatePass refuses the same anonymous request | OK |
| test_rbac_step4.py | Test 5 audit log recorded 5 unauthorized attempts, chain intact | OK |
| test_guardportal_step2.py | Test 13c a guard cannot open the administration pages (403) | OK |
| test_venues_step1.py | Test 2b manager trying to create a venue -> 403, nothing created | OK |

### 7. Unauthorized access to the guard portal

Expected: Managers and anonymous visitors cannot use guard pages, scan, or confirm entry. A confirmation without a matching recent scan is refused.

| Test file | Check | Result |
|---|---|---|
| test_guardportal_step2.py | Test 13a a manager (administration portal) cannot open any guard page, or scan (all 403, nothing scanned) | OK |
| test_guardportal_step2.py | Test 13b an anonymous visitor is sent to the guard login | OK |
| test_confirm_step2.py | Test 12 a manager gets 403 on confirm and decline, an anonymous visitor is sent to login, and the pass is unchanged | OK |
| test_confirm_step2.py | Test 4 confirming a pass that was never scanned is refused, logged as ENTRY_NOT_VERIFIED, and the pass stays ISSUED | OK |
| test_auth_step3.py | Test 6 manager session cannot open the guard dashboard (403) | OK |
| test_auth_step3.py | Test 9 tampered cookie is rejected | OK |

### 8. SQL injection attempts

Expected: Injection text in login, search, names, reasons, gates, pass numbers and QR fields is treated as plain data: nothing executes and no table is damaged.

| Test file | Check | Result |
|---|---|---|
| test_db_step1.py | Test 4 injection attempt matched 0 users for 'admin' | OK |
| test_auth_step2.py | Test 6 SQL injection login | OK |
| test_venues_step1.py | Test 6 SQL injection in the venue name refused, venues table intact | OK |
| test_issuepage_step2.py | Test 7 bad CNIC, script tag and SQL injection are all refused (400), nothing issued, CNIC not echoed | OK |
| test_revoke_step3.py | Test 5d SQL injection in the search box finds nothing, causes no error, and the table is intact | OK |
| test_verify_step1.py | Test 4a an unknown version, a missing field, a wrong field type and a malformed pass number are all refused | OK |
| test_guardportal_step2.py | Test 3b another hostel's, unknown, injection-style, empty or non-numeric gate is refused and logged, and the gate is unchanged | OK |
| test_confirm_step2.py | Test 15 an empty, injection-style, wrong or oversized pass number is refused, the pass stays ISSUED and the tables are intact | OK |

### 9. Password brute-force attempts

Expected: Without protection, a wordlist finds the password. With lockout and rate limiting it never does: the account locks after 5 failures and an IP is blocked after 10 attempts a minute.

| Test file | Check | Result |
|---|---|---|
| test_lockout_step5.py | Test 7 BEFORE: with no lockout, the wordlist cracks the password at guess 20 | OK |
| test_lockout_step5.py | Test 7 AFTER: with lockout, the same wordlist gets in 0 times and the account is locked | OK |
| test_lockout_step5.py | Test 2 five wrong attempts lock the account | OK |
| test_lockout_step5.py | Test 3 correct password refused while locked | OK |
| test_ratelimit_step6.py | Test 2 AFTER: first 10 guesses allowed, the next 5 get 429 | OK |
| test_auth_step1.py | Test 3 same password, different hashes (salt) | OK |
| test_auth_step2.py | Test 4 unknown user -> None, took 0.56s (similar to a real check) | OK |

### 10. Sensitive data exposure

Expected: No CNIC, password, token or QR text is readable in the database, pages, logs or scan history. Details appear only on a green guard result, and that page is never cached.

| Test file | Check | Result |
|---|---|---|
| test_issue_step1.py | Test 3 the CNIC is stored only as a 65-byte encrypted blob, and appears in no log or dump | OK |
| test_issue_step1.py | Test 2b the plain token and the full QR payload are stored nowhere in the database | OK |
| test_cipher_step1.py | Test 3 the stored blob is 65 bytes and the CNIC is not visible inside it | OK |
| test_auth_step1.py | Test 4 password not visible in stored value | OK |
| test_auth_step2.py | Test 8 chain intact and no password in logs | OK |
| test_rbac_step4.py | Test 4b password hashes never appear on the page | OK |
| test_issuepage_step2.py | Test 4b the page never contains the CNIC or the raw payload text | OK |
| test_verify_step1.py | Test 11d no CNIC, token or QR text is in the scan history or the audit log; only a short fingerprint | OK |
| test_guardportal_step2.py | Test 5b the result page is marked no-store and never contains the QR text | OK |

### 11. Concurrent QR scans

Expected: With 8 guards confirming the same pass at the same instant, exactly one is admitted. A check-then-update design admits two. If recording fails, the pass is not used up.

| Test file | Check | Result |
|---|---|---|
| test_entry_step1.py | Test 9 BEFORE (check, then update): two simultaneous guards result ['ADMITTED', 'ADMITTED'], so BOTH are admitted on one pass | OK |
| test_entry_step1.py | Test 10a AFTER (one atomic statement): 8 guards at once on each of 15 passes, exactly one is admitted every time | OK |
| test_entry_step1.py | Test 10b the other 105 attempts are all refused as ALREADY_USED, and none crashed | OK |
| test_entry_step1.py | Test 10c the database agrees: 15 used passes (each by the winning guard), 15 ADMITTED scans, 15 ENTRY_CONFIRMED and 105 REPLAY_ATTEMPT entries | OK |
| test_entry_step1.py | Test 7a if recording the entry fails, an error is raised, the pass is NOT used up, and no scan was recorded | OK |
| test_entry_step1.py | Test 11 no CNIC in any log, and the audit chain is intact after all the concurrent writes | OK |
| test_confirm_step2.py | Test 14 two guards verify the same pass and both press Confirm: one is admitted, the other sees 'already used', logged as a replay | OK |

## 4. Before-and-after demonstrations

Each pair first shows the weakness (BEFORE), then the same attack against GatePass (AFTER).

| Test file | Check | Result |
|---|---|---|
| test_rbac_step4.py | Test 7 BEFORE: an app with no server-side check shows the user list to anyone | OK |
| test_rbac_step4.py | Test 7 AFTER: GatePass refuses the same anonymous request | OK |
| test_lockout_step5.py | Test 7 BEFORE: with no lockout, the wordlist cracks the password at guess 20 | OK |
| test_lockout_step5.py | Test 7 AFTER: with lockout, the same wordlist gets in 0 times and the account is locked | OK |
| test_ratelimit_step6.py | Test 1 BEFORE (no limiter): 30 rapid guesses all reach the login code | OK |
| test_ratelimit_step6.py | Test 2 AFTER: first 10 guesses allowed, the next 5 get 429 | OK |
| test_cipher_step1.py | Test 11a BEFORE (no tag): a changed ciphertext decrypts to different data, with no error at all | OK |
| test_cipher_step1.py | Test 11b AFTER (with tag): the same change is refused | OK |
| test_signing_step3.py | Test 12a BEFORE (no signature): an edited QR is accepted with the attacker's name and expiry | OK |
| test_signing_step3.py | Test 12b AFTER (signed): the same edit is rejected | OK |
| test_entry_step1.py | Test 9 BEFORE (check, then update): two simultaneous guards result ['ADMITTED', 'ADMITTED'], so BOTH are admitted on one pass | OK |
| test_entry_step1.py | Test 10a AFTER (one atomic statement): 8 guards at once on each of 15 passes, exactly one is admitted every time | OK |

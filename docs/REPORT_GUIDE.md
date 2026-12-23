# Turning SecureDocs into your final report

## Suggested chapters
1. **Introduction** - problem statement, objectives, scope (reuse the proposal).
2. **Background** - why document repositories are attacked; OWASP Top 10 categories involved.
3. **Design** - architecture, roles, database tables (`secure/db.py`), data flow diagram, STRIDE table from the proposal.
4. **Vulnerable build** - one subsection per weakness from `docs/VULNERABILITIES.md`: what it is, where it is, how you exploited it (screenshot), impact.
5. **Hardened build** - one subsection per control: what you changed, code excerpt, why it works.
6. **Testing** - tools, test cases, before/after table (below), remaining issues.
7. **Conclusion, limitations, future work** - limits are listed at the end of `docs/VULNERABILITIES.md`.

## Before / after evidence table (fill this in)

| Test case | Vulnerable result | Hardened result | Evidence (screenshot / tool output) |
|-----------|------------------|-----------------|-------------------------------------|
| SQL injection at login | Bypasses sign-in | 401, no bypass | |
| Open another user's document by changing the ID | Document returned | 404 | |
| Upload `.php` / `.exe` / fake PDF | Accepted | Rejected | |
| Upload filename with `../` | Written outside folder | Sanitised, stored under random name | |
| Script in title | Executes | Shown as text | |
| Forged request without token | Action performed | 400 rejected | |
| Share link guessing / expiry / revoke | Predictable, permanent | Random, expires, revocable | |
| File content on disk | Readable text | Ciphertext only | |
| Modify stored ciphertext | Not detected | "Integrity check failed" | |
| Passwords in logs / audit trail | Plaintext in log, no audit | No secrets, hash-chained, tamper detected | |
| Brute-force login | Unlimited | Throttled, lockout, MFA | |
| ZAP / Burp / Semgrep scan | N alerts | M alerts | |

## Screenshot checklist
* Both login pages; the Lab guide page (vulnerable build).
* Each exploit from the catalogue and the same attempt failing on the hardened build.
* A vault file opened in Notepad (unreadable) next to the vulnerable `static/uploads` file (readable).
* Audit log page, "Verify the chain" success, and a failure after editing a row in the database.
* Admin "Accounts & security" status panel.
* OWASP ZAP and Burp results; Semgrep: `semgrep --config p/python vulnerable/ secure/`; dependency scan: `pip install pip-audit` then `pip-audit -r requirements.txt`.
* Test run output: `python -m unittest -v tests.test_securedocs`.

## Team split suggestion (3 members)
* Member 1: vulnerable build, exploitation evidence, ZAP/Burp.
* Member 2: authentication, access control, sharing, audit log.
* Member 3: upload pipeline, encryption, testing, report assembly.

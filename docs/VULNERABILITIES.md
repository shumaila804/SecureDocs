# Vulnerability catalogue (vulnerable build -> hardened build)

All weaknesses exist only in `vulnerable/` and are tagged `# VULN-nn` in `vulnerable/app.py`.
Evidence for every row can be reproduced with `python -m unittest -v tests.test_securedocs`
(the `VulnerableTests` class passes when the flaw is present; `SecureTests` passes when the control holds)
and with OWASP ZAP / Burp Suite Community against `http://127.0.0.1:5001` and `https://127.0.0.1:5443`.

| ID | Weakness | OWASP Top 10 | Where (vulnerable) | How to observe in the lab | Control in the hardened build |
|----|----------|--------------|--------------------|---------------------------|-------------------------------|
| VULN-01 | SQL injection in login | A03 Injection | `/login` | Sign in as `alice' --` with any password: access without the password (`test_sqli_login_bypass`) | Parameterised queries everywhere (`secure/app.py`, `db.py`); injection test returns 401 |
| VULN-02 | Unsalted MD5 password hashes | A02 Cryptographic Failures | `md5()`, `users.password` | The hash of `alice123` equals a public MD5 value (`test_md5_unsalted_passwords`); `/admin` even prints hashes | Argon2id with per-password salt (`argon2-cffi`) |
| VULN-03 | SQL injection in search | A03 Injection | `/?q=` | A quote in the search box changes the query and raises a database error page | Parameterised `LIKE` with escaped wildcards |
| VULN-04 | Insecure direct object reference / broken access control | A01 Broken Access Control | `/doc/<id>`, `/download/<id>`, search | Log in as bob, open `/download/1` (Alice's contract) (`test_idor_reads_other_users_document`); search lists everyone's files | `get_doc()` checks owner or ACL on every request and returns 404; search is filtered to permitted documents |
| VULN-05 | Path traversal | A01 / A05 | upload `filename`, `/files?name=` | Upload with `filename=../escaped.txt` writes outside the folder; `/files?name=` serves any file in the uploads folder (`test_unrestricted_upload_and_traversal`) | `secure_filename()`, server-generated UUID storage names, vault outside the web root |
| VULN-06 | Unrestricted file upload (no type, size or malware checks) | A04 Insecure Design / A05 | `/upload` | `.php`, `.exe`, `.html` files are accepted; HTML is served from the web root | Extension allow-list, magic-byte check, declared-MIME check, 10 MB limit, zip-bomb guard, malware scan (`secure/storage.py`) |
| VULN-07 | CSRF / state change via GET | A01 / A04 | `/doc/<id>/delete`, `/admin/role`, ACL form | `<img src="http://127.0.0.1:5001/doc/1/delete">` on another page deletes a document while signed in (`test_csrf_delete_via_get_and_verbose_errors`) | Per-session CSRF token on every POST, state changes only via POST, `SameSite=Lax` cookies |
| VULN-08 | Predictable, permanent, unrevocable share links | A01 / A04 | `/doc/<id>/share`, `/s/<token>` | Token is `md5(doc_id)`; anyone can compute it; "Revoke" does nothing (`test_predictable_share_token`) | 256-bit random tokens, only the SHA-256 is stored, expiry (1-168 h), revocation, throttled lookups |
| VULN-09 | Stored and reflected XSS | A03 Injection | titles, descriptions, search echo (`\|safe`) | A title containing `<script>` is returned unescaped (`test_stored_xss_rendered_unescaped`) | Jinja autoescape, CSP `default-src 'self'`, `nosniff`, downloads as attachments |
| VULN-10 | No encryption at rest | A02 Cryptographic Failures | `static/uploads/` | Documents are readable plain text on disk and directly from `/static/uploads/...` | AES-256-GCM envelope encryption, per-document data key wrapped by a master key, vault outside web root |
| VULN-11 | Privilege escalation (mass assignment, missing server-side role check) | A01 / A04 | `/register`, `/admin`, `/admin/role` | Change the hidden `role` field to `admin`; as a normal user open `/admin` and promote yourself (`test_privilege_escalation_and_no_authz_on_admin`) | Role never read from the request; deny-by-default endpoint policy; admin pages need the admin role |
| VULN-12 | Weak session handling | A02 / A05 | `secret_key = "secret"`, role stored in cookie | The signing key can be guessed, so a cookie with `role=admin` can be forged | Random 256-bit key from a protected file, role loaded from the database each request, session rotated at login, 30 min lifetime, `HttpOnly; Secure; SameSite` |
| VULN-13 | Verbose error pages | A05 Security Misconfiguration | global error handler | Requesting `/files?name=missing.bin` prints a stack trace (`...verbose_errors`) | Generic error pages; details stay in the audit log |
| VULN-14 | Sensitive data in logs, no audit trail | A09 Logging and Monitoring Failures | `applog()` | `instance/app.log` contains plaintext passwords; downloads and deletions are not recorded (`test_credentials_in_log`) | Hash-chained audit log of security events with no passwords, keys or contents; auditor-only access; chain verification |
| VULN-15 | Account enumeration | A07 Identification and Authentication Failures | `/login` | "No such user" vs "Wrong password" | Single generic message; dummy hash verified for unknown users |
| VULN-16 | No brute-force protection and no MFA | A07 | `/login` | Unlimited password guesses | Rate limiting, 5-failure lockout, TOTP multi-factor authentication |

## Suggested lab workflow

1. Start the vulnerable build, run OWASP ZAP (spider + active scan) and Burp Suite Community (Repeater / Intruder with a small wordlist), save the findings.
2. Run Semgrep: `semgrep --config p/python vulnerable/ secure/` and a dependency scan: `pip install pip-audit && pip-audit -r requirements.txt`.
3. Repeat the same test cases against the hardened build; keep screenshots for the before/after table.
4. Anything found in the secure build must be fixed and documented before the demonstration.

## Known limits of the hardened build (be honest about these in the report)

* The built-in malware check is a fallback (EICAR signature + executable headers). Install ClamAV (`clamscan` or `clamdscan` on PATH) for real scanning; it is used automatically.
* The master key is a local file (or the `SECUREDOCS_MASTER_KEY` environment variable). A production system would use a KMS/HSM.
* Rate limiting is in-memory and per-process (a restart clears it); there is no account-recovery flow if a user loses their authenticator.
* Self-signed TLS certificate for the lab only.
* It is a teaching system, not an audited product (see the proposal's Scope section).

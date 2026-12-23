# SecureDocs - Secure Document Management System

Project for *Secure Software Design & Development* (BS Cyber Security, 6th semester).
The same application is built twice:

| Build | URL | Purpose |
|-------|-----|---------|
| **Vulnerable** (`vulnerable/`) | http://127.0.0.1:5001 | 16 intentional weaknesses to attack, document and fix |
| **Hardened** (`secure/`) | https://127.0.0.1:5443 | The matching security controls |

**Both builds listen on 127.0.0.1 only. Never expose the vulnerable build to a network or put real data in it.**

## Quick start on Windows (easiest)

1. Install Python 3.10+ from https://www.python.org/downloads/ and **tick "Add python.exe to PATH"**.
2. Extract the zip, then **double-click `Start_SecureDocs.bat`**.
   It creates the environment, installs everything, and shows a menu (start hardened / vulnerable build, get a login code, run tests, reset).
3. First time on the hardened build: it prints demo usernames and passwords. Use menu option 3 whenever you need the 6-digit login code (no phone needed in the lab), or scan the QR code shown when you register your own account.

## Manual start (any OS)

```bash
python -m venv venv
venv\Scripts\activate            # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt

python run_vulnerable.py         # demo logins: alice/alice123, bob/bob123, admin/admin123
python run_secure.py seed        # once: demo users + sample documents (prints passwords and authenticator keys)
python run_secure.py             # start; accept the self-signed certificate warning
python run_secure.py code alice  # current 6-digit login code for a demo user (lab helper)
```

## Demo accounts (hardened build)

| User | Role | Password |
|------|------|----------|
| alice | user | `Alice#Secure2026` |
| bob | user | `Bob#Secure2026` |
| manager | manager | `Manager#Secure2026` |
| auditor | auditor | `Auditor#Secure2026` |
| admin | admin | `Admin#Secure2026` |

Alice has shared "Project Budget 2026" with Bob (view + download), so you can see ACLs working immediately.

## Two-step verification with a QR code (first sign-in)

1. Open https://127.0.0.1:5443 and sign in with username and password (e.g. `alice` / `Alice#Secure2026`).
2. The first time, you see **Set up two-step verification** with a QR code. Install Google Authenticator or Microsoft Authenticator on your phone, choose **Scan a QR code**, and scan the screen.
3. Type the 6-digit code your phone shows and click **Finish setup and sign in**. Setup is done - the QR code is not shown again at sign-in.
4. Next time: password, then the 6-digit code from your phone.

* No phone? In the lab use `python run_secure.py code alice` (or menu option 3 in `Start_SecureDocs.bat`) to print the current code.
* **My account** can show the QR code again (password required) or **reset the authenticator** after a lost or changed phone.
* `python run_secure.py qr alice` opens the QR code in a browser (lab helper, e.g. to scan from another screen).
* Each code works only once (replay protection): if you sign in twice within 30 seconds, wait for the next code.
* Accounts created by an admin or by registration are enrolled the same way at their first sign-in.

## Roles
* **user** - uploads, organises, searches, versions and shares own documents.
* **manager** - same, plus can permanently destroy their own deleted documents.
* **auditor** - reads the audit log and verifies its hash chain; no access to document contents.
* **admin** - creates/disables accounts, assigns roles, sees the live security status; no access to document contents (least privilege).

## Security controls in the hardened build
Argon2id password hashing, TOTP multi-factor authentication (QR enrolment, one-time codes), lockout and rate limiting, My account page (change password, re-show QR after password check), deny-by-default RBAC,
per-document ACLs (view / download / edit / re-share), validated and malware-scanned uploads, AES-256-GCM envelope encryption
with per-document keys stored outside the web root, TLS, random expiring revocable share links, version history,
recycle bin with 30-day retention and permanent destruction, CSRF tokens, escaped output, strict security headers,
a hash-chained tamper-evident audit trail with CSV export, admin unlock, encrypted-document preview (text and images), and a live security status panel (audit chain, encrypted files, denied events, scanner mode).

## Tests = before/after evidence

```bash
python -m unittest -v tests.test_securedocs
```
`VulnerableTests` pass when a weakness is present; `SecureTests` pass when the control blocks it (30 checks).

## Documentation
* `docs/VULNERABILITIES.md` - the 16 weaknesses, OWASP mapping, fixes, lab workflow, known limits
* `docs/REPORT_GUIDE.md` - how to turn this project into your report (chapter outline, evidence table, screenshot checklist)
* `docs/VIVA_NOTES.md` - short explanations and likely viva questions

## Layout
```
Start_SecureDocs.bat  run_vulnerable.py  run_secure.py  requirements.txt
vulnerable/  app.py + templates              intentionally insecure
secure/      app.py db.py storage.py audit.py + templates    hardened
tools/gen_cert.py   tests/test_securedocs.py   docs/
```
Group: Shumaila Arif (68279), Hasan Ali (68276), Manahil Saleem. Instructor: Umna Iftikhar.

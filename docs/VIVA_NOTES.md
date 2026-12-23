# Viva notes

**What is envelope encryption?** Each document version gets its own random 256-bit data key (DEK). The file is encrypted with the DEK using AES-256-GCM. The DEK is then encrypted ("wrapped") with a master key and stored in the database. Stealing the database or the vault folder alone is not enough; rotating or destroying a key is cheap. Code: `secure/storage.py`, class `Vault`.

**Why AES-GCM?** It is authenticated encryption: any modification of the ciphertext fails the tag check, so tampering is detected, not just hidden. We also bind each file to its document and version through the "additional authenticated data".

**How does deny-by-default work?** `before_request` in `secure/app.py` refuses any endpoint that is not public or covered by a role policy, and every document route calls `get_doc()`, which allows only the owner or an explicit ACL entry. Failures return 404 so existence is not leaked (this stops IDOR).

**Why Argon2id and not MD5/SHA?** MD5 is fast and unsalted here, so billions of guesses per second are possible. Argon2id is deliberately memory-hard and salted per password.

**What stops malicious uploads?** Extension allow-list, content-signature check, declared MIME check, size limit, zip-bomb guard, sanitised name, random storage name, scan (ClamAV or fallback), storage outside the web root, download only as attachment.

**What makes the audit log tamper-evident?** Every row stores SHA-256(previous hash + row fields). Changing or deleting any row breaks every hash after it; the auditor's "Verify the chain" button detects that.

**How are share links safe?** 256-bit random token from the OS CSPRNG, only its SHA-256 is stored, expiry, revocation, rate limiting.

**How does MFA work?** TOTP (RFC 6238): a shared secret is stored encrypted, the app and server compute a 6-digit code from the secret and the current 30-second window.

**Can a stolen 6-digit code be reused?** No. The server stores the time-step of the last accepted code per user and rejects the same or an older step (replay protection). The QR code can be shown again only after the password is re-entered.

**Which STRIDE threat does each control answer?** Spoofing: Argon2id, MFA, sessions. Tampering: AES-GCM, versions, audit chain. Repudiation: audit log. Information disclosure: ACLs, encryption, TLS. Denial of service: size limits, rate limits. Elevation of privilege: allow-listing, parameterised queries, escaping, CSRF tokens, server-side roles.

**Honest limitations (say these before the examiner does).** Fallback malware scanner is basic; master key is a file (production would use a KMS/HSM); rate limiter is in memory; no account-recovery flow; self-signed certificate; educational scope.

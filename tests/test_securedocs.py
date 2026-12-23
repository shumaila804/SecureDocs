"""Before/after checks for the lab report. Run from the project root:  python -m unittest -v tests.test_securedocs
Every check runs against an isolated temporary copy of each app, using Flask's in-process test client."""
import io, os, shutil, sqlite3, tempfile, unittest, zipfile
import pyotp

BASE = "https://localhost"


def pdf(extra=b""):
    return b"%PDF-1.4\n1 0 obj<<>>endobj\n" + extra + b"\n%%EOF"


class SecureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from secure.app import create_app, seed
        cls.tmp = tempfile.mkdtemp()
        cls.app = create_app(cls.tmp)
        seed_out = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(seed_out):
            seed(cls.app)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.app.extensions["attempts"].clear()

    def client(self):
        return self.app.test_client()

    def token(self, c, path="/login"):
        c.get(path, base_url=BASE)
        with c.session_transaction() as s:
            s.setdefault("csrf", "t" * 32)
            return s["csrf"]

    def login(self, user, pw):
        from secure.app import current_code
        c = self.client()
        t = self.token(c)
        r = c.post("/login", data={"username": user, "password": pw, "csrf": t}, base_url=BASE)
        self.assertEqual(r.status_code, 302, r.data[:200])
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))      # tests log in repeatedly within one 30 s window,
        con.execute("UPDATE users SET last_totp=0"); con.commit(); con.close()  # so clear the replay marker (real users cannot)
        t = self.token(c, "/mfa")                      # session is rotated after step 1, so fetch a fresh token
        r = c.post("/mfa", data={"code": current_code(self.app, user), "csrf": t}, base_url=BASE)
        self.assertEqual(r.status_code, 302)
        with c.session_transaction() as s:
            c.csrf = s["csrf"]
        return c

    def upload(self, c, name="a.pdf", data=None, mime="application/pdf", title="Doc"):
        return c.post("/docs/upload", data={"csrf": c.csrf, "title": title, "folder": "HR", "description": "d",
                      "file": (io.BytesIO(data or pdf()), name, mime)}, content_type="multipart/form-data", base_url=BASE)

    # ---- authentication
    def test_login_requires_mfa_and_generic_errors(self):
        c = self.client(); t = self.token(c)
        r = c.post("/login", data={"username": "alice", "password": "wrong", "csrf": t}, base_url=BASE)
        r2 = c.post("/login", data={"username": "nobody", "password": "wrong", "csrf": t}, base_url=BASE)
        self.assertEqual((r.status_code, r2.status_code), (401, 401))
        self.assertIn(b"Sign-in failed", r.data); self.assertIn(b"Sign-in failed", r2.data)   # no enumeration
        self.assertEqual(c.get("/docs", base_url=BASE).status_code, 302)                        # deny by default

    def test_sql_injection_login_fails(self):
        c = self.client(); t = self.token(c)
        r = c.post("/login", data={"username": "alice' OR '1'='1' --", "password": "x", "csrf": t}, base_url=BASE)
        self.assertEqual(r.status_code, 401)

    def test_passwords_use_argon2id(self):
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        h = con.execute("SELECT pw_hash FROM users WHERE username='alice'").fetchone()[0]
        self.assertTrue(h.startswith("$argon2id$"))

    def test_role_cannot_be_chosen_at_registration(self):
        c = self.client(); t = self.token(c, "/register")
        c.post("/register", data={"username": "mallory", "password": "Str0ng#Passw0rd!", "role": "admin", "csrf": t}, base_url=BASE)
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        self.assertEqual(con.execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0], "user")

    def test_csrf_rejected(self):
        c = self.login("alice", "Alice#Secure2026")
        r = c.post("/docs/upload", data={"title": "x"}, base_url=BASE)
        self.assertEqual(r.status_code, 400)

    # ---- upload pipeline
    def test_upload_validation(self):
        c = self.login("alice", "Alice#Secure2026")
        for name, data, mime in [("shell.php", b"<?php ?>", "text/plain"), ("evil.exe", b"MZ....", "application/octet-stream"),
                                 ("fake.pdf", b"not really a pdf", "application/pdf"), ("../../x.pdf.php", pdf(), "application/pdf"),
                                 ("a.pdf", pdf(), "text/html"), ("e.txt", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", "text/plain")]:
            r = self.upload(c, name, data, mime)
            self.assertEqual(r.status_code, 302)
            self.assertTrue(r.headers["Location"].endswith("/docs"), name)   # bounced back, not saved
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        self.assertEqual(con.execute("SELECT COUNT(*) FROM documents WHERE title='Doc'").fetchone()[0], 0)

    def test_oversize_rejected(self):
        c = self.login("alice", "Alice#Secure2026")
        r = self.upload(c, "big.txt", b"a" * (11 * 1024 * 1024), "text/plain")
        self.assertIn(r.status_code, (302, 413))
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        self.assertEqual(con.execute("SELECT COUNT(*) FROM documents WHERE title='Doc' AND id IN (SELECT doc_id FROM versions WHERE size>10485760)").fetchone()[0], 0)

    # ---- encryption, authorisation, sharing
    def test_encrypted_at_rest_and_tamper_detected(self):
        c = self.login("alice", "Alice#Secure2026")
        secret = b"TOP-SECRET-MARKER-12345"
        r = self.upload(c, "s.txt", secret, "text/plain", title="Enc")
        doc_id = int(r.headers["Location"].rsplit("/", 1)[1])
        vault = os.path.join(self.tmp, "vault")
        files = [os.path.join(vault, f) for f in os.listdir(vault)]
        self.assertTrue(files)
        for f in files:
            self.assertNotIn(secret, open(f, "rb").read())                  # ciphertext only
        self.assertEqual(c.get("/docs/%d/download" % doc_id, base_url=BASE).data, secret)
        newest = max(files, key=os.path.getmtime)
        raw = bytearray(open(newest, "rb").read()); raw[20] ^= 1; open(newest, "wb").write(bytes(raw))
        r = c.get("/docs/%d/download" % doc_id, base_url=BASE)
        self.assertEqual(r.status_code, 500); self.assertIn(b"Integrity check failed", r.data)

    def test_idor_and_acl(self):
        a, b = self.login("alice", "Alice#Secure2026"), self.login("bob", "Bob#Secure2026")
        doc_id = int(self.upload(a, "p.pdf", pdf(), title="Private").headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(b.get("/docs/%d" % doc_id, base_url=BASE).status_code, 404)
        self.assertEqual(b.get("/docs/%d/download" % doc_id, base_url=BASE).status_code, 404)
        self.assertNotIn(("/docs/%d\"" % doc_id).encode(), b.get("/docs?q=Private", base_url=BASE).data)   # not listed in search
        a.post("/docs/%d/acl" % doc_id, data={"csrf": a.csrf, "username": "bob", "can_view": "1"}, base_url=BASE)
        self.assertEqual(b.get("/docs/%d" % doc_id, base_url=BASE).status_code, 200)
        self.assertEqual(b.get("/docs/%d/download" % doc_id, base_url=BASE).status_code, 404)   # view != download
        a.post("/docs/%d/acl/%d/revoke" % (doc_id, 4), data={"csrf": a.csrf}, base_url=BASE)
        self.assertEqual(b.get("/docs/%d" % doc_id, base_url=BASE).status_code, 404)

    def test_role_separation(self):
        adm = self.login("admin", "Admin#Secure2026"); aud = self.login("auditor", "Auditor#Secure2026")
        al = self.login("alice", "Alice#Secure2026")
        self.assertEqual(adm.get("/docs", base_url=BASE).status_code, 403)       # admins manage accounts, not content
        self.assertEqual(al.get("/admin", base_url=BASE).status_code, 403)
        self.assertEqual(al.get("/audit", base_url=BASE).status_code, 403)
        self.assertEqual(aud.get("/audit", base_url=BASE).status_code, 200)

    def test_share_links_expire_and_revoke(self):
        a = self.login("alice", "Alice#Secure2026")
        doc_id = int(self.upload(a, "s.pdf", pdf(), title="Shared").headers["Location"].rsplit("/", 1)[1])
        a.post("/docs/%d/share" % doc_id, data={"csrf": a.csrf, "hours": "2"}, base_url=BASE)
        with a.session_transaction() as s:
            link = [m for _, m in s["_flashes"] if "Share link" in m][0].split(": ", 1)[1]
        path = "/s/" + link.rsplit("/s/", 1)[1]
        anon = self.client()
        self.assertEqual(anon.get(path, base_url=BASE).status_code, 200)
        self.assertEqual(anon.get(path + "/download", base_url=BASE).status_code, 200)
        self.assertEqual(anon.get("/s/" + "A" * 43, base_url=BASE).status_code, 404)
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        con.execute("UPDATE shares SET expires_at='2000-01-01T00:00:00+00:00' WHERE doc_id=?", (doc_id,)); con.commit()
        self.assertEqual(anon.get(path, base_url=BASE).status_code, 404)                 # expired
        a.post("/docs/%d/share" % doc_id, data={"csrf": a.csrf, "hours": "2"}, base_url=BASE)
        with a.session_transaction() as s:
            link2 = [m for _, m in s["_flashes"] if "Share link" in m][-1].split(": ", 1)[1]
        p2 = "/s/" + link2.rsplit("/s/", 1)[1]
        sid = con.execute("SELECT id FROM shares WHERE doc_id=? AND revoked=0 AND expires_at>'2001' ", (doc_id,)).fetchone()[0]
        a.post("/docs/%d/share/%d/revoke" % (doc_id, sid), data={"csrf": a.csrf}, base_url=BASE)
        self.assertEqual(anon.get(p2, base_url=BASE).status_code, 404)                   # revoked

    def test_xss_is_escaped(self):
        a = self.login("alice", "Alice#Secure2026")
        self.upload(a, "x.pdf", pdf(), title="<script>alert(1)</script>")
        html = a.get("/docs", base_url=BASE).data
        self.assertNotIn(b"<script>alert(1)</script>", html); self.assertIn(b"&lt;script&gt;", html)

    def test_retention_and_destroy(self):
        m = self.login("manager", "Manager#Secure2026")
        doc_id = int(self.upload(m, "r.pdf", pdf(), title="Retain").headers["Location"].rsplit("/", 1)[1])
        m.post("/docs/%d/delete" % doc_id, data={"csrf": m.csrf}, base_url=BASE)
        self.assertEqual(m.get("/docs/%d" % doc_id, base_url=BASE).status_code, 404)
        m.post("/docs/%d/restore" % doc_id, data={"csrf": m.csrf}, base_url=BASE)
        self.assertEqual(m.get("/docs/%d" % doc_id, base_url=BASE).status_code, 200)
        m.post("/docs/%d/delete" % doc_id, data={"csrf": m.csrf}, base_url=BASE)
        m.post("/docs/%d/destroy" % doc_id, data={"csrf": m.csrf}, base_url=BASE)
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        self.assertEqual(con.execute("SELECT COUNT(*) FROM documents WHERE id=?", (doc_id,)).fetchone()[0], 0)

    def test_audit_chain_detects_tampering_and_has_no_secrets(self):
        from secure import audit, db as dbm
        self.login("alice", "Alice#Secure2026")          # make sure the log has entries
        con = dbm.connect(os.path.join(self.tmp, "securedocs.db"))
        self.assertTrue(audit.verify(con)[0])
        dump = " ".join(" ".join(str(x) for x in r) for r in con.execute("SELECT * FROM audit"))
        self.assertNotIn("Alice#Secure2026", dump); self.assertNotIn("TOP-SECRET-MARKER", dump)
        con.execute("UPDATE audit SET action='nothing_happened' WHERE id=(SELECT MIN(id) FROM audit)")
        self.assertFalse(audit.verify(con)[0])
        con.close()

    def test_every_page_renders_for_each_role(self):
        pages = {"alice": ["/docs", "/docs/trash", "/docs/2", "/account"], "manager": ["/docs", "/docs/trash", "/account"],
                 "admin": ["/admin", "/account"], "auditor": ["/audit", "/account"]}
        pw = {"alice": "Alice#Secure2026", "manager": "Manager#Secure2026", "admin": "Admin#Secure2026", "auditor": "Auditor#Secure2026"}
        for user, paths in pages.items():
            c = self.login(user, pw[user])
            for path in paths:
                r = c.get(path, base_url=BASE)
                self.assertEqual(r.status_code, 200, (user, path))
        self.assertIn(b"Project Budget 2026", self.login("bob", "Bob#Secure2026").get("/docs", base_url=BASE).data)   # shared by seed ACL

    def test_first_login_enrolment_by_qr_and_reset(self):
        from secure.app import current_code
        c0 = self.client(); t = self.token(c0, "/register")
        r = c0.post("/register", data={"username": "newbie", "password": "Fr3sh#Passw0rd!", "csrf": t}, base_url=BASE)
        self.assertEqual(r.status_code, 302)                                      # no secret shown at registration
        def step1():
            c = self.client(); t = self.token(c)
            c.post("/login", data={"username": "newbie", "password": "Fr3sh#Passw0rd!", "csrf": t}, base_url=BASE)
            return c
        c = step1()
        page = c.get("/mfa", base_url=BASE).data
        self.assertIn(b'class="qr"', page); self.assertIn(b"Set up two-step verification", page)
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        t = self.token(c, "/mfa")
        bad = c.post("/mfa", data={"code": "000000", "csrf": t}, base_url=BASE)
        self.assertEqual(bad.status_code, 200); self.assertEqual(con.execute("SELECT mfa_confirmed FROM users WHERE username='newbie'").fetchone()[0], 0)
        r = c.post("/mfa", data={"code": current_code(self.app, "newbie"), "csrf": t}, base_url=BASE)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(con.execute("SELECT mfa_confirmed FROM users WHERE username='newbie'").fetchone()[0], 1)
        con.execute("UPDATE users SET last_totp=0"); con.commit()
        self.assertNotIn(b'class="qr"', step1().get("/mfa", base_url=BASE).data)   # QR is never shown again at sign-in
        c = self.login("newbie", "Fr3sh#Passw0rd!")                                  # reset the authenticator
        self.assertEqual(c.post("/account/mfa/reset", data={"password": "wrong", "csrf": c.csrf}, base_url=BASE).status_code, 302)
        self.assertEqual(con.execute("SELECT mfa_confirmed FROM users WHERE username='newbie'").fetchone()[0], 1)
        c.post("/account/mfa/reset", data={"password": "Fr3sh#Passw0rd!", "csrf": c.csrf}, base_url=BASE)
        self.assertEqual(con.execute("SELECT mfa_confirmed FROM users WHERE username='newbie'").fetchone()[0], 0)
        self.assertEqual(c.get("/docs", base_url=BASE).status_code, 302)           # signed out
        self.assertIn(b'class="qr"', step1().get("/mfa", base_url=BASE).data)       # new QR at next sign-in

    def test_totp_code_cannot_be_replayed(self):
        from secure.app import current_code
        self.login("bob", "Bob#Secure2026")
        c = self.client(); t = self.token(c)
        c.post("/login", data={"username": "bob", "password": "Bob#Secure2026", "csrf": t}, base_url=BASE)
        t = self.token(c, "/mfa")
        r = c.post("/mfa", data={"code": current_code(self.app, "bob"), "csrf": t}, base_url=BASE)
        self.assertEqual(r.status_code, 200); self.assertIn(b"already used", r.data)

    def test_account_page_qr_requires_password_and_password_change(self):
        c0 = self.client(); t = self.token(c0, "/register")
        c0.post("/register", data={"username": "pwuser", "password": "Old#Passw0rd!xx", "csrf": t}, base_url=BASE)
        c = self.login("pwuser", "Old#Passw0rd!xx")
        self.assertEqual(c.get("/account", base_url=BASE).status_code, 200)
        r = c.post("/account/mfa", data={"password": "wrong", "csrf": c.csrf}, base_url=BASE)
        self.assertEqual(r.status_code, 302)                                              # refused, back to account page
        r = c.post("/account/mfa", data={"password": "Old#Passw0rd!xx", "csrf": c.csrf}, base_url=BASE)
        self.assertIn(b'class="qr"', r.data)
        bad = c.post("/account/password", data={"current": "nope", "new": "New#Passw0rd!yy", "csrf": c.csrf}, base_url=BASE)
        weak = c.post("/account/password", data={"current": "Old#Passw0rd!xx", "new": "short", "csrf": c.csrf}, base_url=BASE)
        ok = c.post("/account/password", data={"current": "Old#Passw0rd!xx", "new": "New#Passw0rd!yy", "csrf": c.csrf}, base_url=BASE)
        self.assertTrue(all(x.status_code == 302 for x in (bad, weak, ok)))
        self.login("pwuser", "New#Passw0rd!yy")                                            # new password works with MFA

    def test_preview_export_and_unlock(self):
        a = self.login("alice", "Alice#Secure2026")
        d1 = int(self.upload(a, "n.txt", b"hello preview text", "text/plain", title="Prev").headers["Location"].rsplit("/", 1)[1])
        self.assertIn(b"hello preview text", a.get("/docs/%d" % d1, base_url=BASE).data)
        png = b"\x89PNG\r\n\x1a\n" + b"0" * 40
        d2 = int(self.upload(a, "i.png", png, "image/png", title="Img").headers["Location"].rsplit("/", 1)[1])
        r = a.get("/docs/%d/preview" % d2, base_url=BASE)
        self.assertEqual((r.status_code, r.mimetype), (200, "image/png"))
        self.assertEqual(a.get("/docs/%d/preview" % d1, base_url=BASE).status_code, 404)  # only images use this route
        aud = self.login("auditor", "Auditor#Secure2026")
        r = aud.get("/audit/export.csv", base_url=BASE)
        self.assertEqual(r.mimetype, "text/csv"); self.assertIn(b"login_ok", r.data)
        self.assertEqual(a.get("/audit/export.csv", base_url=BASE).status_code, 403)
        c = self.client()
        for _ in range(5):
            t = self.token(c); c.post("/login", data={"username": "bob", "password": "bad", "csrf": t}, base_url=BASE)
        con = sqlite3.connect(os.path.join(self.tmp, "securedocs.db"))
        self.assertIsNotNone(con.execute("SELECT locked_until FROM users WHERE username='bob'").fetchone()[0])
        adm = self.login("admin", "Admin#Secure2026")
        bob_id = con.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
        adm.post("/admin/users/%d/unlock" % bob_id, data={"csrf": adm.csrf}, base_url=BASE)
        self.assertIsNone(con.execute("SELECT locked_until FROM users WHERE username='bob'").fetchone()[0])

    def test_security_headers_and_cookie_flags(self):
        r = self.client().get("/login", base_url=BASE)
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        cookie = r.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie); self.assertIn("Secure", cookie); self.assertIn("SameSite=Lax", cookie)


class VulnerableTests(unittest.TestCase):
    """These PASS when the weakness is present - they document the 'before' evidence."""
    @classmethod
    def setUpClass(cls):
        import vulnerable.app as v
        cls.tmp = tempfile.mkdtemp()
        v.DB, v.UPLOADS, v.LOG = [os.path.join(cls.tmp, "v.db"), os.path.join(cls.tmp, "up"), os.path.join(cls.tmp, "app.log")]
        cls.v = v
        cls.app = v.create_app()
        v.init(cls.app)
        cls.app.testing = False

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def login(self, u, p):
        c = self.app.test_client()
        c.post("/login", data={"username": u, "password": p})
        return c

    def test_sqli_login_bypass(self):
        c = self.login("alice' --", "anything")
        self.assertIn(b"Documents", c.get("/").data)

    def test_idor_reads_other_users_document(self):
        c = self.login("bob", "bob123")
        self.assertIn(b"CONFIDENTIAL EMPLOYMENT CONTRACT", c.get("/download/1").data)

    def test_search_returns_everyones_documents(self):
        c = self.login("bob", "bob123")
        self.assertIn(b"Employment Contract", c.get("/?q=Contract").data)

    def test_md5_unsalted_passwords(self):
        con = sqlite3.connect(self.v.DB)
        self.assertEqual(con.execute("SELECT password FROM users WHERE username='alice'").fetchone()[0], self.v.md5("alice123"))

    def test_stored_xss_rendered_unescaped(self):
        c = self.login("bob", "bob123")
        c.post("/upload", data={"title": "<script>alert(1)</script>", "description": "d", "folder": "x",
                                "file": (io.BytesIO(b"hi"), "h.txt")}, content_type="multipart/form-data")
        self.assertIn(b"<script>alert(1)</script>", c.get("/").data)

    def test_unrestricted_upload_and_traversal(self):
        c = self.login("bob", "bob123")
        c.post("/upload", data={"title": "t", "description": "d", "filename": "../escaped.txt",
                                "file": (io.BytesIO(b"x"), "x.php")}, content_type="multipart/form-data")
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "escaped.txt")))       # written OUTSIDE the uploads folder
        self.assertIn(b"CONFIDENTIAL", c.get("/files?name=alice_contract.txt").data)

    def test_predictable_share_token(self):
        self.assertIn(b"PAYROLL", self.app.test_client().get("/s/" + self.v.md5("2")).data)

    def test_privilege_escalation_and_no_authz_on_admin(self):
        c = self.login("bob", "bob123")
        self.assertEqual(c.get("/admin").status_code, 200)
        c.get("/admin/role?id=3&role=admin")
        self.assertIn(b"admin", c.get("/admin").data)

    def test_csrf_delete_via_get_and_verbose_errors(self):
        c = self.login("bob", "bob123")
        self.assertEqual(c.get("/doc/99/delete").status_code, 302)   # no token, no owner check, works via GET
        self.assertIn(b"Traceback", c.get("/files?name=missing.bin").data)

    def test_credentials_in_log(self):
        self.login("alice", "alice123")
        self.assertIn("password=alice123", open(self.v.LOG).read())


if __name__ == "__main__":
    unittest.main(verbosity=2)

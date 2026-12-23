"""SecureDocs - HARDENED build (Flask + SQLite).
Controls: Argon2id, TOTP MFA, deny-by-default RBAC + per-document ACLs, parameterised SQL,
autoescaped templates, CSRF tokens, validated + scanned uploads, AES-256-GCM envelope
encryption outside the web root, random expiring share links, hash-chained audit log."""
import io, os, re, sys, csv, time, secrets, hashlib, hmac, shutil
import qrcode, qrcode.image.svg
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from flask import (Flask, g, request, session, redirect, url_for, render_template, flash, abort, send_file, Response)
from werkzeug.utils import secure_filename
from . import db as dbm, audit, storage

ph = PasswordHasher()                       # Argon2id by default
DUMMY_HASH = ph.hash("dummy-password-for-timing")
ROLES = ("user", "manager", "auditor", "admin")
RETENTION_DAYS = 30
PUBLIC = {"login", "register", "mfa", "shared_view", "shared_download", "static"}
# Deny-by-default policy: endpoint prefix -> roles allowed. Unlisted endpoints are refused.
POLICY = [("docs_", {"user", "manager"}), ("admin_", {"admin"}), ("audit_", {"auditor"}),
          ("logout", set(ROLES)), ("home", set(ROLES)), ("account_", set(ROLES))]
PERM_COL = {"view": "can_view", "download": "can_download", "edit": "can_edit", "share": "can_share"}


def utcnow():
    return datetime.now(timezone.utc)


def iso(t):
    return t.isoformat(timespec="seconds")


def create_app(data_dir=None):
    app = Flask(__name__)
    data_dir = data_dir or os.environ.get("SECUREDOCS_DATA") or os.path.join(os.path.dirname(__file__), "instance")
    os.makedirs(data_dir, exist_ok=True)
    app.config.update(
        DATA_DIR=data_dir, DB_PATH=os.path.join(data_dir, "securedocs.db"),
        MAX_CONTENT_LENGTH=storage.MAX_BYTES + 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30))
    key_path = os.path.join(data_dir, "secret.key")
    if not os.path.exists(key_path):
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    app.secret_key = open(key_path).read().strip()
    dbm.init_db(app.config["DB_PATH"])
    vault = storage.Vault(data_dir)
    app.extensions["vault"] = vault
    attempts = defaultdict(deque)
    app.extensions["attempts"] = attempts
    app.teardown_appcontext(dbm.close_db)

    # ---------------------------------------------------------------- helpers
    def ip():
        return request.remote_addr or ""

    def log(action, target="", outcome="ok", username=None):
        audit.record(dbm.get_db(), g.get("user"), action, target, outcome, ip(), username)

    def throttle(key, limit=8, window=300):
        now, q = time.time(), attempts[key]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf"] = csrf_token

    def strong_password(pw):
        return (len(pw) >= 12 and re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw)
                and re.search(r"\d", pw) and re.search(r"[^A-Za-z0-9]", pw))

    def make_user(username, password, role="user"):
        secret = pyotp.random_base32()
        con = dbm.get_db()
        con.execute("INSERT INTO users(username,pw_hash,role,totp_enc,created_at) VALUES(?,?,?,?,?)",
                    (username, ph.hash(password), role, vault.wrap_secret(secret), iso(utcnow())))
        return secret

    def can(doc, action):
        """Ownership or explicit ACL grant. Anything else is denied."""
        u = g.user
        if doc["owner_id"] == u["id"]:
            return True
        row = dbm.get_db().execute("SELECT * FROM acl WHERE doc_id=? AND user_id=?", (doc["id"], u["id"])).fetchone()
        return bool(row and row[PERM_COL[action]])

    def get_doc(doc_id, action="view", include_deleted=False):
        """Fetch a document the current user may access; otherwise 404 (no existence leak)."""
        doc = dbm.get_db().execute("SELECT d.*, u.username AS owner FROM documents d JOIN users u ON u.id=d.owner_id"
                                   " WHERE d.id=?", (doc_id,)).fetchone()
        if doc is None or (doc["deleted_at"] and not include_deleted) or not can(doc, action):
            log("access_denied", "doc:%s:%s" % (doc_id, action), "denied")
            abort(404)
        return doc

    def current_version(doc):
        return dbm.get_db().execute("SELECT * FROM versions WHERE doc_id=? AND version_no=?",
                                    (doc["id"], doc["current_version"])).fetchone()

    def decrypt_version(ver):
        try:
            return vault.open(ver["stored_name"], ver["wrapped_dek"], ver["doc_id"], ver["version_no"], ver["sha256"])
        except storage.IntegrityError:
            log("integrity_failure", "doc:%s:v%s" % (ver["doc_id"], ver["version_no"]), "failed")
            abort(500, "Integrity check failed: this file was modified or is damaged.")

    def send_plain(data, name):
        return send_file(io.BytesIO(data), as_attachment=True, download_name=secure_filename(name) or "download",
                         mimetype="application/octet-stream")

    def store_version(doc_id, version_no, fs):
        name, data = storage.validate_upload(fs)
        storage.scan(data)
        stored, wrapped, sha = vault.seal(data, doc_id, version_no)
        dbm.get_db().execute(
            "INSERT INTO versions(doc_id,version_no,orig_name,stored_name,size,sha256,wrapped_dek,uploaded_by,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)", (doc_id, version_no, name, stored, len(data), sha, wrapped, g.user["id"], iso(utcnow())))

    def purge_expired():
        con = dbm.get_db()
        cutoff = iso(utcnow() - timedelta(days=RETENTION_DAYS))
        for d in con.execute("SELECT id FROM documents WHERE deleted_at IS NOT NULL AND deleted_at < ?", (cutoff,)).fetchall():
            destroy_doc(d["id"])

    def destroy_doc(doc_id):
        con = dbm.get_db()
        with dbm.tx(con):
            for v in con.execute("SELECT stored_name FROM versions WHERE doc_id=?", (doc_id,)).fetchall():
                vault.destroy(v["stored_name"])          # key + ciphertext gone: data unrecoverable
            for t in ("shares", "acl", "versions"):
                con.execute("DELETE FROM %s WHERE doc_id=?" % t, (doc_id,))
            con.execute("DELETE FROM documents WHERE id=?", (doc_id,))

    def verify_totp(u, code):
        """Returns 'ok', 'replay' (code already used) or 'bad'. A code can be used only once."""
        totp, now = pyotp.TOTP(vault.unwrap_secret(u["totp_enc"])), int(time.time()) // 30
        for step in (now - 1, now, now + 1):
            if hmac.compare_digest(totp.at(step * 30), code):
                if step <= u["last_totp"]:
                    return "replay"
                dbm.get_db().execute("UPDATE users SET last_totp=? WHERE id=?", (step, u["id"]))
                return "ok"
        return "bad"

    def password_ok(u, pw):
        try:
            ph.verify(u["pw_hash"], pw)
            return True
        except (VerifyMismatchError, InvalidHashError):
            return False

    def _size(n):
        n = n or 0
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024 or unit == "GB":
                return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
            n /= 1024

    app.jinja_env.filters["size"] = _size
    app.jinja_env.filters["ext"] = lambda name: (name or "file").rsplit(".", 1)[-1].lower()[:5]

    def qr_svg(uri):
        buf = io.BytesIO()
        qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8).save(buf)
        return buf.getvalue().decode()

    def security_status():
        con = dbm.get_db()
        ok, _bad, n = audit.verify(con)
        now = iso(utcnow())
        return dict(
            chain_ok=ok, chain_n=n, tls=request.is_secure,
            users=con.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            locked=con.execute("SELECT COUNT(*) FROM users WHERE locked_until > ?", (now,)).fetchone()[0],
            encrypted=len(os.listdir(vault.dir)),
            denied24=con.execute("SELECT COUNT(*) FROM audit WHERE outcome='denied' AND ts > ?", (iso(utcnow() - timedelta(hours=24)),)).fetchone()[0],
            scanner="ClamAV" if (shutil.which("clamdscan") or shutil.which("clamscan")) else "built-in fallback")

    # ---------------------------------------------------------------- request pipeline
    @app.before_request
    def gate():
        g.user = None
        uid = session.get("uid")
        if uid:
            u = dbm.get_db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
            if u:
                g.user = u
            else:
                session.clear()
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token") or ""
            if not hmac.compare_digest(sent, session.get("csrf", "x")):
                log("csrf_rejected", request.path, "denied")
                abort(400, "Security token missing or expired. Reload the page and try again.")
        ep = request.endpoint or ""
        if ep in PUBLIC:
            return
        if g.user is None:
            return redirect(url_for("login"))
        for prefix, roles in POLICY:
            if ep.startswith(prefix):
                if g.user["role"] in roles:
                    return
                log("role_denied", ep, "denied")
                abort(403)
        abort(403)                                      # unlisted endpoint => deny

    @app.after_request
    def headers(resp):
        resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self'; frame-ancestors 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(429)
    @app.errorhandler(500)
    def err(e):
        code = getattr(e, "code", 500)
        msg = {403: "You do not have permission to do that.", 404: "That page or document was not found.",
               413: "That upload is too large.", 429: "Too many attempts. Wait a few minutes and try again."}.get(code)
        msg = msg or (e.description if code in (400, 500) and isinstance(getattr(e, "description", None), str) else "Something went wrong.")
        return render_template("error.html", code=code, msg=msg), code

    # ---------------------------------------------------------------- accounts
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            if not throttle(("register", ip()), 10, 3600):
                abort(429)
            u, pw = request.form.get("username", "").strip().lower(), request.form.get("password", "")
            if not re.fullmatch(r"[a-z0-9_.-]{3,32}", u):
                flash("Username must be 3-32 characters: letters, digits, dot, dash or underscore.", "error")
            elif not strong_password(pw):
                flash("Password needs 12+ characters with upper and lower case, a digit and a symbol.", "error")
            elif dbm.get_db().execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                flash("That username is taken.", "error")
            else:
                make_user(u, pw, "user")                  # role is NEVER read from the request
                log("register", u, username=u)
                flash("Account created. Sign in - you will scan a QR code to set up two-step verification.", "ok")
                return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            if not throttle(("login", ip())):
                log("login_throttled", "", "denied")
                abort(429)
            uname, pw = request.form.get("username", "").strip().lower()[:64], request.form.get("password", "")
            con = dbm.get_db()
            u = con.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
            locked = bool(u and u["locked_until"] and u["locked_until"] > iso(utcnow()))
            ok = False
            try:
                ph.verify(u["pw_hash"] if u else DUMMY_HASH, pw)
                ok = bool(u) and not locked and bool(u["active"])
            except (VerifyMismatchError, InvalidHashError):
                pass
            if not ok:
                if u and not locked:
                    n = u["failed"] + 1
                    until = iso(utcnow() + timedelta(minutes=5)) if n >= 5 else None
                    con.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?", (0 if until else n, until, u["id"]))
                log("login_failed", "", "denied", username=uname)
                flash("Sign-in failed. Check your details and try again.", "error")   # generic: no user enumeration
                return render_template("login.html"), 401
            con.execute("UPDATE users SET failed=0, locked_until=NULL WHERE id=?", (u["id"],))
            session.clear()
            session["pre_mfa"], session["pre_mfa_at"] = u["id"], time.time()
            return redirect(url_for("mfa"))
        return render_template("login.html")

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        uid = session.get("pre_mfa")
        if not uid or time.time() - session.get("pre_mfa_at", 0) > 300:
            session.clear()
            return redirect(url_for("login"))
        con = dbm.get_db()
        u = con.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
        if u is None:
            session.clear()
            return redirect(url_for("login"))
        if request.method == "POST":
            if not throttle(("mfa", ip()), 6, 300):
                abort(429)
            code = re.sub(r"\s", "", request.form.get("code", ""))
            result = verify_totp(u, code) if re.fullmatch(r"\d{6}", code) else "bad"
            if result == "ok":
                first_time = not u["mfa_confirmed"]
                if first_time:
                    con.execute("UPDATE users SET mfa_confirmed=1 WHERE id=?", (u["id"],))
                session.clear()                            # fresh session id => no fixation
                session["uid"], session["csrf"] = u["id"], secrets.token_urlsafe(32)
                session.permanent = True
                g.user = u
                if first_time:
                    log("mfa_enrolled")
                    flash("Two-step verification is now active on your account.", "ok")
                log("login_ok")
                return redirect(url_for("home"))
            log("mfa_failed" if result == "bad" else "mfa_replay", "", "denied", username=u["username"])
            flash("That code was already used. Wait for the next one." if result == "replay" else "That code was not accepted.", "error")
        if not u["mfa_confirmed"]:      # first sign-in: show the QR code until the first code has been verified
            secret = vault.unwrap_secret(u["totp_enc"])
            uri = pyotp.TOTP(secret).provisioning_uri(name=u["username"], issuer_name="SecureDocs")
            return render_template("mfa.html", enroll=True, qr=qr_svg(uri), secret=secret)
        return render_template("mfa.html", enroll=False)

    @app.post("/logout")
    def logout():
        log("logout")
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    def home():
        target = {"admin": "admin_home", "auditor": "audit_log"}.get(g.user["role"], "docs_index")
        return redirect(url_for(target))

    # ---------------------------------------------------------------- documents
    @app.get("/docs")
    def docs_index():
        q, folder = request.args.get("q", "").strip()[:80], request.args.get("folder", "").strip()[:60]
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = dbm.get_db().execute(
            "SELECT d.*, u.username AS owner,"
            " (SELECT orig_name FROM versions v WHERE v.doc_id=d.id AND v.version_no=d.current_version) AS fname,"
            " (SELECT size FROM versions v WHERE v.doc_id=d.id AND v.version_no=d.current_version) AS fsize"
            " FROM documents d JOIN users u ON u.id=d.owner_id LEFT JOIN acl a ON a.doc_id=d.id AND a.user_id=?"
            " WHERE d.deleted_at IS NULL AND (d.owner_id=? OR a.can_view=1)"
            " AND (d.title LIKE ? ESCAPE '\\' OR d.description LIKE ? ESCAPE '\\')"
            " AND (?='' OR d.folder=?) ORDER BY d.id DESC",
            (g.user["id"], g.user["id"], like, like, folder, folder)).fetchall()
        folders = [r[0] for r in dbm.get_db().execute(
            "SELECT DISTINCT d.folder FROM documents d LEFT JOIN acl a ON a.doc_id=d.id AND a.user_id=?"
            " WHERE d.deleted_at IS NULL AND (d.owner_id=? OR a.can_view=1) ORDER BY 1", (g.user["id"], g.user["id"]))]
        con, uid = dbm.get_db(), g.user["id"]
        stats = dict(
            mine=con.execute("SELECT COUNT(*) FROM documents WHERE owner_id=? AND deleted_at IS NULL", (uid,)).fetchone()[0],
            shared=con.execute("SELECT COUNT(*) FROM acl a JOIN documents d ON d.id=a.doc_id WHERE a.user_id=? AND a.can_view=1 AND d.deleted_at IS NULL", (uid,)).fetchone()[0],
            bytes=con.execute("SELECT COALESCE(SUM(v.size),0) FROM versions v JOIN documents d ON d.id=v.doc_id WHERE d.owner_id=? AND d.deleted_at IS NULL", (uid,)).fetchone()[0],
            links=con.execute("SELECT COUNT(*) FROM shares s JOIN documents d ON d.id=s.doc_id WHERE d.owner_id=? AND s.revoked=0 AND s.expires_at>?", (uid, iso(utcnow()))).fetchone()[0])
        return render_template("dashboard.html", docs=rows, q=q, folder=folder, folders=folders, stats=stats)

    @app.post("/docs/upload")
    def docs_upload():
        title = request.form.get("title", "").strip()[:120]
        desc = request.form.get("description", "").strip()[:500]
        folder = request.form.get("folder", "General").strip()[:60] or "General"
        fs = request.files.get("file")
        if not title or fs is None:
            flash("Add a title and choose a file.", "error")
            return redirect(url_for("docs_index"))
        con = dbm.get_db()
        try:
            with dbm.tx(con):
                cur = con.execute("INSERT INTO documents(owner_id,title,description,folder,created_at) VALUES(?,?,?,?,?)",
                                  (g.user["id"], title, desc, folder, iso(utcnow())))
                doc_id = cur.lastrowid
                store_version(doc_id, 1, fs)
        except storage.UploadError as e:
            log("upload_rejected", title[:60], "denied")
            flash(str(e), "error")
            return redirect(url_for("docs_index"))
        log("upload", "doc:%d:v1" % doc_id)
        flash("Document uploaded and encrypted.", "ok")
        return redirect(url_for("docs_view", doc_id=doc_id))

    @app.get("/docs/<int:doc_id>")
    def docs_view(doc_id):
        doc = get_doc(doc_id, "view")
        con = dbm.get_db()
        is_owner = doc["owner_id"] == g.user["id"]
        versions = con.execute("SELECT v.*, u.username AS uploader FROM versions v JOIN users u ON u.id=v.uploaded_by"
                               " WHERE doc_id=? ORDER BY version_no DESC", (doc_id,)).fetchall()
        acls = con.execute("SELECT a.*, u.username FROM acl a JOIN users u ON u.id=a.user_id WHERE doc_id=?", (doc_id,)).fetchall() if is_owner else []
        shares = con.execute("SELECT * FROM shares WHERE doc_id=? ORDER BY id DESC", (doc_id,)).fetchall() if can(doc, "share") else []
        activity = con.execute("SELECT ts, username, action, outcome FROM audit WHERE target=? OR target LIKE ? OR target LIKE ?"
                               " ORDER BY id DESC LIMIT 8", ("doc:%d" % doc_id, "doc:%d:%%" % doc_id, "doc:%d (%%" % doc_id)).fetchall() if is_owner else []
        cur = current_version(doc)
        ext, preview = cur["orig_name"].rsplit(".", 1)[-1].lower(), None
        if can(doc, "download"):
            if ext in ("txt", "csv") and cur["size"] <= 200000:
                preview = ("text", decrypt_version(cur).decode("utf-8", "replace")[:3000])
            elif ext in ("png", "jpg", "jpeg"):
                preview = ("image", None)
        log("view", "doc:%d" % doc_id)
        return render_template("doc.html", preview=preview, doc=doc, versions=versions, acls=acls, shares=shares, now=iso(utcnow()), activity=activity,
                               is_owner=is_owner, perms={a: can(doc, a) for a in PERM_COL})

    @app.get("/docs/<int:doc_id>/download")
    def docs_download(doc_id):
        doc = get_doc(doc_id, "download")
        vno = request.args.get("v", type=int) or doc["current_version"]
        ver = dbm.get_db().execute("SELECT * FROM versions WHERE doc_id=? AND version_no=?", (doc_id, vno)).fetchone()
        if ver is None:
            abort(404)
        data = decrypt_version(ver)
        log("download", "doc:%d:v%d" % (doc_id, vno))
        return send_plain(data, ver["orig_name"])

    @app.get("/docs/<int:doc_id>/preview")
    def docs_preview(doc_id):
        doc = get_doc(doc_id, "download")
        ver = current_version(doc)
        mime = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg"}.get(ver["orig_name"].rsplit(".", 1)[-1].lower())
        if mime is None:
            abort(404)
        resp = send_file(io.BytesIO(decrypt_version(ver)), mimetype=mime)     # magic bytes were verified at upload
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        return resp

    @app.post("/docs/<int:doc_id>/edit")
    def docs_edit(doc_id):
        doc = get_doc(doc_id, "edit")
        title = request.form.get("title", "").strip()[:120] or doc["title"]
        dbm.get_db().execute("UPDATE documents SET title=?, description=?, folder=? WHERE id=?",
                             (title, request.form.get("description", "").strip()[:500],
                              request.form.get("folder", "").strip()[:60] or "General", doc_id))
        log("edit_metadata", "doc:%d" % doc_id)
        return redirect(url_for("docs_view", doc_id=doc_id))

    @app.post("/docs/<int:doc_id>/version")
    def docs_new_version(doc_id):
        doc = get_doc(doc_id, "edit")
        fs = request.files.get("file")
        if fs is None:
            abort(400, "Choose a file.")
        con = dbm.get_db()
        try:
            with dbm.tx(con):
                vno = doc["current_version"] + 1
                store_version(doc_id, vno, fs)
                con.execute("UPDATE documents SET current_version=? WHERE id=?", (vno, doc_id))
        except storage.UploadError as e:
            log("upload_rejected", "doc:%d" % doc_id, "denied")
            flash(str(e), "error")
            return redirect(url_for("docs_view", doc_id=doc_id))
        log("new_version", "doc:%d:v%d" % (doc_id, vno))
        flash("Version %d saved." % vno, "ok")
        return redirect(url_for("docs_view", doc_id=doc_id))

    # ---- access control lists
    @app.post("/docs/<int:doc_id>/acl")
    def docs_acl_grant(doc_id):
        doc = get_doc(doc_id, "view")
        is_owner = doc["owner_id"] == g.user["id"]
        if not is_owner and not can(doc, "share"):
            abort(404)
        target = dbm.get_db().execute("SELECT id, role FROM users WHERE username=? AND active=1",
                                      (request.form.get("username", "").strip().lower(),)).fetchone()
        if target is None or target["id"] == doc["owner_id"] or target["role"] not in ("user", "manager"):
            flash("No eligible user with that username.", "error")
            return redirect(url_for("docs_view", doc_id=doc_id))
        f = lambda k: 1 if request.form.get(k) else 0
        view, dl, edit, share = f("can_view"), f("can_download"), f("can_edit"), f("can_share")
        if not is_owner:
            edit = share = 0                              # re-sharers cannot grant more than view/download
        view = 1 if (dl or edit or share) else view
        if not view:
            flash("Choose at least one permission.", "error")
            return redirect(url_for("docs_view", doc_id=doc_id))
        dbm.get_db().execute("INSERT INTO acl(doc_id,user_id,can_view,can_download,can_edit,can_share) VALUES(?,?,?,?,?,?)"
                             " ON CONFLICT(doc_id,user_id) DO UPDATE SET can_view=excluded.can_view,"
                             " can_download=excluded.can_download, can_edit=excluded.can_edit, can_share=excluded.can_share",
                             (doc_id, target["id"], view, dl, edit, share))
        log("acl_grant", "doc:%d:user:%d" % (doc_id, target["id"]))
        flash("Access updated.", "ok")
        return redirect(url_for("docs_view", doc_id=doc_id))

    @app.post("/docs/<int:doc_id>/acl/<int:user_id>/revoke")
    def docs_acl_revoke(doc_id, user_id):
        doc = get_doc(doc_id, "view")
        if doc["owner_id"] != g.user["id"]:
            abort(404)
        dbm.get_db().execute("DELETE FROM acl WHERE doc_id=? AND user_id=?", (doc_id, user_id))
        log("acl_revoke", "doc:%d:user:%d" % (doc_id, user_id))
        return redirect(url_for("docs_view", doc_id=doc_id))

    # ---- share links (only the SHA-256 of the token is stored)
    @app.post("/docs/<int:doc_id>/share")
    def docs_share(doc_id):
        doc = get_doc(doc_id, "share")
        hours = min(max(request.form.get("hours", 24, type=int), 1), 168)
        token = secrets.token_urlsafe(32)                       # 256 bits from the OS CSPRNG
        dbm.get_db().execute("INSERT INTO shares(doc_id,token_hash,expires_at,created_by,created_at) VALUES(?,?,?,?,?)",
                             (doc_id, hashlib.sha256(token.encode()).hexdigest(), iso(utcnow() + timedelta(hours=hours)),
                              g.user["id"], iso(utcnow())))
        log("share_create", "doc:%d (%dh)" % (doc_id, hours))
        flash("Share link (shown once): " + url_for("shared_view", token=token, _external=True), "ok")
        return redirect(url_for("docs_view", doc_id=doc_id))

    @app.post("/docs/<int:doc_id>/share/<int:share_id>/revoke")
    def docs_share_revoke(doc_id, share_id):
        doc = get_doc(doc_id, "share")
        dbm.get_db().execute("UPDATE shares SET revoked=1 WHERE id=? AND doc_id=?", (share_id, doc["id"]))
        log("share_revoke", "doc:%d:share:%d" % (doc_id, share_id))
        return redirect(url_for("docs_view", doc_id=doc_id))

    def resolve_share(token):
        if not throttle(("share", ip()), 30, 300):
            abort(429)
        s = dbm.get_db().execute("SELECT * FROM shares WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not s or s["revoked"] or s["expires_at"] < iso(utcnow()):
            log("share_denied", "", "denied", username="external")
            abort(404)
        doc = dbm.get_db().execute("SELECT * FROM documents WHERE id=? AND deleted_at IS NULL", (s["doc_id"],)).fetchone()
        if not doc:
            abort(404)
        return s, doc

    @app.get("/s/<token>")
    def shared_view(token):
        s, doc = resolve_share(token)
        return render_template("shared.html", doc=doc, token=token, expires=s["expires_at"])

    @app.get("/s/<token>/download")
    def shared_download(token):
        s, doc = resolve_share(token)
        ver = current_version(doc)
        data = decrypt_version(ver)
        log("share_download", "doc:%d" % doc["id"], username="external")
        return send_plain(data, ver["orig_name"])

    # ---- retention
    @app.post("/docs/<int:doc_id>/delete")
    def docs_delete(doc_id):
        doc = get_doc(doc_id, "view")
        if doc["owner_id"] != g.user["id"]:
            abort(404)
        dbm.get_db().execute("UPDATE documents SET deleted_at=? WHERE id=?", (iso(utcnow()), doc_id))
        dbm.get_db().execute("UPDATE shares SET revoked=1 WHERE doc_id=?", (doc_id,))
        log("delete_soft", "doc:%d" % doc_id)
        flash("Moved to the recycle bin. It is kept for %d days." % RETENTION_DAYS, "ok")
        return redirect(url_for("docs_index"))

    @app.get("/docs/trash")
    def docs_trash():
        purge_expired()
        rows = dbm.get_db().execute("SELECT * FROM documents WHERE owner_id=? AND deleted_at IS NOT NULL ORDER BY deleted_at DESC",
                                    (g.user["id"],)).fetchall()
        return render_template("trash.html", docs=rows, days=RETENTION_DAYS)

    @app.post("/docs/<int:doc_id>/restore")
    def docs_restore(doc_id):
        doc = get_doc(doc_id, "view", include_deleted=True)
        if doc["owner_id"] != g.user["id"]:
            abort(404)
        dbm.get_db().execute("UPDATE documents SET deleted_at=NULL WHERE id=?", (doc_id,))
        log("restore", "doc:%d" % doc_id)
        return redirect(url_for("docs_view", doc_id=doc_id))

    @app.post("/docs/<int:doc_id>/destroy")
    def docs_destroy(doc_id):
        doc = get_doc(doc_id, "view", include_deleted=True)
        if doc["owner_id"] != g.user["id"] or g.user["role"] != "manager":
            log("destroy_denied", "doc:%d" % doc_id, "denied")
            abort(403)
        destroy_doc(doc_id)
        log("destroy", "doc:%d" % doc_id)
        flash("Document permanently destroyed.", "ok")
        return redirect(url_for("docs_trash"))

    # ---------------------------------------------------------------- my account
    @app.get("/account")
    def account_home():
        return render_template("account.html")

    @app.post("/account/password")
    def account_password():
        if not throttle(("pw", g.user["id"]), 5, 600):
            abort(429)
        cur, new = request.form.get("current", ""), request.form.get("new", "")
        if not password_ok(g.user, cur):
            log("password_change", "", "denied")
            flash("Your current password is not correct.", "error")
        elif not strong_password(new) or new == cur:
            flash("The new password must be different and have 12+ characters with upper and lower case, a digit and a symbol.", "error")
        else:
            dbm.get_db().execute("UPDATE users SET pw_hash=? WHERE id=?", (ph.hash(new), g.user["id"]))
            log("password_change")
            flash("Password changed.", "ok")
        return redirect(url_for("account_home"))

    @app.post("/account/mfa")
    def account_mfa():
        """Show the authenticator QR code again - only after re-entering the password."""
        if not throttle(("mfa_qr", g.user["id"]), 5, 600):
            abort(429)
        if not password_ok(g.user, request.form.get("password", "")):
            log("mfa_qr_view", "", "denied")
            flash("Password not correct.", "error")
            return redirect(url_for("account_home"))
        secret = vault.unwrap_secret(g.user["totp_enc"])
        uri = pyotp.TOTP(secret).provisioning_uri(name=g.user["username"], issuer_name="SecureDocs")
        log("mfa_qr_view")
        return render_template("account_mfa.html", qr=qr_svg(uri), secret=secret)

    @app.post("/account/mfa/reset")
    def account_mfa_reset():
        """New phone? Replace the authenticator secret (password required); QR is shown again at next sign-in."""
        if not throttle(("mfa_reset", g.user["id"]), 5, 600):
            abort(429)
        if not password_ok(g.user, request.form.get("password", "")):
            log("mfa_reset", "", "denied")
            flash("Password not correct.", "error")
            return redirect(url_for("account_home"))
        dbm.get_db().execute("UPDATE users SET totp_enc=?, mfa_confirmed=0, last_totp=0 WHERE id=?",
                             (vault.wrap_secret(pyotp.random_base32()), g.user["id"]))
        log("mfa_reset")
        session.clear()
        flash("Authenticator reset. Sign in again and scan the new QR code.", "ok")
        return redirect(url_for("login"))

    # ---------------------------------------------------------------- admin
    @app.get("/admin")
    def admin_home():
        users = dbm.get_db().execute("SELECT id,username,role,active,created_at,(locked_until > ?) AS locked FROM users ORDER BY id", (iso(utcnow()),)).fetchall()
        return render_template("admin.html", users=users, roles=ROLES, st=security_status())

    @app.post("/admin/users")
    def admin_create():
        u, pw, role = request.form.get("username", "").strip().lower(), request.form.get("password", ""), request.form.get("role", "")
        if role not in ROLES or not re.fullmatch(r"[a-z0-9_.-]{3,32}", u) or not strong_password(pw):
            flash("Check the username, role and password (12+ characters, mixed).", "error")
        elif dbm.get_db().execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            flash("That username is taken.", "error")
        else:
            make_user(u, pw, role)
            log("admin_create_user", "%s:%s" % (u, role))
            flash("Created %s. They will scan a QR code to set up two-step verification at their first sign-in." % u, "ok")
        return redirect(url_for("admin_home"))

    @app.post("/admin/users/<int:user_id>/unlock")
    def admin_unlock(user_id):
        dbm.get_db().execute("UPDATE users SET failed=0, locked_until=NULL WHERE id=?", (user_id,))
        log("admin_unlock_user", "user:%d" % user_id)
        flash("Account unlocked.", "ok")
        return redirect(url_for("admin_home"))

    @app.post("/admin/users/<int:user_id>")
    def admin_update(user_id):
        role, active = request.form.get("role", ""), 1 if request.form.get("active") else 0
        if role not in ROLES or user_id == g.user["id"]:
            flash("Invalid change. You cannot modify your own account here.", "error")
        else:
            dbm.get_db().execute("UPDATE users SET role=?, active=? WHERE id=?", (role, active, user_id))
            log("admin_update_user", "user:%d role=%s active=%d" % (user_id, role, active))
        return redirect(url_for("admin_home"))

    # ---------------------------------------------------------------- auditor
    @app.get("/audit")
    def audit_log():
        rows = dbm.get_db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
        return render_template("audit.html", rows=rows, st=security_status())

    @app.get("/audit/export.csv")
    def audit_export():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "time_utc", "user", "action", "target", "result", "ip", "hash"])
        for r in dbm.get_db().execute("SELECT * FROM audit ORDER BY id"):
            w.writerow([("'" + str(c) if str(c)[:1] in "=+-@" else c) for c in
                        (r["id"], r["ts"], r["username"] or "", r["action"], r["target"], r["outcome"], r["ip"], r["hash"])])
        log("audit_export")
        return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=audit_log.csv"})

    @app.post("/audit/verify")
    def audit_verify():
        ok, bad, n = audit.verify(dbm.get_db())
        flash("Audit chain intact (%d entries checked)." % n if ok else "TAMPERING DETECTED at entry #%s." % bad, "ok" if ok else "error")
        return redirect(url_for("audit_log"))

    return app


# ------------------------------------------------------------------ CLI helpers
def seed(app):
    """Create demo accounts. Prints each account's authenticator key (shown only now)."""
    with app.app_context():
        con = dbm.get_db()
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            print("Users already exist - nothing seeded.")
            return
        demo = [("admin", "Admin#Secure2026", "admin"), ("manager", "Manager#Secure2026", "manager"),
                ("alice", "Alice#Secure2026", "user"), ("bob", "Bob#Secure2026", "user"),
                ("auditor", "Auditor#Secure2026", "auditor")]
        ext = app.extensions["vault"]
        print("%-9s %-20s %-8s %s" % ("user", "password", "role", "authenticator key (TOTP)"))
        for u, pw, role in demo:
            secret = pyotp.random_base32()
            con.execute("INSERT INTO users(username,pw_hash,role,totp_enc,created_at) VALUES(?,?,?,?,?)",
                        (u, ph.hash(pw), role, ext.wrap_secret(secret), iso(utcnow())))
            print("%-9s %-20s %-8s %s" % (u, pw, role, secret))
        _seed_documents(con, ext)
        print("\nDemo documents created for alice, bob and manager.")


def current_code(app, username):
    with app.app_context():
        u = dbm.get_db().execute("SELECT totp_enc FROM users WHERE username=?", (username,)).fetchone()
        return pyotp.TOTP(app.extensions["vault"].unwrap_secret(u["totp_enc"])).now() if u else None


def _seed_documents(con, vault):
    """A few realistic sample documents so the dashboard is not empty."""
    ids = {r["username"]: r["id"] for r in con.execute("SELECT id, username FROM users")}
    samples = [
        ("alice", "Employment Contract - Alice", "Terms, salary and notice period", "HR", "contract.txt",
         b"EMPLOYMENT CONTRACT (SAMPLE)\nEmployee: Alice\nSalary: 250,000 PKR/month\nNotice period: 30 days\n"),
        ("alice", "Project Budget 2026", "Department budget by quarter", "Finance", "budget_2026.csv",
         b"quarter,item,amount\nQ1,Hardware,120000\nQ2,Licences,80000\nQ3,Training,45000\nQ4,Audit,60000\n"),
        ("bob", "Vendor Agreement - CloudHost", "Hosting agreement, 12 months", "Legal", "vendor_agreement.txt",
         b"VENDOR AGREEMENT (SAMPLE)\nVendor: CloudHost Ltd\nTerm: 12 months\nSLA: 99.9 percent\n"),
        ("manager", "Incident Response Plan", "Steps to follow after a data breach", "Security", "incident_plan.txt",
         b"INCIDENT RESPONSE PLAN (SAMPLE)\n1. Contain\n2. Assess\n3. Notify\n4. Recover\n5. Review\n")]
    now = iso(utcnow())
    for owner, title, desc, folder, fname, body in samples:
        cur = con.execute("INSERT INTO documents(owner_id,title,description,folder,created_at) VALUES(?,?,?,?,?)",
                          (ids[owner], title, desc, folder, now))
        did = cur.lastrowid
        stored, wrapped, sha = vault.seal(body, did, 1)
        con.execute("INSERT INTO versions(doc_id,version_no,orig_name,stored_name,size,sha256,wrapped_dek,uploaded_by,created_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?)", (did, 1, fname, stored, len(body), sha, wrapped, ids[owner], now))
        audit.record(con, {"id": ids[owner], "username": owner}, "upload", "doc:%d:v1" % did, "ok", "seed")
        if title == "Project Budget 2026":
            con.execute("INSERT INTO acl(doc_id,user_id,can_view,can_download,can_edit,can_share) VALUES(?,?,1,1,0,0)", (did, ids["bob"]))
            audit.record(con, {"id": ids["alice"], "username": "alice"}, "acl_grant", "doc:%d:user:%d" % (did, ids["bob"]), "ok", "seed")

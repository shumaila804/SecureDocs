"""SecureDocs - DELIBERATELY VULNERABLE build.  *** LOCAL LAB USE ONLY ***
Every weakness below is intentional, for the Secure Software Design & Development lab.
It binds to 127.0.0.1 only. Never deploy it, never expose it to a network, never put real data in it.
Each flaw is tagged  # VULN-nn  and documented in docs/VULNERABILITIES.md."""
import hashlib, os, sqlite3, traceback
from datetime import datetime
from werkzeug.exceptions import HTTPException
from flask import Flask, g, request, session, redirect, url_for, render_template, flash, send_file, Response

HERE = os.path.dirname(os.path.abspath(__file__))
UPLOADS = os.path.join(HERE, "static", "uploads")          # VULN-10: files live inside the web root, unencrypted
DB = os.path.join(HERE, "instance", "vulnerable.db")
LOG = os.path.join(HERE, "instance", "app.log")


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()              # VULN-02: unsalted, fast, broken hash


def create_app():
    app = Flask(__name__)
    app.secret_key = "secret"                                # VULN-12: hard-coded, guessable signing key
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    os.makedirs(UPLOADS, exist_ok=True)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(DB)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close(_):
        c = g.pop("db", None)
        if c:
            c.close()

    def applog(msg):
        with open(LOG, "a") as f:
            f.write("%s %s\n" % (datetime.now().isoformat(timespec="seconds"), msg))

    def me():
        return session.get("user")

    app.jinja_env.filters["ext"] = lambda name: (name or "file").rsplit(".", 1)[-1].lower()[:5]

    VULNS = [("VULN-01", "SQL injection in login", "A03", "/login username field"),
             ("VULN-02", "Unsalted MD5 password hashes", "A02", "users table, /admin"),
             ("VULN-03", "SQL injection in search", "A03", "/?q="),
             ("VULN-04", "IDOR / broken access control", "A01", "/doc/<id>, /download/<id>, search"),
             ("VULN-05", "Path traversal", "A01", "upload filename, /files?name="),
             ("VULN-06", "Unrestricted file upload", "A04", "/upload"),
             ("VULN-07", "CSRF and state change via GET", "A01", "delete, role change, ACL form"),
             ("VULN-08", "Predictable, permanent share links", "A04", "/doc/<id>/share, /s/<token>"),
             ("VULN-09", "Stored and reflected XSS", "A03", "titles, descriptions, search echo"),
             ("VULN-10", "No encryption at rest", "A02", "static/uploads/"),
             ("VULN-11", "Privilege escalation", "A01", "/register role field, /admin"),
             ("VULN-12", "Weak session secret", "A02", "Flask secret_key"),
             ("VULN-13", "Verbose error pages", "A05", "any server error"),
             ("VULN-14", "Passwords in logs, no audit trail", "A09", "instance/app.log"),
             ("VULN-15", "Account enumeration", "A07", "login messages"),
             ("VULN-16", "No brute-force protection or MFA", "A07", "/login")]

    @app.route("/lab")
    def lab():
        if not me():
            return redirect(url_for("login"))
        return render_template("lab.html", vulns=VULNS)

    @app.context_processor
    def inject():
        return {"me": me()}

    @app.errorhandler(Exception)
    def boom(e):                                              # VULN-13: stack traces and internals shown to the user
        if isinstance(e, HTTPException):
            return e
        return Response("<pre>" + traceback.format_exc() + "</pre>", 500)

    # ---------------------------------------------------------------- accounts
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            role = request.form.get("role", "user")           # VULN-11: mass assignment - client chooses own role
            db().execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                         (request.form["username"], md5(request.form["password"]), role))
            db().commit()
            flash("Account created. Please sign in.")
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            u, p = request.form["username"], request.form["password"]
            applog("login attempt user=%s password=%s" % (u, p))        # VULN-14: credentials written to the log
            if not db().execute("SELECT 1 FROM users WHERE username='%s'" % u).fetchone():
                flash("No such user")                         # VULN-15: account enumeration
                return render_template("login.html")
            # VULN-01: SQL injection - user input concatenated into the query
            row = db().execute("SELECT * FROM users WHERE username='%s' AND password='%s'" % (u, md5(p))).fetchone()
            if row:
                session["user"] = {"id": row["id"], "name": row["username"], "role": row["role"]}   # VULN-12: role trusted from cookie
                return redirect(url_for("index"))
            flash("Wrong password")                           # VULN-16: no lockout / rate limit, no MFA
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # ---------------------------------------------------------------- documents
    @app.route("/")
    def index():
        if not me():
            return redirect(url_for("login"))
        q = request.args.get("q", "")
        # VULN-03: SQL injection in search; VULN-04: no owner filter, so everyone's documents are returned
        rows = db().execute("SELECT * FROM documents WHERE title LIKE '%%%s%%' OR description LIKE '%%%s%%' ORDER BY id DESC" % (q, q)).fetchall()
        return render_template("index.html", docs=rows, q=q)

    @app.route("/upload", methods=["POST"])
    def upload():
        f = request.files["file"]
        name = request.form.get("filename") or f.filename     # VULN-05: client-controlled name, no sanitising -> path traversal
        f.save(os.path.join(UPLOADS, name))                   # VULN-06: no type/size/content check, no malware scan
        cur = db().execute("INSERT INTO documents(owner_id,title,description,filename,folder,created_at) VALUES(?,?,?,?,?,?)",
                           (me()["id"], request.form["title"], request.form["description"], name,
                            request.form.get("folder", "General"), datetime.now().isoformat(timespec="seconds")))
        db().execute("INSERT INTO versions(doc_id,version_no,filename) VALUES(?,1,?)", (cur.lastrowid, name))
        db().commit()
        return redirect(url_for("index"))

    @app.route("/doc/<int:doc_id>")
    def doc(doc_id):                                          # VULN-04: IDOR - no ownership / ACL check
        d = db().execute("SELECT d.*, u.username AS owner FROM documents d JOIN users u ON u.id=d.owner_id WHERE d.id=?", (doc_id,)).fetchone()
        vs = db().execute("SELECT * FROM versions WHERE doc_id=? ORDER BY version_no DESC", (doc_id,)).fetchall()
        return render_template("doc.html", d=d, versions=vs)

    @app.route("/download/<int:doc_id>")
    def download(doc_id):                                     # VULN-04: IDOR on download; VULN-14: nothing is audited
        d = db().execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        return send_file(os.path.join(UPLOADS, d["filename"]))

    @app.route("/files")
    def files():
        name = request.args.get("name", "")                   # VULN-05: path traversal via ?name=
        return send_file(os.path.join(UPLOADS, name))

    @app.route("/doc/<int:doc_id>/delete")                    # VULN-07: state change on GET, no CSRF token, no owner check
    def delete(doc_id):
        db().execute("DELETE FROM documents WHERE id=?", (doc_id,))
        db().commit()
        return redirect(url_for("index"))

    @app.route("/doc/<int:doc_id>/acl", methods=["POST"])
    def acl(doc_id):                                          # VULN-07: no CSRF; "access control" is cosmetic
        flash("Access saved for " + request.form.get("username", ""))
        return redirect(url_for("doc", doc_id=doc_id))

    # ---------------------------------------------------------------- sharing
    @app.route("/doc/<int:doc_id>/share")
    def share(doc_id):
        link = url_for("shared", token=md5(str(doc_id)), _external=True)   # VULN-08: predictable token, never expires
        flash("Share link: " + link)
        return redirect(url_for("doc", doc_id=doc_id))

    @app.route("/doc/<int:doc_id>/unshare")
    def unshare(doc_id):
        flash("Link revoked")                                 # VULN-08: nothing is actually revoked
        return redirect(url_for("doc", doc_id=doc_id))

    @app.route("/s/<token>")
    def shared(token):
        for d in db().execute("SELECT * FROM documents").fetchall():
            if md5(str(d["id"])) == token:
                return send_file(os.path.join(UPLOADS, d["filename"]))
        return "Not found", 404

    # ---------------------------------------------------------------- admin
    @app.route("/admin")
    def admin():                                              # VULN-11: no server-side role check (link merely hidden)
        users = db().execute("SELECT * FROM users").fetchall()
        return render_template("admin.html", users=users)

    @app.route("/admin/role")
    def admin_role():                                         # VULN-11 / VULN-07: anyone can change any role, via GET
        db().execute("UPDATE users SET role=? WHERE id=?", (request.args["role"], request.args["id"]))
        db().commit()
        return redirect(url_for("admin"))

    return app


def init(app):
    """Create schema + demo data (weak passwords on purpose)."""
    with app.app_context():
        con = sqlite3.connect(DB)
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
        CREATE TABLE IF NOT EXISTS documents(id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, description TEXT,
            filename TEXT, folder TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY, doc_id INTEGER, version_no INTEGER, filename TEXT);""")
        if not con.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            for u, p, r in [("admin", "admin123", "admin"), ("alice", "alice123", "user"), ("bob", "bob123", "user"),
                            ("auditor", "audit123", "auditor")]:
                con.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)", (u, md5(p), r))
            demo = [(2, "Alice - Employment Contract", "Confidential: salary and terms", "alice_contract.txt", "HR",
                     "CONFIDENTIAL EMPLOYMENT CONTRACT\nEmployee: Alice\nSalary: 250,000 PKR/month\n"),
                    (3, "Bob - Payroll Q4", "Payroll summary", "bob_payroll.txt", "Finance",
                     "PAYROLL Q4\nBob: 310,000\nAlice: 250,000\n"),
                    (3, "Vendor Agreement - CloudHost", "Hosting agreement, 12 months", "vendor_agreement.txt", "Legal",
                     "VENDOR AGREEMENT\nVendor: CloudHost Ltd\nTerm: 12 months\n")]
            for owner, t, d, fn, folder, body in demo:
                with open(os.path.join(UPLOADS, fn), "w") as f:
                    f.write(body)
                cur = con.execute("INSERT INTO documents(owner_id,title,description,filename,folder,created_at) VALUES(?,?,?,?,?,?)",
                                  (owner, t, d, fn, folder, datetime.now().isoformat(timespec="seconds")))
                con.execute("INSERT INTO versions(doc_id,version_no,filename) VALUES(?,1,?)", (cur.lastrowid, fn))
        con.commit()
        con.close()

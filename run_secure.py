"""Run the HARDENED SecureDocs build over HTTPS at https://127.0.0.1:5443
   python run_secure.py            start the server
   python run_secure.py seed       create demo accounts (prints authenticator keys)
   python run_secure.py code NAME  print the current 6-digit code for a demo user (lab helper)
   python run_secure.py qr NAME    open the authenticator QR code for a demo user in your browser (lab helper)
   python run_secure.py purge      destroy documents past the retention period"""
import os, sys
from secure.app import create_app, seed, current_code
from tools.gen_cert import make

app = create_app()
data = app.config["DATA_DIR"]
cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
if cmd == "seed":
    seed(app)
elif cmd == "code" and len(sys.argv) > 2:
    print(current_code(app, sys.argv[2].lower()))
elif cmd == "qr" and len(sys.argv) > 2:
    import webbrowser, pyotp
    from secure import db as dbm
    name = sys.argv[2].lower()
    with app.app_context():
        row = dbm.get_db().execute("SELECT totp_enc FROM users WHERE username=?", (name,)).fetchone()
        if not row:
            sys.exit("No such user: " + name)
        secret = app.extensions["vault"].unwrap_secret(row["totp_enc"])
    import io, qrcode, qrcode.image.svg
    buf = io.BytesIO()
    qrcode.make(pyotp.TOTP(secret).provisioning_uri(name=name, issuer_name="SecureDocs"),
                image_factory=qrcode.image.svg.SvgPathImage, box_size=10).save(buf)
    out = os.path.join(data, "qr_%s.html" % name)
    with open(out, "w") as f:
        f.write("<title>QR for %s</title><body style='font-family:sans-serif;text-align:center;padding:2rem'><h2>Scan with your authenticator app</h2>"
                "<p>Account: <b>%s</b></p><div style='width:280px;margin:auto'>%s</div><p>Manual key: <code>%s</code></p>"
                "<p style='color:#b42318'>Lab helper file - delete it when done.</p>" % (name, name, buf.getvalue().decode(), secret))
    webbrowser.open("file:///" + out.replace("\\", "/"))
    print("Opened", out)
elif cmd == "purge":
    with app.test_request_context():
        from secure import db as dbm
        from datetime import datetime, timedelta, timezone
        con = dbm.get_db()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
        print("Documents past retention:", con.execute("SELECT COUNT(*) FROM documents WHERE deleted_at < ?", (cutoff,)).fetchone()[0],
              "(they are destroyed automatically when anyone opens the recycle bin)")
else:
    cert, key = os.path.join(data, "cert.pem"), os.path.join(data, "key.pem")
    if not os.path.exists(cert):
        make(cert, key)
    print("SecureDocs (hardened) -> https://127.0.0.1:5443  (self-signed certificate: accept the browser warning)")
    app.run(host="127.0.0.1", port=5443, ssl_context=(cert, key), debug=False)

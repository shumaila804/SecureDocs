"""Run the DELIBERATELY VULNERABLE build at http://127.0.0.1:5001 (local lab only)."""
from vulnerable.app import create_app, init

app = create_app()
init(app)
print("VULNERABLE lab build -> http://127.0.0.1:5001   (localhost only; never expose this)")
app.run(host="127.0.0.1", port=5001, debug=False)

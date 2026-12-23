"""Tamper-evident audit trail: every row stores SHA-256(previous hash + row fields).
Editing, deleting or re-ordering any row breaks the chain from that point on.
Never pass passwords, keys, tokens or document contents to record()."""
import hashlib, json
from datetime import datetime, timezone
from .db import tx

GENESIS = "0" * 64


def _digest(prev, ts, uid, uname, action, target, outcome, ip):
    payload = json.dumps([prev, ts, uid, uname, action, target, outcome, ip], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def record(con, user, action, target="", outcome="ok", ip="", username=None):
    uid = user["id"] if user else None
    uname = username or (user["username"] if user else None)
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with tx(con):
        last = con.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else GENESIS
        h = _digest(prev, ts, uid, uname, action, str(target), outcome, ip)
        con.execute("INSERT INTO audit(ts,user_id,username,action,target,outcome,ip,prev_hash,hash)"
                    " VALUES(?,?,?,?,?,?,?,?,?)", (ts, uid, uname, action, str(target), outcome, ip, prev, h))


def verify(con):
    """Return (ok, first_bad_id_or_None, rows_checked)."""
    prev, n = GENESIS, 0
    for r in con.execute("SELECT * FROM audit ORDER BY id"):
        n += 1
        expect = _digest(prev, r["ts"], r["user_id"], r["username"], r["action"], r["target"], r["outcome"], r["ip"])
        if r["prev_hash"] != prev or r["hash"] != expect:
            return False, r["id"], n
        prev = r["hash"]
    return True, None, n

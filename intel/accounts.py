"""Optional accounts: email sign-in links, a saved product watchlist and a digest email.
Used only when USERS_ENABLED=1. It has its own database file; the data file stays read-only."""
import datetime as dt, hashlib, hmac, logging, os, re, secrets, smtplib, sqlite3
from email.message import EmailMessage
from . import cve

PLANS = {"free": {"terms": 3, "every_days": 7}, "pro": {"terms": 50, "every_days": 1}}
EMAIL = re.compile(r"^[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
TERM = re.compile(r"^[\w .+&/\-]{2,40}$")
LINK_TTL, SESSION_DAYS = 15 * 60, 30
log = logging.getLogger("intel")

def now():
    return dt.datetime.now(dt.timezone.utc)

def iso(t):
    return t.isoformat(timespec="seconds")

def h(s):
    return hashlib.sha256(s.encode()).hexdigest()

def connect(path):
    db = sqlite3.connect(path, timeout=30, check_same_thread=False)  # a request may touch its own connection from more than one worker thread
    db.row_factory = sqlite3.Row
    db.executescript("""
CREATE TABLE IF NOT EXISTS user(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, plan TEXT NOT NULL DEFAULT 'free',
  plan_until TEXT, subscribed INTEGER NOT NULL DEFAULT 1, last_sent TEXT, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS watch(user_id INTEGER NOT NULL, term TEXT NOT NULL, PRIMARY KEY(user_id, term));
CREATE TABLE IF NOT EXISTS sent(user_id INTEGER NOT NULL, cve TEXT NOT NULL, PRIMARY KEY(user_id, cve));
CREATE TABLE IF NOT EXISTS link(hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires TEXT NOT NULL, made TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS session(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires TEXT NOT NULL);""")
    return db

def request_link(db, email):
    """Returns (email, token), or None when a limit stops it. Raises ValueError for a malformed address."""
    email = email.strip().lower()
    if len(email) > 254 or not EMAIL.match(email):
        raise ValueError("email")
    hour, day = iso(now() - dt.timedelta(hours=1)), iso(now() - dt.timedelta(days=1))
    if db.execute("SELECT COUNT(*) FROM link WHERE email=? AND made>?", (email, hour)).fetchone()[0] >= 3:
        return None
    if db.execute("SELECT COUNT(*) FROM link WHERE made>?", (day,)).fetchone()[0] >= int(os.environ.get("MAX_LINKS_PER_DAY", "300")):
        return None
    token = secrets.token_urlsafe(32)
    with db:
        db.execute("DELETE FROM link WHERE expires<?", (day,))
        db.execute("INSERT INTO link VALUES (?,?,?,?)", (h(token), email, iso(now() + dt.timedelta(seconds=LINK_TTL)), iso(now())))
    return email, token

def redeem(db, token):
    """Trade a one-use token for a session id, or None."""
    with db:
        row = db.execute("DELETE FROM link WHERE hash=? RETURNING email, expires", (h(token),)).fetchone()
        if not row or row["expires"] < iso(now()):
            return None
        db.execute("INSERT OR IGNORE INTO user(email, created) VALUES (?,?)", (row["email"], iso(now())))
        uid = db.execute("SELECT id FROM user WHERE email=?", (row["email"],)).fetchone()[0]
        sid = secrets.token_urlsafe(32)
        db.execute("INSERT INTO session VALUES (?,?,?)", (h(sid), uid, iso(now() + dt.timedelta(days=SESSION_DAYS))))
        return sid

def user_for(db, sid):
    if not sid:
        return None
    return db.execute("SELECT u.* FROM session s JOIN user u ON u.id=s.user_id WHERE s.hash=? AND s.expires>?",
                      (h(sid), iso(now()))).fetchone()

def plan_of(user):
    if user["plan"] != "free" and user["plan_until"] and user["plan_until"] < iso(now()):
        return "free"
    return user["plan"]

def terms(db, uid):
    return [r[0] for r in db.execute("SELECT term FROM watch WHERE user_id=? ORDER BY term", (uid,))]

def set_terms(db, user, raw):
    clean = sorted({t.strip().lower() for t in raw if isinstance(t, str) and TERM.match(t.strip())})
    limit = PLANS[plan_of(user)]["terms"]
    if len(clean) > limit:
        raise ValueError(f"Your plan allows {limit} products.")
    with db:
        db.execute("DELETE FROM watch WHERE user_id=?", (user["id"],))
        db.executemany("INSERT INTO watch VALUES (?,?)", [(user["id"], t) for t in clean])
    return clean

def delete_user(db, uid):
    with db:
        for table in ("watch", "sent", "session"):
            db.execute(f"DELETE FROM {table} WHERE user_id=?", (uid,))
        db.execute("DELETE FROM user WHERE id=?", (uid,))

def grant(db, email, plan, days=30):
    """Set a plan by hand. A payment provider's webhook would call this once one is chosen."""
    if plan not in PLANS:
        raise ValueError(f"plan must be one of: {', '.join(PLANS)}")
    email, until = email.strip().lower(), (iso(now() + dt.timedelta(days=days)) if plan != "free" else None)
    with db:
        db.execute("INSERT OR IGNORE INTO user(email, created) VALUES (?,?)", (email, iso(now())))
        db.execute("UPDATE user SET plan=?, plan_until=? WHERE email=?", (plan, until, email))

def unsub_token(secret, uid):
    return hmac.new(secret.encode(), f"unsub:{uid}".encode(), "sha256").hexdigest()[:32]

def unsubscribe(db, secret, uid, token):
    if not hmac.compare_digest(unsub_token(secret, uid), token):
        return False
    with db:
        db.execute("UPDATE user SET subscribed=0 WHERE id=?", (uid,))
    return True

class Mailer:
    """SMTP sender. Set SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASSWORD and MAIL_FROM."""
    def send(self, to, subject, body, headers=None):
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = os.environ["MAIL_FROM"], to, subject
        for k, v in (headers or {}).items():
            msg[k] = v
        msg.set_content(body)
        host, port = os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", "587"))
        with (smtplib.SMTP_SSL(host, port, timeout=20) if port == 465 else smtplib.SMTP(host, port, timeout=20)) as s:
            if port != 465:
                s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)

class LogMailer:
    """Development only (BASE_URL on localhost): prints the email instead of sending it."""
    def send(self, to, subject, body, headers=None):
        log.info("EMAIL to=%s subject=%s\n%s", to, subject, body)

def send_briefs(db, kev_db, mailer, base_url, secret, t=None):
    """Email each due subscriber the exploited CVEs for their products that they have not been sent yet."""
    t, cap = t or now(), int(os.environ.get("MAX_EMAILS_PER_DAY", "500"))
    count = start = db.execute("SELECT COUNT(*) FROM user WHERE last_sent>?", (iso(t - dt.timedelta(days=1)),)).fetchone()[0]  # sent in the last 24 hours
    for u in db.execute("SELECT * FROM user WHERE subscribed=1").fetchall():
        if count >= cap:
            break
        last = dt.datetime.fromisoformat(u["last_sent"] or u["created"])
        mine = terms(db, u["id"])
        if not mine or last + dt.timedelta(days=PLANS[plan_of(u)]["every_days"]) > t:
            continue
        seen = {r[0] for r in db.execute("SELECT cve FROM sent WHERE user_id=?", (u["id"],))}
        items = [c for c in cve.recent(kev_db, 30, mine, limit=200).get("items", []) if c["cveID"] not in seen]
        if not items:
            continue
        unsub = f"{base_url}/auth/unsubscribe?u={u['id']}&t={unsub_token(secret, u['id'])}"
        lines = [f"Newly exploited CVEs for: {', '.join(mine)}", ""]
        for c in items[:20]:
            lines += [f"{c['cveID']} {c['vendorProject']} {c['product']} (added {c['dateAdded']})", f"  CISA says: {c['requiredAction'][:220]}{'...' if len(c['requiredAction']) > 220 else ''}"]
            if c["knownRansomwareCampaignUse"] == "Known":
                lines.append("  Used in ransomware campaigns.")
            lines += [f"  https://nvd.nist.gov/vuln/detail/{c['cveID']}", ""]
        if len(items) > 20:
            lines.append(f"...and {len(items) - 20} more: {base_url}/?m=new")
        lines += [f"Manage your list: {base_url}/?m=alerts", f"Unsubscribe: {unsub}", "",
                  "Source: CISA Known Exploited Vulnerabilities. A lead, not proof: check your own systems."]
        try:
            mailer.send(u["email"], f"{len(items)} newly exploited CVE(s) for your products", "\n".join(lines),
                        {"List-Unsubscribe": f"<{unsub}>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"})
        except Exception:
            log.exception("brief email failed for user %s", u["id"])
            continue
        with db:
            db.executemany("INSERT OR IGNORE INTO sent VALUES (?,?)", [(u["id"], c["cveID"]) for c in items])
            db.execute("UPDATE user SET last_sent=? WHERE id=?", (iso(t), u["id"]))
        count += 1
    return count - start

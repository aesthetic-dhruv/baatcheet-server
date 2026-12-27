"""BaatCheet server - Python standard library only, no dependencies.

Login: email OTP (live, via SMTP env vars) AND phone OTP (wired but
DISABLED until an SMS provider is connected - see send_sms_otp).
No secrets in code: every credential comes from environment variables.
Dev mode: DEV_OTP_ECHO=true returns the code in the API response so the
app can show it on screen. It is OFF by default and always OFF when
APP_ENV=production, so it can never leak in the public build.
"""
import hashlib, hmac, json, os, re, secrets, smtplib, sqlite3, time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

APP_ENV = os.environ.get("APP_ENV", "development")
DEV_OTP_ECHO = os.environ.get("DEV_OTP_ECHO", "false").lower() == "true" and APP_ENV != "production"
SMS_OTP_ENABLED = os.environ.get("SMS_OTP_ENABLED", "false").lower() == "true"
OTP_TTL = int(os.environ.get("OTP_TTL_SECONDS", "600"))       # 10 minutes
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN = 60                                     # seconds
DB_PATH = os.environ.get("DATABASE_PATH", "baatcheet.db")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[0-9]{7,15}$")
HANDLE_RE = re.compile(r"^[a-z0-9_]{3,24}$")

def db():
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row; return c

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, email TEXT UNIQUE, phone TEXT UNIQUE,
      name TEXT, handle TEXT UNIQUE, created_at INTEGER);
    CREATE TABLE IF NOT EXISTS otps(
      id INTEGER PRIMARY KEY, channel TEXT, destination TEXT,
      code_hash TEXT, expires_at INTEGER, attempts INTEGER DEFAULT 0,
      created_at INTEGER);
    CREATE TABLE IF NOT EXISTS sessions(
      token_hash TEXT PRIMARY KEY, user_id INTEGER, created_at INTEGER);
    CREATE TABLE IF NOT EXISTS messages(
      id INTEGER PRIMARY KEY, sender_id INTEGER, recipient_id INTEGER,
      text TEXT, created_at INTEGER);
    """); c.commit(); c.close()

def sha(s): return hashlib.sha256(s.encode()).hexdigest()

# ---------- delivery ----------
def send_email_otp(email, code):
    """Send via SMTP using env vars only. Returns False if not configured."""
    host = os.environ.get("SMTP_HOST"); user = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASSWORD")  # app password, env only
    if not (host and user and password): return False
    msg = EmailMessage()
    msg["Subject"] = "Your BaatCheet code"
    msg["From"] = os.environ.get("SMTP_FROM", user); msg["To"] = email
    msg.set_content(f"Your BaatCheet verification code is {code}. "
                    f"It expires in {OTP_TTL // 60} minutes. Do not share it.")
    port = int(os.environ.get("SMTP_PORT", "587"))
    with smtplib.SMTP(host, port, timeout=20) as s:
        s.starttls(); s.login(user, password); s.send_message(msg)
    return True

def send_sms_otp(phone, code):
    """Phone OTP integration point - intentionally not connected yet.

    When an SMS provider is chosen (paid), implement its HTTPS API call
    here reading its key from os.environ (e.g. SMS_API_KEY), then set
    SMS_OTP_ENABLED=true on the host. Until then phone OTP stays off
    and no SMS is bought or sent.
    """
    raise NotImplementedError("SMS provider not connected yet")

# ---------- profiles ----------
def public_profile(u):
    """Handle set -> number hidden. Handle skipped -> number shown."""
    p = {"id": u["id"], "name": u["name"], "handle": u["handle"]}
    p["phone"] = None if u["handle"] else u["phone"]
    return p

def own_profile(u):
    return {"id": u["id"], "name": u["name"], "handle": u["handle"],
            "email": u["email"], "phone": u["phone"]}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def body(self):
        try: return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except Exception: return {}
    def current_user(self, c):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "): return None
        row = c.execute("SELECT user_id FROM sessions WHERE token_hash=?",
                        (sha(auth[7:]),)).fetchone()
        return c.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone() if row else None

    # ----- OTP ----- 
    def otp_send(self, channel, dest):
        if channel == "phone" and not SMS_OTP_ENABLED:
            return self.reply(503, {"error": "phone_otp_disabled",
                "message": "Phone OTP is ready but switched off until an SMS provider is connected. Use email OTP."})
        c = db(); now = int(time.time())
        last = c.execute("SELECT created_at FROM otps WHERE channel=? AND destination=? ORDER BY id DESC",
                         (channel, dest)).fetchone()
        if last and now - last["created_at"] < OTP_RESEND_COOLDOWN:
            return self.reply(429, {"error": "too_soon", "retry_after": OTP_RESEND_COOLDOWN - (now - last["created_at"])})
        code = f"{secrets.randbelow(1000000):06d}"
        c.execute("DELETE FROM otps WHERE channel=? AND destination=?", (channel, dest))
        c.execute("INSERT INTO otps(channel,destination,code_hash,expires_at,created_at) VALUES(?,?,?,?,?)",
                  (channel, dest, sha(dest + ":" + code), now + OTP_TTL, now))
        c.commit(); c.close()
        delivered = False
        try:
            delivered = send_email_otp(dest, code) if channel == "email" else send_sms_otp(dest, code)
        except NotImplementedError:
            return self.reply(501, {"error": "sms_provider_not_connected"})
        except Exception:
            return self.reply(502, {"error": "delivery_failed"})
        if not delivered and not DEV_OTP_ECHO:
            return self.reply(503, {"error": "email_not_configured",
                "message": "Set SMTP_HOST/SMTP_USER/SMTP_PASSWORD on the host (never in code)."})
        out = {"ok": True, "channel": channel, "expires_in": OTP_TTL}
        if DEV_OTP_ECHO: out["dev_code"] = code  # dev only; off in production
        return self.reply(200, out)

    def otp_verify(self, channel, dest, data):
        if channel == "phone" and not SMS_OTP_ENABLED:
            return self.reply(503, {"error": "phone_otp_disabled"})
        code = str(data.get("code", "")).strip()
        c = db(); now = int(time.time())
        row = c.execute("SELECT * FROM otps WHERE channel=? AND destination=? ORDER BY id DESC",
                        (channel, dest)).fetchone()
        if not row or row["expires_at"] < now:
            return self.reply(400, {"error": "code_expired_or_missing"})
        if row["attempts"] >= OTP_MAX_ATTEMPTS:
            return self.reply(429, {"error": "too_many_attempts"})
        if not hmac.compare_digest(row["code_hash"], sha(dest + ":" + code)):
            c.execute("UPDATE otps SET attempts=attempts+1 WHERE id=?", (row["id"],)); c.commit()
            return self.reply(400, {"error": "wrong_code"})
        c.execute("DELETE FROM otps WHERE id=?", (row["id"],))
        col = "email" if channel == "email" else "phone"
        user = c.execute(f"SELECT * FROM users WHERE {col}=?", (dest,)).fetchone()
        if not user:  # create account on first verified login
            name = (data.get("name") or "").strip() or None
            phone = (data.get("phone") or "").strip() or None
            email = (data.get("email") or "").strip().lower() or None
            if channel == "email": email = dest
            else: phone = dest
            if phone and not PHONE_RE.match(phone): return self.reply(400, {"error": "bad_phone"})
            if email and not EMAIL_RE.match(email): return self.reply(400, {"error": "bad_email"})
            try:
                cur = c.execute("INSERT INTO users(email,phone,name,created_at) VALUES(?,?,?,?)",
                                (email, phone, name, now))
            except sqlite3.IntegrityError:
                return self.reply(409, {"error": "email_or_phone_already_registered"})
            user = c.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions(token_hash,user_id,created_at) VALUES(?,?,?)",
                  (sha(token), user["id"], now)); c.commit()
        return self.reply(200, {"ok": True, "token": token, "user": own_profile(user),
                                "needs_handle_choice": user["handle"] is None})

    # ----- routing -----
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); c = db()
        if u.path == "/health":
            return self.reply(200, {"ok": True, "email_otp": True,
                                    "phone_otp_enabled": SMS_OTP_ENABLED,
                                    "dev_otp_echo": DEV_OTP_ECHO})
        me = self.current_user(c)
        if not me: return self.reply(401, {"error": "login_required"})
        if u.path == "/me": return self.reply(200, {"user": own_profile(me)})
        if u.path == "/users/lookup":
            handle = (q.get("handle", [""])[0]).lstrip("@").lower()
            phone = q.get("phone", [""])[0].replace(chr(32), chr(43)).strip()
            row = (c.execute("SELECT * FROM users WHERE handle=?", (handle,)).fetchone() if handle
                   else c.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone())
            if not row: return self.reply(404, {"error": "user_not_found"})
            return self.reply(200, {"user": public_profile(row)})
        if u.path == "/messages":
            other = q.get("with", [""])[0]
            rows = c.execute("""SELECT * FROM messages WHERE
              (sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?)
              ORDER BY id""", (me["id"], other, other, me["id"])).fetchall()
            return self.reply(200, {"messages": [dict(r) for r in rows]})
        if u.path == "/chats":
            rows = c.execute("""SELECT DISTINCT CASE WHEN sender_id=? THEN recipient_id
              ELSE sender_id END AS other_id FROM messages
              WHERE sender_id=? OR recipient_id=?""",
              (me["id"], me["id"], me["id"])).fetchall()
            chats = []
            for r in rows:
                o = c.execute("SELECT * FROM users WHERE id=?", (r["other_id"],)).fetchone()
                if o: chats.append(public_profile(o))
            return self.reply(200, {"chats": chats})
        return self.reply(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path; data = self.body(); c = db()
        # Both logins kept: email OTP live, phone OTP ready but disabled.
        if path in ("/auth/email-otp/send", "/auth/otp/send") and data.get("channel", "email") == "email":
            email = (data.get("email") or "").strip().lower()
            if not EMAIL_RE.match(email): return self.reply(400, {"error": "bad_email"})
            return self.otp_send("email", email)
        if path in ("/auth/phone-otp/send", "/auth/otp/send"):
            phone = (data.get("phone") or "").strip()
            if not PHONE_RE.match(phone): return self.reply(400, {"error": "bad_phone"})
            return self.otp_send("phone", phone)
        if path in ("/auth/email-otp/verify", "/auth/otp/verify") and data.get("channel", "email") == "email":
            email = (data.get("email") or "").strip().lower()
            if not EMAIL_RE.match(email): return self.reply(400, {"error": "bad_email"})
            return self.otp_verify("email", email, data)
        if path in ("/auth/phone-otp/verify", "/auth/otp/verify"):
            phone = (data.get("phone") or "").strip()
            if not PHONE_RE.match(phone): return self.reply(400, {"error": "bad_phone"})
            return self.otp_verify("phone", phone, data)
        me = self.current_user(c)
        if not me: return self.reply(401, {"error": "login_required"})
        if path == "/messages":
            text = (data.get("text") or "").strip()
            if not text: return self.reply(400, {"error": "empty_message"})
            handle = (data.get("to_handle") or "").lstrip("@").lower()
            recip = (c.execute("SELECT * FROM users WHERE handle=?", (handle,)).fetchone() if handle
                     else c.execute("SELECT * FROM users WHERE id=?", (data.get("to_user_id"),)).fetchone())
            if not recip: return self.reply(404, {"error": "recipient_not_found"})
            cur = c.execute("INSERT INTO messages(sender_id,recipient_id,text,created_at) VALUES(?,?,?,?)",
                            (me["id"], recip["id"], text, int(time.time()))); c.commit()
            return self.reply(201, {"ok": True, "message_id": cur.lastrowid,
                                    "to": public_profile(recip)})
        return self.reply(404, {"error": "not_found"})

    def do_PUT(self):
        path = urlparse(self.path).path; data = self.body(); c = db()
        me = self.current_user(c)
        if not me: return self.reply(401, {"error": "login_required"})
        if path == "/me/handle":
            raw = data.get("handle")
            handle = None if raw in (None, "", "skip") else str(raw).lstrip("@").lower()
            if handle and not HANDLE_RE.match(handle):
                return self.reply(400, {"error": "bad_handle", "rule": "3-24 chars: a-z 0-9 _"})
            try:
                c.execute("UPDATE users SET handle=? WHERE id=?", (handle, me["id"])); c.commit()
            except sqlite3.IntegrityError:
                return self.reply(409, {"error": "handle_taken"})
            user = c.execute("SELECT * FROM users WHERE id=?", (me["id"],)).fetchone()
            return self.reply(200, {"user": own_profile(user),
                                    "public": public_profile(user)})
        if path == "/me":
            name = (data.get("name") or me["name"] or "").strip() or None
            phone = (data.get("phone") or me["phone"] or "").strip() or None
            if phone and not PHONE_RE.match(phone): return self.reply(400, {"error": "bad_phone"})
            try:
                c.execute("UPDATE users SET name=?,phone=? WHERE id=?", (name, phone, me["id"])); c.commit()
            except sqlite3.IntegrityError:
                return self.reply(409, {"error": "phone_already_registered"})
            user = c.execute("SELECT * FROM users WHERE id=?", (me["id"],)).fetchone()
            return self.reply(200, {"user": own_profile(user)})
        return self.reply(404, {"error": "not_found"})

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    print(f"BaatCheet server on :{port} email_otp=on phone_otp_enabled={SMS_OTP_ENABLED} dev_echo={DEV_OTP_ECHO}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

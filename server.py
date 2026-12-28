"""BaatCheet server - Python standard library only, no dependencies.

Login: email OTP plus required phone, or Raj/Angel one-time skip codes
(phone-skip ABC123DE, email-skip 1234AB). Phone OTP is wired but
DISABLED until an SMS provider is connected - see send_sms_otp).
No secrets in code: every credential comes from environment variables.
Dev mode: DEV_OTP_ECHO=true returns the code in the API response so the
app can show it on screen. It is OFF by default and always OFF when
APP_ENV=production, so it can never leak in the public build.
"""
import hashlib, hmac, json, os, re, secrets, smtplib, sqlite3, time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs; from mimo_ai import mimo_reply

APP_ENV = os.environ.get("APP_ENV", "development")
DEV_OTP_ECHO = os.environ.get("DEV_OTP_ECHO", "false").lower() == "true" and APP_ENV != "production"
# Phone OTP remains disabled until a paid SMS provider is implemented.
SMS_OTP_ENABLED = False
OTP_TTL = int(os.environ.get("OTP_TTL_SECONDS", "600"))       # 10 minutes
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN = 60                                     # seconds
DB_PATH = os.environ.get("DATABASE_PATH", "baatcheet.db")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[0-9]{7,15}$")
HANDLE_RE = re.compile(r"^[a-z0-9_]{3,24}$")
PHONE_SKIP_CODE_RE = re.compile(r"[A-Z]{3}[0-9]{3}[A-Z]{2}")
EMAIL_SKIP_CODE_RE = re.compile(r"[0-9]{4}[A-Z]{2}")
SKIP_CODE_TTL = int(os.environ.get("SKIP_CODE_TTL_SECONDS", str(7 * 24 * 3600)))
SECRET_MAX_FAILURES = int(os.environ.get("SECRET_MAX_FAILURES", "5"))
SECRET_LOCKOUT_SECONDS = int(os.environ.get("SECRET_LOCKOUT_SECONDS", "900"))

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
    CREATE TABLE IF NOT EXISTS skip_codes(code_hash TEXT PRIMARY KEY, kind TEXT, bound_email TEXT, bound_handle TEXT, created_at INTEGER, expires_at INTEGER, used_at INTEGER, used_by INTEGER);
CREATE TABLE IF NOT EXISTS auth_attempts(ip_hash TEXT, kind TEXT, failures INTEGER DEFAULT 0, window_start INTEGER, blocked_until INTEGER DEFAULT 0, PRIMARY KEY(ip_hash, kind));
CREATE TABLE IF NOT EXISTS messages(
      id INTEGER PRIMARY KEY, sender_id INTEGER, recipient_id INTEGER,
      text TEXT, created_at INTEGER);
    """)
    columns = [row[1] for row in c.execute("PRAGMA table_info(users)")]
    for column in ("phone_skipped", "email_skipped"):
        if column not in columns:
            c.execute("ALTER TABLE users ADD COLUMN " + column + " INTEGER DEFAULT 0")
    c.commit(); c.close()

def sha(s): return hashlib.sha256(s.encode()).hexdigest()

def admin_secret():
    return os.environ.get("BAATCHEET_CODE_PEPPER") or os.environ.get("BAATCHEET_ADMIN_PASSWORD_HASH") or os.environ.get("BAATCHEET_ADMIN_PASSWORD")

def admin_configured():
    return bool(os.environ.get("BAATCHEET_ADMIN_PASSWORD_HASH") or os.environ.get("BAATCHEET_ADMIN_PASSWORD"))

def check_admin_password(password):
    expected_hash = os.environ.get("BAATCHEET_ADMIN_PASSWORD_HASH")
    if expected_hash:
        return bool(password) and hmac.compare_digest(sha(str(password)), expected_hash.strip().lower())
    expected = os.environ.get("BAATCHEET_ADMIN_PASSWORD")
    return bool(expected and password) and hmac.compare_digest(str(password), expected)

def skip_code_hash(kind, code):
    secret = admin_secret() or ""
    return hmac.new(secret.encode(), (kind + ":" + code).encode(), hashlib.sha256).hexdigest()

def generate_skip_code(kind):
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if kind == "phone":
        return "".join(secrets.choice(letters) for _ in range(3)) + "".join(secrets.choice("0123456789") for _ in range(3)) + "".join(secrets.choice(letters) for _ in range(2))
    return "".join(secrets.choice("0123456789") for _ in range(4)) + "".join(secrets.choice(letters) for _ in range(2))

def normalize_phone(value):
    return re.sub(r"[\s-]", "", str(value or "").strip())

def parse_phone_or_skip_code(data):
    phone = normalize_phone(data.get("phone"))
    code = str(data.get("phone_skip_code") or data.get("secret_code") or "").strip().upper()
    if bool(phone) == bool(code):
        return None, None, "phone_or_phone_skip_code_required"
    if phone and not PHONE_RE.match(phone):
        return None, None, "invalid_phone"
    if code and not PHONE_SKIP_CODE_RE.fullmatch(code):
        return None, None, "invalid_phone_skip_code"
    return phone or None, code or None, None

def attempt_blocked(c, ip_hash, kind):
    row = c.execute("SELECT blocked_until FROM auth_attempts WHERE ip_hash=? AND kind=?", (ip_hash, kind)).fetchone()
    return bool(row and row["blocked_until"] and row["blocked_until"] > int(time.time()))

def record_failure(c, ip_hash, kind):
    now = int(time.time())
    row = c.execute("SELECT failures, window_start FROM auth_attempts WHERE ip_hash=? AND kind=?", (ip_hash, kind)).fetchone()
    if not row or now - (row["window_start"] or 0) > SECRET_LOCKOUT_SECONDS:
        failures, window_start = 1, now
    else:
        failures, window_start = row["failures"] + 1, row["window_start"]
    blocked_until = now + SECRET_LOCKOUT_SECONDS if failures >= SECRET_MAX_FAILURES else 0
    c.execute("INSERT OR REPLACE INTO auth_attempts(ip_hash, kind, failures, window_start, blocked_until) VALUES(?,?,?,?,?)", (ip_hash, kind, failures, window_start, blocked_until))

def clear_failures(c, ip_hash, kind):
    c.execute("DELETE FROM auth_attempts WHERE ip_hash=? AND kind=?", (ip_hash, kind))

def find_skip_code(c, kind, code, email=None, handle=None):
    if not admin_secret():
        return None
    row = c.execute("SELECT * FROM skip_codes WHERE code_hash=? AND kind=?", (skip_code_hash(kind, code), kind)).fetchone()
    if not row or row["used_at"] or row["expires_at"] <= int(time.time()):
        return None
    if row["bound_email"] and row["bound_email"] != email:
        return None
    if row["bound_handle"] and row["bound_handle"] != handle:
        return None
    return row

def consume_skip_code(c, row, user_id):
    cur = c.execute("UPDATE skip_codes SET used_at=?, used_by=? WHERE code_hash=? AND used_at IS NULL AND expires_at>?", (int(time.time()), user_id, row["code_hash"], int(time.time())))
    return cur.rowcount == 1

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

    Enabling this requires an approved paid provider and a deliberate
    code change; the environment flag alone cannot enable phone OTP.
    """
    raise NotImplementedError("SMS provider not connected yet")

# ---------- profiles ----------
def public_profile(u):
    """Handle set -> number hidden. Handle skipped -> number shown."""
    p = {"id": u["id"], "name": u["name"], "handle": u["handle"], "phone_skipped": bool(u["phone_skipped"]) if "phone_skipped" in u.keys() else False, "email_skipped": bool(u["email_skipped"]) if "email_skipped" in u.keys() else False}
    p["phone"] = None if u["handle"] else u["phone"]
    return p

def own_profile(u):
    return {"id": u["id"], "name": u["name"], "handle": u["handle"],
            "email": u["email"], "phone": u["phone"],
            "phone_skipped": bool(u["phone_skipped"]) if "phone_skipped" in u.keys() else False,
            "email_skipped": bool(u["email_skipped"]) if "email_skipped" in u.keys() else False}

def make_session(c, user_id):
    token = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions(token_hash, user_id, created_at) VALUES(?,?,?)", (sha(token), user_id, int(time.time())))
    user = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return {"ok": True, "token": token, "user": own_profile(user)}

def secret_code_login(data, ip_hash=""):
    handle = str(data.get("handle") or "").strip().lstrip("@").lower()
    if not HANDLE_RE.match(handle):
        return 400, {"error": "handle_required"}
    email_code = str(data.get("email_skip_code") or "").strip().upper()
    if not EMAIL_SKIP_CODE_RE.fullmatch(email_code):
        return 400, {"error": "invalid_email_skip_code"}
    phone, phone_code, error = parse_phone_or_skip_code(data)
    if error:
        return 400, {"error": error}
    name = str(data.get("name") or "").strip() or None
    c = db(); c.execute("BEGIN IMMEDIATE")
    if attempt_blocked(c, ip_hash, "email_skip") or (phone_code and attempt_blocked(c, ip_hash, "phone_skip")):
        c.rollback(); c.close(); return 429, {"error": "too_many_attempts", "retry_after_seconds": SECRET_LOCKOUT_SECONDS}
    email_row = find_skip_code(c, "email", email_code, handle=handle)
    if not email_row:
        record_failure(c, ip_hash, "email_skip"); c.commit(); c.close()
        return 403, {"error": "invalid_email_skip_code"}
    phone_row = None
    if phone_code:
        phone_row = find_skip_code(c, "phone", phone_code, handle=handle)
        if not phone_row:
            record_failure(c, ip_hash, "phone_skip"); c.commit(); c.close()
            return 403, {"error": "invalid_phone_skip_code"}
    user = c.execute("SELECT * FROM users WHERE handle=?", (handle,)).fetchone()
    if phone:
        owner = c.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()
        if owner and (not user or owner["id"] != user["id"]):
            c.rollback(); c.close(); return 409, {"error": "phone_already_used"}
    if user:
        uid = user["id"]
        c.execute("UPDATE users SET phone=COALESCE(?, phone), phone_skipped=?, email_skipped=1, name=COALESCE(?, name) WHERE id=?", (phone, 1 if phone_code else 0, name, uid))
    else:
        cur = c.execute("INSERT INTO users(email, phone, name, handle, phone_skipped, email_skipped, created_at) VALUES(NULL,?,?,?,?,1,?)", (phone, name, handle, 1 if phone_code else 0, int(time.time())))
        uid = cur.lastrowid
    if not consume_skip_code(c, email_row, uid) or (phone_row and not consume_skip_code(c, phone_row, uid)):
        c.rollback(); c.close(); return 403, {"error": "invalid_secret_code"}
    clear_failures(c, ip_hash, "email_skip"); clear_failures(c, ip_hash, "phone_skip")
    result = make_session(c, uid); c.commit(); c.close()
    return 200, result

def admin_verify_password(data, ip_hash="", password_header=None):
    if not admin_configured():
        return 503, {"error": "admin_password_not_configured"}
    c = db(); c.execute("BEGIN IMMEDIATE")
    if attempt_blocked(c, ip_hash, "admin_password"):
        c.rollback(); c.close(); return 429, {"error": "too_many_attempts", "retry_after_seconds": SECRET_LOCKOUT_SECONDS}
    if not check_admin_password(data.get("password") or password_header):
        record_failure(c, ip_hash, "admin_password"); c.commit(); c.close()
        return 403, {"error": "wrong_admin_password"}
    clear_failures(c, ip_hash, "admin_password"); c.commit(); c.close()
    return 200, {"ok": True}

def admin_create_skip_code(data, ip_hash="", password_header=None):
    if not admin_configured():
        return 503, {"error": "admin_password_not_configured"}
    c = db(); c.execute("BEGIN IMMEDIATE")
    if attempt_blocked(c, ip_hash, "admin_password"):
        c.rollback(); c.close(); return 429, {"error": "too_many_attempts", "retry_after_seconds": SECRET_LOCKOUT_SECONDS}
    if not check_admin_password(data.get("password") or password_header):
        record_failure(c, ip_hash, "admin_password"); c.commit(); c.close()
        return 403, {"error": "wrong_admin_password"}
    kind = str(data.get("kind") or "phone").strip().lower()
    if kind not in ("phone", "email"):
        c.rollback(); c.close(); return 400, {"error": "invalid_kind"}
    bound_email = str(data.get("bound_email") or "").strip().lower() or None
    bound_handle = str(data.get("bound_handle") or "").strip().lstrip("@").lower() or None
    if bound_email and not EMAIL_RE.match(bound_email):
        c.rollback(); c.close(); return 400, {"error": "invalid_bound_email"}
    if bound_handle and not HANDLE_RE.match(bound_handle):
        c.rollback(); c.close(); return 400, {"error": "invalid_bound_handle"}
    try:
        days = int(data.get("expires_in_days") or 7)
    except (TypeError, ValueError):
        days = 7
    days = max(1, min(days, 30))
    expires_at = int(time.time()) + days * 24 * 3600
    code = None
    for _ in range(20):
        candidate = generate_skip_code(kind)
        try:
            c.execute("INSERT INTO skip_codes(code_hash, kind, bound_email, bound_handle, created_at, expires_at) VALUES(?,?,?,?,?,?)", (skip_code_hash(kind, candidate), kind, bound_email, bound_handle, int(time.time()), expires_at))
            code = candidate; break
        except sqlite3.IntegrityError:
            continue
    if not code:
        c.rollback(); c.close(); return 500, {"error": "code_generation_failed"}
    clear_failures(c, ip_hash, "admin_password")
    c.commit(); c.close()
    return 201, {"ok": True, "kind": kind, "code": code, "expires_at": expires_at, "bound_email": bound_email, "bound_handle": bound_handle}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def ip_hash(self):
        forwarded = self.headers.get("X-Forwarded-For", "")
        ip = forwarded.split(",")[0].strip() if forwarded else self.client_address[0]
        return sha("ip:" + ip)

    def ip_hash(self):
        forwarded = self.headers.get("X-Forwarded-For", "") if hasattr(self.headers, "get") else ""
        client = getattr(self, "client_address", ("unknown",))[0]
        ip = forwarded.split(",")[0].strip() if forwarded else client
        return sha("ip:" + str(ip))

    def body(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return None
        return data if isinstance(data, dict) else None
    def current_user(self, c):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "): return None
        row = c.execute("SELECT user_id FROM sessions WHERE token_hash=?",
                        (sha(auth[7:]),)).fetchone()
        return c.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone() if row else None

    # ----- OTP ----- 
    def otp_send(self, channel, dest, data=None):
        if channel == "phone":
            return self.reply(503, {"error": "phone_otp_disabled",
                "message": "Phone OTP is ready but switched off until an SMS provider is connected. Use email OTP."})
        phone, skip_code, error = parse_phone_or_skip_code(data or {})
        if error:
            return self.reply(400, {"error": error})
        if skip_code:
            c = db()
            if attempt_blocked(c, self.ip_hash(), "phone_skip"):
                c.close(); return self.reply(429, {"error": "too_many_attempts", "retry_after_seconds": SECRET_LOCKOUT_SECONDS})
            bound_handle = str((data or {}).get("handle") or "").strip().lstrip("@").lower() or None
            if not find_skip_code(c, "phone", skip_code, email=dest, handle=bound_handle):
                record_failure(c, self.ip_hash(), "phone_skip"); c.commit(); c.close()
                return self.reply(403, {"error": "invalid_phone_skip_code"})
            c.close()
        c = db(); now = int(time.time())
        try:
            c.execute("BEGIN IMMEDIATE")
            last = c.execute("SELECT created_at FROM otps WHERE channel=? AND destination=? ORDER BY id DESC",
                             (channel, dest)).fetchone()
            if last and now - last["created_at"] < OTP_RESEND_COOLDOWN:
                c.rollback()
                return self.reply(429, {"error": "too_soon",
                    "retry_after": OTP_RESEND_COOLDOWN - (now - last["created_at"])})
            code = f"{secrets.randbelow(1000000):06d}"
            c.execute("DELETE FROM otps WHERE channel=? AND destination=?", (channel, dest))
            cur = c.execute("INSERT INTO otps(channel,destination,code_hash,expires_at,created_at) VALUES(?,?,?,?,?)",
                            (channel, dest, sha(dest + ":" + code), now + OTP_TTL, now))
            otp_id = cur.lastrowid
            c.commit()
        finally:
            c.close()
        delivered = False
        delivery_error = False
        try:
            delivered = send_email_otp(dest, code)
        except Exception:
            delivery_error = True
        if not delivered and not DEV_OTP_ECHO:
            c = db()
            c.execute("DELETE FROM otps WHERE id=?", (otp_id,)); c.commit(); c.close()
            if delivery_error:
                return self.reply(502, {"error": "delivery_failed",
                    "message": "Email delivery failed. Check the SMTP settings on the host."})
            return self.reply(503, {"error": "email_not_configured",
                "message": "Set SMTP_HOST/SMTP_USER/SMTP_PASSWORD on the host (never in code)."})
        out = {"ok": True, "channel": channel, "expires_in": OTP_TTL}
        if DEV_OTP_ECHO: out["dev_code"] = code  # dev only; off in production
        return self.reply(200, out)

    def otp_verify(self, channel, dest, data):
        if channel == "phone":
            return self.reply(503, {"error": "phone_otp_disabled"})
        code = str(data.get("code", "")).strip()
        now = int(time.time())
        name = data.get("name")
        phone = data.get("phone")
        email = data.get("email")
        if name is not None and not isinstance(name, str):
            return self.reply(400, {"error": "bad_name"})
        if phone is not None and not isinstance(phone, str):
            return self.reply(400, {"error": "bad_phone"})
        if email is not None and not isinstance(email, str):
            return self.reply(400, {"error": "bad_email"})
        name = (name or "").strip() or None
        email = (email or "").strip().lower() or None
        phone, skip_code, error = parse_phone_or_skip_code(data)
        if error:
            return self.reply(400, {"error": error})
        handle = str(data.get("handle") or "").strip().lstrip("@").lower() or None
        if handle and not HANDLE_RE.match(handle):
            return self.reply(400, {"error": "invalid_handle"})
        if email and not EMAIL_RE.match(email):
            return self.reply(400, {"error": "bad_email"})
        c = db()
        try:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM otps WHERE channel=? AND destination=? ORDER BY id DESC",
                            (channel, dest)).fetchone()
            if not row or row["expires_at"] <= now:
                c.rollback()
                return self.reply(400, {"error": "code_expired_or_missing"})
            if row["attempts"] >= OTP_MAX_ATTEMPTS:
                c.rollback()
                return self.reply(429, {"error": "too_many_attempts"})
            if not re.fullmatch(r"[0-9]{6}", code) or not hmac.compare_digest(
                    row["code_hash"], sha(dest + ":" + code)):
                c.execute("UPDATE otps SET attempts=attempts+1 WHERE id=?", (row["id"],))
                c.commit()
                return self.reply(400, {"error": "wrong_code"})
            skip_row = None
            if skip_code:
                if attempt_blocked(c, self.ip_hash(), "phone_skip"):
                    c.rollback(); return self.reply(429, {"error": "too_many_attempts", "retry_after_seconds": SECRET_LOCKOUT_SECONDS})
                skip_row = find_skip_code(c, "phone", skip_code, email=dest, handle=handle)
                if not skip_row:
                    record_failure(c, self.ip_hash(), "phone_skip"); c.commit()
                    return self.reply(403, {"error": "invalid_phone_skip_code"})
            user = c.execute("SELECT * FROM users WHERE email=?", (dest,)).fetchone()
            if phone:
                owner = c.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()
                if owner and (not user or owner["id"] != user["id"]):
                    c.rollback(); return self.reply(409, {"error": "phone_already_used"})
            if handle:
                owner = c.execute("SELECT id FROM users WHERE handle=?", (handle,)).fetchone()
                if owner and (not user or owner["id"] != user["id"]):
                    c.rollback(); return self.reply(409, {"error": "handle_taken"})
            if not user:
                cur = c.execute("INSERT INTO users(email,phone,name,handle,phone_skipped,email_skipped,created_at) VALUES(?,?,?,?,?,?,?)", (dest, phone, name, handle, 1 if skip_code else 0, 0, now))
                uid = cur.lastrowid
            else:
                uid = user["id"]
                c.execute("UPDATE users SET phone=COALESCE(?,phone), phone_skipped=?, email_skipped=0, name=COALESCE(?,name), handle=COALESCE(?,handle) WHERE id=?", (phone, 1 if skip_code else 0, name, handle, uid))
            if skip_row and not consume_skip_code(c, skip_row, uid):
                c.rollback(); return self.reply(403, {"error": "invalid_phone_skip_code"})
            clear_failures(c, self.ip_hash(), "phone_skip")
            user = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            c.execute("DELETE FROM otps WHERE id=?", (row["id"],))
            token = secrets.token_urlsafe(32)
            c.execute("INSERT INTO sessions(token_hash,user_id,created_at) VALUES(?,?,?)",
                      (sha(token), user["id"], now))
            c.commit()
            return self.reply(200, {"ok": True, "token": token, "user": own_profile(user),
                                    "needs_handle_choice": user["handle"] is None})
        finally:
            c.close()

    # ----- routing -----
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); c = db()
        if u.path == "/health":
            return self.reply(200, {"ok": True, "email_otp": True,
                                    "phone_otp_enabled": SMS_OTP_ENABLED,
                                    "dev_otp_echo": DEV_OTP_ECHO, "skip_codes_configured": admin_configured()})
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
        path = urlparse(self.path).path; data = self.body()
        if data is None:
            return self.reply(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
        if path == "/api/mimo/chat": status, payload = mimo_reply(data); return self.reply(status, payload)
        if path in ("/auth/email-otp/send", "/auth/otp/send") and data.get("channel", "email") == "email":
            raw_email = data.get("email")
            email = raw_email.strip().lower() if isinstance(raw_email, str) else ""
            if not EMAIL_RE.match(email): return self.reply(400, {"error": "bad_email"})
            return self.otp_send("email", email, data)
        if path == "/auth/phone-otp/send" or (
                path == "/auth/otp/send" and data.get("channel") == "phone"):
            return self.otp_send("phone", "")
        if path == "/auth/otp/send":
            return self.reply(400, {"error": "invalid_channel"})
        if path in ("/auth/email-otp/verify", "/auth/otp/verify") and data.get("channel", "email") == "email":
            raw_email = data.get("email")
            email = raw_email.strip().lower() if isinstance(raw_email, str) else ""
            if not EMAIL_RE.match(email): return self.reply(400, {"error": "bad_email"})
            return self.otp_verify("email", email, data)
        if path == "/auth/phone-otp/verify" or (
                path == "/auth/otp/verify" and data.get("channel") == "phone"):
            return self.otp_verify("phone", "", data)
        if path == "/auth/otp/verify":
            return self.reply(400, {"error": "invalid_channel"})
        if path == "/auth/secret-code/login":
            status, payload = secret_code_login(data, self.ip_hash())
            return self.reply(status, payload)
        if path == "/admin/verify-password":
            status, payload = admin_verify_password(data, self.ip_hash(), self.headers.get("X-Admin-Password"))
            return self.reply(status, payload)
        if path in ("/admin/skip-codes", "/admin/phone-skip-codes", "/admin/email-skip-codes"):
            if path.endswith("phone-skip-codes"):
                data.setdefault("kind", "phone")
            if path.endswith("email-skip-codes"):
                data.setdefault("kind", "email")
            status, payload = admin_create_skip_code(data, self.ip_hash(), self.headers.get("X-Admin-Password"))
            return self.reply(status, payload)
        c = db()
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
        path = urlparse(self.path).path; data = self.body()
        if data is None:
            return self.reply(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
        c = db()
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

init_db()

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    print(f"BaatCheet server on :{port} email_otp=on phone_otp_enabled={SMS_OTP_ENABLED} dev_echo={DEV_OTP_ECHO}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

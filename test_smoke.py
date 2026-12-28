"""Smoke test: email OTP login, handle privacy, messages, phone OTP off."""
import hashlib, json, os, re, sqlite3, subprocess, sys, tempfile, time, urllib.request, urllib.error

PORT = "18099"; BASE = f"http://127.0.0.1:{PORT}"

def call(method, path, data=None, token=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())


def call_invalid_json():
    req = urllib.request.Request(BASE + "/auth/email-otp/send", method="POST",
        data=b"{", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())


def signup(email, name, phone):
    s, r = call("POST", "/auth/email-otp/send", {"email": email, "phone": phone})
    assert s == 200 and r["dev_code"], (s, r)  # dev echo on in this test only
    s, r = call("POST", "/auth/email-otp/verify",
                {"email": email, "code": r["dev_code"], "name": name, "phone": phone})
    assert s == 200 and r["token"], (s, r)
    return r["token"], r["user"]

tmpdir = tempfile.TemporaryDirectory()
db_path = os.path.join(tmpdir.name, "baatcheet.db")
env = {**os.environ, "PORT": PORT, "DEV_OTP_ECHO": "true",
       "APP_ENV": "development", "SMS_OTP_ENABLED": "true",
       "DATABASE_PATH": db_path, "BAATCHEET_ADMIN_PASSWORD": "123456", "BAATCHEET_CODE_PEPPER": "test-only-pepper"}
proc = subprocess.Popen([sys.executable, "server.py"], env=env)
try:
    for _ in range(50):
        try:
            s, r = call("GET", "/health"); break
        except Exception: time.sleep(0.2)
    assert r["email_otp"] and not r["phone_otp_enabled"], r
    # Malformed and non-object request bodies get a clear JSON error.
    s, r = call_invalid_json()
    assert s == 400 and r["error"] == "invalid_json", (s, r)
    s, r = call("POST", "/auth/email-otp/send", ["not", "an", "object"])
    assert s == 400 and r["error"] == "invalid_json", (s, r)
    # phone OTP ready but disabled
    s, r = call("POST", "/auth/phone-otp/send", {})
    assert s == 503 and r["error"] == "phone_otp_disabled", (s, r)
    s, r = call("POST", "/auth/phone-otp/verify",
                {"phone": "+919999999999", "code": "123456"})
    assert s == 503 and r["error"] == "phone_otp_disabled", (s, r)
    # OTPs are stored as hashes and resend requests are rate-limited.
    s, r = call("POST", "/auth/email-otp/send", {"email": "nophone@example.com"})
    assert s == 400 and r["error"] == "phone_or_phone_skip_code_required", (s, r)
    s, r = call("POST", "/admin/skip-codes", {"password": "000000", "kind": "phone"})
    assert s == 403 and r["error"] == "wrong_admin_password", (s, r)
    s, r = call("POST", "/admin/verify-password", {"password": "123456"})
    assert s == 200 and r["ok"], (s, r)
    s, r = call("POST", "/admin/skip-codes", {"password": "123456", "kind": "phone", "bound_email": "skipphone@example.com"})
    assert s == 201 and re.fullmatch(r"[A-Z]{3}[0-9]{3}[A-Z]{2}", r["code"]), (s, r)
    phone_skip_code = r["code"]
    s, r = call("POST", "/auth/email-otp/send", {"email": "skipphone@example.com", "phone_skip_code": "ZZZ999ZZ"})
    assert s == 403 and r["error"] == "invalid_phone_skip_code", (s, r)
    s, r = call("POST", "/auth/email-otp/send", {"email": "skipphone@example.com", "phone_skip_code": phone_skip_code})
    assert s == 200 and r["dev_code"], (s, r)
    s, r = call("POST", "/auth/email-otp/verify", {"email": "skipphone@example.com", "code": r["dev_code"], "phone_skip_code": phone_skip_code, "name": "Skip Phone"})
    assert s == 200 and r["user"]["phone"] is None and r["user"]["phone_skipped"], (s, r)
    s, r = call("POST", "/auth/email-otp/send", {"email": "skipphone@example.com", "phone_skip_code": phone_skip_code})
    assert s == 403 and r["error"] == "invalid_phone_skip_code", (s, r)
    s, r = call("POST", "/admin/skip-codes", {"password": "123456", "kind": "email", "bound_handle": "skipemail"})
    assert s == 201 and re.fullmatch(r"[0-9]{4}[A-Z]{2}", r["code"]), (s, r)
    email_skip_code = r["code"]
    s, r = call("POST", "/auth/secret-code/login", {"handle": "skipemail", "name": "Skip Email", "phone": "+919876500001", "email_skip_code": "0000ZZ"})
    assert s == 403 and r["error"] == "invalid_email_skip_code", (s, r)
    s, r = call("POST", "/auth/secret-code/login", {"handle": "skipemail", "name": "Skip Email", "phone": "+919876500001", "email_skip_code": email_skip_code})
    assert s == 200 and r["user"]["email"] is None and r["user"]["email_skipped"] and r["user"]["phone"] == "+919876500001", (s, r)
    s, r = call("POST", "/auth/secret-code/login", {"handle": "skipemail", "phone": "+919876500001", "email_skip_code": email_skip_code})
    assert s == 403 and r["error"] == "invalid_email_skip_code", (s, r)
    s, r = call("POST", "/auth/email-otp/send", {"email": "cooldown@example.com", "phone": "+919876500002"})
    assert s == 200 and len(r["dev_code"]) == 6, (s, r)
    conn = sqlite3.connect(db_path)
    code_hash = conn.execute("SELECT code_hash FROM otps WHERE destination=?",
                             ("cooldown@example.com",)).fetchone()[0]
    assert code_hash == hashlib.sha256(
        f"cooldown@example.com:{r['dev_code']}".encode()).hexdigest()
    assert code_hash != r["dev_code"]
    conn.close()
    s, r = call("POST", "/auth/email-otp/send", {"email": "nophone@example.com"})
    assert s == 400 and r["error"] == "phone_or_phone_skip_code_required", (s, r)
    s, r = call("POST", "/admin/skip-codes", {"password": "000000", "kind": "phone"})
    assert s == 403 and r["error"] == "wrong_admin_password", (s, r)
    s, r = call("POST", "/admin/verify-password", {"password": "123456"})
    assert s == 200 and r["ok"], (s, r)
    s, r = call("POST", "/admin/skip-codes", {"password": "123456", "kind": "phone", "bound_email": "skipphone@example.com"})
    assert s == 201 and re.fullmatch(r"[A-Z]{3}[0-9]{3}[A-Z]{2}", r["code"]), (s, r)
    phone_skip_code = r["code"]
    s, r = call("POST", "/auth/email-otp/send", {"email": "skipphone@example.com", "phone_skip_code": "ZZZ999ZZ"})
    assert s == 403 and r["error"] == "invalid_phone_skip_code", (s, r)
    s, r = call("POST", "/auth/email-otp/send", {"email": "skipphone@example.com", "phone_skip_code": phone_skip_code})
    assert s == 200 and r["dev_code"], (s, r)
    s, r = call("POST", "/auth/email-otp/verify", {"email": "skipphone@example.com", "code": r["dev_code"], "phone_skip_code": phone_skip_code, "name": "Skip Phone"})
    assert s == 200 and r["user"]["phone"] is None and r["user"]["phone_skipped"], (s, r)
    s, r = call("POST", "/auth/email-otp/send", {"email": "skipphone@example.com", "phone_skip_code": phone_skip_code})
    assert s == 403 and r["error"] == "invalid_phone_skip_code", (s, r)
    s, r = call("POST", "/admin/skip-codes", {"password": "123456", "kind": "email", "bound_handle": "skipemail"})
    assert s == 201 and re.fullmatch(r"[0-9]{4}[A-Z]{2}", r["code"]), (s, r)
    email_skip_code = r["code"]
    s, r = call("POST", "/auth/secret-code/login", {"handle": "skipemail", "name": "Skip Email", "phone": "+919876500001", "email_skip_code": "0000ZZ"})
    assert s == 403 and r["error"] == "invalid_email_skip_code", (s, r)
    s, r = call("POST", "/auth/secret-code/login", {"handle": "skipemail", "name": "Skip Email", "phone": "+919876500001", "email_skip_code": email_skip_code})
    assert s == 200 and r["user"]["email"] is None and r["user"]["email_skipped"] and r["user"]["phone"] == "+919876500001", (s, r)
    s, r = call("POST", "/auth/secret-code/login", {"handle": "skipemail", "phone": "+919876500001", "email_skip_code": email_skip_code})
    assert s == 403 and r["error"] == "invalid_email_skip_code", (s, r)
    s, r = call("POST", "/auth/email-otp/send", {"email": "cooldown@example.com", "phone": "+919876500002"})
    assert s == 429 and r["error"] == "too_soon" and r["retry_after"] > 0, (s, r)
    # Five failed checks exhaust the code; even the right code is then rejected.
    s, r = call("POST", "/auth/email-otp/send", {"email": "locked@example.com"})
    assert s == 200, (s, r)
    right_code = r["dev_code"]
    wrong_code = "000000" if right_code != "000000" else "000001"
    for _ in range(5):
        s, error = call("POST", "/auth/email-otp/verify",
                        {"email": "locked@example.com", "code": wrong_code})
        assert s == 400 and error["error"] == "wrong_code", (s, error)
    s, error = call("POST", "/auth/email-otp/verify",
                    {"email": "locked@example.com", "code": right_code})
    assert s == 429 and error["error"] == "too_many_attempts", (s, error)
    # Expired codes cannot be used.
    s, r = call("POST", "/auth/email-otp/send", {"email": "expired@example.com"})
    assert s == 200, (s, r)
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE otps SET expires_at=0 WHERE destination=?", ("expired@example.com",))
    conn.commit(); conn.close()
    s, error = call("POST", "/auth/email-otp/verify",
                    {"email": "expired@example.com", "code": r["dev_code"]})
    assert s == 400 and error["error"] == "code_expired_or_missing", (s, error)
    raj_t, raj = signup("raj@example.com", "Raj", "+919111111111")
    ana_t, ana = signup("ana@example.com", "Ana", "+919222222222")
    conn = sqlite3.connect(db_path)
    token_hash = hashlib.sha256(raj_t.encode()).hexdigest()
    assert conn.execute("SELECT 1 FROM sessions WHERE token_hash=?", (token_hash,)).fetchone()
    assert not conn.execute("SELECT 1 FROM sessions WHERE token_hash=?", (raj_t,)).fetchone()
    conn.close()
    s, r = call("GET", "/me")
    assert s == 401 and r["error"] == "login_required", (s, r)
    s, r = call("GET", "/me", token=raj_t)
    assert s == 200 and r["user"]["email"] == "raj@example.com", (s, r)
    # handle set -> number hidden in public profile
    s, r = call("PUT", "/me/handle", {"handle": "raj"}, raj_t); assert s == 200, r
    s, r = call("GET", "/users/lookup?handle=raj", token=ana_t)
    assert r["user"]["phone"] is None, r
    # handle skipped -> number shown
    s, r = call("GET", "/users/lookup?phone=+919222222222", token=raj_t)
    assert r["user"]["phone"] == "+919222222222", r
    # messages both ways
    s, r = call("POST", "/messages", {"to_handle": "raj", "text": "hello"}, ana_t)
    assert s == 201, (s, r)
    s, r = call("GET", f"/messages?with={ana['id']}", token=raj_t)
    assert r["messages"][0]["text"] == "hello", r
    print("SMOKE OK: OTP hash/expiry/attempts/cooldown, first-login account, "
          "Bearer auth, handle privacy, messages, phone OTP disabled")
finally:
    proc.terminate()
    proc.wait(timeout=5)
    tmpdir.cleanup()

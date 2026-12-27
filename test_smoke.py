"""Smoke test: email OTP login, handle privacy, messages, phone OTP off."""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

PORT = "18099"; BASE = f"http://127.0.0.1:{PORT}"

def call(method, path, data=None, token=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())

def signup(email, name, phone):
    s, r = call("POST", "/auth/email-otp/send", {"email": email})
    assert s == 200 and r["dev_code"], (s, r)  # dev echo on in this test only
    s, r = call("POST", "/auth/email-otp/verify",
                {"email": email, "code": r["dev_code"], "name": name, "phone": phone})
    assert s == 200 and r["token"], (s, r)
    return r["token"], r["user"]

env = {**os.environ, "PORT": PORT, "DEV_OTP_ECHO": "true",
       "APP_ENV": "development", "SMS_OTP_ENABLED": "false",
       "DATABASE_PATH": tempfile.mktemp(suffix=".db")}
proc = subprocess.Popen([sys.executable, "server.py"], env=env)
try:
    for _ in range(50):
        try:
            s, r = call("GET", "/health"); break
        except Exception: time.sleep(0.2)
    assert r["email_otp"] and not r["phone_otp_enabled"], r
    # phone OTP ready but disabled
    s, r = call("POST", "/auth/phone-otp/send", {"phone": "+919999999999"})
    assert s == 503 and r["error"] == "phone_otp_disabled", (s, r)
    raj_t, raj = signup("raj@example.com", "Raj", "+919111111111")
    ana_t, ana = signup("ana@example.com", "Ana", "+919222222222")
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
    print("SMOKE OK: email OTP, handle hides number, skip shows number, "
          "messages, phone OTP disabled")
finally:
    proc.terminate()

# BaatCheet Server

Backend/API for the BaatCheet app (https://github.com/aesthetic-dhruv/baatcheet).
This repo has no app design or UI; the app UI lives in the app repo.

**Both logins are kept, as Raj asked:**

- **Email OTP - live.** Codes are emailed over SMTP (env vars only).
- **Phone OTP - ready but switched OFF.** Endpoints exist and return
  `503 phone_otp_disabled`, even if `SMS_OTP_ENABLED` is changed. Nothing is
  bought and no SMS is sent. Turning it on later needs an approved SMS provider
  and a deliberate code change; a dashboard flag alone cannot enable it.

Python standard library only - no dependencies, no build step.

## Run locally (free)

```sh
DEV_OTP_ECHO=true python3 server.py        # http://localhost:8000
```

Dev mode: with `DEV_OTP_ECHO=true` the send response includes `dev_code`,
so the app can show the code on screen during development. It is **off by
default** and **forced off when `APP_ENV=production`** - the public build
never shows codes.

## API

| Method | Path | What |
|---|---|---|
| GET | `/health` | status, which OTP channels are on |
| POST | `/auth/email-otp/send` `{email}` | email a 6-digit code (10 min, 60s resend cooldown) |
| POST | `/auth/email-otp/verify` `{email, code, name?, phone?}` | verify; creates the account on first login; returns `token` |
| POST | `/auth/phone-otp/send` `{phone}` | ready, disabled: `503 phone_otp_disabled` |
| POST | `/auth/phone-otp/verify` `{phone, code, name?, email?}` | disabled: `503 phone_otp_disabled` |
| POST | `/auth/otp/send` / `/auth/otp/verify` | same, with `channel: "email" \| "phone"` (app's OtpService shape) |
| GET | `/me` | own profile (Bearer token) |
| PUT | `/me` `{name?, phone?}` | update name/phone |
| PUT | `/me/handle` `{handle}` or `{handle: null}` to skip/remove | set handle |
| GET | `/users/lookup?handle=raj` or `?phone=+91...` | public profile |
| POST | `/messages` `{to_handle \| to_user_id, text}` | send a chat message |
| GET | `/messages?with=<user_id>` | conversation history |
| GET | `/chats` | people you have chatted with |

**Handle privacy rule:** if a user has a handle, their public profile shows
name + handle and `phone: null` (number hidden). If they skip the handle,
their number is shown. Handles are unique, 3-24 chars (`a-z 0-9 _`), and can
be added/changed/removed anytime.

Codes are stored hashed, expire in 10 minutes, max 5 attempts. Session
tokens are stored hashed. Data lives in SQLite (`DATABASE_PATH`).

## Phone required + one-time skip codes

Email OTP send/verify require exactly one of `phone` or `phone_skip_code`
(format `ABC123DE`); without either, no OTP is sent and login is refused.
The phone is saved on the account. Email can be skipped only with a separate
`email_skip_code` (format `1234AB`) plus a handle, via
`POST /auth/secret-code/login` with phone or a phone-skip code.

Skip codes are created only by Raj/Angel through The Code Generator app
(`POST /admin/skip-codes`, admin password checked on the server). Codes are
stored as HMAC hashes, expire (default 7 days, max 30), are consumed on
first successful use, and a fresh code is required for every later login or
reinstall. Wrong secret-code/admin-password attempts are rate-limited
(5 failures per IP, then 15 minutes blocked). Optional `bound_email` /
`bound_handle` restricts a code to one account.

## Secrets - never in code

No secret is in this repo, including the email password. Set these as
environment variables on the host only (see `.env.example`):

```
APP_ENV=production
DEV_OTP_ECHO=false
SMS_OTP_ENABLED=false
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=rajchauhantty@gmail.com
SMTP_PASSWORD=<email app password, host env only>
SMTP_FROM=rajchauhantty@gmail.com
```

## Setup guide (Hinglish)

### Server muft me chalana

1. Render par **New > Blueprint** chuno aur is repo ko select karo. `render.yaml`
   se free web service banegi; deploy ke baad `https://...onrender.com` URL milega.
2. Free service kuch der use na hone par sleep hoti hai; pehli request dheemi ho
   sakti hai. Free disk temporary hai, isliye redeploy ya restart par SQLite ka
   data reset ho sakta hai. Isse permanent data store mat samjho.

### Gmail se email OTP bhejna

1. Gmail account me **2-Step Verification** chalu karo, phir **App Password**
   banao.
2. Render service ke **Environment** dashboard me `SMTP_HOST=smtp.gmail.com`,
   `SMTP_PORT=587`, `SMTP_USER=rajchauhantty@gmail.com`,
   `SMTP_FROM=rajchauhantty@gmail.com`, aur `SMTP_PASSWORD` me woh App Password
   set karo. Password sirf dashboard me daalo—code, README, ya Git me kabhi nahi.
3. Dashboard me `APP_ENV=production` aur `DEV_OTP_ECHO=false` bhi rakho.

### App jodna aur kharcha

App ki login settings me Render ka server URL daalo. Email chats is server ke
alag chats hain; woh phone/Signal chats nahi hain. Is repo me UI nahi hai—app
ka design aur screen app repo me hain.

SMS OTP aur permanent database/host ke liye paisa lag sakta hai. Kuch kharidne
ya paid service chalu karne se pehle Raj se poochho. Is repo me SMS OTP disabled
hai; koi SMS service kharidi ya enable nahi ki gayi.

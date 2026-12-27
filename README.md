# BaatCheet Server

Backend for the BaatCheet app (https://github.com/aesthetic-dhruv/baatcheet).
The app already has its design/UI: dark Neon Glass (obsidian `#0D1516`,
electric cyan `#00E5FF`, magenta `#FF2E93`, violet `#8B5CF6`, glassmorphism
cards, 24px rounded bubbles/cards, pill avatars/buttons; screens
`home_chat_list`, `inside_chat`, `customization_studio`). This repo is only
the server behind it.

**Both logins are kept, as Raj asked:**

- **Email OTP - live.** Codes are emailed over SMTP (env vars only).
- **Phone OTP - ready but switched OFF.** Endpoints exist and return
  `503 phone_otp_disabled`. Nothing is bought and no SMS is sent. When an
  SMS provider is connected later, implement `send_sms_otp()` in
  `server.py`, put its key in an env var, and set `SMS_OTP_ENABLED=true`.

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
| POST | `/auth/phone-otp/verify` `{phone, code, name?, email?}` | ready, disabled |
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

## Secrets - never in code

No secret is in this repo, including the email password. Set these as
environment variables on the host only (see `.env.example`):

```
APP_ENV=production
DEV_OTP_ECHO=false
SMS_OTP_ENABLED=false
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@example.com
SMTP_PASSWORD=<email app password, host env only>
SMTP_FROM=you@example.com
```

## Free hosting path (no cost to start)

1. **Render free web service** (`render.yaml` is included): New > Blueprint,
   pick this repo. It runs `python3 server.py` on the free plan and gives
   an `https://...onrender.com` URL for the app. Free tier sleeps when idle
   (first request is slow) and its disk is temporary, so SQLite data can
   reset on redeploy - fine for testing, not for public launch.
2. Set the SMTP env vars above in Render's dashboard (never commit them).
   A Gmail account with an App Password works for low volume at no cost.
3. Point the app's `OtpService` at the Render URL.

**Cost warning - report before spending:** real SMS OTP always costs money
per message (an SMS provider must be paid), and keeping accounts/messages
permanently needs a persistent database/host beyond the free tier. Neither
is bought or enabled here; both need Raj's go-ahead first.

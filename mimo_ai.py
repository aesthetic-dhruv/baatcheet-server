"""Mimo AI endpoint for Mello.

The Gemini API key is read ONLY from the server environment
(GEMINI_API_KEY). It must never be put in the app, APK or repo.
If the key is not set on the server, we return 503 so the app can
show 'AI abhi taiyaar ho raha hai' instead of a fake reply.
"""

import json
import os
import urllib.error
import urllib.request

GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")
SYSTEM_PROMPT = (
    "You are Mimo AI, a friendly assistant inside the Mello messaging app, "
    "similar in behaviour to Meta AI. Reply in the same language the user "
    "uses (Hindi, Hinglish or English). Be helpful, clear and concise."
)


def mimo_reply(body):
    """Return (status, payload) for POST /api/mimo/chat."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return 503, {"ok": False, "error": "ai_not_ready", "message": "AI abhi taiyaar ho raha hai"}
    messages = (body or {}).get("messages") or []
    contents = []
    for item in messages[-20:]:
        role = "model" if item.get("role") == "assistant" else "user"
        text = str(item.get("content") or "").strip()[:8000]
        if text:
            contents.append({"role": role, "parts": [{"text": text}]})
    if not contents:
        return 400, {"ok": False, "error": "empty_message"}
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": contents,
    }
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        + GEMINI_MODEL
        + ":generateContent"
    )
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return 502, {"ok": False, "error": "ai_upstream_error", "status": exc.code}
    except Exception:
        return 502, {"ok": False, "error": "ai_upstream_unavailable"}
    parts = (
        (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts"))
        or []
    )
    reply = "".join(str(part.get("text") or "") for part in parts).strip()
    if not reply:
        return 502, {"ok": False, "error": "ai_empty_reply"}
    return 200, {"ok": True, "reply": reply}

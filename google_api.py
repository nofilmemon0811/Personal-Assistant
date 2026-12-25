"""Google sign-in (OAuth) and a small REST helper.

Plain HTTPS calls with `requests`: no heavy Google client libraries, so cold starts stay fast on Vercel.
Refresh tokens are encrypted before they are stored in the database.
"""
import base64
import hashlib
import hmac
import json
import os
import threading
import time
from urllib.parse import urlencode

import requests

import db

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
SHEETS = "https://sheets.googleapis.com/v4/spreadsheets"
DRIVE = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD = "https://www.googleapis.com/upload/drive/v3"
CALENDAR = "https://www.googleapis.com/calendar/v3"

SCOPE_GMAIL_READ = "https://www.googleapis.com/auth/gmail.readonly"   # restricted
SCOPE_GMAIL_SEND = "https://www.googleapis.com/auth/gmail.send"       # sensitive
SCOPE_SHEETS = "https://www.googleapis.com/auth/spreadsheets"         # sensitive
SCOPE_DRIVE_READ = "https://www.googleapis.com/auth/drive.readonly"   # restricted
SCOPE_DRIVE_FILE = "https://www.googleapis.com/auth/drive.file"       # non-sensitive (files Jarvis creates)
SCOPE_CALENDAR = "https://www.googleapis.com/auth/calendar.events"
SCOPES = [
    "openid", "https://www.googleapis.com/auth/userinfo.email",
    SCOPE_GMAIL_READ, SCOPE_GMAIL_SEND, SCOPE_SHEETS, SCOPE_DRIVE_READ, SCOPE_DRIVE_FILE, SCOPE_CALENDAR,
]
SCOPE_LABEL = {
    SCOPE_GMAIL_READ: "reading Gmail", SCOPE_GMAIL_SEND: "sending Gmail", SCOPE_SHEETS: "Google Sheets",
    SCOPE_DRIVE_READ: "searching Google Drive", SCOPE_DRIVE_FILE: "creating Drive files",
    SCOPE_CALENDAR: "Google Calendar",
}


class GoogleError(Exception):
    """The message is safe to show or speak to the user."""


def _env(name):
    return os.getenv(name, "").strip()


def client_id():
    return _env("GOOGLE_CLIENT_ID")


def client_secret():
    return _env("GOOGLE_CLIENT_SECRET")


def configured():
    return bool(client_id() and client_secret())


# ------------------------------------------------------------------ encryption + signed state
def _fernet():
    from cryptography.fernet import Fernet
    key = _env("TOKEN_KEY")
    if key:
        return Fernet(key.encode())
    if not client_secret():
        raise GoogleError("Google is not set up on this server.")
    derived = hashlib.sha256(("jarvis-token-key:" + client_secret()).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt(text):
    return _fernet().encrypt(text.encode()).decode()


def decrypt(token):
    from cryptography.fernet import InvalidToken
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise GoogleError("The saved Google connection cannot be read any more. Tap Connect Google again.")


def _b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _state_key():
    return hashlib.sha256(("jarvis-state:" + client_secret()).encode()).digest()


def make_state(session_id, nonce):
    body = _b64(json.dumps({"sid": session_id, "n": nonce, "t": int(time.time())}).encode())
    sig = _b64(hmac.new(_state_key(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def read_state(state, max_age=600):
    try:
        body, sig = (state or "").split(".", 1)
        good = _b64(hmac.new(_state_key(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            raise ValueError("bad signature")
        data = json.loads(_unb64(body))
        if time.time() - int(data["t"]) > max_age:
            raise ValueError("expired")
        return data
    except Exception:
        raise GoogleError("The sign-in link is invalid or expired. Please try again.")


def auth_url(redirect_uri, state):
    return AUTH_URL + "?" + urlencode({
        "client_id": client_id(), "redirect_uri": redirect_uri, "response_type": "code",
        "scope": " ".join(SCOPES), "access_type": "offline", "prompt": "consent",
        "include_granted_scopes": "true", "state": state,
    })


# ------------------------------------------------------------------ token storage
_CACHE = {}
_clock = threading.Lock()


def _row(session_id):
    return db.query_one("SELECT * FROM google_tokens WHERE session_id=?", (session_id,))


def _store(session_id, refresh_token, email, scopes):
    db.execute(
        "INSERT INTO google_tokens (session_id, refresh_token, email, scopes, updated_at) VALUES (?,?,?,?,?) "
        "ON CONFLICT(session_id) DO UPDATE SET refresh_token=excluded.refresh_token, email=excluded.email, "
        "scopes=excluded.scopes, updated_at=excluded.updated_at",
        (session_id, encrypt(refresh_token), email, scopes, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())),
    )


def _forget(session_id):
    db.execute("DELETE FROM google_tokens WHERE session_id=?", (session_id,))
    with _clock:
        _CACHE.pop(session_id, None)


def granted_scopes(session_id):
    row = _row(session_id)
    return set(row["scopes"].split()) if row else set()


def has_scope(session_id, scope):
    return scope in granted_scopes(session_id)


def require_scope(session_id, scope):
    scopes = granted_scopes(session_id)
    if not scopes:
        raise GoogleError("Google is not connected. Tap Connect Google on the dashboard first.")
    if scope not in scopes:
        raise GoogleError(f"Google access for {SCOPE_LABEL.get(scope, 'this')} was not granted. "
                          "Disconnect Google, connect again and tick every box.")


def complete_login(session_id, code, redirect_uri):
    try:
        r = requests.post(TOKEN_URL, data={
            "code": code, "client_id": client_id(), "client_secret": client_secret(),
            "redirect_uri": redirect_uri, "grant_type": "authorization_code",
        }, timeout=20)
        data = r.json()
    except (requests.RequestException, ValueError):
        raise GoogleError("I could not reach Google to finish signing in.")
    if r.status_code != 200 or "access_token" not in data:
        raise GoogleError("Google did not accept the sign-in. Check the redirect address in Google Cloud Console.")
    access, refresh, scopes = data["access_token"], data.get("refresh_token"), data.get("scope", "")
    email = None
    try:
        email = requests.get(USERINFO_URL, headers={"Authorization": f"Bearer {access}"}, timeout=15).json().get("email")
    except (requests.RequestException, ValueError):
        pass
    if not refresh:
        old = _row(session_id)
        if not old:
            raise GoogleError("Google did not give long-term access. Remove Jarvis at myaccount.google.com/permissions "
                              "and connect again.")
        refresh = decrypt(old["refresh_token"])
    _store(session_id, refresh, email, scopes)
    with _clock:
        _CACHE[session_id] = (access, time.time() + int(data.get("expires_in", 3600)))


def access_token(session_id, force=False):
    with _clock:
        cached = _CACHE.get(session_id)
    if cached and not force and cached[1] > time.time() + 60:
        return cached[0]
    row = _row(session_id)
    if not row:
        raise GoogleError("Google is not connected. Tap Connect Google on the dashboard first.")
    try:
        r = requests.post(TOKEN_URL, data={
            "client_id": client_id(), "client_secret": client_secret(),
            "refresh_token": decrypt(row["refresh_token"]), "grant_type": "refresh_token",
        }, timeout=20)
        data = r.json()
    except (requests.RequestException, ValueError):
        raise GoogleError("I could not reach Google. Check the internet connection and try again.")
    if r.status_code != 200 or "access_token" not in data:
        if data.get("error") == "invalid_grant":
            _forget(session_id)
            raise GoogleError("Your Google connection expired or was revoked. Google ends test-mode access after "
                              "7 days. Tap Connect Google again.")
        raise GoogleError(f"Google refused to renew access ({data.get('error', r.status_code)}).")
    with _clock:
        _CACHE[session_id] = (data["access_token"], time.time() + int(data.get("expires_in", 3600)))
    return data["access_token"]


def disconnect(session_id):
    row = _row(session_id)
    if row:
        try:
            requests.post(REVOKE_URL, data={"token": decrypt(row["refresh_token"])}, timeout=10)
        except Exception:
            pass  # still remove it locally
    _forget(session_id)


def status(session_id):
    scopes = granted_scopes(session_id)
    row = _row(session_id) if scopes else None
    return {
        "configured": configured(), "connected": bool(scopes), "email": row["email"] if row else None,
        "gmail": SCOPE_GMAIL_READ in scopes, "gmail_send": SCOPE_GMAIL_SEND in scopes,
        "sheets": SCOPE_SHEETS in scopes, "drive": SCOPE_DRIVE_READ in scopes,
        "drive_create": SCOPE_DRIVE_FILE in scopes, "calendar": SCOPE_CALENDAR in scopes,
    }


# ------------------------------------------------------------------ REST helper
def _explain(r):
    try:
        err = r.json().get("error", {})
    except ValueError:
        err = {}
    if isinstance(err, str):
        msg, reason = err, ""
    else:
        msg = err.get("message", "") or ""
        reason = ((err.get("errors") or [{}])[0] or {}).get("reason", "")
    low = msg.lower()
    if r.status_code == 403 and ("has not been used" in low or "is disabled" in low or reason == "accessNotConfigured"):
        return ("That Google API is not switched on in your Google Cloud project. Enable the Gmail, Sheets, Drive and "
                "Calendar APIs, wait a minute and try again.")
    if r.status_code == 403 and ("insufficient" in low or reason == "insufficientPermissions"):
        return "Google did not grant that permission. Disconnect Google, connect again and tick every box."
    if r.status_code == 404:
        return "Google could not find that item."
    if r.status_code == 429 or reason in ("rateLimitExceeded", "userRateLimitExceeded"):
        return "Google is rate limiting me. Wait a minute and try again."
    return f"Google returned an error ({r.status_code}): {msg[:160] or 'no details'}"


def api(session_id, method, url, need=None, **kw):
    """Authenticated Google call. `need` is the OAuth scope the call requires."""
    if need:
        require_scope(session_id, need)
    extra = kw.pop("headers", None) or {}
    kw.setdefault("timeout", 20)
    r = None
    for attempt in (1, 2):
        headers = {"Authorization": f"Bearer {access_token(session_id, force=(attempt == 2))}", **extra}
        try:
            r = requests.request(method, url, headers=headers, **kw)
        except requests.RequestException:
            raise GoogleError("I could not reach Google. Check the internet connection and try again.")
        if r.status_code != 401:
            break
    if r.status_code >= 400:
        raise GoogleError(_explain(r))
    return r

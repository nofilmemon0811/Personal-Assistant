"""HTTP routes for connecting a Google account.

Why sign-in starts with a POST and sets a cookie: the cookie proves that the browser which finishes
the Google sign-in is the same browser that started it. Without that, an attacker could send a victim a
sign-in link made for the attacker's own session and end up holding the victim's Gmail access.
"""
import hmac
import os
import secrets

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

import google_api as ga

router = APIRouter()
COOKIE = "jv_oauth"


class StartIn(BaseModel):
    session_id: str


def _is_https(request):
    return request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip() == "https"


def redirect_uri(request):
    base = os.getenv("PUBLIC_URL", "").strip().rstrip("/")
    if not base:
        proto = "https" if _is_https(request) else "http"
        host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc)
        base = f"{proto}://{host.split(',')[0].strip()}"
    return base + "/api/google/callback"


@router.post("/api/google/start")
def google_start(body: StartIn, request: Request, response: Response):
    if not ga.configured():
        raise HTTPException(503, "Google is not set up on this server yet. Add GOOGLE_CLIENT_ID and "
                                 "GOOGLE_CLIENT_SECRET (see GOOGLE_SETUP.md).")
    nonce = secrets.token_urlsafe(16)
    response.set_cookie(COOKIE, nonce, max_age=600, httponly=True, samesite="lax",
                        secure=_is_https(request), path="/api/google")
    return {"url": ga.auth_url(redirect_uri(request), ga.make_state(body.session_id, nonce))}


@router.get("/api/google/callback")
def google_callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    def back(result):
        resp = RedirectResponse(f"/?google={result}", status_code=303)
        resp.delete_cookie(COOKIE, path="/api/google")
        return resp

    if error or not code:
        return back("denied")
    try:
        st = ga.read_state(state)
    except ga.GoogleError:
        return back("badstate")
    cookie = request.cookies.get(COOKIE) or ""
    if not cookie or not hmac.compare_digest(cookie, str(st.get("n", ""))):
        return back("badstate")
    try:
        ga.complete_login(st["sid"], code, redirect_uri(request))
    except ga.GoogleError as e:
        print("google sign-in failed:", e)
        return back("error")
    return back("connected")


@router.get("/api/google/status")
def google_status(session_id: str):
    return ga.status(session_id)


@router.post("/api/google/disconnect")
def google_disconnect(session_id: str):
    ga.disconnect(session_id)
    return {"ok": True}

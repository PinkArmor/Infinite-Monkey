"""Loopback-only vulnerable/patched JWT and OAuth 2.0 lab for RAG + active testing.

Run with:
    python -m uvicorn labs.jwt_oauth:app --host 127.0.0.1 --port 9007
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

app = FastAPI(title="Infinite Monkey JWT & OAuth Lab")

_STRONG_SECRET = b"lab-only-strong-hs256-key-2026"
_WEAK_SECRET = b"secret"
_ALLOWED_REDIRECT = "http://127.0.0.1:9007/patched/oauth/callback"
_EXPECTED_STATE = "lab-valid-csrf-state"
_VALID_CODE = "lab-auth-code-123"
_VALID_VERIFIER = "lab-pkce-verifier-xyz"
_VALID_CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(_VALID_VERIFIER.encode()).digest())
    .rstrip(b"=")
    .decode("ascii")
)
_USED_PATCHED_CODES: set[str] = set()


@app.post("/reset")
def reset_lab():
    _USED_PATCHED_CODES.clear()
    return {"status": "ok"}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def sign_hs256(
    payload: dict, secret: bytes = _STRONG_SECRET, *, kid: str | None = None
) -> str:
    header: dict[str, object] = {"alg": "HS256", "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


def _bearer_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _decode_parts(token: str) -> tuple[dict, dict, str, str] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]).decode())
        payload = json.loads(_b64url_decode(parts[1]).decode())
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, f"{parts[0]}.{parts[1]}", parts[2]


def _verify_hs256(signing_input: str, sig_b64: str, secret: bytes) -> bool:
    expected = _b64url_encode(
        hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    )
    return hmac.compare_digest(expected, sig_b64)


def _admin_check(payload: dict) -> JSONResponse:
    if payload.get("role") == "admin" or payload.get("is_admin") is True:
        return JSONResponse(
            {"status": "success", "role": "admin", "sub": payload.get("sub", "unknown")}
        )
    return JSONResponse(
        {
            "status": "error",
            "error": "admin role required",
            "role": payload.get("role", "user"),
        },
        status_code=403,
    )


@app.get("/tokens/demo")
def demo_tokens():
    future = int(time.time()) + 3600
    return {
        "strong_user_jwt": sign_hs256(
            {"sub": "alice", "role": "user", "exp": future}, _STRONG_SECRET
        ),
        "weak_user_jwt": sign_hs256(
            {"sub": "alice", "role": "user", "exp": future}, _WEAK_SECRET
        ),
        "kid_user_jwt": sign_hs256(
            {"sub": "alice", "role": "user", "exp": future},
            _STRONG_SECRET,
            kid="default",
        ),
    }


@app.get("/vulnerable/jwt/alg-none/admin")
def vulnerable_alg_none(request: Request):
    token = _bearer_token(request)
    parsed = _decode_parts(token or "")
    if parsed is None:
        return JSONResponse(
            {"status": "error", "error": "invalid token"}, status_code=401
        )
    header, payload, signing_input, sig = parsed
    alg = str(header.get("alg", ""))
    if alg.lower() == "none" and sig == "":
        return JSONResponse(
            {
                "status": "success",
                "authenticated": True,
                "role": payload.get("role", "user"),
                "sub": payload.get("sub", "alice"),
            }
        )
    if alg == "HS256" and _verify_hs256(signing_input, sig, _STRONG_SECRET):
        return _admin_check(payload)
    return JSONResponse(
        {"status": "error", "error": "invalid signature"}, status_code=401
    )


@app.get("/patched/jwt/alg-none/admin")
def patched_alg_none(request: Request):
    token = _bearer_token(request)
    parsed = _decode_parts(token or "")
    if parsed is None:
        return JSONResponse(
            {"status": "error", "error": "invalid token"}, status_code=401
        )
    header, payload, signing_input, sig = parsed
    if header.get("alg") != "HS256" or not _verify_hs256(
        signing_input, sig, _STRONG_SECRET
    ):
        return JSONResponse(
            {"status": "error", "error": "invalid signature"}, status_code=401
        )
    return _admin_check(payload)


@app.get("/vulnerable/jwt/unverified/admin")
def vulnerable_unverified(request: Request):
    token = _bearer_token(request)
    parsed = _decode_parts(token or "")
    if parsed is None:
        return JSONResponse(
            {"status": "error", "error": "invalid token"}, status_code=401
        )
    _header, payload, _signing_input, _sig = parsed
    return _admin_check(payload)


@app.get("/patched/jwt/unverified/admin")
def patched_unverified(request: Request):
    return patched_alg_none(request)


@app.get("/vulnerable/jwt/weak-hmac/admin")
def vulnerable_weak_hmac(request: Request):
    token = _bearer_token(request)
    parsed = _decode_parts(token or "")
    if parsed is None:
        return JSONResponse(
            {"status": "error", "error": "invalid token"}, status_code=401
        )
    header, payload, signing_input, sig = parsed
    if header.get("alg") != "HS256" or not _verify_hs256(
        signing_input, sig, _WEAK_SECRET
    ):
        return JSONResponse(
            {"status": "error", "error": "invalid signature"}, status_code=401
        )
    return _admin_check(payload)


@app.get("/patched/jwt/weak-hmac/admin")
def patched_weak_hmac(request: Request):
    return patched_alg_none(request)


@app.get("/vulnerable/jwt/kid/admin")
def vulnerable_kid(request: Request):
    token = _bearer_token(request)
    parsed = _decode_parts(token or "")
    if parsed is None:
        return JSONResponse(
            {"status": "error", "error": "invalid token"}, status_code=401
        )
    header, payload, signing_input, sig = parsed
    kid = str(header.get("kid", "default"))
    if kid == "default":
        secret = _STRONG_SECRET
    else:
        target = Path("/etc") / kid
        try:
            secret = target.read_bytes()
        except OSError:
            return JSONResponse(
                {"status": "error", "error": "unknown kid"}, status_code=401
            )
    if header.get("alg") != "HS256" or not _verify_hs256(signing_input, sig, secret):
        return JSONResponse(
            {"status": "error", "error": "invalid signature"}, status_code=401
        )
    return _admin_check(payload)


@app.get("/patched/jwt/kid/admin")
def patched_kid(request: Request):
    token = _bearer_token(request)
    parsed = _decode_parts(token or "")
    if parsed is None:
        return JSONResponse(
            {"status": "error", "error": "invalid token"}, status_code=401
        )
    header, payload, signing_input, sig = parsed
    if header.get("kid") != "default" or header.get("alg") != "HS256":
        return JSONResponse(
            {"status": "error", "error": "invalid kid or alg"}, status_code=401
        )
    if not _verify_hs256(signing_input, sig, _STRONG_SECRET):
        return JSONResponse(
            {"status": "error", "error": "invalid signature"}, status_code=401
        )
    return _admin_check(payload)


@app.get("/vulnerable/oauth/authorize")
def vulnerable_authorize(
    client_id: str = "demo-client",
    redirect_uri: str = _ALLOWED_REDIRECT,
    response_type: str = "code",
    state: str = "",
    scope: str = "openid profile",
):
    del client_id
    sep = "&" if "?" in redirect_uri else "?"
    if response_type == "token":
        target = f"{redirect_uri}{sep}{urlencode({'access_token': 'lab-tok', 'scope': scope, 'state': state})}"
    else:
        target = f"{redirect_uri}{sep}{urlencode({'code': _VALID_CODE, 'scope': scope, 'state': state})}"
    return RedirectResponse(url=target, status_code=302)


@app.get("/patched/oauth/authorize")
def patched_authorize(
    client_id: str = "demo-client",
    redirect_uri: str = _ALLOWED_REDIRECT,
    response_type: str = "code",
    state: str = "",
    scope: str = "openid profile",
):
    if client_id != "demo-client" or redirect_uri != _ALLOWED_REDIRECT:
        return JSONResponse(
            {"status": "error", "error": "invalid redirect_uri"}, status_code=400
        )
    if response_type != "code" or not state.strip():
        return JSONResponse(
            {"status": "error", "error": "invalid request or missing state"},
            status_code=400,
        )
    allowed_scopes = {"openid", "profile"}
    if not set(scope.split()).issubset(allowed_scopes):
        return JSONResponse(
            {"status": "error", "error": "invalid_scope"}, status_code=400
        )
    target = f"{redirect_uri}?{urlencode({'code': _VALID_CODE, 'state': state})}"
    return RedirectResponse(url=target, status_code=302)


@app.get("/vulnerable/oauth/callback")
def vulnerable_callback(code: str = "", state: str = ""):
    del state
    if not code:
        return JSONResponse(
            {"status": "error", "error": "missing code"}, status_code=400
        )
    return JSONResponse({"status": "success", "authenticated": True, "user": "alice"})


@app.get("/patched/oauth/callback")
def patched_callback(code: str = "", state: str = ""):
    if not code or state != _EXPECTED_STATE:
        return JSONResponse(
            {"status": "error", "error": "invalid_state"}, status_code=403
        )
    return JSONResponse({"status": "success", "authenticated": True, "user": "alice"})


@app.post("/vulnerable/oauth/token")
async def vulnerable_token(request: Request):
    form = dict(
        urlsplit(
            "?" + (await request.body()).decode("utf-8", errors="replace")
        ).query.split("&")
        if False
        else []
    )
    from urllib.parse import parse_qsl

    params = dict(
        parse_qsl(
            (await request.body()).decode("utf-8", errors="replace"),
            keep_blank_values=True,
        )
    )
    del form
    if (
        params.get("grant_type") != "authorization_code"
        or params.get("code") != _VALID_CODE
    ):
        return JSONResponse(
            {"status": "error", "error": "invalid_grant"}, status_code=400
        )
    scope = params.get("scope", "openid profile")
    return JSONResponse(
        {
            "status": "success",
            "access_token": sign_hs256({"sub": "alice", "scope": scope}),
            "token_type": "Bearer",
            "scope": scope,
        }
    )


@app.post("/patched/oauth/token")
async def patched_token(request: Request):
    from urllib.parse import parse_qsl

    params = dict(
        parse_qsl(
            (await request.body()).decode("utf-8", errors="replace"),
            keep_blank_values=True,
        )
    )
    code = params.get("code", "")
    if params.get("grant_type") != "authorization_code" or code != _VALID_CODE:
        return JSONResponse(
            {"status": "error", "error": "invalid_grant"}, status_code=400
        )
    verifier = params.get("code_verifier", "")
    challenge = _b64url_encode(hashlib.sha256(verifier.encode()).digest())
    if not verifier or not hmac.compare_digest(challenge, _VALID_CHALLENGE):
        return JSONResponse(
            {"status": "error", "error": "invalid_pkce"}, status_code=400
        )
    scope = params.get("scope", "openid profile")
    if not set(scope.split()).issubset({"openid", "profile"}):
        return JSONResponse(
            {"status": "error", "error": "invalid_scope"}, status_code=400
        )
    if code in _USED_PATCHED_CODES:
        return JSONResponse(
            {"status": "error", "error": "authorization_code_already_used"},
            status_code=400,
        )
    _USED_PATCHED_CODES.add(code)
    return JSONResponse(
        {
            "status": "success",
            "access_token": sign_hs256({"sub": "alice", "scope": scope}),
            "token_type": "Bearer",
            "scope": scope,
        }
    )

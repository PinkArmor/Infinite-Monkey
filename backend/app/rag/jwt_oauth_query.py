"""Safe structural observation builder for JWT and OAuth 2.0 transactions."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from app.domain.models.http_transaction import HttpTransaction
from app.observation.secrets import _BEARER, _JWT, SecretRedactor
from app.services.http_normalizer import header_entries, media_type

_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*)\b")
_STATIC_EXT = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map)$", re.I)
_OAUTH_PARAM_NAMES = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "state",
        "code",
        "code_challenge",
        "code_challenge_method",
        "code_verifier",
        "scope",
        "grant_type",
        "access_token",
        "id_token",
        "refresh_token",
    }
)
_HEADER_KEY_PARAMS = ("kid", "jku", "jwk", "x5u", "x5c")
_PRIVILEGE_CLAIMS = ("role", "roles", "admin", "is_admin", "isAdmin", "scope", "sub")
_SAFE_SCALARS = frozenset(
    {
        "user",
        "guest",
        "member",
        "admin",
        "true",
        "false",
        "read",
        "write",
        "profile",
        "openid",
        "email",
    }
)
_RESPONSE_LIMIT = 240


@dataclass(frozen=True)
class JwtTokenObservation:
    location: str
    source_kind: str
    field_name: str
    header: dict[str, object]
    payload: dict[str, object]
    signature_present: bool
    raw_token: str


def _b64url_decode_json(segment: str) -> dict[str, object] | None:
    if not segment:
        return None
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _parse_jwt(
    token: str, *, location: str, source_kind: str, field_name: str
) -> JwtTokenObservation | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    if header is None or payload is None:
        return None
    return JwtTokenObservation(
        location=location,
        source_kind=source_kind,
        field_name=field_name,
        header=header,
        payload=payload,
        signature_present=bool(parts[2]),
        raw_token=token,
    )


def extract_jwt_locations(transaction: HttpTransaction) -> list[JwtTokenObservation]:
    """Locate valid JWTs in request headers, cookies, query, form, or JSON."""
    found: list[JwtTokenObservation] = []
    seen: set[tuple[str, str]] = set()

    def add_candidate(value: str, *, location: str, source_kind: str, field_name: str):
        match = _JWT_RE.search(value)
        if match is None:
            return
        token = match.group(1)
        key = (location, token)
        if key in seen:
            return
        parsed = _parse_jwt(
            token, location=location, source_kind=source_kind, field_name=field_name
        )
        if parsed is not None:
            seen.add(key)
            found.append(parsed)

    request = transaction.request
    for header in header_entries(request):
        lname = header.name.lower()
        if lname == "authorization":
            add_candidate(
                header.value,
                location="header:Authorization",
                source_kind="header",
                field_name=header.name,
            )
        elif lname == "cookie":
            for piece in header.value.split(";"):
                name, sep, value = piece.strip().partition("=")
                if sep and value.strip():
                    add_candidate(
                        value.strip(),
                        location=f"cookie:{name.strip()}",
                        source_kind="cookie",
                        field_name=name.strip(),
                    )
        else:
            add_candidate(
                header.value,
                location=f"header:{header.name}",
                source_kind="header",
                field_name=header.name,
            )

    split = urlsplit(request.url)
    for name, value in parse_qsl(split.query, keep_blank_values=True):
        add_candidate(
            value,
            location=f"query:{name}",
            source_kind="query",
            field_name=name,
        )

    body = (request.body or "").strip()
    ct = media_type(header_entries(request)) or ""
    if body.startswith("{") or ct == "application/json":
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for key, val in obj.items():
                if isinstance(val, str):
                    add_candidate(
                        val,
                        location=f"json:{key}",
                        source_kind="json",
                        field_name=str(key),
                    )
    elif "=" in body or ct == "application/x-www-form-urlencoded":
        for name, value in parse_qsl(body, keep_blank_values=True):
            add_candidate(
                value,
                location=f"form:{name}",
                source_kind="form",
                field_name=name,
            )
    return found


def extract_oauth_params(transaction: HttpTransaction) -> dict[str, str]:
    """Collect OAuth 2.0 parameters from query, form body, JSON body, and Location."""
    params: dict[str, str] = {}
    request = transaction.request
    split = urlsplit(request.url)
    for name, value in parse_qsl(split.query, keep_blank_values=True):
        if name in _OAUTH_PARAM_NAMES and name not in params:
            params[name] = value

    body = (request.body or "").strip()
    ct = media_type(header_entries(request)) or ""
    if body.startswith("{") or ct == "application/json":
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for key, val in obj.items():
                if str(key) in _OAUTH_PARAM_NAMES and str(key) not in params:
                    params[str(key)] = str(val)
    elif "=" in body or ct == "application/x-www-form-urlencoded":
        for name, value in parse_qsl(body, keep_blank_values=True):
            if name in _OAUTH_PARAM_NAMES and name not in params:
                params[name] = value
    return params


def build_jwt_oauth_observation(transaction: HttpTransaction) -> str:
    """Summarize JWT and OAuth signals without exposing raw token secrets."""
    redactor = SecretRedactor(transaction)
    request = transaction.request
    split = urlsplit(request.url)
    path = split.path or "/"
    content_type = media_type(header_entries(request)) or "absent"
    parts = [
        f"{request.method.upper()} {path}.",
        f"Content-Type: {content_type}.",
    ]
    if _STATIC_EXT.search(path):
        parts.append("Static asset request.")

    jwts = extract_jwt_locations(transaction)
    for token in jwts[:2]:
        parts.append(f"JWT token present in {token.location}.")
        alg = token.header.get("alg")
        if isinstance(alg, str) and alg.strip():
            parts.append(f"JWT header alg={alg.strip()}.")
        for key_param in _HEADER_KEY_PARAMS:
            if key_param in token.header:
                parts.append(f"JWT header parameter {key_param} present.")
        parts.append(
            "JWT signature segment: present."
            if token.signature_present
            else "JWT signature segment: empty."
        )
        claim_names = sorted(str(k) for k in token.payload)[:12]
        if claim_names:
            parts.append("JWT claims: " + ", ".join(claim_names) + ".")
        if "exp" not in token.payload:
            parts.append("JWT exp claim is absent.")
        for claim in _PRIVILEGE_CLAIMS:
            if claim not in token.payload:
                continue
            val = token.payload[claim]
            if isinstance(val, bool):
                parts.append(f"JWT claim {claim}: {str(val).lower()}.")
            elif isinstance(val, str) and val.lower() in _SAFE_SCALARS:
                parts.append(f"JWT claim {claim}: {val}.")
            else:
                parts.append(f"JWT claim {claim} present.")

    oauth_params = extract_oauth_params(transaction)
    lower_path = path.lower()
    is_authorize = any(
        seg in lower_path for seg in ("/authorize", "/oauth/auth", "/oauth2/auth")
    )
    is_callback = any(
        seg in lower_path for seg in ("/callback", "/oauth/cb", "/oauth-callback")
    )
    is_token = any(seg in lower_path for seg in ("/token", "/oauth/token"))
    if is_authorize:
        parts.append("OAuth authorization endpoint.")
    if is_callback:
        parts.append("OAuth callback endpoint.")
    if is_token:
        parts.append("OAuth token endpoint.")

    if "response_type" in oauth_params:
        rt = oauth_params["response_type"].strip() or "empty"
        parts.append(f"OAuth response_type={rt}.")
    if "grant_type" in oauth_params:
        gt = oauth_params["grant_type"].strip() or "empty"
        parts.append(f"OAuth grant_type={gt}.")
    if "client_id" in oauth_params:
        parts.append("OAuth client_id parameter: present.")
    if "redirect_uri" in oauth_params:
        r_parts = urlsplit(oauth_params["redirect_uri"])
        host = r_parts.netloc or "(relative)"
        r_path = r_parts.path or "/"
        parts.append(f"OAuth redirect_uri target host={host} path={r_path}.")

    if "state" in oauth_params:
        parts.append(
            "OAuth state parameter: present."
            if oauth_params["state"].strip()
            else "OAuth state parameter: empty."
        )
    elif (
        is_authorize
        or is_callback
        or "response_type" in oauth_params
        or "code" in oauth_params
    ):
        parts.append("OAuth state parameter: absent.")

    if "code" in oauth_params:
        parts.append("OAuth code parameter: present.")
    if "code_challenge" in oauth_params:
        parts.append("OAuth PKCE code_challenge: present.")
    elif is_authorize and oauth_params.get("response_type", "") == "code":
        parts.append("OAuth PKCE code_challenge: absent.")

    if "code_verifier" in oauth_params:
        parts.append("OAuth PKCE code_verifier: present.")
    elif is_token and oauth_params.get("grant_type", "") == "authorization_code":
        parts.append("OAuth PKCE code_verifier: absent.")

    if "scope" in oauth_params:
        scope_words = [
            word
            for word in oauth_params["scope"].split()
            if re.fullmatch(r"[A-Za-z0-9:._-]{1,32}", word)
        ]
        if scope_words:
            parts.append("OAuth scope parameter: " + " ".join(scope_words[:6]) + ".")
        else:
            parts.append("OAuth scope parameter: present.")

    if "access_token" in oauth_params or "id_token" in oauth_params:
        parts.append("OAuth bearer or id token parameter: present.")

    parts.append(f"Status {transaction.response.status_code}.")
    location = _header(transaction.response, "location")
    if location:
        loc_parts = urlsplit(location)
        loc_query_keys = [
            name for name, _val in parse_qsl(loc_parts.query, keep_blank_values=True)
        ]
        parts.append(
            f"Location host={loc_parts.netloc or '(relative)'} path={loc_parts.path or '/'}."
        )
        if loc_query_keys:
            parts.append(
                "Location query parameters: " + ", ".join(loc_query_keys[:8]) + "."
            )

    resp_summary = _response_summary(transaction.response.body or "", redactor)
    if resp_summary:
        parts.append(resp_summary)

    return _redact(" ".join(parts), redactor, jwts)


def has_jwt_oauth_signal(observation: str) -> bool:
    text = observation.lower()
    if "static asset request." in text:
        return False
    return any(
        marker in text
        for marker in (
            "jwt token present",
            "oauth authorization endpoint",
            "oauth callback endpoint",
            "oauth token endpoint",
            "oauth response_type=",
            "oauth grant_type=",
            "oauth redirect_uri",
            "oauth code parameter:",
            "oauth scope parameter:",
            "oauth bearer or id token",
        )
    )


def _header(message, wanted: str) -> str:
    for item in header_entries(message):
        if item.name.lower() == wanted:
            return item.value
    return ""


def _response_summary(body: str, redactor: SecretRedactor) -> str | None:
    stripped = body.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            fields: list[str] = []
            for key, val in list(payload.items())[:10]:
                k = str(key)
                if any(
                    s in k.lower()
                    for s in ("token", "secret", "password", "code", "key")
                ):
                    fields.append(f"{k}: [redacted]")
                elif isinstance(val, bool):
                    fields.append(f"{k}: {str(val).lower()}")
                elif isinstance(val, str) and val.lower() in _SAFE_SCALARS:
                    fields.append(f"{k}: {val}")
                else:
                    fields.append(k)
            if fields:
                return "Response fields: " + "; ".join(fields) + "."
    text = " ".join(stripped.split())
    if len(text) > _RESPONSE_LIMIT:
        text = text[:_RESPONSE_LIMIT].rstrip()
    return f"Response: {text}"


def _redact(
    text: str, redactor: SecretRedactor, jwts: list[JwtTokenObservation]
) -> str:
    for token in jwts:
        if token.raw_token in text:
            text = text.replace(token.raw_token, "[redacted]")
    for secret in redactor.protected:
        if len(secret) >= 3:
            text = re.sub(
                rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])",
                "[redacted]",
                text,
            )
    text = _BEARER.sub("Bearer [redacted]", text)
    return _JWT.sub("[redacted]", text)

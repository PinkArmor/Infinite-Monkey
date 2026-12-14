"""Passive password-reset / account-recovery analysis of one captured transaction.

Covers the three reset stages a tester captures in Burp: the "forgot password"
request (account named, link sent), the landing page (token in the URL) and the
submission (token + new password), plus password change without the old one.
Nothing here sends a request; token expiry, reuse and rate limits need several
requests and are out of scope.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus, urlsplit

from app.domain.models.finding import Evidence, Finding, Severity
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.family_analyzer import (
    FamilyAnalyzer,
    input_evidence,
    marker_evidence,
)
from app.infrastructure.analyzers.common.http import (
    InputValue,
    Marker,
    excerpt,
    header,
)

RESET_POISONING = "Password reset poisoning via host header (unverified)"
RESET_POISONING_REFLECTED = "Password reset link built from attacker-controlled host"
RESET_TOKEN_LEAK = "Password reset token disclosed in response"
RESET_TOKEN_NOT_VALIDATED = "Password reset accepted without a token"
RESET_CLIENT_ACCOUNT = "Password reset trusts client-supplied account identifier"
RESET_WEAK_TOKEN = "Low-entropy password reset token"
RESET_REFERER_LEAK = "Password reset token may leak via Referer"
RESET_ENUMERATION = "Account enumeration via password reset response"
UNVERIFIED_PASSWORD_CHANGE = "Password change without current password"

RESET_PATH = re.compile(
    r"forgot|reset|recover|lost-?password|password-?recovery", re.IGNORECASE
)
CHANGE_PATH = re.compile(
    r"change-?password|password-?change|update-?password|set-?password|"
    r"my-?account/password|account/password",
    re.IGNORECASE,
)
TOKEN_NAME = re.compile(
    r"^(?:token|reset[-_]?token|temp[-_]?forgot[-_]?password[-_]?token|"
    r"forgot[-_]?(?:password[-_]?)?token|key|reset[-_]?key|code|reset[-_]?code|"
    r"hash|nonce|otp)$",
    re.IGNORECASE,
)
NEW_PASSWORD_NAME = re.compile(
    # Juice Shop sends `new` + `repeat`; many other APIs use `password1/2`.
    r"^(?:new[-_]?password(?:[-_]?\d|[-_]?confirm(?:ation)?)?|"
    r"password[-_]?(?:new|confirm(?:ation)?|again|[12])|confirm[-_]?password|"
    r"new[-_]?pass(?:word)?|newpass|new|repeat|repeat[-_]?password)$",
    re.IGNORECASE,
)
CURRENT_PASSWORD_NAME = re.compile(
    # Symmetric with NEW_PASSWORD_NAME: an API that takes a bare `new`/`repeat`
    # takes a bare `current`/`old` too, like Juice Shop's change-password.
    r"^(?:current[-_]?password|old[-_]?password|existing[-_]?password|"
    r"password[-_]?(?:current|old)|current[-_]?pass|old[-_]?pass|"
    r"password|current|old)$",
    re.IGNORECASE,
)
ACCOUNT_NAME = re.compile(
    r"^(?:user|username|user[-_]?id|uid|email|e-?mail|login|account|account[-_]?id)$",
    re.IGNORECASE,
)
HOST_OVERRIDE_HEADERS = (
    "x-forwarded-host",
    "x-host",
    "x-forwarded-server",
    "x-http-host-override",
    "x-original-host",
    "forwarded",
)
FORWARDED_HOST = re.compile(r"host\s*=\s*\"?([^;,\"\s]+)", re.IGNORECASE)
TOKEN_IN_BODY = re.compile(
    r"\"(?:reset_?token|resetToken|token|reset_?link|resetLink|reset_?url|"
    r"resetUrl|recovery_?token)\"\s*:\s*\"([^\"]{6,})\"|"
    r"(?:reset|forgot|recover)[^\"'\s<>]*[?&](?:token|key|code|"
    r"temp-forgot-password-token)=([A-Za-z0-9_\-.%]{6,})",
    re.IGNORECASE,
)
ENUMERATION_TEXT = re.compile(
    r"no (?:such )?(?:user|account)|(?:user|account|e-?mail)\s+(?:was\s+)?not\s+found|"
    r"(?:user|account|e-?mail) does not exist|unknown (?:user|account|e-?mail)|"
    r"not (?:a )?registered|invalid (?:username|e-?mail)",
    re.IGNORECASE,
)
FAILURE_TEXT = re.compile(
    r"invalid|expired|error|incorrect|not valid|failed", re.IGNORECASE
)
# Only resources the browser fetches on its own leak a Referer: a script, image
# or iframe src, or a stylesheet link. An anchor the user may never click does not.
EXTERNAL_RESOURCE = re.compile(
    r"\bsrc\s*=\s*[\"']https?://([^/\"':]+)|"
    r"<link\b[^>]*?href\s*=\s*[\"']https?://([^/\"':]+)",
    re.IGNORECASE,
)
# A reset link names the flow in its path or carries the token in the query.
RESET_URL_PART = re.compile(r"reset|forgot|token|verify", re.IGNORECASE)
STRICT_REFERRER = {
    "no-referrer",
    "same-origin",
    "origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "origin-when-cross-origin",
}
DEFAULT_PORTS = {"http": "80", "https": "443"}


@dataclass
class ResetFeatures:
    reset_endpoint: bool = False
    change_endpoint: bool = False
    # forgot = account named, link requested; submit = new password sent.
    stage: str = ""
    token_inputs: list[InputValue] = field(default_factory=list)
    account_inputs: list[InputValue] = field(default_factory=list)
    new_password_inputs: list[InputValue] = field(default_factory=list)
    has_current_password: bool = False
    host_overrides: list[Marker] = field(default_factory=list)
    reflected_hosts: list[Marker] = field(default_factory=list)
    token_leaks: list[Marker] = field(default_factory=list)
    enumeration: list[Marker] = field(default_factory=list)
    external_hosts: list[str] = field(default_factory=list)
    referrer_policy: str = ""
    response_failed: bool = False
    status_code: int = 0


def _netloc(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    port = str(parts.port) if parts.port else ""
    if port and port != DEFAULT_PORTS.get(parts.scheme, ""):
        return f"{host}:{port}"
    return host


def _host_overrides(context: TransactionContext) -> list[Marker]:
    """Host values the request asks the server to use instead of its own."""
    request = context.transaction.request
    expected = _netloc(request.url)
    markers: list[Marker] = []
    host = header(request.headers, "host").strip()
    scheme = urlsplit(request.url).scheme or "http"
    if host and expected and _netloc(f"{scheme}://{host}") != expected:
        markers.append(Marker("request.headers.host", "host-header", host[:80]))
    for name in HOST_OVERRIDE_HEADERS:
        value = header(request.headers, name).strip()
        if name == "forwarded":
            match = FORWARDED_HOST.search(value)
            value = match.group(1) if match else ""
        if value and value.lower() != expected:
            markers.append(Marker(f"request.headers.{name}", name, value[:80]))
    return markers


def _reflected(body: str, overrides: list[Marker]) -> list[Marker]:
    """The override host echoed inside a reset URL, not merely somewhere in the page.

    A page can link to a foreign host for its own reasons (a support site, a
    lab banner). Only a link that carries the reset flow — a reset/forgot path
    or a token parameter — shows that the mail link was built from the header.
    """
    markers = []
    for item in overrides:
        # The host part only: dangling-markup payloads follow a ':' after it.
        needle = (
            item.excerpt.split(":", 1)[0]
            if item.kind == "host-header"
            else item.excerpt
        )
        if not needle:
            continue
        for match in re.finditer(
            rf"https?://{re.escape(needle)}(?::\d+)?([^\s\"'<>]*)", body, re.IGNORECASE
        ):
            if not RESET_URL_PART.search(match.group(1)):
                continue
            markers.append(
                Marker(
                    "response.body",
                    "host-in-link",
                    excerpt(body, match.start(), match.end()),
                )
            )
            break
    return markers


def _token_leaks(body: str, submitted: set[str]) -> list[Marker]:
    leaks = []
    for match in TOKEN_IN_BODY.finditer(body):
        value = unquote_plus(match.group(1) or match.group(2) or "")
        if value and value not in submitted:
            leaks.append(
                Marker(
                    "response.body",
                    "token-in-body",
                    excerpt(body, match.start(), match.end()),
                )
            )
    return leaks


def extract_reset_features(context: TransactionContext) -> ResetFeatures:
    transaction, inputs = context.transaction, context.inputs
    path = context.path
    reset_endpoint = bool(RESET_PATH.search(path))
    change_endpoint = bool(CHANGE_PATH.search(path)) and not reset_endpoint
    if not (reset_endpoint or change_endpoint):
        return ResetFeatures(status_code=transaction.response.status_code)
    tokens = [i for i in inputs if TOKEN_NAME.match(i.name)]
    accounts = [i for i in inputs if ACCOUNT_NAME.match(i.name)]
    new_passwords = [i for i in inputs if NEW_PASSWORD_NAME.match(i.name)]
    stage = ""
    if new_passwords:
        stage = "submit"
    elif reset_endpoint and accounts and not tokens:
        stage = "forgot"
    elif reset_endpoint and tokens:
        stage = "landing"
    response = transaction.response
    body = response.body or ""
    overrides = _host_overrides(context) if stage == "forgot" else []
    return ResetFeatures(
        reset_endpoint=reset_endpoint,
        change_endpoint=change_endpoint,
        stage=stage,
        token_inputs=tokens,
        account_inputs=accounts,
        new_password_inputs=new_passwords,
        has_current_password=any(CURRENT_PASSWORD_NAME.match(i.name) for i in inputs),
        host_overrides=overrides,
        reflected_hosts=_reflected(body, overrides),
        token_leaks=_token_leaks(body, {unquote_plus(i.value) for i in tokens})
        if stage == "forgot"
        else [],
        enumeration=[
            Marker(
                "response.body", "account-not-found", excerpt(body, m.start(), m.end())
            )
            for m in [ENUMERATION_TEXT.search(body)]
            if m and stage == "forgot"
        ],
        external_hosts=sorted(
            {
                host.lower()
                for match in EXTERNAL_RESOURCE.findall(body)
                for host in match
                if host
                and host.lower() != (urlsplit(transaction.request.url).hostname or "")
            }
        )
        if stage == "landing"
        else [],
        referrer_policy=header(response.headers, "referrer-policy").strip().lower(),
        response_failed=response.status_code >= 400
        or bool(200 <= response.status_code < 300 and FAILURE_TEXT.search(body)),
        status_code=response.status_code,
    )


def _weak(value: str) -> bool:
    value = unquote_plus(value)
    return bool(value) and ((value.isdigit() and len(value) <= 8) or len(value) < 16)


class PasswordResetAnalyzer(FamilyAnalyzer[ResetFeatures]):
    """Password reset poisoning, broken reset logic and token handling flaws."""

    prompt_name = "password_reset.md"
    allowed_cwes = {"CWE-200", "CWE-204", "CWE-598", "CWE-620", "CWE-640"}
    weaknesses = {
        RESET_POISONING,
        RESET_POISONING_REFLECTED,
        RESET_TOKEN_LEAK,
        RESET_TOKEN_NOT_VALIDATED,
        RESET_CLIENT_ACCOUNT,
        RESET_WEAK_TOKEN,
        RESET_REFERER_LEAK,
        RESET_ENUMERATION,
        UNVERIFIED_PASSWORD_CHANGE,
    }
    rag_topic = "password reset poisoning broken reset logic"

    def extract(self, context: TransactionContext) -> ResetFeatures:
        return extract_reset_features(context)

    def is_relevant(self, features: ResetFeatures) -> bool:
        return bool(features.stage)

    def rule_findings(self, features: ResetFeatures) -> list[Finding]:
        if features.change_endpoint:
            return self._change_findings(features)
        findings: list[Finding] = []
        findings += self._poisoning(features)
        findings += self._submission(features)
        findings += self._token_handling(features)
        if features.enumeration:
            findings.append(
                Finding(
                    weakness=RESET_ENUMERATION,
                    cwe="CWE-204",
                    severity=Severity.LOW,
                    confidence=0.6,
                    evidence=marker_evidence(features.enumeration, "Response text"),
                    explanation=(
                        "The reset request answers differently for unknown "
                        "accounts, so it can be used to list valid users."
                    ),
                    recommendation=(
                        "Return the same message and status whether or not the "
                        "account exists."
                    ),
                )
            )
        return findings

    def _poisoning(self, features: ResetFeatures) -> list[Finding]:
        if not features.host_overrides:
            return []
        evidence = marker_evidence(features.host_overrides, "Host override")
        recommendation = (
            "Build reset links from a configured canonical origin, never from Host "
            "or X-Forwarded-* headers; reject unexpected Host values."
        )
        if features.reflected_hosts:
            return [
                Finding(
                    weakness=RESET_POISONING_REFLECTED,
                    cwe="CWE-640",
                    severity=Severity.HIGH,
                    confidence=0.8,
                    evidence=evidence
                    + marker_evidence(features.reflected_hosts, "Reflected host"),
                    explanation=(
                        "The response to a reset request contains the host value "
                        "the client supplied, so the reset link is built from it. "
                        "A victim's link can point to an attacker's server and "
                        "leak the token when clicked."
                    ),
                    recommendation=recommendation,
                )
            ]
        if features.response_failed:
            return []
        return [
            Finding(
                weakness=RESET_POISONING,
                cwe="CWE-640",
                severity=Severity.MEDIUM,
                confidence=0.5,
                evidence=evidence,
                explanation=(
                    "A reset request with a changed Host or forwarding header was "
                    "accepted. If the e-mailed link uses that host, the token goes "
                    "to an attacker. Check the link received for a test account."
                ),
                recommendation=recommendation,
            )
        ]

    def _submission(self, features: ResetFeatures) -> list[Finding]:
        if features.stage != "submit" or not features.reset_endpoint:
            return []
        findings: list[Finding] = []
        empty = [i for i in features.token_inputs if not i.value.strip()]
        if not features.token_inputs and not features.response_failed:
            # No token field at all, yet the new password is accepted: the
            # security-question flow of Juice Shop (resetPasswordJimChallenge).
            findings.append(
                Finding(
                    weakness=RESET_TOKEN_NOT_VALIDATED,
                    cwe="CWE-640",
                    severity=Severity.HIGH,
                    confidence=0.7,
                    evidence=input_evidence(
                        features.new_password_inputs, "New password accepted"
                    )
                    + [
                        Evidence(
                            location="request",
                            description="no reset token field in the request",
                        ),
                        Evidence(
                            location="response.status_code",
                            description=(
                                f"Reset accepted with status {features.status_code}"
                            ),
                        ),
                    ],
                    explanation=(
                        "The new password was accepted although the request carries "
                        "no reset token at all, so whatever the server checked "
                        "instead (a security question, an account id) is the only "
                        "barrier and it travels in the same request."
                    ),
                    recommendation=(
                        "Require a single-use token looked up server-side on submit; "
                        "a knowledge answer sent next to the new password is not one."
                    ),
                )
            )
        if empty and not features.response_failed:
            findings.append(
                Finding(
                    weakness=RESET_TOKEN_NOT_VALIDATED,
                    cwe="CWE-640",
                    severity=Severity.HIGH,
                    confidence=0.7,
                    evidence=input_evidence(empty, "Empty token")
                    + [
                        Evidence(
                            location="response.status_code",
                            description=(
                                f"Reset accepted with status {features.status_code}"
                            ),
                        )
                    ],
                    explanation=(
                        "The new password was accepted while the reset token was "
                        "empty, so the server does not check the token on submit."
                    ),
                    recommendation=(
                        "Look up the token server-side on submit and reject the "
                        "request when it is missing, unknown, used or expired."
                    ),
                )
            )
        # The trigger is an account next to a token. A flow with no token at all
        # is already reported above as RESET_TOKEN_NOT_VALIDATED; reporting it
        # here as well would only add noise.
        if features.account_inputs and features.token_inputs:
            findings.append(
                Finding(
                    weakness=RESET_CLIENT_ACCOUNT,
                    cwe="CWE-640",
                    severity=Severity.MEDIUM,
                    confidence=0.5,
                    evidence=input_evidence(features.account_inputs, "Account value")
                    + input_evidence(
                        features.new_password_inputs[:1], "New password field"
                    ),
                    explanation=(
                        "The reset submission names the account in a client field. "
                        "If the server resets that account instead of the one bound "
                        "to the token, any user's password can be changed."
                    ),
                    recommendation=(
                        "Derive the account only from the stored token; ignore "
                        "account identifiers in the submission."
                    ),
                )
            )
        return findings

    def _token_handling(self, features: ResetFeatures) -> list[Finding]:
        findings: list[Finding] = []
        if features.token_leaks:
            findings.append(
                Finding(
                    weakness=RESET_TOKEN_LEAK,
                    cwe="CWE-640",
                    severity=Severity.HIGH,
                    confidence=0.7,
                    evidence=marker_evidence(features.token_leaks, "Token"),
                    explanation=(
                        "The reset request's own response contains the reset token "
                        "or link, so anyone who can ask for a reset can take over "
                        "the account without the victim's mailbox."
                    ),
                    recommendation="Send the token only to the account's e-mail.",
                )
            )
        weak = [
            i
            for i in features.token_inputs
            if features.stage in {"landing", "submit"} and _weak(i.value)
        ]
        if weak:
            findings.append(
                Finding(
                    weakness=RESET_WEAK_TOKEN,
                    cwe="CWE-640",
                    severity=Severity.LOW,
                    confidence=0.4,
                    evidence=[
                        Evidence(
                            location=i.location,
                            description=(
                                f"Token {i.name} has "
                                f"{len(unquote_plus(i.value))} characters"
                            ),
                        )
                        for i in weak
                    ],
                    explanation=(
                        "The reset token is short or numeric, so it may be guessed "
                        "if attempts are not limited. One request cannot show "
                        "whether limits exist."
                    ),
                    recommendation=(
                        "Use at least 128 bits from a CSPRNG, single use, with a "
                        "short expiry and attempt limits."
                    ),
                )
            )
        in_url = [
            i
            for i in features.token_inputs
            if i.location.startswith("query.") and i.value
        ]
        if (
            in_url
            and features.external_hosts
            and features.referrer_policy not in STRICT_REFERRER
        ):
            explicit = features.referrer_policy in {
                "unsafe-url",
                "no-referrer-when-downgrade",
            }
            findings.append(
                Finding(
                    weakness=RESET_REFERER_LEAK,
                    cwe="CWE-598",
                    severity=Severity.LOW,
                    confidence=0.6 if explicit else 0.3,
                    evidence=input_evidence(in_url, "Token in URL")
                    + [
                        Evidence(
                            location="response.body",
                            description="Third-party resources: "
                            + ", ".join(features.external_hosts[:5]),
                        ),
                        Evidence(
                            location="response.headers",
                            description="Referrer-Policy: "
                            + (features.referrer_policy or "not set"),
                        ),
                    ],
                    explanation=(
                        "The reset page carries the token in its URL and loads "
                        "third-party resources. With a permissive Referrer-Policy "
                        "the full URL, token included, is sent to those hosts. "
                        "Browsers that default to strict-origin-when-cross-origin "
                        "strip the query, so check the effective policy."
                    ),
                    recommendation=(
                        "Set Referrer-Policy: no-referrer on reset pages, and move "
                        "the token out of the URL after the first load."
                    ),
                )
            )
        return findings

    def _change_findings(self, features: ResetFeatures) -> list[Finding]:
        if features.stage != "submit":
            return []
        findings: list[Finding] = []
        if features.account_inputs:
            # A username next to the current password: the server may test and
            # change that account instead of the session's own, which turns the
            # form into a password oracle for any user. Password managers also ask
            # for such a field, so on its own this stays a hypothesis.
            findings.append(
                Finding(
                    weakness=RESET_CLIENT_ACCOUNT,
                    cwe="CWE-640",
                    severity=Severity.MEDIUM,
                    confidence=0.4,
                    evidence=input_evidence(features.account_inputs, "Account value")
                    + input_evidence(
                        features.new_password_inputs[:1], "New password field"
                    ),
                    explanation=(
                        "The password change request names the account in a client "
                        "field. If the server checks and changes that account instead "
                        "of the one bound to the session, the current password of any "
                        "user can be guessed through this form, and a correct guess "
                        "changes that user's password."
                    ),
                    recommendation=(
                        "Take the account from the session only. Lock or delay after "
                        "wrong current passwords and return one message for every "
                        "failed change."
                    ),
                )
            )
        if not features.has_current_password and not features.token_inputs:
            findings.append(
                Finding(
                    weakness=UNVERIFIED_PASSWORD_CHANGE,
                    cwe="CWE-620",
                    severity=Severity.MEDIUM,
                    confidence=0.5,
                    evidence=input_evidence(
                        features.new_password_inputs[:2], "New password"
                    )
                    + input_evidence(features.account_inputs, "Account value"),
                    explanation=(
                        "The password change request has no current-password field, "
                        "so a stolen session (or CSRF) is enough to take over the "
                        "account."
                    ),
                    recommendation=(
                        "Require the current password (or a fresh re-authentication) "
                        "for every password change."
                    ),
                )
            )
        return findings

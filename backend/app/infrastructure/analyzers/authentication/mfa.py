"""Passive MFA/2FA analysis of one captured transaction."""

import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus, urlsplit

from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.weaknesses import MFA_PRE_SESSION
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.family_analyzer import (
    FamilyAnalyzer,
    marker_evidence,
)
from app.infrastructure.analyzers.common.http import (
    InputValue,
    Marker,
    excerpt,
    header,
)

MFA_CODE_LEAK = "MFA code disclosed in response"
MFA_CLIENT_STATE = "MFA state controlled by client"
MFA_CLIENT_USER = "MFA step trusts client-supplied account identifier"
MFA_LOW_ENTROPY = "Low-entropy MFA code (brute-force risk)"
MFA_CODE_IN_URL = "MFA code sent in URL"

# Path tokens that name a second-factor step on their own.
MFA_PATH = re.compile(
    r"(?<![a-z])(?:mfa|2fa|otp|totp|login2|two-?factor|second-?factor|2-?step)"
    r"(?![a-z])",
    re.IGNORECASE,
)
# Generic verification paths: MFA only when they are not e-mail/phone/sign-up flows.
WEAK_MFA_PATH = re.compile(
    r"(?<![a-z])(?:verify|verification|challenge|security-?code)(?![a-z])",
    re.IGNORECASE,
)
NON_MFA_VERIFY = re.compile(
    r"e-?mail|phone|sms-?opt|register|registration|sign-?up|newsletter|coupon|cart",
    re.IGNORECASE,
)
# Names that mean "one-time code" anywhere.
OTP_NAME = re.compile(
    r"^(?:otp|totp|otp[-_]?code|mfa[-_]?code|2fa[-_]?code|mfa|2fa|mfa[-_]?token|"
    r"security[-_]?code|one[-_]?time[-_]?(?:code|password)|token[-_]?code)$",
    re.IGNORECASE,
)
# Generic names that mean "one-time code" only on an MFA endpoint.
WEAK_OTP_NAME = re.compile(
    r"^(?:code|pin|verification[-_]?code|verify[-_]?code|auth[-_]?code)$",
    re.IGNORECASE,
)
MFA_STATE_NAME = re.compile(
    r"(?:mfa|2fa|otp|two[-_]?factor)[-_]?(?:verified|passed|done|complete[d]?|"
    r"required|enabled|ok|status|bypass)",
    re.IGNORECASE,
)
ACCOUNT_NAME = re.compile(
    r"^(?:user|username|user[-_]?id|uid|account|account[-_]?id|login|email|verify)$",
    re.IGNORECASE,
)
PASSWORD_NAME = re.compile(r"^(?:pass|password|passwd|pwd|pass[-_]?word)$", re.I)
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt", re.IGNORECASE)
OAUTH_HINT = re.compile(r"oauth|callback|authorize|openid", re.IGNORECASE)
BOOLEAN_VALUE = re.compile(r"^(?:true|false|0|1|yes|no|on|off)$", re.IGNORECASE)
CODE_FIELD = (
    r"otp|mfa[-_]?code|2fa[-_]?code|verification[-_]?code|security[-_]?code|"
    r"one[-_]?time[-_]?code"
)
CODE_IN_BODY = re.compile(
    rf"[\"']?(?:{CODE_FIELD})[\"']?\s*[:=]\s*[\"']?(\d{{4,8}})\b", re.IGNORECASE
)
CODE_IN_INPUT = re.compile(
    rf"<input\b[^>]*\bname\s*=\s*[\"'](?:{CODE_FIELD})[\"'][^>]*"
    rf"\bvalue\s*=\s*[\"'](\d{{4,8}})[\"']",
    re.IGNORECASE,
)
# Page text asking for a second factor after the password step.
MFA_PROMPT = re.compile(
    r"(?:security|verification|one-time|2fa|mfa|authenticat\w*)\s+code|"
    r"enter (?:the|your) (?:\d-digit )?code|two-factor|second factor",
    re.IGNORECASE,
)


@dataclass
class MfaFeatures:
    mfa_endpoint: bool = False
    otp_inputs: list[InputValue] = field(default_factory=list)
    client_state: list[InputValue] = field(default_factory=list)
    account_inputs: list[InputValue] = field(default_factory=list)
    code_leaks: list[Marker] = field(default_factory=list)
    # Password step whose response leads to a second-factor step.
    leads_to_mfa: bool = False
    session_cookies: list[str] = field(default_factory=list)
    account_cookies: list[str] = field(default_factory=list)
    status_code: int = 0


def is_mfa_path(path: str) -> bool:
    return bool(MFA_PATH.search(path)) or bool(
        WEAK_MFA_PATH.search(path) and not NON_MFA_VERIFY.search(path)
    )


def _leads_to_mfa(context: TransactionContext, otp_inputs: list[InputValue]) -> bool:
    """A credential (password) step whose response points at a code step."""
    if otp_inputs or not any(PASSWORD_NAME.match(i.name) for i in context.inputs):
        return False
    response = context.transaction.response
    if 300 <= response.status_code < 400:
        return is_mfa_path(urlsplit(header(response.headers, "location")).path)
    return 200 <= response.status_code < 300 and bool(
        MFA_PROMPT.search(response.body or "")
    )


def _set_cookies(context: TransactionContext) -> list[tuple[str, str]]:
    raw = header(context.transaction.response.headers, "set-cookie")
    pairs = []
    for line in raw.split("\n"):
        name, sep, rest = line.strip().partition("=")
        if sep and name:
            pairs.append((name.strip(), rest.split(";", 1)[0].strip()))
    return pairs


def extract_mfa_features(context: TransactionContext) -> MfaFeatures:
    transaction, inputs = context.transaction, context.inputs
    mfa_path = is_mfa_path(context.path)
    otp_inputs = [
        i
        for i in inputs
        if OTP_NAME.match(i.name) or (mfa_path and WEAK_OTP_NAME.match(i.name))
    ]
    if OAUTH_HINT.search(context.path) or any(
        i.name in {"state", "redirect_uri", "client_id"} for i in inputs
    ):
        # A bare "code" here is an OAuth authorization code, not an MFA code.
        otp_inputs = [i for i in otp_inputs if i.name.lower() != "code"]
    mfa_endpoint = mfa_path or bool(otp_inputs)
    body = transaction.response.body or ""
    submitted = {unquote_plus(i.value) for i in otp_inputs}
    leaks = [
        Marker("response.body", "code-in-body", excerpt(body, m.start(), m.end()))
        for pattern in (CODE_IN_BODY, CODE_IN_INPUT)
        for m in pattern.finditer(body)
        # The verify response may legitimately echo the submitted code.
        if m.group(1) not in submitted
    ]
    leads_to_mfa = _leads_to_mfa(context, otp_inputs)
    cookies = _set_cookies(context) if leads_to_mfa else []
    return MfaFeatures(
        mfa_endpoint=mfa_endpoint,
        otp_inputs=otp_inputs,
        client_state=[
            i
            for i in inputs
            if MFA_STATE_NAME.search(i.name) and BOOLEAN_VALUE.match(i.value.strip())
        ],
        # Opening the code page is already part of the code step: that request
        # is what makes the server mint a code for the account it names.
        account_inputs=[i for i in inputs if ACCOUNT_NAME.match(i.name)]
        if mfa_endpoint
        else [],
        code_leaks=leaks if mfa_endpoint or leads_to_mfa else [],
        leads_to_mfa=leads_to_mfa,
        session_cookies=[n for n, _ in cookies if SESSION_COOKIE.search(n)],
        account_cookies=[f"{n}={v[:40]}" for n, v in cookies if ACCOUNT_NAME.match(n)],
        status_code=transaction.response.status_code,
    )


def _input_evidence(items: list[InputValue], what: str) -> list[Evidence]:
    return [
        Evidence(location=i.location, description=f"{what}: {i.name}={i.value[:60]}")
        for i in items
    ]


class MfaAnalyzer(FamilyAnalyzer[MfaFeatures]):
    """MFA/2FA logic flaws visible in one request/response pair.

    Rate limiting and code reuse need several requests and are out of scope for
    single-transaction analysis; findings say so where it matters.
    """

    prompt_name = "mfa_authentication.md"
    allowed_cwes = {"CWE-200", "CWE-287", "CWE-307", "CWE-598", "CWE-602"}
    weaknesses = {
        MFA_CODE_LEAK,
        MFA_CLIENT_STATE,
        MFA_CLIENT_USER,
        MFA_LOW_ENTROPY,
        MFA_CODE_IN_URL,
        MFA_PRE_SESSION,
    }
    rag_topic = "multi-factor authentication 2FA bypass"

    def extract(self, context: TransactionContext) -> MfaFeatures:
        return extract_mfa_features(context)

    def is_relevant(self, features: MfaFeatures) -> bool:
        return (
            features.mfa_endpoint
            or features.leads_to_mfa
            or bool(features.client_state)
        )

    def rule_findings(self, features: MfaFeatures) -> list[Finding]:
        findings: list[Finding] = []
        if features.code_leaks:
            findings.append(
                Finding(
                    weakness=MFA_CODE_LEAK,
                    cwe="CWE-200",
                    severity=Severity.HIGH,
                    confidence=0.7,
                    evidence=marker_evidence(features.code_leaks, "Code value"),
                    explanation=(
                        "An MFA step returns what looks like the one-time code to "
                        "the client, so possession of the second factor is not "
                        "required. Confirm the value is the code that is accepted."
                    ),
                    recommendation=(
                        "Deliver codes only through the second channel; never "
                        "include them in API responses, pages or debug fields."
                    ),
                )
            )
        if features.client_state:
            findings.append(
                Finding(
                    weakness=MFA_CLIENT_STATE,
                    cwe="CWE-602",
                    severity=Severity.HIGH,
                    confidence=0.6,
                    evidence=_input_evidence(features.client_state, "MFA flag"),
                    explanation=(
                        "Whether the second factor was completed is carried in a "
                        "client-controlled value. If the server trusts it, the MFA "
                        "step can be skipped by changing the flag."
                    ),
                    recommendation=(
                        "Track MFA completion only in server-side session state "
                        "and check it on every protected route."
                    ),
                )
            )
        if features.account_inputs:
            findings.append(
                Finding(
                    weakness=MFA_CLIENT_USER,
                    cwe="CWE-287",
                    severity=Severity.MEDIUM,
                    confidence=0.5,
                    evidence=_input_evidence(features.account_inputs, "Account value")
                    + _input_evidence(features.otp_inputs, "Code field"),
                    explanation=(
                        "The code verification request names the account in a "
                        "client-supplied field. If the server uses it instead of "
                        "the session that passed the password step, a code can be "
                        "generated and verified for another user."
                    ),
                    recommendation=(
                        "Bind the pending MFA challenge to the server-side session "
                        "created by the first factor; ignore account identifiers "
                        "sent with the code."
                    ),
                )
            )
        if features.account_cookies:
            findings.append(
                Finding(
                    weakness=MFA_CLIENT_USER,
                    cwe="CWE-287",
                    severity=Severity.MEDIUM,
                    confidence=0.6,
                    evidence=[
                        Evidence(
                            location="response.headers.set-cookie",
                            description=f"Account cookie before MFA: {cookie}",
                        )
                        for cookie in features.account_cookies
                    ],
                    explanation=(
                        "After the password step the server stores the account to "
                        "verify in a client cookie. If the code step reads that "
                        "cookie, changing it lets an attacker request and verify a "
                        "code for another user."
                    ),
                    recommendation=(
                        "Keep the pending account in server-side session state; "
                        "never in a cookie or parameter the client can change."
                    ),
                )
            )
        if features.leads_to_mfa and features.session_cookies:
            findings.append(
                Finding(
                    weakness=MFA_PRE_SESSION,
                    cwe="CWE-287",
                    severity=Severity.LOW,
                    confidence=0.3,
                    evidence=[
                        Evidence(
                            location="response.headers.set-cookie",
                            description=f"Session cookie set at password step: {name}",
                        )
                        for name in features.session_cookies
                    ],
                    explanation=(
                        "The password step already issues a session cookie and "
                        "then sends the user to a code step. If protected pages "
                        "accept this session, the second factor can be skipped by "
                        "browsing to them directly. One request cannot show "
                        "whether the server enforces the code step."
                    ),
                    recommendation=(
                        "Mark the session as partially authenticated until the code "
                        "is verified and reject it on every protected route; test "
                        "by requesting an account page with this cookie."
                    ),
                )
            )
        short = [
            i
            for i in features.otp_inputs
            if unquote_plus(i.value).isdigit() and len(unquote_plus(i.value)) <= 4
        ]
        if short:
            findings.append(
                Finding(
                    weakness=MFA_LOW_ENTROPY,
                    cwe="CWE-307",
                    severity=Severity.LOW,
                    confidence=0.4,
                    evidence=_input_evidence(short, "Code length"),
                    explanation=(
                        "The one-time code has at most 4 digits (10,000 values). "
                        "Without strict attempt limits it can be brute-forced; "
                        "rate limiting cannot be judged from a single request."
                    ),
                    recommendation=(
                        "Use at least 6-digit codes, limit attempts per challenge, "
                        "and invalidate the challenge after repeated failures."
                    ),
                )
            )
        in_url = [i for i in features.otp_inputs if i.location.startswith("query.")]
        if in_url:
            findings.append(
                Finding(
                    weakness=MFA_CODE_IN_URL,
                    cwe="CWE-598",
                    severity=Severity.LOW,
                    confidence=0.6,
                    evidence=_input_evidence(in_url, "Query parameter"),
                    explanation=(
                        "The code travels in the URL, where it can be stored in "
                        "logs, history and Referer headers."
                    ),
                    recommendation="Submit MFA codes in a POST body.",
                )
            )
        return findings

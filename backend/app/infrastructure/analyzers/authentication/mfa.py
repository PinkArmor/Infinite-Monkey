"""Passive MFA/2FA analysis of one captured transaction."""

import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

from app.domain.models.finding import Evidence, Finding, Severity
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.family_analyzer import (
    FamilyAnalyzer,
    marker_evidence,
)
from app.infrastructure.analyzers.common.http import (
    InputValue,
    Marker,
    excerpt,
)

MFA_CODE_LEAK = "MFA code disclosed in response"
MFA_CLIENT_STATE = "MFA state controlled by client"
MFA_CLIENT_USER = "MFA step trusts client-supplied account identifier"
MFA_LOW_ENTROPY = "Low-entropy MFA code (brute-force risk)"
MFA_CODE_IN_URL = "MFA code sent in URL"

MFA_PATH = re.compile(
    r"(?:mfa|2fa|two-?factor|otp|totp|login2|verify(?:-code)?|security-code|"
    r"second-?factor|challenge)",
    re.IGNORECASE,
)
OTP_NAME = re.compile(
    r"^(?:otp|totp|mfa[-_]?code|2fa[-_]?code|mfa|2fa|verification[-_]?code|"
    r"security[-_]?code|auth[-_]?code|one[-_]?time[-_]?code|code|token[-_]?code)$",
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
OAUTH_HINT = re.compile(r"oauth|callback|authorize|openid", re.IGNORECASE)
BOOLEAN_VALUE = re.compile(r"^(?:true|false|0|1|yes|no|on|off)$", re.IGNORECASE)
CODE_IN_BODY = re.compile(
    r"[\"']?(?:otp|mfa_?code|2fa_?code|verification_?code|security_?code|"
    r"one_?time_?code)[\"']?\s*[:=]\s*[\"']?(\d{4,8})\b",
    re.IGNORECASE,
)


@dataclass
class MfaFeatures:
    mfa_endpoint: bool = False
    otp_inputs: list[InputValue] = field(default_factory=list)
    client_state: list[InputValue] = field(default_factory=list)
    account_inputs: list[InputValue] = field(default_factory=list)
    code_leaks: list[Marker] = field(default_factory=list)
    status_code: int = 0


def extract_mfa_features(context: TransactionContext) -> MfaFeatures:
    transaction, inputs = context.transaction, context.inputs
    otp_inputs = [i for i in inputs if OTP_NAME.match(i.name)]
    if OAUTH_HINT.search(context.path) or any(
        i.name in {"state", "redirect_uri", "client_id"} for i in inputs
    ):
        # A bare "code" here is an OAuth authorization code, not an MFA code.
        otp_inputs = [i for i in otp_inputs if i.name.lower() != "code"]
    mfa_endpoint = bool(MFA_PATH.search(context.path)) or bool(otp_inputs)
    body = transaction.response.body or ""
    leaks = [
        Marker("response.body", "code-in-body", excerpt(body, m.start(), m.end()))
        for m in CODE_IN_BODY.finditer(body)
        # The verify response may legitimately echo the submitted code.
        if m.group(1) not in {unquote_plus(i.value) for i in otp_inputs}
    ]
    return MfaFeatures(
        mfa_endpoint=mfa_endpoint,
        otp_inputs=otp_inputs,
        client_state=[
            i
            for i in inputs
            if MFA_STATE_NAME.search(i.name) and BOOLEAN_VALUE.match(i.value.strip())
        ],
        account_inputs=[i for i in inputs if ACCOUNT_NAME.match(i.name)]
        if mfa_endpoint and otp_inputs
        else [],
        code_leaks=leaks if mfa_endpoint else [],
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
    }
    rag_topic = "multi-factor authentication 2FA bypass"

    def extract(self, context: TransactionContext) -> MfaFeatures:
        return extract_mfa_features(context)

    def is_relevant(self, features: MfaFeatures) -> bool:
        return features.mfa_endpoint or bool(features.client_state)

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

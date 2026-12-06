"""Evidence-first analysis across a small, explicitly labelled HTTP sequence."""

import re
from difflib import SequenceMatcher
from urllib.parse import unquote_plus, urlsplit

from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HeaderEntry, HttpTransaction
from app.domain.models.sequence_analysis import SequenceAnalysisRequest, SequenceItem
from app.infrastructure.analyzers.access_control.vertical import account_records
from app.domain.weaknesses import (
    INJECTION_CONDITION_ORACLE,
    INJECTION_TIME_ORACLE,
    MFA_PRE_SESSION,
    VERTICAL_CONTROL_BYPASS_PAIR,
    VERTICAL_LOW_PRIVILEGE_ACCESS,
)

_MFA_PATH = re.compile(r"/(?:login2|mfa|2fa|otp|two-factor|verify-code)\b", re.I)
_PROTECTED_PATH = re.compile(
    r"/(?:my-account|account|dashboard|profile|settings)\b", re.I
)
_PROTECTED_BODY = re.compile(
    r"\b(?:log\s*out|my account|dashboard|welcome back)\b", re.I
)
_ADMIN_PATH = re.compile(
    r"/(?:admin|administrator|manage|internal|staff)(?:[/-]|$)", re.I
)
_ADMIN_BODY = re.compile(
    r"\b(?:admin(?:istrator)? panel|manage users|admin dashboard)\b", re.I
)
# Số bản ghi tài khoản tối thiểu để coi một response là đầu ra quản trị, dùng
# đúng ngưỡng của luật một-giao-dịch trong access_control/vertical.py.
_ADMIN_RECORDS = 3
_DENIED_BODY = re.compile(
    r"\b(?:access denied|forbidden|not authorized|unauthorized)\b", re.I
)
_LOGIN_FORM = re.compile(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", re.I)
_AUTH_LOCATION = re.compile(r"/(?:log-?in|sign-?in|auth|session)\b", re.I)
# Injected syntax, in either SQL or MongoDB shape.
_INJECTION_PAYLOAD = re.compile(
    r"['\"`]\s*(?:or|and|\|\||&&)\b|\bunion\b(?:\s+all)?\s+select\b|"
    r"\bcase\s+when\b|\bto_char\s*\(\s*\d+\s*/\s*0|\bsubstring\s*\(|"
    r"\bascii\s*\(|\bposition\s*\(|\$(?:ne|regex|gt|gte|lt|lte|in|nin|where|expr)\b|"
    r"\bthis\.\w+",
    re.I,
)
_TIME_PAYLOAD = re.compile(
    r"\b(?:pg_sleep|sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|"
    r"\bdbms_pipe\.receive_message",
    re.I,
)
_DB_ERROR = re.compile(
    r"ERROR:|\bORA-\d{5}\b|SQLSTATE|unterminated|JSInterpreterFailure|"
    r"Mongo(?:Server)?Error|syntax error",
    re.I,
)
# A delay only counts when it is far outside ordinary jitter.
_DELAY_MARGIN_MS = 4000
# Values that change between any two requests: csrf tokens, session ids, counters.
_VOLATILE_TOKEN = re.compile(r"[0-9a-f]{16,}|[A-Za-z0-9+/]{20,}={0,2}|\b\d{3,}\b", re.I)


class SequenceAnalysisService:
    def analyze(self, request: SequenceAnalysisRequest) -> list[Finding]:
        if request.family == "mfa":
            finding = self._mfa_bypass(request.items)
        elif request.family in {"sql_injection", "nosql_injection"}:
            finding = self._time_delay(request.items, request.family) or (
                self._condition_oracle(request.items, request.family)
            )
        else:
            finding = self._vertical_access(request.items) or self._control_bypass(
                request.items
            )
        return [finding] if finding else []

    def _control_bypass(self, items: list[SequenceItem]) -> Finding | None:
        """One session refused on an action, then accepted after a small change.

        Changing the method, adding a Referer or skipping to a later step are the
        classic ways a control is attached to the request shape instead of to the
        caller's privilege. A single transaction cannot show it: the refusal is
        the control, and the acceptance only means something next to it.
        """
        for refused_index, refused in enumerate(items):
            refused_tx = refused.transaction
            if not _is_refusal(refused_tx) or not _credentials(refused_tx):
                continue
            for accepted_index, accepted in enumerate(items):
                accepted_tx = accepted.transaction
                if (
                    accepted_index == refused_index
                    or not _origin(refused_tx)
                    or _origin(accepted_tx) != _origin(refused_tx)
                    or _path(accepted_tx) != _path(refused_tx)
                    or _credentials(accepted_tx) != _credentials(refused_tx)
                    or not _is_acceptance(accepted_tx)
                ):
                    continue
                difference = _control_difference(refused_tx, accepted_tx)
                if not difference:
                    continue
                return Finding(
                    weakness=VERTICAL_CONTROL_BYPASS_PAIR,
                    cwe="CWE-284",
                    severity=Severity.HIGH,
                    confidence=0.8,
                    evidence=[
                        Evidence(
                            location=f"items[{refused_index}].response.status_code",
                            description=(
                                f"{refused_tx.request.method} {_path(refused_tx)} was "
                                f"refused with HTTP {refused_tx.response.status_code}"
                            ),
                        ),
                        Evidence(
                            location=f"items[{accepted_index}].response.status_code",
                            description=(
                                f"the same session reached it with HTTP "
                                f"{accepted_tx.response.status_code} after changing "
                                f"{difference}"
                            ),
                        ),
                    ],
                    explanation=(
                        "The same session was refused and then accepted on the same "
                        "endpoint, with nothing changed but the shape of the request. "
                        "The control therefore depends on that shape, not on the "
                        "caller's privilege, so it can be stepped around."
                    ),
                    recommendation=(
                        "Check the caller's privilege inside the handler, for every "
                        "method and every step, and ignore request-shaped hints such "
                        "as Referer or a confirmation flag."
                    ),
                )
        return None

    def _condition_oracle(
        self, items: list[SequenceItem], family: str
    ) -> Finding | None:
        """Two injected variants of one request that answer differently.

        This is the confirmation step the weakness tables ask for: a blind
        injection leaves nothing in a single pair, but an always-true and an
        always-false variant of the same request differ, and that difference is
        attributable to the payload because nothing else changed.
        """
        cwe = "CWE-943" if family == "nosql_injection" else "CWE-89"
        for first_index, first in enumerate(items):
            for second_index in range(first_index + 1, len(items)):
                second = items[second_index]
                left, right = first.transaction, second.transaction
                if (
                    not _origin(left)
                    or _origin(right) != _origin(left)
                    or _endpoint_key(right) != _endpoint_key(left)
                ):
                    continue
                left_payload, right_payload = _payload_text(left), _payload_text(right)
                if left_payload == right_payload:
                    continue
                if not (
                    _INJECTION_PAYLOAD.search(left_payload)
                    and _INJECTION_PAYLOAD.search(right_payload)
                ):
                    continue
                measured = _response_difference(left, right)
                if not measured:
                    continue
                difference, confidence = measured
                return Finding(
                    weakness=INJECTION_CONDITION_ORACLE,
                    cwe=cwe,
                    severity=Severity.HIGH,
                    confidence=confidence,
                    evidence=[
                        Evidence(
                            location=f"items[{first_index}].request",
                            description=f"Injected variant A: {left_payload[:80]}",
                        ),
                        Evidence(
                            location=f"items[{second_index}].request",
                            description=f"Injected variant B: {right_payload[:80]}",
                        ),
                        Evidence(
                            location=f"items[{second_index}].response",
                            description=difference,
                        ),
                    ],
                    explanation=(
                        "Two requests to the same endpoint differ only in the "
                        "injected condition, and the responses differ. The "
                        "application therefore evaluates the condition inside the "
                        "query, which is what a blind injection looks like when no "
                        "error is returned."
                    ),
                    recommendation=(
                        "Parameterise the query so the value cannot change the "
                        "statement, and keep responses identical for valid and "
                        "invalid values of the same field."
                    ),
                )
        return None

    def _time_delay(self, items: list[SequenceItem], family: str) -> Finding | None:
        """A sleep payload that makes the same endpoint answer far slower."""
        cwe = "CWE-943" if family == "nosql_injection" else "CWE-89"
        for slow_index, slow in enumerate(items):
            slow_tx = slow.transaction
            slow_ms = slow_tx.response.response_time_ms
            if slow_ms is None or not _TIME_PAYLOAD.search(_payload_text(slow_tx)):
                continue
            for base_index, base in enumerate(items):
                if base_index == slow_index:
                    continue
                base_tx = base.transaction
                base_ms = base_tx.response.response_time_ms
                if (
                    base_ms is None
                    or not _origin(slow_tx)
                    or _origin(base_tx) != _origin(slow_tx)
                    or _endpoint_key(base_tx) != _endpoint_key(slow_tx)
                    or _TIME_PAYLOAD.search(_payload_text(base_tx))
                    or slow_ms - base_ms < _DELAY_MARGIN_MS
                ):
                    continue
                return Finding(
                    weakness=INJECTION_TIME_ORACLE,
                    cwe=cwe,
                    severity=Severity.HIGH,
                    confidence=0.8,
                    evidence=[
                        Evidence(
                            location=f"items[{slow_index}].request",
                            description=f"Delay payload: {_payload_text(slow_tx)[:80]}",
                        ),
                        Evidence(
                            location=f"items[{slow_index}].response",
                            description=f"responded in {slow_ms} ms",
                        ),
                        Evidence(
                            location=f"items[{base_index}].response",
                            description=f"same endpoint without the payload: {base_ms} ms",
                        ),
                    ],
                    explanation=(
                        "The same endpoint answered far slower with a sleep payload "
                        "than without it, so the injected expression is executed by "
                        "the database. Timing is the only channel a blind injection "
                        "of this kind leaves."
                    ),
                    recommendation=(
                        "Parameterise the query; a value must never be able to call "
                        "a sleep function."
                    ),
                )
        return None

    def _mfa_bypass(self, items: list[SequenceItem]) -> Finding | None:
        ordered = sorted(
            enumerate(items),
            key=lambda pair: pair[1].step if pair[1].step is not None else 999,
        )
        for first_position, (first_index, first) in enumerate(ordered[:-1]):
            issued = _session_cookies(first.transaction)
            location = _response_header(first.transaction, "location") or ""
            origin = _origin(first.transaction)
            if (
                not origin
                or not issued
                or not 300 <= first.transaction.response.status_code < 400
                or not _MFA_PATH.search(urlsplit(location).path)
            ):
                continue
            for second_position in range(first_position + 1, len(ordered)):
                second_index, second = ordered[second_position]
                target = second.transaction
                if _origin(target) != origin:
                    continue
                # A captured second-factor submission breaks the bypass proof:
                # subsequent access may be an ordinary fully authenticated visit.
                if any(
                    _origin(item.transaction) == origin
                    and item.transaction.request.method.upper() == "POST"
                    and _MFA_PATH.search(urlsplit(item.transaction.request.url).path)
                    for _, item in ordered[first_position + 1 : second_position]
                ):
                    continue
                path = urlsplit(target.request.url).path
                supplied = _request_cookies(target)
                shared_names = sorted(
                    name
                    for name, value in issued.items()
                    if supplied.get(name) == value
                )
                if not shared_names or _MFA_PATH.search(path):
                    continue
                body = target.response.body or ""
                if (
                    not _PROTECTED_PATH.search(path)
                    or not 200 <= target.response.status_code < 300
                    or not _PROTECTED_BODY.search(body)
                    or _DENIED_BODY.search(body)
                    or _LOGIN_FORM.search(body)
                ):
                    continue
                return Finding(
                    weakness=MFA_PRE_SESSION,
                    cwe="CWE-287",
                    severity=Severity.HIGH,
                    confidence=0.9,
                    evidence=[
                        Evidence(
                            location=f"items[{first_index}].response.headers.Set-Cookie",
                            description=(
                                "Password step issued a session cookie and redirected "
                                "to a second-factor endpoint."
                            ),
                        ),
                        Evidence(
                            location=f"items[{second_index}].request.headers.Cookie",
                            description=(
                                "The pre-MFA cookie name and value matched on a "
                                "protected endpoint."
                            ),
                        ),
                        Evidence(
                            location=f"items[{second_index}].response.status_code",
                            description=(
                                f"Protected endpoint returned HTTP "
                                f"{target.response.status_code} with account-page markers."  # noqa: E501
                            ),
                        ),
                    ],
                    explanation=(
                        "A session issued after the password step reached a protected "
                        "account page before the captured sequence completed MFA."
                    ),
                    recommendation=(
                        "Keep the session partially authenticated until the second "
                        "factor succeeds and enforce that state on every protected route."  # noqa: E501
                    ),
                )
        return None

    def _vertical_access(self, items: list[SequenceItem]) -> Finding | None:
        lows = [(index, item) for index, item in enumerate(items) if item.role == "low"]
        highs = [
            (index, item) for index, item in enumerate(items) if item.role == "high"
        ]
        for low_index, low in lows:
            low_tx = low.transaction
            low_path = _endpoint_key(low_tx)
            low_body = low_tx.response.body or ""
            if (
                not 200 <= low_tx.response.status_code < 300
                or _DENIED_BODY.search(low_body)
                or _LOGIN_FORM.search(low_body)
                or not _is_administrative(low_body)
                # Path mang tên admin vẫn đủ một mình như trước; nếu không thì
                # phải chính nội dung response là đầu ra quản trị.
                or not (_ADMIN_PATH.search(low_path) or _ADMIN_BODY.search(low_body)
                        or account_records(low_body) >= _ADMIN_RECORDS)
            ):
                continue
            for high_index, high in highs:
                high_tx = high.transaction
                if (
                    not _origin(low_tx)
                    or _origin(high_tx) != _origin(low_tx)
                    or _endpoint_key(high_tx) != low_path
                    or urlsplit(high_tx.request.url).query
                    != urlsplit(low_tx.request.url).query
                    or high_tx.request.body != low_tx.request.body
                    or not _credentials(low_tx)
                    or not _credentials(high_tx)
                    or _credentials(high_tx) == _credentials(low_tx)
                ):
                    continue
                if not 200 <= high_tx.response.status_code < 300:
                    continue
                high_body = high_tx.response.body or ""
                if (
                    _DENIED_BODY.search(high_body)
                    or _LOGIN_FORM.search(high_body)
                    or not _is_administrative(high_body)
                ):
                    continue
                similarity = _body_similarity(low_body, high_body)
                if similarity < 0.75 and not (
                    _is_administrative(low_body) and _is_administrative(high_body)
                ):
                    continue
                return Finding(
                    weakness=VERTICAL_LOW_PRIVILEGE_ACCESS,
                    cwe="CWE-285",
                    severity=Severity.HIGH,
                    confidence=0.9,
                    evidence=[
                        Evidence(
                            location=f"items[{low_index}].response.status_code",
                            description=(
                                f"Low-privileged request to {low_path} returned HTTP "
                                f"{low_tx.response.status_code}."
                            ),
                        ),
                        Evidence(
                            location=f"items[{high_index}].response.status_code",
                            description=(
                                f"High-privileged baseline for the same endpoint returned "  # noqa: E501
                                f"HTTP {high_tx.response.status_code}."
                            ),
                        ),
                        Evidence(
                            location="sequence.response_comparison",
                            description=(
                                f"Low/high response-body similarity was {similarity:.2f}; "  # noqa: E501
                                "no denial marker was observed in the low-role response."  # noqa: E501
                            ),
                        ),
                    ],
                    explanation=(
                        "The low-privileged and high-privileged sessions received matching "  # noqa: E501
                        "successful responses from the same administrative endpoint."
                    ),
                    recommendation=(
                        "Enforce server-side role checks on every administrative action, "  # noqa: E501
                        "deny by default and add regression tests using low-role sessions."  # noqa: E501
                    ),
                )
        return None


def _headers(entries: list[HeaderEntry] | None, values: dict[str, str]):
    if entries is not None:
        return [(item.name.lower(), item.value) for item in entries]
    return [(name.lower(), value) for name, value in values.items()]


def _response_header(transaction: HttpTransaction, name: str) -> str | None:
    return next(
        (
            value
            for key, value in _headers(
                transaction.response.header_entries, transaction.response.headers
            )
            if key == name.lower()
        ),
        None,
    )


def _session_cookies(transaction: HttpTransaction) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in _headers(
        transaction.response.header_entries, transaction.response.headers
    ):
        if key != "set-cookie":
            continue
        pair = value.split(";", 1)[0]
        name, separator, cookie_value = pair.partition("=")
        if (
            separator
            and cookie_value.strip()
            and re.search(r"sess|sid|auth|token|jwt", name, re.I)
        ):
            result[name.strip()] = cookie_value.strip()
    return result


def _request_cookies(transaction: HttpTransaction) -> dict[str, str]:
    value = next(
        (
            item
            for key, item in _headers(
                transaction.request.header_entries, transaction.request.headers
            )
            if key == "cookie"
        ),
        "",
    )
    result = {}
    for part in value.split(";"):
        name, separator, cookie_value = part.strip().partition("=")
        if separator:
            result[name] = cookie_value
    return result


def _is_administrative(body: str) -> bool:
    """Đầu ra quản trị, theo chữ trong trang hoặc theo dữ liệu trả về.

    Bia JSON không bao giờ in chữ "admin panel": /api/Users của Juice Shop trả
    danh bạ 24 tài khoản mà path lại không có chữ admin nào. Đếm bản ghi tài
    khoản là cùng một dấu hiệu mà luật một-giao-dịch đã dùng từ vòng trước.
    """
    return bool(_ADMIN_BODY.search(body)) or account_records(body) >= _ADMIN_RECORDS


def _endpoint_key(transaction: HttpTransaction) -> str:
    path = urlsplit(transaction.request.url).path.rstrip("/") or "/"
    return f"{transaction.request.method.upper()} {path}"


def _origin(transaction: HttpTransaction) -> tuple[str, str, int] | None:
    try:
        url = urlsplit(transaction.request.url)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return None
        return (
            url.scheme,
            url.hostname,
            url.port or (443 if url.scheme == "https" else 80),
        )
    except ValueError:
        return None


def _credentials(transaction: HttpTransaction) -> tuple[tuple[str, str], ...]:
    authorization = [
        (name, value)
        for name, value in _headers(
            transaction.request.header_entries, transaction.request.headers
        )
        if name == "authorization" and value.strip()
    ]
    if authorization:
        return tuple(sorted(authorization))
    # Analytics, preference and CSRF cookies do not establish a distinct user.
    return tuple(
        sorted(
            (name, value)
            for name, value in _request_cookies(transaction).items()
            if value
            and re.search(r"sess|sid|auth|token|jwt", name, re.I)
            and not re.search(r"csrf|xsrf", name, re.I)
        )
    )


def _body_similarity(left: str, right: str) -> float:
    def normalize(value: str) -> str:
        return " ".join(value.lower().split())[:20_000]

    normalized_left, normalized_right = normalize(left), normalize(right)
    if len(normalized_left) < 20 or len(normalized_right) < 20:
        return 0.0
    return SequenceMatcher(None, normalized_left, normalized_right).ratio()


def _payload_text(transaction: HttpTransaction) -> str:
    """Everything the tester could have injected into: query, body and cookies.

    Decoded, because a payload on the wire is percent-encoded: `%26%26` and
    `%3D%3D` hide `&&` and `==` from every syntax pattern.
    """
    parts = [urlsplit(transaction.request.url).query, transaction.request.body or ""]
    parts += [f"{name}={value}" for name, value in _request_cookies(transaction).items()]
    joined = " ".join(part for part in parts if part)
    return f"{joined} {unquote_plus(joined)}" if "%" in joined else joined


def _stable_body(body: str) -> str:
    """The body with per-request noise masked: tokens, ids, counters."""
    return _VOLATILE_TOKEN.sub("*", body)


def _response_difference(
    left: HttpTransaction, right: HttpTransaction
) -> tuple[str, float] | None:
    """How two responses to the same endpoint differ, with how much it proves.

    A status or error difference is decisive. A difference that survives masking
    volatile tokens is still a difference, but one pair cannot rule out ordinary
    variation, so it is reported at lower confidence with repetition as the
    confirmation step.
    """
    left_body, right_body = left.response.body or "", right.response.body or ""
    left_status, right_status = left.response.status_code, right.response.status_code
    if left_status // 100 != right_status // 100:
        return f"status {left_status} versus {right_status}", 0.8
    if bool(_DB_ERROR.search(left_body)) != bool(_DB_ERROR.search(right_body)):
        return "a database error appears in only one of the two responses", 0.8
    # Compare with per-request tokens masked, or a fresh csrf value alone reads
    # as a difference.
    stable_left, stable_right = _stable_body(left_body), _stable_body(right_body)
    similarity = _body_similarity(stable_left, stable_right)
    if similarity < 0.9:
        return f"response bodies differ (similarity {similarity:.2f})", 0.8
    if stable_left != stable_right:
        return (
            "responses differ in wording only, after masking per-request tokens "
            f"(similarity {similarity:.2f}); repeat both variants to rule out "
            "ordinary variation"
        ), 0.6
    return None


def _path(transaction: HttpTransaction) -> str:
    return urlsplit(transaction.request.url).path.rstrip("/") or "/"


def _is_refusal(transaction: HttpTransaction) -> bool:
    body = transaction.response.body or ""
    status = transaction.response.status_code
    return status in {401, 403} or (
        200 <= status < 300 and bool(_DENIED_BODY.search(body))
    )


def _is_acceptance(transaction: HttpTransaction) -> bool:
    """The action went through: no denial, and not a bounce back to a login."""
    body = transaction.response.body or ""
    status = transaction.response.status_code
    if _DENIED_BODY.search(body) or _LOGIN_FORM.search(body):
        return False
    if 200 <= status < 300:
        return True
    if 300 <= status < 400:
        location = _response_header(transaction, "location") or ""
        return bool(location) and not _AUTH_LOCATION.search(location)
    return False


def _control_difference(
    refused: HttpTransaction, accepted: HttpTransaction
) -> str | None:
    """What the attacker changed between the refusal and the acceptance."""
    if refused.request.method.upper() != accepted.request.method.upper():
        return (
            f"the method from {refused.request.method.upper()} to "
            f"{accepted.request.method.upper()}"
        )
    refused_referer = _request_header(refused, "referer")
    accepted_referer = _request_header(accepted, "referer")
    if refused_referer != accepted_referer and accepted_referer:
        return f"the Referer header to {accepted_referer[:60]!r}"
    added = _added_parameters(refused, accepted)
    if added:
        return "the parameters " + ", ".join(sorted(added))
    return None


def _added_parameters(refused: HttpTransaction, accepted: HttpTransaction) -> set[str]:
    def names(transaction: HttpTransaction) -> set[str]:
        parts = [
            urlsplit(transaction.request.url).query,
            transaction.request.body or "",
        ]
        found = set()
        for part in parts:
            for pair in part.split("&"):
                name = unquote_plus(pair.split("=", 1)[0]).strip()
                if name:
                    found.add(name)
        return found

    return names(accepted) - names(refused)


def _request_header(transaction: HttpTransaction, name: str) -> str:
    """Case-insensitive lookup; `headers` keeps whatever casing the client sent."""
    for key, value in _headers(
        transaction.request.header_entries, transaction.request.headers
    ):
        if key == name.lower():
            return value.strip()
    return ""

"""Specialised active probes for SQL and NoSQL injection, starting from a clean request.

The passive analyzers still decide what a payload and an error signature are on each
response; this layer generates the requests and applies the controls of
docs/workflow-redesign.md, section 8. A finding is confirmed only by a control the probe
sends itself:

- quote parity: an odd number of quotes fails and an even number does not;
- a condition pair: the TRUE variant returns the baseline page and the FALSE variant a
  different one (for NoSQL also the operator ``$ne`` against ``$eq``);
- a time delay that follows an injected sleep and disappears with a zero delay.

No probe reads data, uses UNION or writes. A delay payload sleeps once per statement.
"""

import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from statistics import median

import httpx

from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import (
    HttpRequestData,
    HttpResponseData,
    HttpTransaction,
)
from app.domain.models.preliminary import (
    REQUEST_BUDGET_MAX,
    REQUEST_BUDGET_MIN,
    FamilyProbeRequest,
    FamilyProbeResponse,
    ProbedInput,
    ProbeExchange,
    ProbeSummary,
)
from app.domain.weaknesses import INJECTION_TIME_ORACLE
from app.infrastructure.analyzers.injection import nosql_injection, sql_injection
from app.infrastructure.analyzers.injection.features import (
    NOSQL_ERROR_PATTERNS,
    SQL_ERROR_PATTERNS,
)
from app.infrastructure.analyzers.registry import build_family_analyzers
from app.services.behavior_analysis import (
    DIFFERENT_SIMILARITY,
    SAME_SIMILARITY,
    BodyComparator,
    neutralize,
    new_signatures,
)
from app.services.input_surface import (
    ANTI_FORGERY_NAME,
    ENCODINGS,
    MutatedRequest,
    SurfaceInput,
    detect_type,
    map_inputs,
    mutate,
    mutate_json_value,
    mutate_name,
    original,
    validate_target,
)
from app.services.probe_transport import TIMEOUT_SECONDS, Observed, ProbeSender

MAX_DEFAULT_INPUTS = 3
SQLI_BOOLEAN = "SQL Injection (boolean-based differential)"
NOSQLI_BOOLEAN = "NoSQL Injection (boolean-based differential)"
FAMILIES = ("sql_injection", "nosql_injection")

# A TRUE variant may differ slightly from the baseline (a navigation link that is no
# longer highlighted); the FALSE variant must then differ by clearly more.
NEAR_SIMILARITY = 0.95
CLEAR_MARGIN = 0.08
# A filter answered instead of the application.
BLOCK_STATUSES = frozenset({403, 406})
DELAY_SECONDS = 3
DELAYED_SHARE = 0.8
PROMPT_SHARE = 0.5
# (engine, suffix after a string value, suffix after a numeric value). Every payload
# puts the sleep where the engine evaluates it once per statement, not once per row.
TIME_PAYLOADS: tuple[tuple[str, str, str], ...] = (
    (
        "PostgreSQL",
        "'||(SELECT '' FROM pg_sleep({delay}))||'",
        "-(SELECT 0 FROM pg_sleep({delay}))",
    ),
    (
        "MySQL",
        "'||(SELECT '' FROM (SELECT SLEEP({delay}))a)||'",
        "-(SELECT 0 FROM (SELECT SLEEP({delay}))a)",
    ),
    (
        "Microsoft SQL Server",
        "'; WAITFOR DELAY '0:0:{delay}'--",
        "; WAITFOR DELAY '0:0:{delay}'--",
    ),
    (
        "Oracle",
        "'||(SELECT CASE WHEN dbms_pipe.receive_message('a',{delay})>=0 "
        "THEN '' END FROM dual)||'",
        "-(SELECT 0*dbms_pipe.receive_message('a',{delay}) FROM dual)",
    ),
)

NO_REACTION = "No reaction to the probes"
ERROR_UNCONFIRMED = "Error on a single quote; controls did not confirm"
ENCODING_NAMES = {
    "entities": "XML character references",
    "unicode": "JSON \\u escapes",
}


class FamilyProbeError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 422):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class _BudgetSpent(Exception):
    pass


@dataclass
class _Sent:
    number: int
    probe_id: str
    payload: str
    request: MutatedRequest
    observed: Observed
    similarity: float | None = None  # to the baseline, echoed input removed
    delta: tuple = ()

    @property
    def failed(self) -> bool:
        return self.observed.error is not None

    @property
    def status(self) -> int | None:
        return self.observed.status_code


@dataclass
class _Session:
    family: str
    request: HttpRequestData
    sender: ProbeSender
    budget: int
    used: int = 0
    exchanges: list[ProbeExchange] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    baseline: Observed | None = None
    baseline_ms: list[int] = field(default_factory=list)
    comparator: BodyComparator | None = None
    stable: bool = False
    # Body formats on which a filter answered the plain payload: location -> the
    # encoding used instead.
    encodings: dict[str, str] = field(default_factory=dict)

    @property
    def sql(self) -> bool:
        return self.family == "sql_injection"

    def note(self, text: str) -> None:
        if text not in self.limitations:
            self.limitations.append(text)


@dataclass
class _Check:
    """Everything learnt about one input during a run."""

    target: SurfaceInput
    label: str
    sent: list[_Sent] = field(default_factory=list)
    signature: dict = field(default_factory=dict)
    errored: bool = False
    # The quote still failed when doubled: the value is not inside a string literal.
    unquoted: bool = False
    analyzer_finding: Finding | None = None
    requests: list[Evidence] = field(default_factory=list)
    input_evidence: Evidence | None = None
    controls: list[Evidence] = field(default_factory=list)
    confirmation: Evidence | None = None
    # Weakness and explanation of a confirmation that needed no error.
    weakness: str = ""
    explanation: str = ""
    reaction: str = NO_REACTION


@dataclass(frozen=True)
class _ConditionPair:
    """Suffixes of a TRUE/FALSE pair and of its repeat with other constants."""

    context: str
    probe_prefix: str
    true: str
    false: str
    true_again: str
    false_again: str


SQL_STRING_PAIR = _ConditionPair(
    "string", "boolean", "' AND '1'='1", "' AND '1'='2", "' AND '2'='2", "' AND '2'='3"
)
SQL_NUMERIC_PAIR = _ConditionPair(
    "numeric", "numeric", " AND 1=1", " AND 1=2", " AND 2=2", " AND 2=3"
)
JAVASCRIPT_PAIR = _ConditionPair(
    "JavaScript", "js", "' && 1 && 'x", "' && 0 && 'x", "' && 2 && 'y", "' && 0 && 'y"
)


@dataclass(frozen=True)
class _Variant:
    """One probe request: what it carries, how it is logged and how it is built.

    ``echoed`` is the text a page may print back, removed before comparison.
    """

    payload: str
    shown: str
    build: Callable[[], MutatedRequest]
    echoed: str = ""


class FamilyProbeService:
    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = TIMEOUT_SECONDS,
    ):
        self.transport = transport
        self.timeout_seconds = timeout_seconds
        # Rule-only analyzers: no model call is made for a probe response.
        self.analyzers = build_family_analyzers(list(FAMILIES))

    def run(self, family: str, request: FamilyProbeRequest) -> FamilyProbeResponse:
        targets = self._targets(family, request)
        checks = [_Check(target, _label(target)) for target in targets]
        tested: list[_Check] = []
        with ProbeSender(self.transport, self.timeout_seconds) as sender:
            session = _Session(
                family, request.transaction.request, sender, request.request_budget
            )
            self._baseline(session, request.transaction.response)
            for position, check in enumerate(checks):
                if session.used >= session.budget:
                    session.note(
                        f"The request budget of {session.budget} was used up before "
                        f"{len(checks) - position} input(s) could be probed."
                    )
                    break
                self._check_input(session, check)
                tested.append(check)
            if session.sql and request.time_based:
                self._time_delays(session, tested)
        findings = [
            finding
            for finding in (self._finding(session, check) for check in tested)
            if finding is not None
        ]
        inputs = [
            ProbedInput(
                input_id=check.target.input_id, tested=True, reaction=check.reaction
            )
            for check in tested
        ] + [
            ProbedInput(
                input_id=check.target.input_id,
                tested=False,
                reaction="Not tested: request budget used up",
            )
            for check in checks[len(tested) :]
        ]
        return FamilyProbeResponse(
            findings=findings,
            probe=ProbeSummary(
                family=family,
                request_budget=session.budget,
                requests_used=session.used,
                inputs=inputs,
                exchanges=session.exchanges,
                limitations=session.limitations,
            ),
        )

    @staticmethod
    def _targets(family: str, request: FamilyProbeRequest) -> list[SurfaceInput]:
        if family not in FAMILIES:
            raise FamilyProbeError(
                "FAMILY_PROBE_FAMILY_INVALID", "No active probe exists for this family."
            )
        if request.user_confirmed is not True:
            raise FamilyProbeError(
                "FAMILY_PROBE_NOT_CONFIRMED",
                "The probe sends requests and needs explicit confirmation.",
            )
        captured = request.transaction.request
        if not validate_target(captured.url):
            raise FamilyProbeError(
                "FAMILY_PROBE_TARGET_NOT_ALLOWED",
                "Only HTTP/HTTPS URLs without embedded credentials are supported.",
            )
        if not REQUEST_BUDGET_MIN <= request.request_budget <= REQUEST_BUDGET_MAX:
            raise FamilyProbeError(
                "FAMILY_PROBE_BUDGET_INVALID",
                f"The request budget must be between {REQUEST_BUDGET_MIN} and "
                f"{REQUEST_BUDGET_MAX}.",
            )
        known, _ = map_inputs(captured)
        if request.input_ids:
            by_id = {item.input_id: item for item in known}
            targets = []
            for input_id in dict.fromkeys(request.input_ids):
                item = by_id.get(input_id)
                if item is None or not item.testable:
                    raise FamilyProbeError(
                        "FAMILY_PROBE_INPUT_INVALID",
                        "A selected input does not exist in this request or cannot "
                        "be replaced.",
                    )
                targets.append(item)
        else:
            targets = _default_targets(known)
        if not targets:
            raise FamilyProbeError(
                "FAMILY_PROBE_NOTHING_TO_RUN",
                "The request has no query, body or cookie input to probe by default.",
            )
        return targets

    # --- Requests ------------------------------------------------------------

    def _baseline(self, session: _Session, captured: HttpResponseData | None) -> None:
        plain = original(session.request)
        first = session.sender.send(plain)
        session.used += 1
        self._log(session, None, "baseline", "", "", plain, first, "Baseline")
        if first.error is not None:
            raise FamilyProbeError(
                "FAMILY_PROBE_BASELINE_FAILED",
                f"The baseline request got no response: {first.error}.",
            )
        session.baseline = first
        session.baseline_ms.append(first.elapsed_ms or 0)
        if captured is not None and captured.status_code == first.status_code:
            # The capture doubles as a second baseline: what differs between the two
            # is per-request noise and is left out of every later comparison.
            comparator = BodyComparator(first.body, captured.body or "")
            if comparator.raw_similarity >= SAME_SIMILARITY:
                session.comparator = comparator
                session.stable = True
                return
        session.comparator = BodyComparator(first.body)
        # The capture is missing or no longer matches: a second fresh baseline
        # settles whether the page is stable now.
        if session.used >= session.budget:
            return
        second = session.sender.send(plain)
        session.used += 1
        self._log(session, None, "baseline", "", "", plain, second, "Second baseline")
        if second.error is None and second.status_code == first.status_code:
            comparator = BodyComparator(first.body, second.body)
            session.stable = comparator.raw_similarity >= SAME_SIMILARITY
            if session.stable:
                session.comparator = comparator
                session.baseline_ms.append(second.elapsed_ms or 0)
        if not session.stable:
            session.note(
                "Two identical requests returned different responses, so TRUE/FALSE "
                "pairs cannot confirm."
            )
        elif captured is not None:
            session.note(
                "The fresh baseline differs from the captured response; the fresh "
                "one is used for comparison."
            )

    def _send(self, session: _Session, check: _Check, probe: str, suffix: str) -> _Sent:
        """The target's value with ``suffix`` appended."""
        target = check.target
        sent_value = target.value + suffix
        encoding = session.encodings.get(target.location)
        sent = self._dispatch(
            session,
            check,
            probe,
            _Variant(
                suffix,
                sent_value,
                lambda: mutate(session.request, target, sent_value, encoding),
                sent_value,
            ),
        )
        blocked = (
            not sent.failed
            and sent.status in BLOCK_STATUSES
            and session.baseline.status_code not in BLOCK_STATUSES
        )
        if not blocked or encoding is not None:
            return sent
        if target.location not in ENCODINGS:
            session.note(
                f"HTTP {sent.status} answered a probe on {target.input_id}; a filter "
                "may be hiding how the application reacts to it."
            )
            return sent
        # The same value in a form that only the body parser decodes.
        session.encodings[target.location] = ENCODINGS[target.location]
        session.note(
            f"HTTP {sent.status} answered the plain payload on {target.input_id}; "
            f"{target.location.upper()} values are sent as "
            f"{ENCODING_NAMES[ENCODINGS[target.location]]} from here on."
        )
        return self._send(session, check, probe, suffix)

    def _dispatch(
        self, session: _Session, check: _Check, probe: str, variant: _Variant
    ) -> _Sent:
        if session.used >= session.budget:
            raise _BudgetSpent
        target = check.target
        mutated = variant.build()
        observed = session.sender.send(mutated)
        session.used += 1
        similarity, delta = None, ()
        if observed.error is None:
            body = neutralize(
                observed.body, variant.echoed, target.value, variant.payload
            )
            delta = session.comparator.delta(body)
            similarity = session.comparator.similarity(body)
        note = (
            f"No response: {observed.error}"
            if observed.error
            else f"HTTP {observed.status_code} (baseline "
            f"{session.baseline.status_code}); "
            + (
                "content matches baseline"
                if similarity >= SAME_SIMILARITY
                else f"content differs from baseline (similarity {similarity:.2f})"
            )
        )
        self._log(
            session,
            target,
            probe,
            variant.payload,
            variant.shown,
            mutated,
            observed,
            note,
        )
        sent = _Sent(
            session.used, probe, variant.payload, mutated, observed, similarity, delta
        )
        check.sent.append(sent)
        return sent

    @staticmethod
    def _log(
        session, target, probe, payload, sent_value, mutated, observed, note
    ) -> None:
        shown = sent_value
        if (
            target is not None
            and target.sensitive
            and target.value
            and sent_value.startswith(target.value)
        ):
            shown = "[original value]" + sent_value[len(target.value) :]
        session.exchanges.append(
            ProbeExchange(
                number=session.used,
                input_id=target.input_id if target is not None else None,
                profile_id=session.family,
                probe_id=probe,
                payload=payload,
                sent_value=shown,
                request_line=mutated.request_line[:400],
                status_code=observed.status_code,
                length=observed.length,
                response_time_ms=observed.elapsed_ms,
                observation=note,
            )
        )

    # --- Per-input logic -----------------------------------------------------

    def _check_input(self, session: _Session, check: _Check) -> None:
        step = "the single-quote probe"
        try:
            self._quote(session, check)
            if check.errored and session.sql and check.confirmation is None:
                step = "the doubled-quote control"
                self._quote_repair(session, check)
            for step, pair in self._pairs(session, check):
                if check.confirmation is not None:
                    break
                pair()
            if check.errored and session.sql and check.confirmation is None:
                step = "the repeated quote-parity control"
                self._quote_parity_repeat(session, check)
        except _BudgetSpent:
            check.controls.append(_budget_control(session, check.target, step))

    def _quote(self, session: _Session, check: _Check) -> None:
        baseline = session.baseline
        quote = self._send(session, check, "quote", "'")
        if quote.failed:
            return
        check.signature = new_signatures(
            quote.observed.body, baseline.body, _patterns(session)
        )
        check.errored = bool(check.signature) or _server_error(quote, baseline)
        if not check.errored:
            return
        check.analyzer_finding = self._analyzer_finding(
            session, quote, bool(check.signature)
        )
        check.requests.append(
            _request_evidence(quote, check.label, "single quote", baseline)
        )
        check.reaction = ERROR_UNCONFIRMED

    def _quote_repair(self, session: _Session, check: _Check) -> None:
        """An error that a second quote removes follows SQL string-literal syntax."""
        quote = check.sent[-1]
        doubled = self._send(session, check, "quote_repair", "''")
        repaired = self._repaired(session, doubled)
        if check.signature and repaired:
            check.confirmation = Evidence(
                location="probe.confirmation",
                description=(
                    f"Control #{doubled.number} (doubled quote '') returned "
                    f"HTTP {doubled.status} without a database "
                    f"error, while probe #{quote.number} (single quote) "
                    f"returned HTTP {quote.status} with a "
                    f"{', '.join(sorted(check.signature))} error. The error follows "
                    "quote parity, so the value is parsed as SQL syntax."
                ),
            )
            check.reaction = "Confirmed: the error follows quote parity"
            return
        check.unquoted = not repaired
        if doubled.failed:
            outcome = f"got no response ({doubled.observed.error})"
        elif not repaired:
            outcome = f"returned HTTP {doubled.status} and the request still fails"
        else:
            outcome = (
                f"returned HTTP {doubled.status} without an error, but the single "
                "quote produced no database error text"
            )
        check.controls.append(
            Evidence(
                location="probe.control",
                description=(
                    f"Control #{doubled.number} (doubled quote '') {outcome}; "
                    "quote parity does not confirm injection here."
                ),
            )
        )

    def _quote_parity_repeat(self, session: _Session, check: _Check) -> None:
        """Without database error text, parity must hold twice to count.

        One 5xx on a quote and one success on two can be coincidence. Three quotes
        failing again and four passing again is the alternation of a string literal
        being opened and closed.
        """
        if check.signature or check.unquoted:
            return
        baseline = session.baseline
        by_probe = {sent.probe_id: sent for sent in check.sent}
        quote, doubled = by_probe["quote"], by_probe["quote_repair"]
        triple = self._send(session, check, "quote_triple", "'''")
        if not _server_error(triple, baseline):
            check.controls.append(
                Evidence(
                    location="probe.control",
                    description=(
                        f"Control #{triple.number} (three quotes) did not fail like "
                        f"the single quote ({_status_text(triple)}); the error does "
                        "not follow quote parity."
                    ),
                )
            )
            return
        quadruple = self._send(session, check, "quote_quadruple", "''''")
        if not self._repaired(session, quadruple):
            check.controls.append(
                Evidence(
                    location="probe.control",
                    description=(
                        f"Control #{quadruple.number} (four quotes) still fails "
                        f"({_status_text(quadruple)}); the error does not follow "
                        "quote parity."
                    ),
                )
            )
            return
        check.requests += [
            _request_evidence(triple, check.label, "three quotes", baseline),
        ]
        check.confirmation = Evidence(
            location="probe.confirmation",
            description=(
                f"Probes #{quote.number} and #{triple.number} (one and three quotes) "
                f"returned HTTP {quote.status} and HTTP {triple.status}; controls "
                f"#{doubled.number} and #{quadruple.number} (two and four quotes) "
                f"returned HTTP {doubled.status} and HTTP {quadruple.status}. The "
                "server error follows quote parity twice, so the value is parsed "
                "as a SQL string literal although no database error text is shown."
            ),
        )
        check.reaction = "Confirmed: the server error follows quote parity twice"

    @staticmethod
    def _repaired(session: _Session, sent: _Sent) -> bool:
        return (
            not sent.failed
            and sent.status < 500
            and not new_signatures(
                sent.observed.body, session.baseline.body, _patterns(session)
            )
        )

    def _pairs(self, session: _Session, check: _Check):
        """(what the step is called, a callable that runs it), in probing order."""
        target = check.target
        numeric = detect_type(target.value) in {"integer", "decimal"}
        if session.sql:
            if not numeric:
                order = [SQL_STRING_PAIR]
            elif check.unquoted:
                order = [SQL_NUMERIC_PAIR, SQL_STRING_PAIR]
            else:
                order = [SQL_STRING_PAIR, SQL_NUMERIC_PAIR]
            for pair in order:
                yield (
                    f"the {pair.context} TRUE/FALSE pair",
                    lambda pair=pair: self._condition_pair(session, check, pair),
                )
            return
        script = (
            "the JavaScript TRUE/FALSE pair",
            lambda: self._condition_pair(session, check, JAVASCRIPT_PAIR),
        )
        operator = (
            "the $ne/$eq operator pair",
            lambda: self._operator_pair(session, check),
        )
        if target.location == "json":
            yield operator
            if not numeric:
                yield script
        elif target.location in {"query", "form"}:
            yield script
            yield operator
        else:
            yield script

    def _condition_pair(
        self, session: _Session, check: _Check, pair: "_ConditionPair"
    ) -> None:
        """TRUE must return the baseline page and FALSE a different one."""
        target, baseline = check.target, session.baseline
        if session.used + 2 > session.budget:
            raise _BudgetSpent
        context, prefix = pair.context, pair.probe_prefix
        true = self._send(session, check, f"{prefix}_true", pair.true)
        false = self._send(session, check, f"{prefix}_false", pair.false)
        verdict = self._differential(session, true, false)
        if verdict == "repeat":
            verdict = self._repeat(
                session,
                (true, false),
                lambda: (
                    self._send(
                        session, check, f"{prefix}_true_repeat", pair.true_again
                    ),
                    self._send(
                        session, check, f"{prefix}_false_repeat", pair.false_again
                    ),
                ),
            )
        if verdict is not None:
            check.controls.append(
                Evidence(
                    location="probe.control",
                    description=(
                        f"TRUE/FALSE pair ({context} context, probes "
                        f"#{true.number} and #{false.number}): {verdict}"
                    ),
                )
            )
            return
        check.requests += [
            _request_evidence(
                true, check.label, f"TRUE condition ({context})", baseline
            ),
            _request_evidence(
                false, check.label, f"FALSE condition ({context})", baseline
            ),
        ]
        check.input_evidence = Evidence(
            location=_input_location(target),
            description=(
                "Condition appended to the value: "
                f"{(target.value + pair.true).strip()} (true) / "
                f"{(target.value + pair.false).strip()} (false)"
            ),
        )
        check.confirmation = Evidence(
            location="probe.confirmation",
            description=(
                f"Probe #{true.number} (TRUE condition) returned the baseline "
                f"page (HTTP {true.status}, similarity {true.similarity:.2f}); probe "
                f"#{false.number} (FALSE condition) returned a different page (HTTP "
                f"{false.status}, similarity {false.similarity:.2f})."
                + _repeat_text(check, true, false)
                + " The injected condition decides the response."
            ),
        )
        check.weakness = SQLI_BOOLEAN if session.sql else NOSQLI_BOOLEAN
        check.explanation = (
            f"A TRUE condition appended to {check.label} returned the baseline page "
            "and the matching FALSE condition returned a different one, so "
            "the injected condition is evaluated by the "
            + ("database." if session.sql else "query engine.")
            + " No error message was needed to see this."
        )
        check.reaction = f"Confirmed: TRUE/FALSE pair ({context} context)"

    def _operator_pair(self, session: _Session, check: _Check) -> None:
        """``$ne`` of an unused value matches what ``$eq`` of it cannot.

        Whichever of the two returns the baseline page, the other must return a
        different one: an application that treats both as plain values, or rejects
        both, answers them alike.
        """
        target, baseline = check.target, session.baseline
        if session.used + 2 > session.budget:
            raise _BudgetSpent

        def send(operator: str, probe: str, nonce: str) -> _Sent:
            if target.location == "json":
                shown = json.dumps({operator: nonce})
                variant = _Variant(
                    shown,
                    shown,
                    lambda: mutate_json_value(
                        session.request, target, {operator: nonce}
                    ),
                    nonce,
                )
            else:
                name = f"{target.name}[{operator}]"
                variant = _Variant(
                    f"[{operator}]",
                    f"{name}={nonce}",
                    lambda: mutate_name(session.request, target, name, nonce),
                    nonce,
                )
            return self._dispatch(session, check, probe, variant)

        nonce = secrets.token_hex(4)
        unequal = send("$ne", "operator_ne", nonce)
        equal = send("$eq", "operator_eq", nonce)
        # Either may be the one that reproduces the baseline: $ne when the captured
        # value was accepted, $eq when it was not.
        near, far = (
            (equal, unequal)
            if (equal.similarity or 0) > (unequal.similarity or 0)
            and equal.status == baseline.status_code
            else (unequal, equal)
        )
        near_name, far_name = ("$ne", "$eq") if near is unequal else ("$eq", "$ne")
        verdict = self._differential(session, near, far)
        if verdict is None and far is unequal and unequal.status >= 400:
            verdict = (
                f"$ne was answered with HTTP {unequal.status}, which reads as a "
                "rejection of the operator rather than as its result."
            )
        if verdict == "repeat":
            again = secrets.token_hex(4)
            verdict = self._repeat(
                session,
                (unequal, equal),
                lambda: (
                    send("$ne", "operator_ne_repeat", again),
                    send("$eq", "operator_eq_repeat", again),
                ),
            )
        if verdict is not None:
            check.controls.append(
                Evidence(
                    location="probe.control",
                    description=(
                        f"$ne/$eq operator pair (probes #{unequal.number} and "
                        f"#{equal.number}): "
                        + verdict.replace(
                            "TRUE condition", f"{near_name} operator"
                        ).replace("FALSE condition", f"{far_name} operator")
                    ),
                )
            )
            return
        check.requests += [
            _request_evidence(unequal, check.label, "$ne operator", baseline),
            _request_evidence(equal, check.label, "$eq operator", baseline),
        ]
        check.input_evidence = Evidence(
            location=_input_location(target),
            description=(
                "Operator in place of the value: "
                f"{unequal.payload if target.location == 'json' else '[$ne]=' + nonce}"
                " (matches any other value) / "
                f"{equal.payload if target.location == 'json' else '[$eq]=' + nonce}"
                " (matches nothing)"
            ),
        )
        check.confirmation = Evidence(
            location="probe.confirmation",
            description=(
                f"Probe #{near.number} ({near_name} of an unused value) returned the "
                f"baseline page (HTTP {near.status}, similarity "
                f"{near.similarity:.2f}); probe #{far.number} ({far_name}) returned a "
                f"different page "
                f"(HTTP {far.status}, similarity {far.similarity:.2f})."
                + _repeat_text(check, unequal, equal)
                + " The operator is evaluated by the query, not compared as a value."
            ),
        )
        check.weakness = NOSQLI_BOOLEAN
        check.explanation = (
            f"The value of {check.label} was replaced by a query operator. $ne and "
            "$eq of the same unused value returned different pages, and one of them "
            "returned the baseline page, so the application passes operators from "
            "the request into the query."
        )
        check.reaction = "Confirmed: $ne/$eq operator pair"

    def _differential(self, session: _Session, true: _Sent, false: _Sent) -> str | None:
        """None when the pair confirms, ``repeat`` when it must be seen twice.

        Any other text says why the pair does not confirm.
        """
        baseline = session.baseline
        if true.failed or false.failed:
            return "a request got no response."
        if not session.stable:
            return "the page is not stable, so a difference proves nothing."
        if true.status != baseline.status_code or true.similarity < NEAR_SIMILARITY:
            return (
                f"the TRUE condition did not return the baseline page (HTTP "
                f"{true.status}, similarity {true.similarity:.2f})."
            )
        if false.status != baseline.status_code or (
            false.similarity < DIFFERENT_SIMILARITY
            and true.similarity - false.similarity >= CLEAR_MARGIN
        ):
            return None
        # A small difference (one line of a long page) counts only when it repeats.
        if (
            true.similarity >= SAME_SIMILARITY
            and false.similarity <= true.similarity
            and false.delta != true.delta
        ):
            return "repeat"
        return "the FALSE condition returned the same page as the TRUE condition."

    @staticmethod
    def _repeat(session: _Session, first: tuple, send_again) -> str | None:
        """Send the pair once more with other constants; both halves must recur."""
        if session.used + 2 > session.budget:
            return (
                "the two pages differ only slightly and the request budget was used "
                "up before the pair could be repeated."
            )
        again = send_again()
        for before, after in zip(first, again):
            if after.failed or (after.status, after.delta) != (
                before.status,
                before.delta,
            ):
                return (
                    "the two pages differ only slightly and the difference did not "
                    f"repeat (probes #{again[0].number} and #{again[1].number})."
                )
        return None

    # --- Time delays ---------------------------------------------------------

    def _time_delays(self, session: _Session, checks: list[_Check]) -> None:
        """Blind injection that changes nothing in the response but its timing.

        Runs last, on the inputs nothing else confirmed, one engine's syntax at a
        time across those inputs so a small budget still reaches each of them.
        """
        pending = [
            check
            for check in checks
            if check.confirmation is None and not _input_rejected(session, check)
        ]
        for engine, string_form, numeric_form in TIME_PAYLOADS:
            for check in list(pending):
                numeric = check.unquoted or (
                    not check.errored
                    and detect_type(check.target.value) in {"integer", "decimal"}
                )
                form = numeric_form if numeric else string_form
                try:
                    if self._time_delay(session, check, engine, form):
                        pending.remove(check)
                except _BudgetSpent:
                    if pending:
                        session.note(
                            f"The request budget of {session.budget} was used up "
                            "before every time-delay probe could run."
                        )
                    return

    def _time_delay(
        self, session: _Session, check: _Check, engine: str, form: str
    ) -> bool:
        """True when this input needs no further delay probes."""
        baseline = session.baseline
        reference = int(
            median(
                session.baseline_ms
                + [
                    sent.observed.elapsed_ms or 0
                    for sent in check.sent
                    if not sent.failed
                ]
            )
        )
        slow_after = reference + DELAY_SECONDS * 1000 * DELAYED_SHARE
        prompt_before = reference + DELAY_SECONDS * 1000 * PROMPT_SHARE

        def delayed(sent: _Sent) -> bool:
            if sent.failed:
                return sent.observed.error.startswith("timed out")
            return (sent.observed.elapsed_ms or 0) >= slow_after

        payload = form.format(delay=DELAY_SECONDS)
        slow = self._send(session, check, "time_delay", payload)
        if not delayed(slow):
            return False
        try:
            control = self._send(session, check, "time_control", form.format(delay=0))
            repeat = self._send(session, check, "time_repeat", payload)
        except _BudgetSpent:
            check.controls.append(
                _budget_control(session, check.target, "the time-delay controls")
            )
            raise
        prompt = (
            not control.failed and (control.observed.elapsed_ms or 0) < prompt_before
        )
        if not (prompt and delayed(repeat)):
            check.controls.append(
                Evidence(
                    location="probe.control",
                    description=(
                        f"Time-delay probe #{slow.number} ({engine} syntax) took "
                        f"{_elapsed_text(slow)}, but the zero-delay control "
                        f"#{control.number} took {_elapsed_text(control)} and the "
                        f"repeat #{repeat.number} took {_elapsed_text(repeat)}; the "
                        "delay does not follow the payload."
                    ),
                )
            )
            return True
        check.requests += [
            _request_evidence(
                slow, check.label, f"{DELAY_SECONDS}-second delay", baseline, True
            ),
            _request_evidence(
                control, check.label, "zero-delay control", baseline, True
            ),
            _request_evidence(
                repeat,
                check.label,
                f"{DELAY_SECONDS}-second delay again",
                baseline,
                True,
            ),
        ]
        check.input_evidence = Evidence(
            location=_input_location(check.target),
            description=f"Delay payload appended to the value ({engine}): {payload}",
        )
        check.confirmation = Evidence(
            location="probe.confirmation",
            description=(
                f"Probe #{slow.number} ({DELAY_SECONDS}-second sleep, {engine} "
                f"syntax) took {_elapsed_text(slow)} and its repeat #{repeat.number} "
                f"took {_elapsed_text(repeat)}; control #{control.number}, the same "
                f"payload with a zero delay, took {_elapsed_text(control)}. The "
                f"median of the other requests is {reference} ms. The response time "
                "follows the injected delay."
            ),
        )
        check.weakness = INJECTION_TIME_ORACLE
        check.explanation = (
            f"A sleep expression appended to {check.label} delayed the response "
            "twice, and the same expression with a zero delay did not, so the "
            f"injected expression is executed by the database ({engine} syntax). "
            "Nothing else in the response changes."
        )
        check.reaction = f"Confirmed: time delay ({engine} syntax)"
        return True

    # --- Findings ------------------------------------------------------------

    def _finding(self, session: _Session, check: _Check) -> Finding | None:
        if check.confirmation is None and not check.errored:
            return None
        sql = session.sql
        base = check.analyzer_finding
        if base is None:
            # Confirmed without any error on the quote.
            return Finding(
                weakness=check.weakness,
                cwe="CWE-89" if sql else "CWE-943",
                severity=Severity.HIGH,
                confidence=0.85,
                evidence=check.requests
                + [check.input_evidence]
                + check.controls
                + [check.confirmation],
                explanation=check.explanation,
                recommendation=(
                    sql_injection.RECOMMENDATION
                    if sql
                    else nosql_injection.RECOMMENDATION
                ),
            )
        kinds = ", ".join(sorted(check.signature)) or ("database" if sql else "NoSQL")
        opening = f"A single quote appended to {check.label} produced "
        if check.confirmation is not None:
            explanation = (
                opening
                + (
                    f"a {kinds} error that the baseline does not show"
                    if check.signature
                    else "a server error that the baseline does not show"
                )
                + ". "
                + check.confirmation.description
            )
            confidence = max(base.confidence, 0.9)
            severity = Severity.HIGH
        else:
            explanation = (
                opening
                + (
                    f"a {kinds} error that the baseline does not show"
                    if check.signature
                    else "a server error without database error text"
                )
                + ". The controls did not confirm injection: "
                + " ".join(item.description for item in check.controls)
                + " Verify manually before reporting."
            )
            confidence = base.confidence
            severity = base.severity
        return base.model_copy(
            update={
                "severity": severity,
                "confidence": confidence,
                "explanation": explanation,
                "evidence": _ordered_evidence(
                    check.requests,
                    list(base.evidence),
                    check.target,
                    quote_value=check.target.value + "'",
                    controls=check.controls,
                    confirmation=check.confirmation,
                ),
            }
        )

    def _analyzer_finding(
        self, session: _Session, quote: _Sent, has_signature: bool
    ) -> Finding:
        """The passive analyzer's verdict on the probe exchange, or its equivalent."""
        sql = session.sql
        observed = quote.observed
        transaction = HttpTransaction(
            request=HttpRequestData(
                method=quote.request.method,
                url=quote.request.url,
                headers=dict(quote.request.headers),
                body=quote.request.body,
            ),
            response=HttpResponseData(
                status_code=observed.status_code,
                headers=observed.header_map(),
                body=observed.body,
            ),
        )
        wanted = (
            {sql_injection.SQLI_ERROR_BASED, sql_injection.SQLI_SERVER_ERROR}
            if sql
            else {
                nosql_injection.NOSQLI_ERROR_BASED,
                nosql_injection.NOSQLI_SERVER_ERROR,
            }
        )
        for finding in self.analyzers[session.family].analyze(transaction):
            if finding.weakness in wanted:
                return finding
        # The analyzer did not class the lone quote as a payload (path, cookie or
        # header input): the same indicator is stated from the probe itself.
        if sql:
            weakness = (
                sql_injection.SQLI_ERROR_BASED
                if has_signature
                else sql_injection.SQLI_SERVER_ERROR
            )
        else:
            weakness = (
                nosql_injection.NOSQLI_ERROR_BASED
                if has_signature
                else nosql_injection.NOSQLI_SERVER_ERROR
            )
        return Finding(
            weakness=weakness,
            cwe="CWE-89" if sql else "CWE-943",
            severity=Severity.HIGH if has_signature else Severity.MEDIUM,
            confidence=0.8 if has_signature else 0.4,
            evidence=[
                Evidence(
                    location="response.status_code",
                    description=f"HTTP {observed.status_code}",
                )
            ],
            explanation="",
            recommendation=(
                sql_injection.RECOMMENDATION if sql else nosql_injection.RECOMMENDATION
            ),
        )


def _default_targets(known: list[SurfaceInput]) -> list[SurfaceInput]:
    """Query and body inputs first, then cookies that are not session material."""
    cookies = [
        item
        for item in known
        if item.location == "cookie"
        and item.testable
        and not item.sensitive
        and not ANTI_FORGERY_NAME.search(item.name)
    ]
    return ([item for item in known if item.suggested] + cookies)[:MAX_DEFAULT_INPUTS]


def _patterns(session: _Session) -> dict[str, re.Pattern[str]]:
    return SQL_ERROR_PATTERNS if session.sql else NOSQL_ERROR_PATTERNS


def _server_error(sent: _Sent, baseline: Observed) -> bool:
    return not sent.failed and sent.status >= 500 and baseline.status_code < 500


def _input_rejected(session: _Session, check: _Check) -> bool:
    """Every probe got the same client error: validation stops the value early."""
    statuses = {sent.status for sent in check.sent if not sent.failed}
    return (
        len(check.sent) >= 2
        and len(statuses) == 1
        and 400 <= next(iter(statuses)) < 500
        and session.baseline.status_code < 400
    )


def _status_text(sent: _Sent) -> str:
    if sent.failed:
        return f"no response ({sent.observed.error})"
    return f"HTTP {sent.status}"


def _elapsed_text(sent: _Sent) -> str:
    if sent.failed:
        return f"no response ({sent.observed.error})"
    return f"{sent.observed.elapsed_ms} ms"


def _repeat_text(check: _Check, first: _Sent, second: _Sent) -> str:
    """A sentence naming the repeat probes of a pair, when it was repeated."""
    repeats = [
        sent
        for sent in check.sent
        if sent.probe_id in {f"{first.probe_id}_repeat", f"{second.probe_id}_repeat"}
    ]
    if len(repeats) != 2:
        return ""
    return (
        f" The difference is small, so the pair was sent again with other constants "
        f"(probes #{repeats[0].number} and #{repeats[1].number}) and both pages "
        "came back unchanged."
    )


def _request_evidence(
    sent: _Sent, label: str, what: str, baseline: Observed, timing: bool = False
) -> Evidence:
    status = _status_text(sent)
    if timing and not sent.failed:
        status += f" in {sent.observed.elapsed_ms} ms"
    return Evidence(
        location="probe.request",
        description=(
            f"Probe #{sent.number} ({what}) on {label}: {sent.request.request_line} "
            f"→ {status}; baseline HTTP {baseline.status_code}."
        ),
    )


INPUT_LOCATION = re.compile(
    r"^(query|body|form|json|cookie|header|path|param|xml)[.:](.+)$"
)


def _input_location(target: SurfaceInput) -> str:
    """The tested input in the analyzers' ``<location>.<name>`` style."""
    if target.location == "form":
        return f"body.{target.name}"
    if target.location == "json":
        return "json." + ".".join(str(token) for token in target.pointer)
    return f"{target.location}.{target.name}"


def _ordered_evidence(
    requests: list[Evidence],
    analyzer: list[Evidence],
    target: SurfaceInput,
    *,
    quote_value: str,
    controls: list[Evidence],
    confirmation: Evidence | None,
) -> list[Evidence]:
    """Probe requests, then the tested input, then the rest, then the controls."""
    named = [item for item in analyzer if INPUT_LOCATION.match(item.location)]
    other = [item for item in analyzer if not INPUT_LOCATION.match(item.location)]
    if not named:
        named = [
            Evidence(
                location=_input_location(target),
                description=f"Value sent: {quote_value}",
            )
        ]
    return (
        requests
        + named
        + other
        + controls
        + ([confirmation] if confirmation is not None else [])
    )


def _budget_control(session: _Session, target: SurfaceInput, what: str) -> Evidence:
    note = (
        f"The request budget of {session.budget} was used up before {what} could run "
        f"on {target.input_id}."
    )
    session.note(note)
    return Evidence(location="probe.control", description=note)


def _label(target: SurfaceInput) -> str:
    if target.location == "path":
        return f"path segment {target.name}"
    return f"{target.name} ({target.location})"

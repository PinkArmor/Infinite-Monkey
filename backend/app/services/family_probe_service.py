"""Specialised active probes for SQL and NoSQL injection, starting from a clean request.

The existing passive analyzers still decide what a payload and an error signature are on
each response; this layer only generates the requests and applies the controls of
docs/workflow-redesign.md, section 8. It uses quotes and TRUE/FALSE conditions only: no
UNION, no time delays, no writes.
"""

import re
from dataclasses import dataclass, field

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
    MutatedRequest,
    SurfaceInput,
    detect_type,
    map_inputs,
    mutate,
    original,
    validate_target,
)
from app.services.probe_transport import TIMEOUT_SECONDS, Observed, ProbeSender

MAX_DEFAULT_INPUTS = 3
SQLI_BOOLEAN = "SQL Injection (boolean-based differential)"
NOSQLI_BOOLEAN = "NoSQL Injection (boolean-based differential)"
FAMILIES = ("sql_injection", "nosql_injection")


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
    comparator: BodyComparator | None = None
    stable: bool = False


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
        by_id = {item.input_id: item for item in known}
        if request.input_ids:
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
            targets = [item for item in known if item.suggested][:MAX_DEFAULT_INPUTS]
        if not targets:
            raise FamilyProbeError(
                "FAMILY_PROBE_NOTHING_TO_RUN",
                "The request has no query, form or JSON input to probe.",
            )

        findings: list[Finding] = []
        inputs: list[ProbedInput] = []
        with ProbeSender(self.transport, self.timeout_seconds) as sender:
            session = _Session(family, captured, sender, request.request_budget)
            self._baseline(session, request.transaction.response)
            for position, target in enumerate(targets):
                if session.used >= session.budget:
                    for rest in targets[position:]:
                        inputs.append(
                            ProbedInput(
                                input_id=rest.input_id,
                                tested=False,
                                reaction="Not tested: request budget used up",
                            )
                        )
                    session.limitations.append(
                        f"The request budget of {session.budget} was used up before "
                        f"{len(targets) - position} input(s) could be probed."
                    )
                    break
                finding, reaction = self._probe_input(session, target)
                inputs.append(
                    ProbedInput(
                        input_id=target.input_id, tested=True, reaction=reaction
                    )
                )
                if finding is not None:
                    findings.append(finding)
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
        session.comparator = BodyComparator(first.body)
        if (
            captured is not None
            and captured.status_code == first.status_code
            and session.comparator.similarity(captured.body or "") >= SAME_SIMILARITY
        ):
            session.stable = True
            return
        # The capture is missing or no longer matches: a second fresh baseline
        # settles whether the page is stable now.
        if session.used >= session.budget:
            return
        second = session.sender.send(plain)
        session.used += 1
        self._log(session, None, "baseline", "", "", plain, second, "Second baseline")
        session.stable = (
            second.error is None
            and second.status_code == first.status_code
            and session.comparator.similarity(second.body) >= SAME_SIMILARITY
        )
        if not session.stable:
            session.limitations.append(
                "Two identical requests returned different responses, so TRUE/FALSE "
                "pairs cannot confirm."
            )
        elif captured is not None:
            session.limitations.append(
                "The fresh baseline differs from the captured response; the fresh "
                "one is used for comparison."
            )

    def _send(
        self, session: _Session, target: SurfaceInput, probe: str, suffix: str
    ) -> _Sent:
        if session.used >= session.budget:
            raise _BudgetSpent
        sent_value = target.value + suffix
        mutated = mutate(session.request, target, sent_value)
        observed = session.sender.send(mutated)
        session.used += 1
        similarity = None
        if observed.error is None:
            similarity = session.comparator.similarity(
                neutralize(observed.body, sent_value, target.value, suffix)
            )
        note = (
            f"No response: {observed.error}"
            if observed.error
            else f"HTTP {observed.status_code} (baseline {session.baseline.status_code}); "
            + (
                "content matches baseline"
                if similarity >= SAME_SIMILARITY
                else f"content differs from baseline (similarity {similarity:.2f})"
            )
        )
        self._log(session, target, probe, suffix, sent_value, mutated, observed, note)
        return _Sent(session.used, probe, suffix, mutated, observed, similarity)

    @staticmethod
    def _log(
        session, target, probe, payload, sent_value, mutated, observed, note
    ) -> None:
        shown = sent_value
        if target is not None and target.sensitive and target.value:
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

    def _probe_input(
        self, session: _Session, target: SurfaceInput
    ) -> tuple[Finding | None, str]:
        sql = session.family == "sql_injection"
        patterns = SQL_ERROR_PATTERNS if sql else NOSQL_ERROR_PATTERNS
        baseline = session.baseline
        label = _label(target)
        evidence: list[Evidence] = []
        controls: list[Evidence] = []
        confirmation: Evidence | None = None
        base_finding: Finding | None = None
        reaction = "No reaction to the probes"

        quote = self._send(session, target, "quote", "'")
        signature = (
            new_signatures(quote.observed.body, baseline.body, patterns)
            if quote.observed.error is None
            else {}
        )
        server_error = (
            quote.observed.error is None
            and quote.observed.status_code >= 500
            and baseline.status_code < 500
        )
        errored = bool(signature) or server_error
        doubled: _Sent | None = None
        if errored:
            base_finding = self._analyzer_finding(session, quote, bool(signature))
            evidence.append(_request_evidence(quote, label, "single quote", baseline))
            reaction = "Error on a single quote; controls did not confirm"
            if sql:
                try:
                    doubled = self._send(session, target, "quote_repair", "''")
                except _BudgetSpent:
                    doubled = None
                    controls.append(
                        _budget_control(session, target, "the doubled-quote control")
                    )
            if doubled is not None:
                repaired = (
                    doubled.observed.error is None
                    and doubled.observed.status_code < 500
                    and not new_signatures(
                        doubled.observed.body, baseline.body, patterns
                    )
                )
                if signature and repaired:
                    confirmation = Evidence(
                        location="probe.confirmation",
                        description=(
                            f"Control #{doubled.number} (doubled quote '') returned "
                            f"HTTP {doubled.observed.status_code} without a database "
                            f"error, while probe #{quote.number} (single quote) "
                            f"returned HTTP {quote.observed.status_code} with a "
                            f"{', '.join(sorted(signature))} error. The error follows "
                            "quote parity, so the value is parsed as SQL syntax."
                        ),
                    )
                    reaction = "Confirmed: the error follows quote parity"
                else:
                    controls.append(
                        Evidence(
                            location="probe.control",
                            description=(
                                f"Control #{doubled.number} (doubled quote '') "
                                + (
                                    f"got no response ({doubled.observed.error})"
                                    if doubled.observed.error
                                    else f"returned HTTP {doubled.observed.status_code}"
                                    + (
                                        " and the request still fails"
                                        if not repaired
                                        else " without an error, but the single quote "
                                        "produced no database error text"
                                    )
                                )
                                + "; quote parity does not confirm injection here."
                            ),
                        )
                    )

        pairs: list[tuple[str, str, str, str]] = []
        if confirmation is None:
            if sql:
                text_pair = ("string", "boolean", "' AND '1'='1", "' AND '1'='2")
                number_pair = ("numeric", "numeric", " AND 1=1", " AND 1=2")
                numeric = detect_type(target.value) in {"integer", "decimal"}
                if not numeric:
                    pairs = [text_pair]
                elif errored and doubled is not None:
                    # A doubled quote that still fails points at a numeric context.
                    pairs = [number_pair, text_pair]
                else:
                    pairs = [text_pair, number_pair]
            else:
                pairs = [("JavaScript", "js", "' && 1 && 'x", "' && 0 && 'x")]

        boolean_evidence: list[Evidence] = []
        input_evidence: Evidence | None = None
        for context_name, probe_prefix, true_suffix, false_suffix in pairs:
            if session.used + 2 > session.budget:
                controls.append(
                    _budget_control(
                        session, target, f"the {context_name} TRUE/FALSE pair"
                    )
                )
                break
            true = self._send(session, target, f"{probe_prefix}_true", true_suffix)
            false = self._send(session, target, f"{probe_prefix}_false", false_suffix)
            verdict = self._boolean_verdict(session, true, false)
            if verdict is None:
                boolean_evidence = [
                    _request_evidence(
                        true, label, f"TRUE condition ({context_name})", baseline
                    ),
                    _request_evidence(
                        false, label, f"FALSE condition ({context_name})", baseline
                    ),
                ]
                confirmation = Evidence(
                    location="probe.confirmation",
                    description=(
                        f"Probe #{true.number} (TRUE condition) returned the baseline "
                        f"page (HTTP {true.observed.status_code}, similarity "
                        f"{true.similarity:.2f}); probe #{false.number} (FALSE "
                        f"condition) returned a different page (HTTP "
                        f"{false.observed.status_code}, similarity "
                        f"{false.similarity if false.similarity is not None else 0:.2f}). "
                        "The injected condition decides the response."
                    ),
                )
                input_evidence = Evidence(
                    location=_input_location(target),
                    description=(
                        "Condition appended to the value: "
                        f"{(target.value + true_suffix).strip()} (true) / "
                        f"{(target.value + false_suffix).strip()} (false)"
                    ),
                )
                reaction = f"Confirmed: TRUE/FALSE pair ({context_name} context)"
                break
            controls.append(
                Evidence(
                    location="probe.control",
                    description=(
                        f"TRUE/FALSE pair ({context_name} context, probes "
                        f"#{true.number} and #{false.number}): {verdict}"
                    ),
                )
            )

        if confirmation is None and not errored:
            return None, reaction

        if base_finding is None:
            # Confirmed by the condition pair without any error on the quote.
            weakness = SQLI_BOOLEAN if sql else NOSQLI_BOOLEAN
            finding = Finding(
                weakness=weakness,
                cwe="CWE-89" if sql else "CWE-943",
                severity=Severity.HIGH,
                confidence=0.85,
                evidence=boolean_evidence
                + [input_evidence]
                + controls
                + [confirmation],
                explanation=(
                    f"A TRUE condition appended to {label} returned the baseline page "
                    "and the matching FALSE condition returned a different one, so "
                    "the injected condition is evaluated by the "
                    + ("database." if sql else "query engine.")
                    + " No error message was needed to see this."
                ),
                recommendation=(
                    sql_injection.RECOMMENDATION
                    if sql
                    else nosql_injection.RECOMMENDATION
                ),
            )
            return finding, reaction

        kinds = ", ".join(sorted(signature)) or ("database" if sql else "NoSQL")
        if confirmation is not None:
            explanation = (
                f"A single quote appended to {label} produced "
                + (
                    f"a {kinds} error that the baseline does not show"
                    if signature
                    else "a server error that the baseline does not show"
                )
                + ". "
                + confirmation.description
            )
            confidence = max(base_finding.confidence, 0.9)
            severity = Severity.HIGH
        else:
            explanation = (
                f"A single quote appended to {label} produced "
                + (
                    f"a {kinds} error that the baseline does not show"
                    if signature
                    else "a server error without database error text"
                )
                + ". The controls did not confirm injection: "
                + " ".join(item.description for item in controls)
                + " Verify manually before reporting."
            )
            confidence = base_finding.confidence
            severity = base_finding.severity
        finding = base_finding.model_copy(
            update={
                "severity": severity,
                "confidence": confidence,
                "explanation": explanation,
                "evidence": _ordered_evidence(
                    evidence + boolean_evidence,
                    list(base_finding.evidence),
                    target,
                    quote_value=target.value + "'",
                    controls=controls,
                    confirmation=confirmation,
                ),
            }
        )
        return finding, reaction

    def _boolean_verdict(
        self, session: _Session, true: _Sent, false: _Sent
    ) -> str | None:
        """None when the pair confirms; otherwise why it does not."""
        baseline = session.baseline
        if true.observed.error or false.observed.error:
            return "a request got no response."
        if not session.stable:
            return "the page is not stable, so a difference proves nothing."
        true_same = (
            true.observed.status_code == baseline.status_code
            and true.similarity >= SAME_SIMILARITY
        )
        false_different = (
            false.observed.status_code != baseline.status_code
            or false.similarity < DIFFERENT_SIMILARITY
        )
        if not true_same:
            return (
                f"the TRUE condition did not return the baseline page (HTTP "
                f"{true.observed.status_code}, similarity {true.similarity:.2f})."
            )
        if not false_different:
            return "the FALSE condition returned the same page as the TRUE condition."
        return None

    def _analyzer_finding(
        self, session: _Session, quote: _Sent, has_signature: bool
    ) -> Finding:
        """The passive analyzer's verdict on the probe exchange, or its equivalent."""
        sql = session.family == "sql_injection"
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


def _request_evidence(
    sent: _Sent, label: str, what: str, baseline: Observed
) -> Evidence:
    status = (
        f"no response ({sent.observed.error})"
        if sent.observed.error
        else f"HTTP {sent.observed.status_code}"
    )
    return Evidence(
        location="probe.request",
        description=(
            f"Probe #{sent.number} ({what}) on {label}: {sent.request.request_line} "
            f"→ {status}; baseline HTTP {baseline.status_code}."
        ),
    )


INPUT_LOCATION = re.compile(
    r"^(query|body|form|json|cookie|header|path|param)[.:](.+)$"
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
    if note not in session.limitations:
        session.limitations.append(note)
    return Evidence(location="probe.control", description=note)


def _label(target: SurfaceInput) -> str:
    if target.location == "path":
        return f"path segment {target.name}"
    return f"{target.name} ({target.location})"

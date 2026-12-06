"""Preliminary Test Engine: baseline, bounded generic probes, observations, recommendations.

Nothing is sent before ``user_confirmed`` is true, and never more than the request
budget. The probes are inert: special characters, a self-named marker tag and an
arithmetic expression. Contract: docs/workflow-redesign.md, section 6.
"""

import secrets
import threading
from dataclasses import dataclass, field
from uuid import uuid4

import httpx

from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.preliminary import (
    REQUEST_BUDGET_MAX,
    REQUEST_BUDGET_MIN,
    Baseline,
    BehaviorObservation,
    InputSurfaceResponse,
    PreliminaryCancelResponse,
    PreliminaryRun,
    PreliminaryRunStartRequest,
    ProbeExchange,
    TestRecommendation,
)
from app.services.behavior_analysis import (
    AnalysisContext,
    BehaviorAnalyzer,
    BodyComparator,
    ProbeRecord,
    describe,
    reacted,
)
from app.services.bug_boundary_service import BugBoundaryService
from app.services.input_surface import (
    PROFILE_ORDER,
    PROFILES,
    InputSurfaceError,
    SurfaceInput,
    body_kind,
    detect_type,
    map_inputs,
    mutate,
    original,
    validate_target,
)
from app.services.probe_transport import TIMEOUT_SECONDS, Observed, ProbeSender
from app.services.recommendation_engine import RecommendationEngine

MAX_TRACKED_RUNS = 50
MAX_CUSTOM_PAYLOADS = 5
MAX_CUSTOM_CHARS = 200
TERMINAL = {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}
LONG_VALUE = "A" * 2000
WRONG_TYPE = {
    "integer": ["abc", "-1"],
    "decimal": ["abc"],
    "boolean": ["maybe"],
    "uuid": ["not-a-uuid"],
    "date": ["not-a-date"],
    "email": ["not-an-email"],
    "url": ["not-a-url"],
    "jwt": ["not.a.jwt"],
    "json": ["{"],
}


class PreliminaryError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 422):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


@dataclass
class _Run:
    run_id: str
    request: PreliminaryRunStartRequest
    inputs: list[SurfaceInput]
    profiles: list[str]
    budget: int
    state: str = "QUEUED"
    used: int = 0
    baseline: Baseline | None = None
    exchanges: list[ProbeExchange] = field(default_factory=list)
    observations: list[BehaviorObservation] = field(default_factory=list)
    recommendations: list[TestRecommendation] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    error: str | None = None
    cancelled: bool = False


class _Stop(Exception):
    """Raised inside a run when it must send nothing more."""

    def __init__(self, state: str):
        super().__init__(state)
        self.state = state


class PreliminaryTestService:
    def __init__(
        self,
        triage_service: BugBoundaryService | None = None,
        analyzer_mode: str = "unknown",
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = TIMEOUT_SECONDS,
    ):
        self.triage_service = triage_service
        self.analyzer_mode = analyzer_mode
        self.transport = transport
        self.timeout_seconds = timeout_seconds
        self.analyzer = BehaviorAnalyzer()
        self.recommender = RecommendationEngine()
        self._runs: dict[str, _Run] = {}
        self._lock = threading.Lock()

    # --- Input surface -------------------------------------------------------

    def map_inputs(self, transaction: BugTriageRequest) -> InputSurfaceResponse:
        inputs, limitations = map_inputs(transaction.request)
        if not validate_target(transaction.request.url):
            limitations.append(
                "The request URL is not a plain http(s) URL, so no test can be sent."
            )
        return InputSurfaceResponse(
            inputs=[item.to_model() for item in inputs],
            profiles=list(PROFILES),
            limitations=limitations,
        )

    # --- Run control ---------------------------------------------------------

    def start(self, request: PreliminaryRunStartRequest) -> PreliminaryRun:
        if request.user_confirmed is not True:
            raise PreliminaryError(
                "PRELIMINARY_NOT_CONFIRMED",
                "The preliminary test sends requests and needs explicit confirmation.",
            )
        if not validate_target(request.transaction.request.url):
            raise PreliminaryError(
                "PRELIMINARY_TARGET_NOT_ALLOWED",
                "Only HTTP/HTTPS URLs without embedded credentials are supported.",
            )
        known, _ = map_inputs(request.transaction.request)
        by_id = {item.input_id: item for item in known}
        selected: list[SurfaceInput] = []
        for input_id in dict.fromkeys(request.input_ids):
            item = by_id.get(input_id)
            if item is None or not item.testable:
                raise PreliminaryError(
                    "PRELIMINARY_INPUT_INVALID",
                    "A selected input does not exist in this request or cannot be replaced.",
                )
            selected.append(item)
        if not selected:
            raise PreliminaryError(
                "PRELIMINARY_INPUT_INVALID", "Select at least one input to test."
            )
        unknown = set(request.profiles) - set(PROFILE_ORDER)
        if unknown:
            raise PreliminaryError(
                "PRELIMINARY_PROFILE_INVALID", "An unknown test profile was requested."
            )
        payloads = [payload for payload in request.custom_payloads if payload != ""]
        if len(payloads) > MAX_CUSTOM_PAYLOADS or any(
            len(payload) > MAX_CUSTOM_CHARS for payload in payloads
        ):
            raise PreliminaryError(
                "PRELIMINARY_CUSTOM_PAYLOAD_INVALID",
                f"At most {MAX_CUSTOM_PAYLOADS} custom strings of up to "
                f"{MAX_CUSTOM_CHARS} characters are accepted.",
            )
        profiles = [name for name in PROFILE_ORDER if name in request.profiles]
        if not profiles and not payloads:
            raise PreliminaryError(
                "PRELIMINARY_NOTHING_TO_RUN",
                "Select at least one test profile or enter a custom string.",
            )
        if not REQUEST_BUDGET_MIN <= request.request_budget <= REQUEST_BUDGET_MAX:
            raise PreliminaryError(
                "PRELIMINARY_BUDGET_INVALID",
                f"The request budget must be between {REQUEST_BUDGET_MIN} and "
                f"{REQUEST_BUDGET_MAX}.",
            )
        run = _Run(
            run_id=uuid4().hex,
            request=request.model_copy(update={"custom_payloads": payloads}),
            inputs=selected,
            profiles=profiles,
            budget=request.request_budget,
        )
        with self._lock:
            self._runs[run.run_id] = run
            self._bound_runs_locked()
        threading.Thread(
            target=self._execute, args=(run,), name="preliminary-test", daemon=True
        ).start()
        return self.get(run.run_id)

    def get(self, run_id: str) -> PreliminaryRun:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise PreliminaryError(
                    "PRELIMINARY_RUN_NOT_FOUND", "Preliminary run not found.", 404
                )
            return self._snapshot_locked(run)

    def cancel(self, run_id: str) -> PreliminaryCancelResponse:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise PreliminaryError(
                    "PRELIMINARY_RUN_NOT_FOUND", "Preliminary run not found.", 404
                )
            if run.state not in TERMINAL:
                run.cancelled = True
            return PreliminaryCancelResponse(run_id=run.run_id, state=run.state)

    def _snapshot_locked(self, run: _Run) -> PreliminaryRun:
        return PreliminaryRun(
            run_id=run.run_id,
            state=run.state,
            request_budget_total=run.budget,
            request_budget_used=run.used,
            baseline=run.baseline.model_copy() if run.baseline else None,
            exchanges=list(run.exchanges),
            observations=list(run.observations),
            recommendations=list(run.recommendations),
            limitations=list(run.limitations),
            error=run.error,
        )

    def _bound_runs_locked(self) -> None:
        if len(self._runs) <= MAX_TRACKED_RUNS:
            return
        finished = [rid for rid, run in self._runs.items() if run.state in TERMINAL]
        for run_id in finished[: len(self._runs) - MAX_TRACKED_RUNS]:
            self._runs.pop(run_id, None)

    # --- Execution -----------------------------------------------------------

    def _execute(self, run: _Run) -> None:
        with self._lock:
            run.state = "RUNNING"
        context: AnalysisContext | None = None
        final = "COMPLETED"
        skipped: list[str] = []
        try:
            with ProbeSender(self.transport, self.timeout_seconds) as sender:
                try:
                    context = self._baseline(run, sender)
                    comparator = BodyComparator(
                        context.baseline.body,
                        context.second_baseline.body
                        if context.second_baseline
                        else None,
                    )
                    for position, target in enumerate(run.inputs):
                        try:
                            self._probe_input(run, sender, context, comparator, target)
                        except _Stop:
                            skipped = [item.input_id for item in run.inputs[position:]]
                            raise
                except _Stop as stop:
                    final = stop.state
        except Exception as exc:  # noqa: BLE001 - a run must always reach a terminal state
            with self._lock:
                run.state = "FAILED"
                run.error = (
                    f"The preliminary test failed unexpectedly ({type(exc).__name__})."
                )
            return
        if final == "FAILED":
            with self._lock:
                run.state = "FAILED"
            return
        if final == "STOPPED_BY_LIMIT" and skipped:
            with self._lock:
                run.limitations.append(
                    f"The request budget of {run.budget} was used up; probing stopped "
                    f"at {skipped[0]}"
                    + (
                        f" and {len(skipped) - 1} further input(s) were not probed."
                        if len(skipped) > 1
                        else "."
                    )
                )
        if final == "CANCELLED":
            with self._lock:
                run.limitations.append(
                    "The run was cancelled; observations cover only the requests "
                    "already sent."
                )
        observations: list[BehaviorObservation] = []
        recommendations: list[TestRecommendation] = []
        if context is not None:
            observations = self.analyzer.analyze(context)
            recommendations = self._recommend(run, context, observations)
        with self._lock:
            run.observations = observations
            run.recommendations = recommendations
            run.state = final

    def _recommend(
        self,
        run: _Run,
        context: AnalysisContext,
        observations: list[BehaviorObservation],
    ) -> list[TestRecommendation]:
        triage = None
        if self.triage_service is not None:
            try:
                triage = self.triage_service.triage(
                    run.request.transaction, self.analyzer_mode
                )
            except Exception:  # noqa: BLE001 - recommendations still work without triage
                with self._lock:
                    run.limitations.append(
                        "Passive triage was unavailable; recommendations use the "
                        "observations only."
                    )
        probed = {
            record.input.input_id
            for record in context.records
            if record.input is not None
        }
        return self.recommender.recommend(
            observations,
            triage,
            profiles_run={record.profile_id for record in context.records},
            inputs_probed=len(probed),
            xml_body=body_kind(run.request.transaction.request) == "xml",
        )

    def _checkpoint(self, run: _Run) -> None:
        """Called before every request: stop on cancel or when the budget is used."""
        with self._lock:
            if run.cancelled:
                raise _Stop("CANCELLED")
            if run.used >= run.budget:
                raise _Stop("STOPPED_BY_LIMIT")

    def _baseline(self, run: _Run, sender: ProbeSender) -> AnalysisContext:
        request = run.request.transaction.request
        plain = original(request)
        observed: list[Observed] = []
        for index in (1, 2):
            self._checkpoint(run)
            result = sender.send(plain)
            observed.append(result)
            with self._lock:
                run.used += 1
                run.exchanges.append(
                    ProbeExchange(
                        number=run.used,
                        input_id=None,
                        profile_id="baseline",
                        probe_id=f"baseline_{index}",
                        payload="",
                        sent_value="",
                        request_line=plain.request_line,
                        status_code=result.status_code,
                        length=result.length,
                        response_time_ms=result.elapsed_ms,
                        observation=(
                            f"No response: {result.error}"
                            if result.error
                            else f"HTTP {result.status_code}, {result.length} bytes"
                        ),
                    )
                )
        first, second = observed
        if first.error is not None:
            with self._lock:
                run.error = f"The baseline request got no response: {first.error}."
            raise _Stop("FAILED")
        comparator = BodyComparator(first.body, None if second.error else second.body)
        stable = (
            second.error is None
            and first.status_code == second.status_code
            and comparator.raw_similarity >= 0.90
        )
        notes: list[str] = []
        if second.error is not None:
            notes.append(
                f"The second baseline request got no response ({second.error})."
            )
        elif first.status_code != second.status_code:
            notes.append(
                f"Two identical requests returned HTTP {first.status_code} and "
                f"HTTP {second.status_code}."
            )
        elif not stable:
            notes.append(
                "The response varies between identical requests; content is not compared."
            )
        elif comparator.volatile:
            notes.append(
                "Parts of the response change between identical requests and are "
                "ignored when comparing."
            )
        captured = run.request.transaction.response
        if captured is not None and captured.status_code != first.status_code:
            notes.append(
                f"The fresh baseline returned HTTP {first.status_code}; the captured "
                f"response was HTTP {captured.status_code}."
            )
        baseline = Baseline(
            status_code=first.status_code,
            length=first.length,
            content_type=first.content_type or None,
            response_time_ms=first.elapsed_ms,
            redirect_location=first.header("location") or None,
            set_cookie_names=first.set_cookie_names,
            stable=stable,
            note=" ".join(notes) or None,
        )
        with self._lock:
            run.baseline = baseline
        return AnalysisContext(
            baseline=first,
            second_baseline=None if second.error else second,
            stable=stable,
        )

    def _probe_input(
        self,
        run: _Run,
        sender: ProbeSender,
        context: AnalysisContext,
        comparator: BodyComparator,
        target: SurfaceInput,
    ) -> None:
        value = target.value

        def send(
            profile: str, probe: str, payload: str, sent: str, token: str = ""
        ) -> ProbeRecord:
            return self._send(
                run,
                sender,
                context,
                comparator,
                target,
                profile,
                probe,
                payload,
                sent,
                token,
            )

        for profile in run.profiles:
            if profile == "reflection":
                token = "im" + secrets.token_hex(4)
                send(profile, "marker", token, value + token, token)
            elif profile == "special_characters":
                token = "im-" + secrets.token_hex(4)
                payload = f"'\"<{token}>{{{{191*7}}}}${{191*7}}%;"
                composite = send(profile, "composite", payload, value + payload, token)
                if reacted(composite, context, comparator):
                    send(profile, "quote", "'", value + "'")
                    token = "im-" + secrets.token_hex(4)
                    payload = f'<{token} x="1">'
                    send(profile, "markup", payload, value + payload, token)
                    payload = "{{191*7}}${191*7}"
                    send(profile, "expression", payload, value + payload)
            elif profile == "type_validation":
                # Free-text inputs have no wrong type to send; nothing is probed.
                wrong = WRONG_TYPE.get(detect_type(value), [])
                for index, sent in enumerate(wrong):
                    send(
                        profile, "wrong_type" if index == 0 else "negative", sent, sent
                    )
            elif profile == "encoding":
                token = "im-" + secrets.token_hex(4)
                # The value is %3C..%3E as the server sees it after its own decoding;
                # on the wire a query or form carries it double-encoded (%253C..%253E).
                payload = f"%3C{token}%3E"
                send(profile, "double_encoded_marker", payload, value + payload, token)
            elif profile == "boundary":
                send(profile, "empty", "", "")
                send(profile, "long", LONG_VALUE, LONG_VALUE)
        for index, payload in enumerate(run.request.custom_payloads, start=1):
            sent = payload if run.request.custom_mode == "replace" else value + payload
            send("custom", f"custom_{index}", payload, sent)

    def _send(
        self,
        run: _Run,
        sender: ProbeSender,
        context: AnalysisContext,
        comparator: BodyComparator,
        target: SurfaceInput,
        profile: str,
        probe: str,
        payload: str,
        sent_value: str,
        token: str,
    ) -> ProbeRecord:
        self._checkpoint(run)
        try:
            mutated = mutate(run.request.transaction.request, target, sent_value)
        except InputSurfaceError as exc:
            with self._lock:
                run.error = f"{target.input_id}: {exc}"
            raise _Stop("FAILED") from exc
        observed = sender.send(mutated)
        with self._lock:
            run.used += 1
            number = run.used
        record = ProbeRecord(
            number=number,
            input=target,
            profile_id=profile,
            probe_id=probe,
            payload=payload,
            sent_value=sent_value,
            token=token,
            request=mutated,
            observed=observed,
        )
        context.records.append(record)
        shown = sent_value
        if target.sensitive and target.value and sent_value.startswith(target.value):
            shown = "[original value]" + sent_value[len(target.value) :]
        if len(shown) > 240:
            shown = f"{shown[:60]}... ({len(sent_value)} characters)"
        with self._lock:
            run.exchanges.append(
                ProbeExchange(
                    number=number,
                    input_id=target.input_id,
                    profile_id=profile,
                    probe_id=probe,
                    payload=payload
                    if len(payload) <= 240
                    else f"{payload[:60]}... ({len(payload)} characters)",
                    sent_value=shown,
                    request_line=_clip(mutated.request_line),
                    status_code=observed.status_code,
                    length=observed.length,
                    response_time_ms=observed.elapsed_ms,
                    observation=describe(record, context, comparator),
                )
            )
        return record


def _clip(text: str, limit: int = 400) -> str:
    return text if len(text) <= limit else f"{text[:limit]}... ({len(text)} characters)"

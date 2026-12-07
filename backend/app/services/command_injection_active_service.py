"""Bounded, output-based command-injection verification for authorized requests."""

import hashlib
import json
import re
import secrets
import statistics
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import httpx

from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.command_injection_active import (
    CommandInjectionCancelResponse,
    CommandInjectionCandidate,
    CommandInjectionDecisionTrace,
    CommandInjectionExchange,
    CommandInjectionPlanRequest,
    CommandInjectionPlanResponse,
    CommandInjectionProbeOption,
    CommandInjectionRunResponse,
    CommandInjectionRunResult,
    CommandInjectionStage,
    CommandInjectionState,
    CommandInjectionVerdict,
)
from app.domain.models.http_transaction import (
    HttpResponseData,
    HttpTransaction,
)
from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.services.active_http_transport import (
    active_http_client,
    copy_request_headers,
    session_headers,
)
from app.services.http_normalizer import HttpNormalizer, header_entries

PLAN_TTL_SECONDS = 600
MAX_TRACKED_PLANS = 256
MAX_TRACKED_RUNS = 256
OUTPUT_REQUEST_BUDGET = 3  # fresh baseline + two independent output probes
TIMING_PAIR_COUNT = 3
TIMING_REQUEST_BUDGET = TIMING_PAIR_COUNT * 2
REQUEST_BUDGET = OUTPUT_REQUEST_BUDGET + TIMING_REQUEST_BUDGET
TIMING_DELAY_SECONDS = 1
MIN_TIMING_DELTA_MS = 700
MIN_PAIR_DELTA_MS = 600
MAX_TIMING_MAD_MS = 350
MAX_RESPONSE_CHARS = 64 * 1024
MAX_EVIDENCE_CHARS = 4096
MAX_REQUEST_BODY_CHARS = 16 * 1024
SENSITIVE_NAME = re.compile(
    r"pass|secret|token|auth|session|cookie|credential|api.?key", re.I
)

PROBES: dict[str, tuple[str, str, str]] = {
    "posix_semicolon_printf": (
        "posix",
        "Append a benign printf output command using a shell command separator.",
        ";printf '%s' '{left}''{right}'",
    ),
    "posix_pipe_printf": (
        "posix",
        "Append a benign printf output command using a pipe separator.",
        "|printf '%s' '{left}''{right}'",
    ),
    "posix_ampersand_comment_printf": (
        "posix",
        "Inject a benign printf output command mid-command using '&' and trailing '#'.",
        "&printf '%s' '{left}''{right}' #",
    ),
    "windows_ampersand_echo": (
        "windows",
        "Append two benign echo commands separated by an ampersand.",
        "&echo {left}&echo {right}",
    ),
    "windows_pipe_echo": (
        "windows",
        "Append two benign echo commands using a pipe and command separator.",
        "|echo {left}&echo {right}",
    ),
}
PROBE_CATALOG = tuple(
    CommandInjectionProbeOption(
        probe_id=probe_id,
        platform=details[0],
        purpose=details[1],
    )
    for probe_id, details in PROBES.items()
)
TIMING_CATALOG = {
    "posix": (
        "posix_sleep_1s",
        ";sleep 1",
        "posix_printf_control",
        ";printf ''",
    ),
    "windows": (
        "windows_ping_1s",
        "&ping -n 2 127.0.0.1 >NUL",
        "windows_ver_control",
        "&ver >NUL",
    ),
}


# When the technology hint names no platform, the plan starts with POSIX probes and falls
# back to these. The Windows delay and its control are inert in a POSIX shell (an unknown
# command, no redirection), so a fallback sent to the wrong platform leaves nothing behind.
FALLBACK_OUTPUT_PROBES = {
    "posix": ("windows_ampersand_echo", "windows_pipe_echo"),
    "windows": ("posix_semicolon_printf", "posix_pipe_printf"),
}
FALLBACK_TIMING = {
    "posix": (
        "windows_waitfor_1s",
        "&waitfor /t 1 imciwait",
        "windows_ver_inert_control",
        "&ver",
    ),
    "windows": TIMING_CATALOG["posix"],
}
FALLBACK_TIMING_PAIRS = TIMING_PAIR_COUNT - 1


class CommandInjectionActiveError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class _JsonObjectPairs(list):
    """JSON object preserving duplicate keys so a single occurrence can be changed."""


@dataclass
class _Plan:
    plan_id: str
    transaction: HttpTransaction
    candidates: tuple[CommandInjectionCandidate, ...]
    normalized_inputs: tuple[NormalizedInput, ...]
    probe_ids: tuple[str, str]
    timing_probe_id: str
    timing_probe_payload: str
    timing_control_id: str
    timing_control_payload: str
    planner_source: str
    created_at: float
    expires_at: float
    platform_explicit: bool = True


class CommandInjectionActiveService:
    def __init__(
        self,
        llm_client_factory=None,
        *,
        normalizer: HttpNormalizer | None = None,
        timeout_seconds: float = 8.0,
        transport: httpx.BaseTransport | None = None,
        plan_ttl_seconds: int = PLAN_TTL_SECONDS,
    ):
        self.llm_client_factory = llm_client_factory
        self.normalizer = normalizer or HttpNormalizer()
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self.plan_ttl_seconds = plan_ttl_seconds
        self._lock = threading.RLock()
        self._request_context = threading.local()
        self._plans: dict[str, _Plan] = {}
        self._runs: dict[str, CommandInjectionRunResponse] = {}
        self._cancelled: set[str] = set()
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="command-injection-active"
        )

    def create_plan(
        self, request: CommandInjectionPlanRequest
    ) -> CommandInjectionPlanResponse:
        self._validate_target(request.request.url)
        response = request.response or HttpResponseData(status_code=200, body="")
        transaction = HttpTransaction(request=request.request, response=response)
        normalized = self.normalizer.normalize(transaction)
        mutable = [
            item
            for item in normalized.inputs
            if item.location
            in {InputLocation.QUERY, InputLocation.FORM, InputLocation.JSON}
        ]
        if not mutable:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_NO_MUTABLE_INPUT",
                "No query, form-urlencoded, or JSON input is available.",
            )
        candidates = tuple(self._candidate(item) for item in mutable)
        ordered, probe_ids, planner_source, reason = self._plan_with_qwen(
            candidates, request.technology_hint
        )
        platform = PROBES[probe_ids[0]][0]
        platform_explicit = self._explicit_platform(request.technology_hint) is not None
        (
            timing_probe_id,
            timing_probe_payload,
            timing_control_id,
            timing_control_payload,
        ) = TIMING_CATALOG[platform]
        plan_id = str(uuid4())
        now = time.time()
        plan = _Plan(
            plan_id=plan_id,
            transaction=transaction,
            candidates=tuple(ordered),
            normalized_inputs=tuple(normalized.inputs),
            probe_ids=probe_ids,
            timing_probe_id=timing_probe_id,
            timing_probe_payload=timing_probe_payload,
            timing_control_id=timing_control_id,
            timing_control_payload=timing_control_payload,
            planner_source=planner_source,
            created_at=now,
            expires_at=now + self.plan_ttl_seconds,
            platform_explicit=platform_explicit,
        )
        with self._lock:
            self._expire_plans_locked(now)
            self._plans[plan_id] = plan
            if len(self._plans) > MAX_TRACKED_PLANS:
                oldest = sorted(
                    self._plans.items(), key=lambda item: item[1].created_at
                )[: len(self._plans) - MAX_TRACKED_PLANS]
                for expired_id, _ in oldest:
                    self._plans.pop(expired_id, None)
        return CommandInjectionPlanResponse(
            plan_id=plan_id,
            expires_in_seconds=self.plan_ttl_seconds,
            candidates=list(ordered),
            probe_catalog=list(PROBE_CATALOG),
            recommended_probe_ids=list(probe_ids),
            planner_source=planner_source,
            planner_reason=reason,
            timing_probe_id=timing_probe_id,
            timing_control_id=timing_control_id,
            preview=(
                "A fresh baseline and two independent output probes are sent first. "
                "If output checks do not confirm the issue, three interleaved 1-second "
                "delay/control pairs are sent to the same selected input."
                + (
                    ""
                    if platform_explicit
                    else " The technology hint names no platform, so a silent first "
                    "probe is followed by the other platform's probe within the same "
                    "nine-request budget."
                )
            ),
        )

    def start_run(
        self, plan_id: str, candidate_id: str, user_confirmed: bool
    ) -> CommandInjectionRunResponse:
        if not user_confirmed:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_CONFIRMATION_REQUIRED",
                "Active command-injection testing requires explicit confirmation.",
            )
        plan = self._plan(plan_id)
        selected = next(
            (item for item in plan.candidates if item.candidate_id == candidate_id),
            None,
        )
        if selected is None:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_CANDIDATE_NOT_FOUND", "Candidate not found."
            )
        run_id = str(uuid4())
        run = CommandInjectionRunResponse(
            run_id=run_id,
            plan_id=plan_id,
            state=CommandInjectionState.QUEUED,
            stage=CommandInjectionStage.PLANNING,
            request_budget_used=0,
            request_budget_total=REQUEST_BUDGET,
            selected_candidate=selected,
            decision_trace=[
                CommandInjectionDecisionTrace(
                    source="policy",
                    stage="request_budget",
                    reason=(
                        "One baseline, two output probes, and up to six bounded timing/control "
                        "requests are allowed."
                    ),
                ),
                CommandInjectionDecisionTrace(
                    source=plan.planner_source,
                    stage="probe_selection",
                    reason="Probe IDs are from the fixed backend catalog; model text cannot create payloads.",
                ),
            ],
        )
        with self._lock:
            self._runs[run_id] = run
            self._bound_runs_locked()
        self._executor.submit(self._execute, run_id)
        return self.get_run(run_id)

    def get_run(self, run_id: str) -> CommandInjectionRunResponse:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_RUN_NOT_FOUND", "Active run not found."
                )
            return CommandInjectionRunResponse.model_validate(run.model_dump())

    def cancel(self, run_id: str) -> CommandInjectionCancelResponse:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_RUN_NOT_FOUND", "Active run not found."
                )
            self._cancelled.add(run_id)
            if run.state in {
                CommandInjectionState.QUEUED,
                CommandInjectionState.RUNNING,
            }:
                run.state = CommandInjectionState.CANCELLED
                run.stage = CommandInjectionStage.CANCELLED
                run.error = "Cancelled by user."
            return CommandInjectionCancelResponse(
                run_id=run_id, state=CommandInjectionState.CANCELLED
            )

    def _execute(self, run_id: str) -> None:
        client = active_http_client(self.timeout_seconds, self.transport)
        self._request_context.client = client
        self._request_context.cookies_initialized = False
        try:
            self._set_state(
                run_id, CommandInjectionState.RUNNING, CommandInjectionStage.BASELINE
            )
            run = self.get_run(run_id)
            plan = self._plan(run.plan_id)
            candidate = next(
                item
                for item in plan.candidates
                if item.candidate_id == run.selected_candidate.candidate_id
            )
            source = next(
                item
                for item in plan.normalized_inputs
                if item.location
                in {
                    InputLocation.QUERY,
                    InputLocation.FORM,
                    InputLocation.JSON,
                }
                if self._candidate(item).candidate_id == candidate.candidate_id
            )
            baseline_request = plan.transaction.request
            if self._is_cancelled(run_id):
                return
            self._set_budget_used(run_id, 1)
            baseline_started = time.perf_counter()
            try:
                baseline = self._send(
                    baseline_request.method,
                    baseline_request.url,
                    baseline_request.body,
                    baseline_request,
                )
            except CommandInjectionActiveError as exc:
                self._append_exchange(
                    run_id,
                    self._exchange(
                        plan,
                        baseline_request.method,
                        baseline_request.url,
                        baseline_request.body,
                        None,
                        request_number=1,
                        kind="baseline",
                        probe_id=None,
                        marker=None,
                        error_code=exc.code,
                        elapsed_ms=round(
                            (time.perf_counter() - baseline_started) * 1000
                        ),
                    ),
                )
                raise
            self._append_exchange(
                run_id,
                self._exchange(
                    plan,
                    baseline_request.method,
                    baseline_request.url,
                    baseline_request.body,
                    baseline,
                    request_number=1,
                    kind="baseline",
                    probe_id=None,
                    marker=None,
                    error_code=None,
                    elapsed_ms=round((time.perf_counter() - baseline_started) * 1000),
                ),
            )
            if self._is_auth_failure(baseline):
                self._finish(
                    run_id,
                    CommandInjectionVerdict.INCONCLUSIVE,
                    0.25,
                    "The fresh baseline appears unauthenticated; probes were not sent.",
                    "Refresh the request in Burp with a valid session and create a new plan.",
                )
                return

            positives = 0
            errors = 0
            baseline_body = baseline.text
            primary_platform = PROBES[plan.probe_ids[0]][0]
            queue = list(plan.probe_ids)
            index = 1
            while queue:
                probe_id = queue.pop(0)
                index += 1
                if self._is_cancelled(run_id):
                    return
                stage = (
                    CommandInjectionStage.PROBING
                    if index == 2
                    else CommandInjectionStage.VERIFYING
                )
                self._set_state(run_id, CommandInjectionState.RUNNING, stage)
                marker = "IMCI" + secrets.token_hex(6).upper()
                left, right = marker[: len(marker) // 2], marker[len(marker) // 2 :]
                platform, _, template = PROBES[probe_id]
                payload = template.format(left=left, right=right)
                method, url, body = self._mutate_request(
                    plan.transaction, source, payload
                )
                self._set_budget_used(run_id, index)
                probe_started = time.perf_counter()
                try:
                    response = self._send(method, url, body, plan.transaction.request)
                    session_lost = self._is_auth_failure(response)
                    observed = not session_lost and self._marker_observed(
                        response.text, marker, platform
                    )
                    new_signal = observed and not self._marker_observed(
                        baseline_body, marker, platform
                    )
                    positives += int(new_signal)
                    errors += int(session_lost)
                    self._append_exchange(
                        run_id,
                        self._exchange(
                            plan,
                            method,
                            url,
                            body,
                            response,
                            request_number=index,
                            kind="probe" if index == 2 else "verification",
                            probe_id=probe_id,
                            marker=marker,
                            marker_observed=observed,
                            marker_is_new_vs_baseline=new_signal,
                            error_code=(
                                "COMMAND_INJECTION_SESSION_EXPIRED"
                                if session_lost
                                else None
                            ),
                            elapsed_ms=round(
                                (time.perf_counter() - probe_started) * 1000
                            ),
                        ),
                    )
                    if session_lost:
                        break
                    if not plan.platform_explicit:
                        queue = self._next_output_probes(
                            index, platform, primary_platform, new_signal, queue
                        )
                except CommandInjectionActiveError as exc:
                    errors += 1
                    self._append_exchange(
                        run_id,
                        self._exchange(
                            plan,
                            method,
                            url,
                            body,
                            None,
                            request_number=index,
                            kind="probe" if index == 2 else "verification",
                            probe_id=probe_id,
                            marker=marker,
                            error_code=exc.code,
                            elapsed_ms=round(
                                (time.perf_counter() - probe_started) * 1000
                            ),
                        ),
                    )

            if self._is_cancelled(run_id):
                return
            if errors:
                self._finish(
                    run_id,
                    CommandInjectionVerdict.INCONCLUSIVE,
                    0.3,
                    "One or more active requests failed, so output evidence is incomplete.",
                    "Network, TLS, timeout, and server errors are not command-execution evidence.",
                )
            elif positives == 2:
                self._finish(
                    run_id,
                    CommandInjectionVerdict.CONFIRMED_OUTPUT,
                    0.9,
                    "Both independent benign output markers appeared in responses and were absent from the fresh baseline.",
                    "This confirms command evaluation with output in the response; it does not test blind or time-based injection.",
                )
            elif index > OUTPUT_REQUEST_BUDGET:
                self._finish(
                    run_id,
                    CommandInjectionVerdict.INCONCLUSIVE,
                    0.55,
                    "One fallback-platform output marker appeared, but its verification probe did not confirm it.",
                    "The remaining budget is too small for three timing pairs; repeat the check with a technology hint that names the platform.",
                    evidence_summary=(
                        f"Output markers: {positives}/2 after trying both platforms; "
                        f"{index} of {REQUEST_BUDGET} requests used."
                    ),
                )
            else:
                if self._assess_next_step(run_id, plan, positives):
                    self._run_timing_verification(
                        run_id,
                        plan,
                        source,
                        output_positives=positives,
                        try_fallback=not plan.platform_explicit and positives == 0,
                    )
                else:
                    self._finish(
                        run_id,
                        CommandInjectionVerdict.INCONCLUSIVE
                        if positives
                        else CommandInjectionVerdict.NO_OUTPUT_SIGNAL,
                        0.55 if positives else 0.65,
                        "The output probes did not confirm command evaluation and the planner stopped before timing follow-up.",
                        "A stop decision is not evidence that blind command injection is absent.",
                        evidence_summary=(
                            f"Output markers: {positives}/2. The next-step planner stopped before "
                            "the six timing/control requests."
                        ),
                    )
        except CommandInjectionActiveError as exc:
            self._fail(run_id, exc.code)
        except Exception:
            self._fail(run_id, "COMMAND_INJECTION_INTERNAL_ERROR")
        finally:
            self._request_context.client = None
            self._request_context.cookies_initialized = False
            client.close()

    @staticmethod
    def _next_output_probes(index, platform, primary_platform, new_signal, queue):
        """Probe order when the hint names no platform: baseline plus at most three.

        A silent first probe is followed by the first probe of the other platform; only a
        marker from that platform earns its second, confirming probe.
        """
        fallback = FALLBACK_OUTPUT_PROBES[primary_platform]
        if index == 2 and not new_signal:
            return [fallback[0]]
        if index == 3 and platform != primary_platform:
            return [fallback[1]] if new_signal else []
        return queue

    def _assess_next_step(self, run_id, plan, output_positives):
        if self._is_cancelled(run_id):
            return False
        if self.llm_client_factory is None:
            self._append_decision(
                run_id,
                CommandInjectionDecisionTrace(
                    source="rule",
                    stage="next_step",
                    reason="Output verification was incomplete; policy schedules the bounded timing/control check.",
                ),
            )
            return True
        try:
            client = self.llm_client_factory()
            if not isinstance(client, ConstrainedLLMClient):
                raise TypeError(
                    "The planner client does not support constrained output."
                )
            run = self.get_run(run_id)
            output_evidence = [
                {
                    "probe_id": exchange.probe_id,
                    "status": exchange.response_status_code,
                    "elapsed_ms": exchange.elapsed_ms,
                    "new_output_marker": exchange.marker_is_new_vs_baseline,
                }
                for exchange in run.exchanges
                if exchange.kind in {"probe", "verification"}
            ]
            platform = PROBES[plan.probe_ids[0]][0]
            prompt = (
                "Choose the next bounded step after output-based command-injection probes for an authorized test. "
                "Allowed actions are run_timing or stop. If output has not been confirmed and the session is "
                "valid, prefer run_timing to check a blind delay with three interleaved control pairs. "
                "Never claim a vulnerability from technology names or one response. Do not invent payloads.\n"
                f"platform: {platform}\n"
                f"independent_output_markers: {output_positives}/2\n"
                f"output_probe_evidence: {json.dumps(output_evidence, separators=(',', ':'))}\n"
                "Return only action and a short reason."
            )
            schema = {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["run_timing", "stop"]},
                    "reason": {"type": "string", "maxLength": 240},
                },
                "required": ["action", "reason"],
                "additionalProperties": False,
            }
            raw = json.loads(client.generate_with_schema(prompt, schema))
            action = raw.get("action")
            if action not in {"run_timing", "stop"}:
                raise ValueError("The model selected an action outside the allowlist.")
            self._append_decision(
                run_id,
                CommandInjectionDecisionTrace(
                    source="qwen",
                    stage="next_step",
                    reason=(
                        f"Qwen selected the bounded timing follow-up after {output_positives}/2 "
                        "output markers were observed; the backend will send three "
                        "interleaved one-second control/probe pairs."
                        if action == "run_timing"
                        else f"Qwen selected stop after {output_positives}/2 output markers; "
                        "no timing requests were sent, and this does not rule out blind injection."
                    ),
                ),
            )
            return action == "run_timing"
        except Exception:
            self._append_decision(
                run_id,
                CommandInjectionDecisionTrace(
                    source="rule",
                    stage="next_step",
                    reason="Qwen next-step planning failed; deterministic policy schedules the bounded timing/control check.",
                ),
            )
            return True

    def _append_decision(self, run_id, decision):
        with self._lock:
            run = self._runs.get(run_id)
            if run and run.state != CommandInjectionState.CANCELLED:
                run.decision_trace.append(decision)

    def _run_timing_verification(
        self, run_id, plan, source, *, output_positives, try_fallback=False
    ):
        deltas = []
        request_number = OUTPUT_REQUEST_BUDGET + 1
        control_first = True
        delay_id, delay_payload = plan.timing_probe_id, plan.timing_probe_payload
        control_id, control_payload = (
            plan.timing_control_id,
            plan.timing_control_payload,
        )
        primary_delta = None
        for pair_index in range(TIMING_PAIR_COUNT):
            if self._is_cancelled(run_id):
                return
            actions = [
                ("control", control_id, control_payload),
                ("timing_probe", delay_id, delay_payload),
            ]
            if not control_first:
                actions.reverse()
            control_ms = None
            timing_ms = None
            pair_failed = False
            for kind, probe_id, payload in actions:
                if self._is_cancelled(run_id):
                    return
                stage = (
                    CommandInjectionStage.CONTROL
                    if kind == "control"
                    else CommandInjectionStage.TIMING
                )
                self._set_state(run_id, CommandInjectionState.RUNNING, stage)
                method, url, body = self._mutate_request(
                    plan.transaction, source, payload
                )
                self._set_budget_used(run_id, request_number)
                started = time.perf_counter()
                response = None
                error_code = None
                try:
                    response = self._send(method, url, body, plan.transaction.request)
                except CommandInjectionActiveError as exc:
                    error_code = exc.code
                    pair_failed = True
                elapsed_ms = round((time.perf_counter() - started) * 1000)
                self._append_exchange(
                    run_id,
                    self._exchange(
                        plan,
                        method,
                        url,
                        body,
                        response,
                        request_number=request_number,
                        kind=kind,
                        probe_id=probe_id,
                        marker=None,
                        error_code=error_code,
                        elapsed_ms=elapsed_ms,
                        mutated_input_value=payload,
                    ),
                )
                request_number += 1
                if response is not None and self._is_auth_failure(response):
                    pair_failed = True
                if kind == "control":
                    control_ms = elapsed_ms
                else:
                    timing_ms = elapsed_ms
                if pair_failed:
                    break
            if pair_failed or control_ms is None or timing_ms is None:
                self._finish(
                    run_id,
                    CommandInjectionVerdict.INCONCLUSIVE,
                    0.3,
                    "A timing or control request failed or lost its authenticated session.",
                    "Timing signals were not interpreted because a complete interleaved pair was unavailable.",
                    evidence_summary=(
                        f"Timing verification stopped after {request_number - OUTPUT_REQUEST_BUDGET - 1} "
                        "of 6 planned control/timing requests."
                    ),
                )
                return
            deltas.append(timing_ms - control_ms)
            control_first = not control_first
            if try_fallback and pair_index == 0 and deltas[0] < MIN_PAIR_DELTA_MS:
                # The platform is unknown and the first platform's delay did nothing:
                # the two remaining pairs go to the other platform's delay.
                primary_delta = deltas.pop()
                platform = PROBES[plan.probe_ids[0]][0]
                delay_id, delay_payload, control_id, control_payload = FALLBACK_TIMING[
                    platform
                ]
                self._append_decision(
                    run_id,
                    CommandInjectionDecisionTrace(
                        source="rule",
                        stage="timing_platform",
                        reason=(
                            f"The {platform} delay added {primary_delta} ms and the hint names "
                            "no platform; the two remaining pairs use the other platform's delay."
                        ),
                    ),
                )

        if primary_delta is not None:
            self._finish_fallback_timing(
                run_id, deltas, primary_delta, output_positives
            )
            return
        median_delta = statistics.median(deltas)
        mad = statistics.median(abs(delta - median_delta) for delta in deltas)
        consistent_pairs = sum(delta >= MIN_PAIR_DELTA_MS for delta in deltas)
        if (
            median_delta >= MIN_TIMING_DELTA_MS
            and consistent_pairs >= 2
            and mad <= MAX_TIMING_MAD_MS
        ):
            self._finish(
                run_id,
                CommandInjectionVerdict.CONFIRMED_TIME,
                0.85,
                "Three interleaved timing/control pairs showed a repeatable delay consistent with the fixed one-second probe.",
                "This is a timing-based signal, not proof of the exact command path; retest under stable network conditions.",
                evidence_summary=(
                    f"Paired delay deltas: {deltas} ms; median={median_delta:.0f} ms, "
                    f"MAD={mad:.0f} ms; {consistent_pairs}/3 pairs exceeded the control threshold."
                ),
            )
        else:
            no_time_signal = output_positives == 0
            self._finish(
                run_id,
                CommandInjectionVerdict.NO_OUTPUT_SIGNAL
                if no_time_signal
                else CommandInjectionVerdict.INCONCLUSIVE,
                0.75 if no_time_signal else 0.55,
                (
                    "No output marker or repeatable timing difference was observed against the fresh baseline and interleaved controls."
                    if no_time_signal
                    else "One output marker appeared, but neither independent output confirmation nor a repeatable timing difference was observed."
                ),
                "Timing signals are affected by network and server load; this check does not rule out other command-injection behavior.",
                evidence_summary=(
                    f"Output markers: {output_positives}/2. Paired delay deltas: {deltas} ms; "
                    f"median={median_delta:.0f} ms, MAD={mad:.0f} ms; "
                    f"{consistent_pairs}/3 pairs exceeded the control threshold."
                ),
            )

    def _finish_fallback_timing(self, run_id, deltas, primary_delta, output_positives):
        """Verdict after the fallback platform's two pairs: both must show the delay."""
        spread = max(deltas) - min(deltas)
        summary = (
            f"Output markers: {output_positives}/2. First-platform delay delta: "
            f"{primary_delta} ms. Fallback-platform delay deltas: {deltas} ms; "
            f"{sum(delta >= MIN_TIMING_DELTA_MS for delta in deltas)}/"
            f"{FALLBACK_TIMING_PAIRS} pairs exceeded the control threshold."
        )
        if min(deltas) >= MIN_TIMING_DELTA_MS and spread <= 2 * MAX_TIMING_MAD_MS:
            self._finish(
                run_id,
                CommandInjectionVerdict.CONFIRMED_TIME,
                0.8,
                "Both interleaved timing/control pairs of the fallback platform showed a repeatable delay consistent with the fixed one-second probe.",
                "This is a timing-based signal from two pairs, not proof of the exact command path; retest under stable network conditions.",
                evidence_summary=summary,
            )
            return
        self._finish(
            run_id,
            CommandInjectionVerdict.NO_OUTPUT_SIGNAL,
            0.7,
            "No output marker or repeatable timing difference was observed with the probes of either platform.",
            "Timing signals are affected by network and server load; this check does not rule out other command-injection behavior.",
            evidence_summary=summary,
        )

    def _send(self, method: str, url: str, body: str | None, request) -> httpx.Response:
        self._validate_target(url)
        try:
            client = getattr(self._request_context, "client", None)
            if client is not None:
                if not getattr(self._request_context, "cookies_initialized", False):
                    headers = session_headers(client, request)
                    self._request_context.cookies_initialized = True
                else:
                    headers = [
                        (name, value)
                        for name, value in copy_request_headers(request)
                        if name.lower() != "cookie"
                    ]
                return client.request(
                    method.upper(), url, headers=headers, content=body or ""
                )
            headers = copy_request_headers(request)
            with active_http_client(
                self.timeout_seconds, self.transport
            ) as temporary_client:
                return temporary_client.request(
                    method.upper(), url, headers=headers, content=body or ""
                )
        except httpx.TimeoutException:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_HTTP_TIMEOUT", "Target request timed out."
            ) from None
        except httpx.RequestError:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_HTTP_ERROR", "Target request failed."
            ) from None

    def _mutate_request(self, transaction, target: NormalizedInput, payload: str):
        request = transaction.request
        url = request.url
        body = request.body or ""
        if target.location == InputLocation.QUERY:
            split = urlsplit(url)
            pairs = parse_qsl(split.query, keep_blank_values=True)
            replaced = self._replace_pair(pairs, target, payload)
            if not replaced:
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_INPUT_NOT_FOUND",
                    "Selected query input was not found.",
                )
            url = urlunsplit(
                (
                    split.scheme,
                    split.netloc,
                    split.path,
                    urlencode(pairs, doseq=True),
                    split.fragment,
                )
            )
        elif target.location == InputLocation.FORM:
            pairs = parse_qsl(body, keep_blank_values=True)
            if not self._replace_pair(pairs, target, payload):
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_INPUT_NOT_FOUND",
                    "Selected form input was not found.",
                )
            body = urlencode(pairs, doseq=True)
        elif target.location == InputLocation.JSON:
            try:
                root = json.loads(
                    request.body or "", object_pairs_hook=_JsonObjectPairs
                )
            except (ValueError, RecursionError):
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_JSON_INVALID",
                    "JSON request body could not be parsed.",
                ) from None
            counter = Counter()
            root, replaced = self._replace_json_leaf(root, target, payload, counter)
            if not replaced:
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_INPUT_NOT_FOUND",
                    "Selected JSON input was not found.",
                )
            body = _dump_json(root)
        else:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_INPUT_NOT_MUTABLE",
                "Selected input location is not supported.",
            )
        return request.method, url, body

    def _replace_json_leaf(
        self, value, target, payload, counter, path="$", name="$", depth=0
    ):
        if depth > 64:
            return value, False
        if isinstance(value, _JsonObjectPairs):
            for index, (key, child) in enumerate(value):
                child_name = str(key)
                child_path = f"{path}[{json.dumps(key, ensure_ascii=False)}]"
                updated, replaced = self._replace_json_leaf(
                    child, target, payload, counter, child_path, child_name, depth + 1
                )
                if replaced:
                    value[index] = (key, updated)
                    return value, True
        elif isinstance(value, list):
            for index, child in enumerate(value):
                updated, replaced = self._replace_json_leaf(
                    child,
                    target,
                    payload,
                    counter,
                    f"{path}[{index}]",
                    str(index),
                    depth + 1,
                )
                if replaced:
                    value[index] = updated
                    return value, True
        else:
            counter[name] += 1
            if (
                name == target.name
                and counter[name] == target.occurrence
                and path == (target.path or "$")
            ):
                return payload, True
        return value, False

    def _candidate(self, item: NormalizedInput) -> CommandInjectionCandidate:
        source = item.location.name
        identity = "|".join((source, item.name, str(item.occurrence), item.path or ""))
        candidate_id = hashlib.sha256(identity.encode()).hexdigest()[:20]
        sensitive = bool(SENSITIVE_NAME.search(item.name))
        value = item.value or ""
        preview = "••••••" if sensitive and value else value[:48]
        return CommandInjectionCandidate(
            candidate_id=candidate_id,
            source=source,
            name=item.name,
            occurrence=item.occurrence,
            path=item.path,
            masked_value_preview=preview,
            original_value_hash=hashlib.sha256(value.encode()).hexdigest(),
            priority=(
                "high"
                if re.search(r"cmd|command|exec|shell|ping|process", item.name, re.I)
                else "normal"
            ),
        )

    @staticmethod
    def _explicit_platform(technology_hint) -> str | None:
        hint = (technology_hint or "").strip()[:200]
        if re.search(r"windows|iis|asp\.net|\.net framework", hint, re.I):
            return "windows"
        if re.search(r"linux|unix|posix|macos|darwin", hint, re.I):
            return "posix"
        return None

    def _plan_with_qwen(self, candidates, technology_hint):
        hint = (technology_hint or "").strip()[:200]
        explicit_platform = self._explicit_platform(hint)
        default_platform = "windows" if explicit_platform == "windows" else "posix"
        fallback_probes = (
            ("windows_ampersand_echo", "windows_pipe_echo")
            if default_platform == "windows"
            else ("posix_semicolon_printf", "posix_pipe_printf")
        )
        ordered = sorted(
            candidates,
            key=lambda item: (item.priority != "high", item.source, item.name),
        )
        reason = "Rule fallback prioritizes command-like names; generic input values remain eligible."
        if self.llm_client_factory is None:
            return ordered, fallback_probes, "rule", reason
        try:
            client = self.llm_client_factory()
            if not isinstance(client, ConstrainedLLMClient):
                return ordered, fallback_probes, "rule", reason
            model_candidates = ordered[:64]
            allowed_candidates = [item.candidate_id for item in model_candidates]
            # Scope the model's choice to one OS strategy. This makes a mixed
            # POSIX/Windows pair impossible even if Qwen ignores the prose rule.
            allowed_probes = [
                probe_id
                for probe_id, details in PROBES.items()
                if details[0] == default_platform
            ]
            prompt = (
                "Plan a bounded output-only command-injection check for an authorized test target.\n"
                "Select candidate IDs only from the supplied list. Generic inputs must remain eligible; "
                "names are only prioritization hints. Select exactly two distinct probe IDs for the same "
                "platform from the catalog. Do not invent payloads or request actions. Do not infer that "
                "a server framework uses a shell, stdin/stdout, or executes commands; no vulnerability "
                "is established by a technology name. Keep the reason about candidate ranking and "
                "catalog selection only.\n"
                f"technology_hint: {hint or '(unknown)'}\n"
                f"candidate_ids_and_metadata: {json.dumps([{'id': c.candidate_id, 'name': c.name, 'source': c.source, 'path': c.path, 'priority': c.priority} for c in model_candidates], ensure_ascii=False)}\n"
                f"allowed_probe_ids: {', '.join(allowed_probes)}\n"
                "Return candidate_order, probe_ids, and a short reason."
            )
            schema = {
                "type": "object",
                "properties": {
                    "candidate_order": {"type": "array", "items": {"type": "string"}},
                    "probe_ids": {
                        "type": "array",
                        "minItems": 2,
                        "maxItems": 2,
                        "items": {"type": "string"},
                    },
                    "reason": {"type": "string"},
                },
                "required": ["candidate_order", "probe_ids", "reason"],
                "additionalProperties": False,
            }
            raw = json.loads(client.generate_with_schema(prompt, schema))
            ids = raw.get("candidate_order")
            probes = raw.get("probe_ids")
            valid_ids = set(allowed_candidates)
            valid_probes = set(allowed_probes)
            if (
                not isinstance(ids, list)
                or not ids
                or len(ids) > len(ordered)
                or any(item not in valid_ids for item in ids)
                or len(set(ids)) != len(ids)
                or not isinstance(probes, list)
                or len(probes) != 2
                or len(set(probes)) != 2
                or any(item not in valid_probes for item in probes)
                or PROBES[probes[0]][0] != PROBES[probes[1]][0]
                or (
                    explicit_platform is not None
                    and PROBES[probes[0]][0] != explicit_platform
                )
            ):
                return ordered, fallback_probes, "rule", reason
            by_id = {item.candidate_id: item for item in ordered}
            ranked = [by_id[item] for item in ids]
            ranked.extend(item for item in ordered if item.candidate_id not in set(ids))
            first = ranked[0]
            platform = PROBES[probes[0]][0]
            qwen_reason = (
                f"Qwen ranked the {first.source} input first and selected two "
                f"backend-approved {platform} output probes. This plan is not evidence "
                "of command execution."
            )
            return ranked, tuple(probes), "qwen", qwen_reason or reason
        except Exception:
            return ordered, fallback_probes, "rule", reason

    def _exchange(
        self,
        plan,
        method,
        url,
        body,
        response,
        *,
        request_number,
        kind,
        probe_id,
        marker,
        marker_observed=False,
        marker_is_new_vs_baseline=False,
        error_code=None,
        elapsed_ms=None,
        mutated_input_value=None,
    ):
        status = response.status_code if response is not None else None
        text = response.text[:MAX_RESPONSE_CHARS] if response is not None else ""
        if marker and self._marker_observed(text, marker, PROBES[probe_id][0]):
            excerpt = self._marker_excerpt(text, marker, PROBES[probe_id][0])
        else:
            excerpt = text[:MAX_EVIDENCE_CHARS]
        excerpt = self._redact_response_excerpt(excerpt, plan)
        return CommandInjectionExchange(
            request_number=request_number,
            kind=kind,
            probe_id=probe_id,
            mutated_input_value=(
                mutated_input_value
                if mutated_input_value is not None
                else marker and self._payload_for_evidence(probe_id, marker) or None
            ),
            method=method,
            url=self._redact_url(url),
            request_body=self._redact_body(body, plan.transaction.request)[
                :MAX_REQUEST_BODY_CHARS
            ]
            if body
            else None,
            response_status_code=status,
            elapsed_ms=elapsed_ms,
            response_body_excerpt=excerpt,
            marker_observed=marker_observed,
            marker_is_new_vs_baseline=marker_is_new_vs_baseline,
            error_code=error_code,
        )

    @staticmethod
    def _marker_observed(text: str, marker: str, platform: str) -> bool:
        if platform == "posix":
            return marker in text
        left, right = marker[: len(marker) // 2], marker[len(marker) // 2 :]
        return re.search(re.escape(left) + r"\s+" + re.escape(right), text) is not None

    @classmethod
    def _marker_excerpt(cls, text: str, marker: str, platform: str) -> str:
        if platform == "posix":
            index = text.find(marker)
        else:
            left = marker[: len(marker) // 2]
            index = text.find(left)
        start = max(0, index - 160)
        end = min(len(text), index + 320)
        return text[start:end]

    def _plan(self, plan_id: str) -> _Plan:
        now = time.time()
        with self._lock:
            plan = self._plans.get(plan_id)
            if plan is not None and plan.expires_at < now:
                self._plans.pop(plan_id, None)
                raise CommandInjectionActiveError(
                    "COMMAND_INJECTION_PLAN_EXPIRED", "Active plan expired."
                )
        if plan is None:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_PLAN_NOT_FOUND", "Active plan not found."
            )
        return plan

    def _expire_plans_locked(self, now: float) -> None:
        self._plans = {
            plan_id: plan
            for plan_id, plan in self._plans.items()
            if plan.expires_at >= now
        }

    def _bound_runs_locked(self) -> None:
        if len(self._runs) <= MAX_TRACKED_RUNS:
            return
        terminal_ids = [
            run_id
            for run_id, run in self._runs.items()
            if run.state
            not in {CommandInjectionState.QUEUED, CommandInjectionState.RUNNING}
        ]
        for run_id in terminal_ids[: len(self._runs) - MAX_TRACKED_RUNS]:
            self._runs.pop(run_id, None)
            self._cancelled.discard(run_id)

    def _set_state(self, run_id, state, stage):
        with self._lock:
            run = self._runs.get(run_id)
            if run and run.state != CommandInjectionState.CANCELLED:
                run.state = state
                run.stage = stage

    def _append_exchange(self, run_id, exchange):
        with self._lock:
            run = self._runs.get(run_id)
            if run and run.state != CommandInjectionState.CANCELLED:
                run.exchanges.append(exchange)

    def _set_budget_used(self, run_id, value):
        with self._lock:
            run = self._runs.get(run_id)
            if run and run.state != CommandInjectionState.CANCELLED:
                run.request_budget_used = value

    def _finish(
        self,
        run_id,
        verdict,
        confidence,
        explanation,
        limitation,
        evidence_summary=None,
    ):
        with self._lock:
            run = self._runs.get(run_id)
            if not run or run.state == CommandInjectionState.CANCELLED:
                return
            positives = sum(item.marker_is_new_vs_baseline for item in run.exchanges)
            run.result = CommandInjectionRunResult(
                verdict=verdict,
                confidence=confidence,
                explanation=explanation,
                evidence_summary=evidence_summary
                or (
                    f"{positives} of 2 independent marker probes produced new output; "
                    f"{run.request_budget_used} of {run.request_budget_total} requests used."
                ),
                limitations=[limitation],
            )
            run.state = CommandInjectionState.COMPLETED
            run.stage = CommandInjectionStage.COMPLETED
            run.decision_trace.append(
                CommandInjectionDecisionTrace(
                    source="policy",
                    stage="verdict",
                    reason=(
                        "Output verdicts require two independent markers absent from baseline; "
                        "time verdicts require three interleaved control/delay pairs with "
                        "consistent deltas and bounded variance."
                    ),
                )
            )

    def _fail(self, run_id, code):
        with self._lock:
            run = self._runs.get(run_id)
            if run and run.state != CommandInjectionState.CANCELLED:
                run.state = CommandInjectionState.FAILED
                run.stage = CommandInjectionStage.FAILED
                run.error = code

    def _is_cancelled(self, run_id):
        with self._lock:
            return run_id in self._cancelled

    @staticmethod
    def _payload_for_evidence(probe_id, marker):
        left, right = marker[: len(marker) // 2], marker[len(marker) // 2 :]
        return PROBES[probe_id][2].format(left=left, right=right)

    @staticmethod
    def _replace_pair(pairs, target, payload):
        occurrence = 0
        for index, (name, _) in enumerate(pairs):
            if name == target.name:
                occurrence += 1
                if occurrence == target.occurrence:
                    pairs[index] = (name, payload)
                    return True
        return False

    def _is_auth_failure(self, response):
        if response.status_code in {401, 403}:
            return True
        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location", "").lower()
            return bool(re.search(r"login|signin|sign-in|authenticate", location))
        return False

    @staticmethod
    def _validate_target(url):
        try:
            split = urlsplit(url)
            valid = (
                split.scheme.lower() in {"http", "https"}
                and bool(split.hostname)
                and not split.username
                and not split.password
                and not split.fragment
            )
        except ValueError:
            valid = False
        if not valid:
            raise CommandInjectionActiveError(
                "COMMAND_INJECTION_ORIGIN_NOT_ALLOWED",
                "Only HTTP/HTTPS URLs without embedded credentials or fragments are supported.",
            )

    def _redact_url(self, url):
        split = urlsplit(url)
        pairs = parse_qsl(split.query, keep_blank_values=True)
        safe = [
            (key, "[REDACTED]" if SENSITIVE_NAME.search(key) else value)
            for key, value in pairs
        ]
        return urlunsplit(
            (
                split.scheme,
                split.netloc,
                split.path,
                urlencode(safe, doseq=True),
                split.fragment,
            )
        )

    def _redact_body(self, body, request):
        if not body:
            return ""
        content_type = next(
            (
                item.value.split(";", 1)[0].strip().lower()
                for item in header_entries(request)
                if item.name.lower() == "content-type"
            ),
            "",
        )
        try:
            if content_type == "application/x-www-form-urlencoded":
                pairs = parse_qsl(body, keep_blank_values=True)
                return urlencode(
                    [
                        (key, "[REDACTED]" if SENSITIVE_NAME.search(key) else value)
                        for key, value in pairs
                    ],
                    doseq=True,
                )
            if content_type == "application/json" or content_type.endswith("+json"):
                return json.dumps(_redact_json(json.loads(body)), ensure_ascii=False)
        except (ValueError, TypeError):
            pass
        return "[omitted: unsupported request media type]"

    def _redact_response_excerpt(self, excerpt, plan):
        secrets_to_mask = [
            item.value
            for item in plan.normalized_inputs
            if item.value and SENSITIVE_NAME.search(item.name)
        ]
        secrets_to_mask.extend(
            item.value
            for item in header_entries(plan.transaction.request)
            if item.value and SENSITIVE_NAME.search(item.name)
        )
        redacted = excerpt
        for secret in sorted(set(secrets_to_mask), key=len, reverse=True):
            if len(secret) >= 3:
                redacted = redacted.replace(secret, "[REDACTED]")
        return redacted


def _redact_json(value):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]"
            if SENSITIVE_NAME.search(str(key))
            else _redact_json(child)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [_redact_json(item) for item in value]
    return value


def _dump_json(value):
    if isinstance(value, _JsonObjectPairs):
        return (
            "{"
            + ",".join(
                json.dumps(key, ensure_ascii=False) + ":" + _dump_json(child)
                for key, child in value
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(_dump_json(child) for child in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

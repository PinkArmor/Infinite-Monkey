import hashlib
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import uuid4

from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClientError
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.domain.models.xss_active import (
    ActiveRunState,
    BrowserPayloadAttempt,
    BrowserPayloadPolicyStatus,
    BrowserSignalPhase,
    BrowserSignalType,
    BrowserVerificationEvidence,
    BrowserVerificationSignal,
    XssActiveClassification,
    XssActiveRunResponse,
    XssBypassConfirmedBy,
    XssBypassRound,
    XssBypassRunResponse,
    XssBypassRunStartRequest,
    XssBypassRunState,
    XssBypassVerdict,
)
from app.services.http_normalizer import HttpNormalizer
from app.services.response_form_inputs import (
    parse_response_forms,
    reflection_candidates,
)
from app.services.xss_active_service import (
    XssActiveService,
    browser_flow_supported,
    stored_render_url,
)
from app.services.xss_browser_verification_service import (
    EXECUTION_SIGNALS,
    MAX_PAYLOAD_CHARS,
    TOKEN_PLACEHOLDER,
    BrowserPayloadAttemptExecutor,
    BrowserPayloadCandidate,
    BrowserPayloadExecutionResult,
    _resolve_lab,
    fallback_payload_candidates,
    filter_valid_qwen_candidates,
    parse_browser_payload_candidates,
)
from app.services.xss_lab_sheet import dom_source_excerpt
from app.services.xss_payload_prompt import (
    build_payload_meta_prompt,
    prepare_payload_client,
    transaction_for_prompt,
)

MAX_RAW_QWEN_PREVIEW_CHARS = 4096
DEFAULT_MAX_ROUNDS = 3
DEFAULT_MAX_PAYLOADS_PER_ROUND = 2
DEFAULT_MAX_QWEN_ATTEMPTS = 5
DEFAULT_MAX_FALLBACK_ATTEMPTS = 6
# The browser already reports whether a payload landed as inert DOM text. Gating
# the early stop on one specific encoder string (e.g. "html_angle_encoded") left
# the stop unreachable for other inert transforms such as html_entity_encoded,
# so the loop kept re-proposing dead primitives until the budget ran out.
DOM_ONLY_STOP_REASON = "repeated_dom_marker_only_after_distinct_primitives"
ACTIVE03_ALLOWED_CLASSIFICATIONS = {
    XssActiveClassification.HARMLESS_ENCODED_REFLECTION,
    XssActiveClassification.REFLECTED_BUT_NEEDS_BYPASS_ATTEMPT,
    XssActiveClassification.POSSIBLE_XSS_NEEDS_BROWSER_VERIFY,
    XssActiveClassification.POSSIBLE_FILTER_BYPASS_NEEDS_BROWSER_VERIFY,
    XssActiveClassification.ACTIVE_REFLECTION_EVIDENCE,
}


class XssBypassError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class XssBypassPayloadGeneration:
    candidates: tuple[BrowserPayloadCandidate, ...]
    raw_qwen_output_preview: str = ""
    raw_qwen_output_hash: str | None = None
    parser_status: str = "not_run"
    schema_error: str | None = None


class XssBypassPayloadGenerator(Protocol):
    def generate(
        self,
        *,
        active_run: XssActiveRunResponse,
        transaction: HttpTransaction,
        target: NormalizedInput,
        round_number: int,
        previous_attempts: list[BrowserPayloadAttempt],
        previous_signals: list[BrowserVerificationSignal],
    ) -> XssBypassPayloadGeneration:
        raise NotImplementedError


class QwenBypassPayloadGenerator:
    def __init__(self, llm_client_factory):
        self.llm_client_factory = llm_client_factory

    def generate(
        self,
        *,
        active_run: XssActiveRunResponse,
        transaction: HttpTransaction,
        target: NormalizedInput,
        round_number: int,
        previous_attempts: list[BrowserPayloadAttempt],
        previous_signals: list[BrowserVerificationSignal],
    ) -> XssBypassPayloadGeneration:
        raw = ""
        try:
            client: ConstrainedLLMClient = prepare_payload_client(
                self.llm_client_factory()
            )
            raw = client.generate_with_schema(
                self._prompt(
                    active_run,
                    transaction,
                    target,
                    round_number,
                    previous_attempts,
                    previous_signals,
                ),
                self._schema(),
            )
        except LLMClientError as exc:
            return _generation_failed(raw, f"{type(exc).__name__}: {exc}")
        try:
            candidates = tuple(
                filter_valid_qwen_candidates(
                    parse_browser_payload_candidates(raw), target.name
                )[:DEFAULT_MAX_PAYLOADS_PER_ROUND]
            )
        except (ValueError, TypeError, json.JSONDecodeError, KeyError) as exc:
            return _generation_failed(raw, f"{type(exc).__name__}: {exc}")
        return XssBypassPayloadGeneration(
            candidates=candidates,
            raw_qwen_output_preview=_preview(raw, MAX_RAW_QWEN_PREVIEW_CHARS),
            raw_qwen_output_hash=_sha256(raw) if raw else None,
            parser_status="parsed",
        )

    def _prompt(
        self,
        active_run: XssActiveRunResponse,
        transaction: HttpTransaction,
        target: NormalizedInput,
        round_number: int,
        previous_attempts: list[BrowserPayloadAttempt],
        previous_signals: list[BrowserVerificationSignal],
    ) -> str:
        return build_payload_meta_prompt(
            transaction,
            active_run,
            extra={
                "round_number": round_number,
                "target_parameter": target.name,
                "previous_attempt_summaries": _previous_attempt_summaries(
                    previous_attempts, previous_signals
                ),
                "previous_observed_signals": [
                    item.model_dump() for item in previous_signals if item.observed
                ][-12:],
            },
        )

    def _schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["candidate_payloads"],
            "properties": {
                "candidate_payloads": {
                    "type": "array",
                    "minItems": 0,
                    "maxItems": DEFAULT_MAX_PAYLOADS_PER_ROUND,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "payload_id",
                            "target_parameter",
                            "payload_template",
                            "context_assumption",
                            "required_encoding",
                            "expected_signal",
                            "rationale",
                        ],
                        "properties": {
                            "payload_id": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 80,
                            },
                            "target_parameter": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 80,
                            },
                            "payload_template": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_PAYLOAD_CHARS,
                            },
                            "context_assumption": {
                                "type": "string",
                                "maxLength": 120,
                            },
                            "required_encoding": {
                                "type": "string",
                                "maxLength": 120,
                            },
                            "expected_signal": {
                                "type": "string",
                                "enum": [
                                    "console_marker",
                                    "window_marker",
                                    "dialog_marker",
                                ],
                            },
                            "rationale": {"type": "string", "maxLength": 160},
                        },
                    },
                }
            },
        }


class XssBypassService:
    def __init__(
        self,
        active_service: XssActiveService,
        *,
        payload_generator: XssBypassPayloadGenerator | None = None,
        payload_executor: BrowserPayloadAttemptExecutor | None = None,
        llm_client_factory=None,
        normalizer: HttpNormalizer | None = None,
        max_rounds: int = DEFAULT_MAX_ROUNDS,
        max_payloads_per_round: int = DEFAULT_MAX_PAYLOADS_PER_ROUND,
        max_qwen_attempts: int = DEFAULT_MAX_QWEN_ATTEMPTS,
        max_fallback_attempts: int = DEFAULT_MAX_FALLBACK_ATTEMPTS,
        max_jobs: int = 100,
    ):
        if payload_generator is None and llm_client_factory is not None:
            payload_generator = QwenBypassPayloadGenerator(llm_client_factory)
        self.active_service = active_service
        self.payload_generator = payload_generator
        self.payload_executor = payload_executor or BrowserPayloadAttemptExecutor()
        self.normalizer = normalizer or HttpNormalizer()
        self.max_rounds = max_rounds
        self.max_payloads_per_round = max_payloads_per_round
        self.max_qwen_attempts = max_qwen_attempts
        self.max_fallback_attempts = max_fallback_attempts
        self.max_jobs = max_jobs
        self._lock = threading.RLock()
        self._jobs: dict[str, XssBypassRunResponse] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="xss-bypass"
        )

    def start(self, request: XssBypassRunStartRequest) -> XssBypassRunResponse:
        if not request.user_confirmed:
            raise XssBypassError(
                "ACTIVE03_CONFIRMATION_REQUIRED",
                "XSS bypass run requires explicit user confirmation.",
            )
        active_run = self.active_service.get_run(request.source_active_run_id)
        transaction = self.active_service.get_transaction_for_run(
            request.source_active_run_id
        )
        target = self._preflight(active_run, transaction, request.candidate_id)
        now = _now()
        run = XssBypassRunResponse(
            bypass_run_id=str(uuid4()),
            source_active_run_id=request.source_active_run_id,
            source_plan_id=active_run.plan_id,
            candidate_id=request.candidate_id,
            state=XssBypassRunState.QUEUED,
            target_parameter=target.name,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._jobs[run.bypass_run_id] = run
            self._trim_jobs()
        self._executor.submit(self._execute, run.bypass_run_id)
        return self.get(run.bypass_run_id)

    def get(self, bypass_run_id: str) -> XssBypassRunResponse:
        with self._lock:
            run = self._jobs.get(bypass_run_id)
            if run is None:
                raise XssBypassError("ACTIVE03_NOT_FOUND", "Bypass run not found.")
            return XssBypassRunResponse.model_validate(run.model_dump())

    def _lab_sheet_attempt(
        self,
        bypass_run_id: str,
        transaction: HttpTransaction,
        target: NormalizedInput,
        attempt_number: int,
    ) -> str:
        """Run the matched lab payload before asking the model."""
        lab = _resolve_lab(transaction)
        if lab is None or lab.parameter != target.name:
            return "skipped"
        candidate = BrowserPayloadCandidate(
            payload_id=f"lab_sheet_{lab.lab_id}",
            target_parameter=lab.parameter,
            payload_template=lab.payload,
            context_assumption=lab.lab_id,
            required_encoding="none",
            expected_signal=BrowserSignalType.DIALOG_MARKER,
            rationale=lab.title[:120],
            payload_source="lab_sheet",
        )
        self._stage_payload(bypass_run_id, candidate, attempt_number)
        execution = self.payload_executor.execute_lab(
            transaction=transaction,
            lab=lab,
            candidate=candidate,
            attempt_number=attempt_number,
        )
        self._record_execution_result(bypass_run_id, execution, None, candidate)
        if not execution.confirmed:
            return "tried"
        self._complete(
            bypass_run_id,
            XssBypassVerdict.READY_FOR_CONFIRM,
            1.0,
            confirmed_by=XssBypassConfirmedBy.FALLBACK,
            qwen_success=False,
            limitations=[f"lab_sheet:{lab.lab_id}", *execution.limitations],
        )
        return "confirmed"

    def _execute(self, bypass_run_id: str) -> None:
        try:
            self._set_state(bypass_run_id, XssBypassRunState.RUNNING)
            run = self.get(bypass_run_id)
            active_run = self.active_service.get_run(run.source_active_run_id)
            transaction = self.active_service.get_transaction_for_run(
                run.source_active_run_id
            )
            target = self._preflight(active_run, transaction, run.candidate_id)
            render_url = stored_render_url(active_run)
            prompt_transaction = transaction_for_prompt(
                self.active_service, run.source_active_run_id, transaction
            )
            if not self.payload_executor.is_available():
                self._complete(
                    bypass_run_id,
                    XssBypassVerdict.INCONCLUSIVE,
                    0.0,
                    limitations=["browser_unavailable"],
                    error=self.payload_executor.unavailable_message(),
                )
                return
            if self.payload_generator is None:
                self._complete(
                    bypass_run_id,
                    XssBypassVerdict.INCONCLUSIVE,
                    0.0,
                    limitations=["qwen_payload_generation_not_configured"],
                    error="No Qwen bypass payload generator is configured.",
                )
                return

            next_attempt_number = 1
            lab_attempt = self._lab_sheet_attempt(
                bypass_run_id, transaction, target, next_attempt_number
            )
            if lab_attempt == "confirmed":
                return
            if lab_attempt == "tried":
                next_attempt_number = 2

            qwen_attempts = 0
            qwen_success = False
            executed_seen = False
            accepted_seen = False
            next_attempt_number = 1
            seen_payload_fingerprints: set[str] = set()
            dom_only_primitives: set[str] = set()
            for round_number in range(1, self.max_rounds + 1):
                if qwen_attempts >= self.max_qwen_attempts:
                    break
                current = self.get(bypass_run_id)
                generation = self.payload_generator.generate(
                    active_run=active_run,
                    transaction=prompt_transaction,
                    target=target,
                    round_number=round_number,
                    previous_attempts=current.payload_attempts,
                    previous_signals=[
                        *current.baseline_signals,
                        *current.attack_signals,
                    ],
                )
                round_record = XssBypassRound(
                    round_number=round_number,
                    goal="Generate bounded bypass payload candidates from prior evidence.",
                    raw_qwen_output_preview=generation.raw_qwen_output_preview,
                    raw_qwen_output_hash=generation.raw_qwen_output_hash,
                    parser_status=generation.parser_status,
                    schema_error=generation.schema_error,
                    proposed_payload_count=len(generation.candidates),
                )
                self._append_round(bypass_run_id, round_record)
                if generation.parser_status != "parsed":
                    self._add_limitation(
                        bypass_run_id, "qwen_payload_generation_failed"
                    )
                    break
                candidates = list(generation.candidates)[: self.max_payloads_per_round]
                if not candidates:
                    break
                round_accepted = 0
                for candidate in candidates:
                    if qwen_attempts >= self.max_qwen_attempts:
                        break
                    fingerprint = _payload_fingerprint(candidate.payload_template)
                    if fingerprint in seen_payload_fingerprints:
                        execution = _skipped_duplicate_execution(
                            candidate, next_attempt_number, fingerprint
                        )
                    else:
                        seen_payload_fingerprints.add(fingerprint)
                        self._stage_payload(
                            bypass_run_id, candidate, next_attempt_number
                        )
                        execution = self.payload_executor.execute(
                            transaction=transaction,
                            target=target,
                            candidate=candidate,
                            attempt_number=next_attempt_number,
                            render_url=render_url,
                        )
                    next_attempt_number += 1
                    if (
                        execution.attempt.policy_status
                        != BrowserPayloadPolicyStatus.SKIPPED
                    ):
                        qwen_attempts += 1
                    self._record_execution_result(
                        bypass_run_id, execution, round_number, candidate
                    )
                    if execution.accepted:
                        round_accepted += 1
                    accepted_seen = accepted_seen or execution.accepted
                    executed_seen = executed_seen or execution.executed
                    if execution.confirmed:
                        qwen_success = True
                        self._complete(
                            bypass_run_id,
                            XssBypassVerdict.READY_FOR_CONFIRM,
                            1.0,
                            confirmed_by=XssBypassConfirmedBy.QWEN,
                            qwen_success=qwen_success,
                            limitations=list(execution.limitations),
                        )
                        return
                    if _dom_only_stop_reached(
                        candidate, execution, dom_only_primitives
                    ):
                        self._complete(
                            bypass_run_id,
                            XssBypassVerdict.NOT_CONFIRMED_AFTER_BYPASS_BUDGET,
                            0.6,
                            confirmed_by=XssBypassConfirmedBy.NONE,
                            qwen_success=qwen_success,
                            stopped_reason=DOM_ONLY_STOP_REASON,
                            limitations=[
                                "no_execution_signal_observed_after_bypass_budget"
                            ],
                        )
                        return

                if round_accepted == 0:
                    # Every candidate this round had already been tried (duplicate) or
                    # was rejected, so the generator returned no new information.
                    # Re-asking the same model only burns the round budget.
                    self._add_limitation(bypass_run_id, "no_new_payload_candidates")
                    break

            contexts = [item.context for item in active_run.evidence]
            for fallback in fallback_payload_candidates(target.name, contexts)[
                : self.max_fallback_attempts
            ]:
                self._stage_payload(bypass_run_id, fallback, next_attempt_number)
                execution = self.payload_executor.execute(
                    transaction=transaction,
                    target=target,
                    candidate=fallback,
                    attempt_number=next_attempt_number,
                    render_url=render_url,
                )
                next_attempt_number += 1
                self._record_execution_result(bypass_run_id, execution, None, fallback)
                accepted_seen = accepted_seen or execution.accepted
                executed_seen = executed_seen or execution.executed
                if execution.confirmed:
                    self._complete(
                        bypass_run_id,
                        XssBypassVerdict.READY_FOR_CONFIRM,
                        1.0,
                        confirmed_by=XssBypassConfirmedBy.FALLBACK,
                        qwen_success=qwen_success,
                        limitations=list(execution.limitations),
                    )
                    return
                if _dom_only_stop_reached(fallback, execution, dom_only_primitives):
                    self._complete(
                        bypass_run_id,
                        XssBypassVerdict.NOT_CONFIRMED_AFTER_BYPASS_BUDGET,
                        0.6,
                        confirmed_by=XssBypassConfirmedBy.NONE,
                        qwen_success=qwen_success,
                        stopped_reason=DOM_ONLY_STOP_REASON,
                        limitations=[
                            "no_execution_signal_observed_after_bypass_budget"
                        ],
                    )
                    return

            if accepted_seen and executed_seen:
                self._complete(
                    bypass_run_id,
                    XssBypassVerdict.NOT_CONFIRMED_AFTER_BYPASS_BUDGET,
                    0.6,
                    confirmed_by=XssBypassConfirmedBy.NONE,
                    qwen_success=qwen_success,
                    limitations=["no_execution_signal_observed_after_bypass_budget"],
                )
                return
            self._complete(
                bypass_run_id,
                XssBypassVerdict.PAYLOAD_REJECTED_BY_POLICY,
                0.0,
                confirmed_by=XssBypassConfirmedBy.NONE,
                qwen_success=qwen_success,
                limitations=["all_payloads_rejected_by_policy"],
            )
        except XssBypassError as exc:
            self._fail(bypass_run_id, str(exc))
        except Exception as exc:
            self._fail(bypass_run_id, f"XSS bypass run failed: {exc}")

    def _preflight(
        self,
        active_run: XssActiveRunResponse,
        transaction: HttpTransaction,
        candidate_id: str,
    ) -> NormalizedInput:
        if active_run.state != ActiveRunState.COMPLETED:
            raise XssBypassError(
                "ACTIVE03_SOURCE_RUN_NOT_COMPLETED",
                "Bypass run requires a completed ACTIVE-01 run.",
            )
        if active_run.result is None:
            raise XssBypassError(
                "ACTIVE03_SOURCE_RUN_NOT_USABLE",
                "ACTIVE-01 run has no result to continue from.",
            )
        if (
            active_run.result.final_classification
            not in ACTIVE03_ALLOWED_CLASSIFICATIONS
        ):
            raise XssBypassError(
                "ACTIVE03_SOURCE_RUN_NOT_USABLE",
                "ACTIVE-01 result is not eligible for bypass testing.",
            )
        if active_run.selected_candidate.candidate_id != candidate_id:
            raise XssBypassError(
                "ACTIVE03_CANDIDATE_MISMATCH",
                "Candidate does not belong to the source active run.",
            )
        target = self._selected_input(transaction, active_run)
        lab = _resolve_lab(transaction)
        if lab is not None and lab.parameter == target.name:
            return target
        if not browser_flow_supported(
            transaction.request.method.upper(),
            target.location,
            stored_render_url(active_run),
        ):
            raise XssBypassError(
                "ACTIVE03_UNSUPPORTED_FLOW",
                "Bypass supports GET query reflection, or a POST form whose "
                "active probe followed a redirect to the stored page.",
            )
        return target

    def _selected_input(
        self, transaction: HttpTransaction, active_run: XssActiveRunResponse
    ) -> NormalizedInput:
        normalized = self.normalizer.normalize(transaction)
        candidate = active_run.selected_candidate
        for item in normalized.inputs:
            if (
                item.location.value == candidate.source
                and item.name == candidate.name
                and item.occurrence == candidate.occurrence
                and item.path == candidate.path
            ):
                digest = hashlib.sha256(item.value.encode("utf-8")).hexdigest()
                if digest == candidate.original_value_hash:
                    return item
        html = transaction.response.body if transaction.response else ""
        for field in reflection_candidates(
            parse_response_forms(html or "", transaction.request.url)
        ):
            if field.name != candidate.name or candidate.source != "form":
                continue
            digest = hashlib.sha256(field.value.encode("utf-8")).hexdigest()
            if digest == candidate.original_value_hash:
                return NormalizedInput(
                    name=field.name,
                    value=field.value,
                    location=InputLocation.FORM,
                    occurrence=candidate.occurrence,
                    path=field.form_action,
                )
        if (
            candidate.source == "query"
            and candidate.original_value_hash == hashlib.sha256(b"").hexdigest()
            and dom_source_excerpt(html or "", candidate.name)
        ):
            return NormalizedInput(
                name=candidate.name,
                value="",
                location=InputLocation.QUERY,
                occurrence=candidate.occurrence,
                path=candidate.path,
            )
        raise XssBypassError(
            "ACTIVE03_INPUT_NOT_FOUND", "Selected input no longer matches."
        )

    def _append_round(self, bypass_run_id: str, round_record: XssBypassRound) -> None:
        with self._lock:
            run = self._jobs[bypass_run_id]
            run.rounds.append(round_record)
            run.updated_at = _now()

    def record_browser_confirmation(self, bypass_run_id: str, confirmed: bool) -> None:
        """Move a bypass that is waiting on Confirm Execution to the final verdict."""
        with self._lock:
            run = self._jobs.get(bypass_run_id)
            if run is None or run.verdict != XssBypassVerdict.READY_FOR_CONFIRM:
                return
            run.verdict = (
                XssBypassVerdict.CONFIRMED_XSS
                if confirmed
                else XssBypassVerdict.NOT_CONFIRMED_AFTER_BYPASS_BUDGET
            )
            note = "browser_confirmed" if confirmed else "browser_not_confirmed"
            if note not in run.limitations:
                run.limitations.append(note)
            run.evidence = [_evidence_from_bypass(run)]
            run.updated_at = _now()

    def confirm_payload(
        self, bypass_run_id: str, active_run_id: str
    ) -> BrowserPayloadCandidate:
        run = self.get(bypass_run_id)
        if run.source_active_run_id != active_run_id:
            raise XssBypassError(
                "ACTIVE03_NOT_FOUND",
                "Bypass run does not belong to this active run.",
            )
        if (
            run.state != XssBypassRunState.COMPLETED
            or not run.selected_payload_template
        ):
            raise XssBypassError(
                "BYPASS_PAYLOAD_NOT_READY",
                "Bypass did not send a payload to confirm.",
            )
        source = run.selected_payload_source or "qwen"
        if source not in {"qwen", "fallback", "lab_sheet"}:
            source = "qwen"
        return BrowserPayloadCandidate(
            payload_id=run.selected_payload_id or "bypass_payload",
            target_parameter=run.target_parameter,
            payload_template=run.selected_payload_template,
            context_assumption="bypass",
            required_encoding="none",
            expected_signal=BrowserSignalType.DIALOG_MARKER,
            rationale="Payload selected by the bypass loop.",
            payload_source=source,  # type: ignore[arg-type]
        )

    def _stage_payload(
        self,
        bypass_run_id: str,
        candidate: BrowserPayloadCandidate,
        attempt_number: int,
    ) -> None:
        preview = candidate.payload_template[:120]
        pending = BrowserPayloadAttempt(
            attempt_number=attempt_number,
            payload_id=candidate.payload_id,
            payload_source=candidate.payload_source,
            target_parameter=candidate.target_parameter,
            expected_signal=candidate.expected_signal,
            payload_template_preview=preview,
            policy_status=BrowserPayloadPolicyStatus.ACCEPTED,
            executed=False,
        )
        with self._lock:
            run = self._jobs[bypass_run_id]
            replaced = False
            for index, item in enumerate(run.payload_attempts):
                if item.attempt_number == attempt_number:
                    run.payload_attempts[index] = pending
                    replaced = True
                    break
            if not replaced:
                run.payload_attempts.append(pending)
            if not run.selected_payload_confirmed:
                run.selected_payload_template = candidate.payload_template
                run.selected_payload_id = candidate.payload_id
                run.selected_payload_source = candidate.payload_source
            run.updated_at = _now()

    def _record_execution_result(
        self,
        bypass_run_id: str,
        result,
        round_number: int | None,
        candidate: BrowserPayloadCandidate | None = None,
    ) -> None:
        with self._lock:
            run = self._jobs[bypass_run_id]
            replaced = False
            for index, item in enumerate(run.payload_attempts):
                if item.attempt_number == result.attempt.attempt_number:
                    run.payload_attempts[index] = result.attempt
                    replaced = True
                    break
            if not replaced:
                run.payload_attempts.append(result.attempt)
            run.baseline_signals.extend(result.baseline_signals)
            run.attack_signals.extend(result.attack_signals)
            for limitation in result.limitations:
                if limitation not in run.limitations:
                    run.limitations.append(limitation)
            if round_number is not None:
                for item in run.rounds:
                    if item.round_number == round_number:
                        item.attempt_numbers.append(result.attempt.attempt_number)
                        item.accepted_payload_count += int(result.accepted)
                        item.executed_payload_count += int(result.executed)
                        break
            if candidate is not None and (result.executed or result.confirmed):
                if not run.selected_payload_confirmed:
                    run.selected_payload_template = candidate.payload_template
                    run.selected_payload_id = candidate.payload_id
                    run.selected_payload_source = candidate.payload_source
                    run.selected_payload_confirmed = bool(result.confirmed)
            run.updated_at = _now()

    def _add_limitation(self, bypass_run_id: str, limitation: str) -> None:
        with self._lock:
            run = self._jobs[bypass_run_id]
            if limitation not in run.limitations:
                run.limitations.append(limitation)
            run.updated_at = _now()

    def _complete(
        self,
        bypass_run_id: str,
        verdict: XssBypassVerdict,
        confidence: float,
        *,
        confirmed_by: XssBypassConfirmedBy = XssBypassConfirmedBy.NONE,
        qwen_success: bool = False,
        stopped_reason: str | None = None,
        limitations: list[str] | None = None,
        error: str | None = None,
    ) -> None:
        with self._lock:
            run = self._jobs[bypass_run_id]
            run.state = XssBypassRunState.COMPLETED
            run.verdict = verdict
            run.confidence = confidence
            run.confirmed_by = confirmed_by
            run.qwen_success = qwen_success
            run.stopped_reason = stopped_reason
            run.error = error
            for limitation in limitations or []:
                if limitation not in run.limitations:
                    run.limitations.append(limitation)
            run.evidence = [_evidence_from_bypass(run)]
            run.updated_at = _now()

    def _fail(self, bypass_run_id: str, message: str) -> None:
        with self._lock:
            run = self._jobs[bypass_run_id]
            run.state = XssBypassRunState.FAILED
            run.verdict = XssBypassVerdict.INCONCLUSIVE
            run.error = message
            run.updated_at = _now()

    def _set_state(self, bypass_run_id: str, state: XssBypassRunState) -> None:
        with self._lock:
            run = self._jobs[bypass_run_id]
            run.state = state
            run.updated_at = _now()

    def _trim_jobs(self) -> None:
        if len(self._jobs) <= self.max_jobs:
            return
        ordered = sorted(self._jobs.values(), key=lambda item: item.created_at)
        for job in ordered[: len(self._jobs) - self.max_jobs]:
            self._jobs.pop(job.bypass_run_id, None)


def _generation_failed(raw: str, error: str) -> XssBypassPayloadGeneration:
    return XssBypassPayloadGeneration(
        candidates=(),
        raw_qwen_output_preview=_preview(raw, MAX_RAW_QWEN_PREVIEW_CHARS),
        raw_qwen_output_hash=_sha256(raw) if raw else None,
        parser_status="failed",
        schema_error=_preview(error, 500),
    )


def _skipped_duplicate_execution(
    candidate: BrowserPayloadCandidate,
    attempt_number: int,
    fingerprint: str,
) -> BrowserPayloadExecutionResult:
    attempt = BrowserPayloadAttempt(
        attempt_number=attempt_number,
        payload_id=candidate.payload_id,
        payload_source=candidate.payload_source,
        target_parameter=candidate.target_parameter,
        expected_signal=candidate.expected_signal,
        payload_template_preview=_preview(candidate.payload_template),
        payload_hash=fingerprint,
        encoded_payload_preview=None,
        policy_status=BrowserPayloadPolicyStatus.SKIPPED,
        reject_reason=None,
        skipped_reason="duplicate_payload",
        executed=False,
    )
    return BrowserPayloadExecutionResult(attempt=attempt)


def _previous_attempt_summaries(
    attempts: list[BrowserPayloadAttempt],
    signals: list[BrowserVerificationSignal],
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for attempt in attempts[-12:]:
        related = _signals_for_attempt_number(signals, attempt.attempt_number)
        summaries.append(
            {
                "attempt_number": attempt.attempt_number,
                "payload_id": attempt.payload_id,
                "payload_fingerprint": _payload_fingerprint(
                    attempt.payload_template_preview
                ),
                "execution_primitive": _payload_primitive(
                    attempt.payload_template_preview,
                    attempt.expected_signal,
                ),
                "expected_signal": attempt.expected_signal,
                "policy_status": attempt.policy_status,
                "reject_reason": attempt.reject_reason,
                "skipped_reason": attempt.skipped_reason,
                "browser_result": _execution_result(
                    tuple(
                        item
                        for item in related
                        if item.phase == BrowserSignalPhase.BASELINE
                    ),
                    tuple(
                        item
                        for item in related
                        if item.phase == BrowserSignalPhase.ATTACK
                    ),
                ),
                "dom_marker_observed": _dom_marker_observed(related),
                "execution_signal_observed": _execution_signal_observed(related),
            }
        )
    return summaries


def _payload_fingerprint(payload_template: str) -> str:
    return _sha256(_normalized_payload_template(payload_template))


def _normalized_payload_template(payload_template: str) -> str:
    normalized = re.sub(
        r"\bimxss_[0-9a-f]{8,}\b",
        TOKEN_PLACEHOLDER,
        payload_template,
        flags=re.IGNORECASE,
    )
    return re.sub(r"\s+", " ", normalized.strip())


def _is_tag_primitive(primitive: str) -> bool:
    return primitive.startswith(("img_", "svg_"))


def _dom_only_stop_reached(
    candidate: BrowserPayloadCandidate,
    result: BrowserPayloadExecutionResult,
    seen: set[str],
) -> bool:
    """Report whether the browser has proven the remaining primitives are dead.

    ``dom_marker`` only means the token text ended up in the rendered DOM, which
    is true for any reflected input and says nothing about execution. A DOM-only
    attempt therefore proves that this primitive cannot execute, and two distinct
    primitives are enough to stop -- but only once a tag-based primitive was among
    them, because attribute-breakout payloads can land inert while tag execution
    would still have worked.
    """
    if not (result.accepted and result.executed):
        return False
    if _execution_result(result.baseline_signals, result.attack_signals) != (
        "dom_marker_observed_but_no_execution_signal"
    ):
        return False
    seen.add(_payload_primitive(candidate.payload_template, candidate.expected_signal))
    return len(seen) >= 2 and any(_is_tag_primitive(item) for item in seen)


def _payload_primitive(
    payload_template: str,
    expected_signal: BrowserSignalType | str,
) -> str:
    compact = "".join(payload_template.lower().split())
    if "<img" in compact and "onerror=" in compact:
        if "console.log(" in compact or "console.info(" in compact:
            return "img_onerror_console"
        if "window.__im_xss_token__=" in compact:
            return "img_onerror_window"
        if re.search(r"(alert|confirm|prompt)\(", compact):
            return "img_onerror_dialog"
    if "<svg" in compact and "onload=" in compact:
        if "console.log(" in compact or "console.info(" in compact:
            return "svg_onload_console"
        if "window.__im_xss_token__=" in compact:
            return "svg_onload_window"
        if re.search(r"(alert|confirm|prompt)\(", compact):
            return "svg_onload_dialog"
    if "onmouseover=" in compact or "onmouseenter=" in compact:
        if "console.log(" in compact or "console.info(" in compact:
            return "attr_mouseover_console"
        if "window.__im_xss_token__=" in compact:
            return "attr_mouseover_window"
        if re.search(r"(alert|confirm|prompt)\(", compact):
            return "attr_mouseover_dialog"
    if "onfocus=" in compact:
        if "console.log(" in compact or "console.info(" in compact:
            return "attr_focus_console"
        if "window.__im_xss_token__=" in compact:
            return "attr_focus_window"
        if re.search(r"(alert|confirm|prompt)\(", compact):
            return "attr_focus_dialog"
    return f"{str(expected_signal)}_other"


def _signals_for_attempt_number(
    signals: list[BrowserVerificationSignal],
    attempt_number: int,
) -> list[BrowserVerificationSignal]:
    return [item for item in signals if item.attempt_number == attempt_number]


def _execution_result(
    baseline: tuple[BrowserVerificationSignal, ...],
    attack: tuple[BrowserVerificationSignal, ...],
) -> str:
    baseline_execution = _execution_signal_observed(baseline)
    attack_execution = _execution_signal_observed(attack)
    if attack_execution and not baseline_execution:
        return "execution_signal_observed"
    if _dom_marker_observed(attack):
        return "dom_marker_observed_but_no_execution_signal"
    return "no_browser_marker_observed"


def _execution_signal_observed(signals) -> bool:
    return any(
        item.observed and item.signal_type in EXECUTION_SIGNALS for item in signals
    )


def _dom_marker_observed(signals) -> bool:
    return any(
        item.observed and item.signal_type == BrowserSignalType.DOM_MARKER
        for item in signals
    )


def _evidence_from_bypass(run: XssBypassRunResponse) -> BrowserVerificationEvidence:
    observed = [
        item.signal_id
        for item in [*run.baseline_signals, *run.attack_signals]
        if item.observed
    ]
    reason = _bypass_reason(run)
    return BrowserVerificationEvidence(
        evidence_id=str(uuid4()),
        signal_ids=observed,
        summary=f"Bypass loop verdict: {run.verdict or 'unknown'}",
        details=(
            f"rounds={len(run.rounds)} "
            f"payload_attempts={len(run.payload_attempts)} "
            f"baseline_signals={len(run.baseline_signals)} "
            f"attack_signals={len(run.attack_signals)} "
            f"confirmed_by={run.confirmed_by} "
            f"qwen_success={run.qwen_success} "
            f"stopped_reason={run.stopped_reason} "
            f"reason={reason}"
        ),
    )


def _bypass_reason(run: XssBypassRunResponse) -> str:
    baseline_execution = any(
        item.observed and item.signal_type in EXECUTION_SIGNALS
        for item in run.baseline_signals
    )
    attack_execution = any(
        item.observed and item.signal_type in EXECUTION_SIGNALS
        for item in run.attack_signals
    )
    attack_dom = any(
        item.observed and item.signal_type == BrowserSignalType.DOM_MARKER
        for item in run.attack_signals
    )
    if attack_execution and not baseline_execution:
        return "attack_execution_signal_observed"
    if attack_dom:
        return "dom_marker_observed_but_no_execution_signal"
    return "no_browser_marker_observed"


def _preview(value: str, limit: int = 500) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(UTC).isoformat()

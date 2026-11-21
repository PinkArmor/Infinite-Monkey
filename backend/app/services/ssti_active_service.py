"""SSTI active loop.

The model chooses the probe from the technology hint and the rule suggestion.
A lab match does not replace that choice. Invalid model output falls back to
the rule. Brace arithmetic that evaluates is followed by the string probe that
splits Jinja2 from Twig. Phase 3 and Phase 4 strings are not sent.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.domain.models.ssti_active import (
    SstiActiveAction,
    SstiActiveCancelResponse,
    SstiActiveCandidate,
    SstiActiveClassification,
    SstiActivePlanResponse,
    SstiActiveRunResponse,
    SstiActiveRunResult,
    SstiDecisionTraceEntry,
    SstiEvidenceSummary,
    SstiPayloadOption,
    SstiProbeStep,
    SstiRunStage,
    SstiRunState,
)
from app.domain.models.xss_active import (
    BrowserPayloadAttempt,
    BrowserPayloadPolicyStatus,
    BrowserSignalType,
    BrowserVerificationEvidence,
    BrowserVerificationResponse,
    BrowserVerificationState,
    BrowserVerificationVerdict,
)
from app.services.http_normalizer import HttpNormalizer, header_entries
from app.services.ssti_lab_sheet import match_portswigger
from app.services.ssti_payload_catalog import load_families
from app.services.ssti_signals import (
    MATH_PAYLOADS,
    SSTI_PARAMETER_NAMES,
    engine_family,
    technology_hint,
)
from app.services.xss_active_service import (
    ActiveHttpSender,
    XssActiveError,
    _ProbeResponse,
)

POLYGLOT_ID = "polyglot"
MATH_IDS = tuple(MATH_PAYLOADS)
FUZZ_IDS = (
    "polyglot",
    "brace_multiply",
    "dollar_multiply",
    "erb_multiply",
    "smarty_multiply",
    "tornado_breakout",
)
_STORED_NOTE = (
    "Note: Stored output was not validated as input. "
    "This can miss or over-read a blind SSTI result. "
    "Check the rendered page by eye."
)


class SstiActiveError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class _PlanRecord:
    plan_id: str
    transaction: HttpTransaction
    normalized_inputs: tuple[NormalizedInput, ...]
    candidates: tuple[SstiActiveCandidate, ...]
    created_at: float
    expires_at: float


class SstiActiveService:
    def __init__(
        self,
        llm_client: ConstrainedLLMClient | None = None,
        *,
        llm_client_factory=None,
        normalizer: HttpNormalizer | None = None,
        sender: ActiveHttpSender | None = None,
        page_fetcher: Callable[[str, dict[str, str]], str] | None = None,
        plan_ttl_seconds: int = 600,
        request_budget_total: int = 3,
        model_decisions_total: int = 2,
    ):
        self.llm_client = llm_client
        self.llm_client_factory = llm_client_factory
        self.normalizer = normalizer or HttpNormalizer()
        self.sender = sender or ActiveHttpSender()
        self.page_fetcher = page_fetcher or self._fetch_page
        self.plan_ttl_seconds = plan_ttl_seconds
        self.request_budget_total = request_budget_total
        self.model_decision_cap = model_decisions_total
        self._lock = threading.RLock()
        self._plans: dict[str, _PlanRecord] = {}
        self._runs: dict[str, SstiActiveRunResponse] = {}
        self._confirms: dict[str, BrowserVerificationResponse] = {}
        self._comment_pages: dict[str, list[str]] = {}

    def create_plan(self, transaction: HttpTransaction) -> SstiActivePlanResponse:
        self._validate_transaction_target(transaction)
        normalized = self.normalizer.normalize(transaction)
        chosen = [
            item
            for item in normalized.inputs
            if item.location in {InputLocation.QUERY, InputLocation.FORM}
        ]
        chosen.sort(
            key=lambda item: (
                0 if item.name.lower() in SSTI_PARAMETER_NAMES else 1,
                item.name,
            )
        )
        if not chosen:
            raise SstiActiveError(
                "SSTI_NO_MUTABLE_INPUT",
                "No query or form input is available for SSTI planning.",
            )
        families = load_families()
        candidates = tuple(self._candidate(item, families) for item in chosen)
        plan_id = str(uuid4())
        now = time.time()
        with self._lock:
            self._plans[plan_id] = _PlanRecord(
                plan_id=plan_id,
                transaction=transaction,
                normalized_inputs=tuple(normalized.inputs),
                candidates=candidates,
                created_at=now,
                expires_at=now + self.plan_ttl_seconds,
            )
        return SstiActivePlanResponse(
            plan_id=plan_id,
            expires_in_seconds=self.plan_ttl_seconds,
            candidates=list(candidates),
            payload_catalog=[
                SstiPayloadOption(
                    payload_id=family.family_id,
                    family=family.engine or family.family_id,
                    purpose=family.purpose,
                )
                for family in families
            ],
            allowed_actions=[SstiActiveAction.STOP, SstiActiveAction.SEND_MARKER_PROBE],
            preview=(
                "SSTI plan. Select one input. The model chooses the probe "
                "from the technology hint and the rules. The request budget is 3."
            ),
        )

    def start_run(
        self, plan_id: str, candidate_id: str, user_confirmed: bool
    ) -> SstiActiveRunResponse:
        if not user_confirmed:
            raise SstiActiveError(
                "SSTI_CONFIRMATION_REQUIRED",
                "SSTI run requires explicit user confirmation.",
            )
        plan = self._plan(plan_id)
        selected = next(
            (item for item in plan.candidates if item.candidate_id == candidate_id),
            None,
        )
        if selected is None:
            raise SstiActiveError("SSTI_CANDIDATE_NOT_FOUND", "Candidate not found.")
        target = self._selected_input(plan, selected)
        run_id = str(uuid4())
        run = SstiActiveRunResponse(
            run_id=run_id,
            plan_id=plan_id,
            state=SstiRunState.RUNNING,
            stage=SstiRunStage.SENDING_PROBE,
            request_budget_used=0,
            request_budget_total=self.request_budget_total,
            model_decisions_used=0,
            model_decisions_total=0,
            selected_candidate=selected,
            evidence_summary=SstiEvidenceSummary(),
        )
        with self._lock:
            self._runs[run_id] = run
        if os.environ.get("PYTEST_CURRENT_TEST"):
            self._execute(run_id, plan, target)
        else:
            threading.Thread(
                target=self._execute,
                args=(run_id, plan, target),
                name=f"ssti-{run_id[:8]}",
                daemon=True,
            ).start()
        return self.get_run(run_id)

    def start_bypass(self, run_id: str) -> SstiActiveRunResponse:
        run = self.get_run(run_id)
        if not _bypass_open(run):
            raise SstiActiveError(
                "SSTI_BYPASS_NOT_AVAILABLE",
                "SSTI bypass is not available for this run.",
            )
        plan = self._stored_plan(run.plan_id)
        target = self._selected_input(plan, run.selected_candidate)
        sent = self._sent_ids(run_id)
        remaining = tuple(item for item in FUZZ_IDS if item not in sent)
        self._close_bypass_gate(run_id)
        with self._lock:
            current = self._runs[run_id]
            current.state = SstiRunState.RUNNING
            current.stage = SstiRunStage.SENDING_PROBE
            current.request_budget_used = 0
            current.request_budget_total = len(remaining)
            current.result = None
        if os.environ.get("PYTEST_CURRENT_TEST"):
            self._execute_bypass(run_id, plan, target, remaining)
        else:
            threading.Thread(
                target=self._execute_bypass,
                args=(run_id, plan, target, remaining),
                name=f"ssti-bypass-{run_id[:8]}",
                daemon=True,
            ).start()
        return self.get_run(run_id)

    def confirm(self, run_id: str) -> BrowserVerificationResponse:
        with self._lock:
            cached = self._confirms.get(run_id)
        if cached is not None:
            return cached
        run = self.get_run(run_id)
        if (
            run.state != SstiRunState.COMPLETED
            or run.result is None
            or run.selected_candidate is None
            or run.result.final_classification
            != SstiActiveClassification.TEMPLATE_EVALUATED
        ):
            raise SstiActiveError(
                "SSTI_NOT_EVALUATED",
                "SSTI confirm needs a completed arithmetic evaluation.",
            )
        winning = next(
            (
                step
                for step in reversed(run.steps)
                if step.observation.startswith("Evaluated to ")
                and step.payload_id in MATH_PAYLOADS
            ),
            None,
        )
        if winning is None:
            raise SstiActiveError(
                "SSTI_NOT_EVALUATED",
                "SSTI confirm needs a completed arithmetic evaluation.",
            )
        expression, numbers = MATH_PAYLOADS[winning.payload_id]
        number = winning.observation.removeprefix("Evaluated to ").split(".", 1)[0]
        number = number.strip()
        if winning.payload_id == "tornado_breakout":
            number = "49"
        elif number not in numbers:
            number = numbers[0]
        plan = self._stored_plan(run.plan_id)
        target = self._selected_input(plan, run.selected_candidate)
        pages = list(self._comment_pages.get(run_id, []))
        baseline = self.sender.send(plan.transaction, target, target.value)
        if pages:
            baseline_pages = self._read_comments(plan, pages)
            attack = self.sender.send(plan.transaction, target, expression)
            attack_pages = self._read_comments(plan, pages)
            attack_body = next(
                (
                    page
                    for page in attack_pages
                    if _stored_hit(page, expression, number)
                ),
                "",
            )
            attack_has = bool(attack_body)
            baseline_has = any(_number_token(page, number) for page in baseline_pages)
            evaluated = attack_has
        else:
            attack = self.sender.send(plan.transaction, target, expression)
            attack_body = attack.body
            attack_has = _number_token(attack_body, number)
            baseline_has = _number_token(baseline.body, number)
            evaluated = (
                _evaluated_number(attack_body, expression, (number,)) == number
                and attack_has
            )
        confirmed = evaluated and not baseline_has
        now = datetime.now(UTC).isoformat()
        response = BrowserVerificationResponse(
            verification_id=str(uuid4()),
            source_active_run_id=run_id,
            source_plan_id=run.plan_id,
            candidate_id=run.selected_candidate.candidate_id,
            state=BrowserVerificationState.COMPLETED,
            mode="headless",
            target_parameter=run.selected_candidate.name,
            payload_attempts=[
                BrowserPayloadAttempt(
                    attempt_number=1,
                    payload_id=winning.payload_id,
                    payload_source="policy",
                    target_parameter=run.selected_candidate.name,
                    expected_signal=BrowserSignalType.RESPONSE_STATUS,
                    payload_template_preview=expression,
                    policy_status=BrowserPayloadPolicyStatus.ACCEPTED,
                    executed=True,
                )
            ],
            verdict=(
                BrowserVerificationVerdict.CONFIRMED_SSTI
                if confirmed
                else BrowserVerificationVerdict.NOT_CONFIRMED
            ),
            confidence=0.9 if confirmed else 0.4,
            evidence=[
                BrowserVerificationEvidence(
                    evidence_id="ssti-confirm",
                    summary=(
                        f"Attack page contains {number}."
                        if confirmed
                        else f"Confirm did not see {number} only on the attack page."
                    ),
                    details=(
                        _confirm_details(number, expression, attack_body)
                        if confirmed
                        else "Confirm did not reproduce the arithmetic result."
                    ),
                )
            ],
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._confirms[run_id] = response
        return response

    def get_run(self, run_id: str) -> SstiActiveRunResponse:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise SstiActiveError("SSTI_RUN_NOT_FOUND", "SSTI run not found.")
            return SstiActiveRunResponse.model_validate(run.model_dump())

    def cancel(self, run_id: str) -> SstiActiveCancelResponse:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise SstiActiveError("SSTI_RUN_NOT_FOUND", "SSTI run not found.")
            if run.state not in {
                SstiRunState.COMPLETED,
                SstiRunState.FAILED,
                SstiRunState.CANCELLED,
                SstiRunState.STOPPED_BY_LIMIT,
            }:
                run.state = SstiRunState.CANCELLED
                run.stage = SstiRunStage.CANCELLED
            state = run.state
        return SstiActiveCancelResponse(run_id=run_id, state=state)

    def _execute(self, run_id: str, plan: _PlanRecord, target: NormalizedInput) -> None:
        response_body = ""
        if plan.transaction.response is not None:
            response_body = plan.transaction.response.body or ""
        academy = match_portswigger(
            plan.transaction.request.url,
            plan.transaction.request.body or "",
            response_body,
        )
        if academy is not None:
            named = self._input_named(plan, academy.parameter, academy.location)
            if named is None:
                self._fail(
                    run_id,
                    f"SSTI lab parameter {academy.parameter} was not in the request.",
                )
                return
            target = named
        hint = technology_hint(plan.transaction.response)
        other_names = [
            item.name for item in plan.normalized_inputs if item.name != target.name
        ]
        families = {item.family_id: item for item in load_families()}
        known = engine_family(plan.transaction.response)
        first_allowed = known[1] if known else FUZZ_IDS
        fallback = _rule_id(first_allowed)
        chosen, source, reason = self._ask_model(
            run_id,
            first_allowed,
            _choice_prompt(
                target,
                hint,
                other_names,
                fallback,
                first_allowed,
                survived="",
                excerpt="",
                first=True,
            ),
            fallback,
            "first_probe",
        )
        body = response_body
        number = None
        engine = None
        if chosen != "stop":
            try:
                body, number, engine, chosen = self._deliver(
                    run_id, plan, target, chosen, families
                )
            except SstiActiveError as exc:
                self._fail(run_id, str(exc))
                return
            if self.get_run(run_id).state == SstiRunState.FAILED:
                return
        learned = engine_family(plan.transaction.response, body)
        if not number and chosen != "stop" and self._decisions_left(run_id):
            sent = self._sent_ids(run_id)
            if learned is not None:
                second_allowed = tuple(item for item in learned[1] if item not in sent)
            else:
                second_allowed = tuple(item for item in FUZZ_IDS if item not in sent)
            if second_allowed:
                fallback = _rule_id(second_allowed)
                chosen, source, reason = self._ask_model(
                    run_id,
                    second_allowed,
                    _choice_prompt(
                        target,
                        learned[0] if learned else hint,
                        other_names,
                        fallback,
                        second_allowed,
                        survived=_surviving_delimiters(body),
                        excerpt=_excerpt(body, target.value),
                        first=False,
                    ),
                    fallback,
                    "second_probe",
                )
                if chosen != "stop":
                    try:
                        body, number, engine, chosen = self._deliver(
                            run_id, plan, target, chosen, families
                        )
                    except SstiActiveError as exc:
                        self._fail(run_id, str(exc))
                        return
                    if self.get_run(run_id).state == SstiRunState.FAILED:
                        return
                    learned = engine_family(plan.transaction.response, body) or learned
        label = None if number else (learned[0] if learned else None)
        detail = None
        limitation = None
        if label == "Django" and not number:
            detail = (
                "The response names Django. "
                "The run stops before any framework secret is requested."
            )
            limitation = "secret_not_requested"
            engine = engine or label
        self._complete(
            run_id,
            target.name,
            engine or label,
            number,
            source,
            reason,
            detail=detail,
            limitation=limitation,
            engine_label=label,
        )
        self._open_bypass_gate(run_id, label, number)

    def _execute_bypass(
        self,
        run_id: str,
        plan: _PlanRecord,
        target: NormalizedInput,
        remaining: tuple[str, ...],
    ) -> None:
        families = {item.family_id: item for item in load_families()}
        order = self._ask_order(run_id, target, remaining)
        response_body = ""
        if plan.transaction.response is not None:
            response_body = plan.transaction.response.body or ""
        body = response_body
        for payload_id in order:
            if self.get_run(run_id).state == SstiRunState.FAILED:
                return
            try:
                body, number, engine, _chosen = self._deliver(
                    run_id, plan, target, payload_id, families
                )
            except SstiActiveError as exc:
                self._fail(run_id, str(exc))
                return
            if number:
                self._complete(
                    run_id,
                    target.name,
                    engine,
                    number,
                    "qwen",
                    "bypass",
                    engine_label=None,
                )
                return
            learned = engine_family(plan.transaction.response, body)
            if learned is None:
                continue
            pending = tuple(
                item
                for item in learned[1]
                if item not in self._sent_ids(run_id) and item != "stop"
            )
            if not pending:
                self._complete(
                    run_id,
                    target.name,
                    learned[0],
                    None,
                    "rule",
                    "engine_revealed",
                    engine_label=learned[0],
                )
                return
            self._reserve_request(run_id)
            try:
                _body, number, engine, _chosen = self._deliver(
                    run_id, plan, target, _rule_id(pending), families
                )
            except SstiActiveError as exc:
                self._fail(run_id, str(exc))
                return
            self._complete(
                run_id,
                target.name,
                engine or learned[0],
                number,
                "rule",
                "engine_revealed",
                engine_label=None if number else learned[0],
            )
            return
        self._complete(
            run_id, target.name, None, None, "qwen", "bypass", engine_label=None
        )

    def _ask_order(
        self,
        run_id: str,
        target: NormalizedInput,
        remaining: tuple[str, ...],
    ) -> list[str]:
        client = self._client()
        prompt = (
            "Order the remaining SSTI probe ids. Return every id once. "
            "Do not invent a payload.\n"
            f"selected_parameter: {target.location.value}:{target.name}\n"
            f"remaining_ids: {', '.join(remaining)}\n"
        )
        schema = {
            "type": "object",
            "properties": {
                "order": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(remaining)},
                },
                "reason": {"type": "string"},
            },
            "required": ["order", "reason"],
        }
        if client is not None:
            self._spend_decision(run_id)
            order = None
            try:
                raw = client.generate_with_schema(prompt, schema)
                order = json.loads(raw).get("order")
            except Exception:
                order = None
            if _valid_order(order, remaining):
                self._trace(
                    run_id,
                    "qwen",
                    "bypass_order",
                    SstiActiveAction.SEND_MARKER_PROBE,
                    ",".join(order),
                    "accepted",
                    "Model ordered the remaining probes.",
                )
                return list(order)
            self._trace(
                run_id,
                "qwen",
                "bypass_order",
                SstiActiveAction.SEND_MARKER_PROBE,
                None,
                "rejected",
                "Model order is not the remaining probe list.",
            )
        fallback = [item for item in FUZZ_IDS if item in remaining]
        self._trace(
            run_id,
            "rule",
            "bypass_order",
            SstiActiveAction.SEND_MARKER_PROBE,
            ",".join(fallback),
            "accepted",
            "Rule kept the remaining probes in catalog order.",
        )
        return fallback

    def _sent_ids(self, run_id: str) -> set[str]:
        return {step.payload_id for step in self.get_run(run_id).steps}

    def _reserve_request(self, run_id: str) -> None:
        with self._lock:
            run = self._runs[run_id]
            if run.request_budget_used >= run.request_budget_total:
                run.request_budget_total += 1

    def _open_bypass_gate(
        self, run_id: str, label: str | None, number: str | None
    ) -> None:
        if number or label:
            return
        remaining = [item for item in FUZZ_IDS if item not in self._sent_ids(run_id)]
        if not remaining:
            return
        self._trace(
            run_id,
            "policy",
            "bypass_gate",
            SstiActiveAction.REQUEST_BYPASS,
            None,
            "accepted",
            "No engine was detected and the arithmetic result was not observed.",
        )

    def _close_bypass_gate(self, run_id: str) -> None:
        with self._lock:
            for entry in self._runs[run_id].decision_trace:
                if (
                    entry.proposed_action == SstiActiveAction.REQUEST_BYPASS
                    and entry.policy_result == "accepted"
                ):
                    entry.policy_result = "not_required"

    def _deliver(
        self,
        run_id: str,
        plan: _PlanRecord,
        target: NormalizedInput,
        payload_id: str,
        families: dict,
    ) -> tuple[str, str | None, str | None, str]:
        payload, numbers = _probe_text(payload_id, families)
        body = self._send(run_id, plan, target, payload_id, payload)
        number = _evaluated_number(body, payload, numbers)
        engine = _engine_name(payload_id, number)
        if payload_id == "brace_multiply" and number == "49":
            self._reserve_request(run_id)
            follow_id = "brace_string_multiply"
            follow_payload, follow_numbers = MATH_PAYLOADS[follow_id]
            self._trace(
                run_id,
                "rule",
                "engine_split",
                SstiActiveAction.SEND_MARKER_PROBE,
                follow_id,
                "accepted",
                "Brace arithmetic evaluated. The string probe splits Jinja2 from Twig.",
            )
            body = self._send(run_id, plan, target, follow_id, follow_payload)
            number = _evaluated_number(body, follow_payload, follow_numbers)
            engine = _engine_name(follow_id, number) or engine
            return body, number, engine, follow_id
        if payload_id == "tornado_breakout" and not _stored_hit(body, payload, "49"):
            body, found = self._follow_blog_posts(run_id, plan, payload, body)
            if found:
                number = "49"
                engine = "Tornado"
        return body, number, engine, payload_id

    def _follow_blog_posts(
        self,
        run_id: str,
        plan: _PlanRecord,
        payload: str,
        current: str,
    ) -> tuple[str, bool]:
        split = urlsplit(plan.transaction.request.url)
        origin = f"{split.scheme}://{split.netloc}"
        targets = _comment_targets(origin, current)
        self._comment_pages[run_id] = []
        headers = self._cookie_headers(plan)
        for post_id, url in targets:
            try:
                page = self.page_fetcher(url, headers)
            except Exception as exc:
                self._fail(run_id, f"Could not open the comment page: {exc}")
                return current, False
            self._comment_pages[run_id].append(url)
            found = _stored_hit(page, payload, "49")
            self._note_page(run_id, post_id, found)
            current = page
            if found:
                return page, True
        return current, False

    def _read_comments(self, plan: _PlanRecord, pages: list[str]) -> list[str]:
        headers = self._cookie_headers(plan)
        return [self.page_fetcher(url, headers) for url in pages]

    def _cookie_headers(self, plan: _PlanRecord) -> dict[str, str]:
        headers: dict[str, str] = {}
        for item in header_entries(plan.transaction.request):
            if item.name.lower() == "cookie" and item.value:
                headers["Cookie"] = item.value
        return headers

    def _note_page(self, run_id: str, post_id: str, found: bool) -> None:
        with self._lock:
            current = self._runs[run_id]
            current.steps.append(
                SstiProbeStep(
                    request_number=len(current.steps) + 1,
                    action=SstiActiveAction.SEND_MARKER_PROBE,
                    payload_id="tornado_breakout",
                    payload_family="tornado_breakout",
                    state="sent",
                    observation=(
                        f"Evaluated to 49. Post {post_id} shows the arithmetic result."
                        if found
                        else f"Post {post_id} does not show the arithmetic result."
                    ),
                )
            )

    def _fetch_page(self, url: str, headers: dict[str, str]) -> str:
        with httpx.Client(
            timeout=self.sender.timeout_seconds,
            follow_redirects=True,
            trust_env=False,
            transport=self.sender.transport,
        ) as client:
            response = client.get(url, headers=headers)
        return response.text

    def _input_named(
        self, plan: _PlanRecord, name: str, location: str
    ) -> NormalizedInput | None:
        for item in plan.normalized_inputs:
            if item.name == name and item.location.value == location:
                return item
        return None

    def _ask_model(
        self,
        run_id: str,
        allowed: tuple[str, ...],
        prompt: str,
        fallback_id: str,
        stage: str,
    ) -> tuple[str, str, str]:
        client = self._client()
        if client is not None and self._decisions_left(run_id):
            self._spend_decision(run_id)
            payload_id = None
            try:
                raw = client.generate_with_schema(prompt, _decision_schema(allowed))
                payload_id = json.loads(raw).get("payload_id")
            except Exception:
                payload_id = None
            if payload_id in allowed:
                reason = "Model chose the probe."
                self._trace(
                    run_id,
                    "qwen",
                    stage,
                    SstiActiveAction.SEND_MARKER_PROBE,
                    payload_id,
                    "accepted",
                    reason,
                )
                return payload_id, "qwen", reason
            self._trace(
                run_id,
                "qwen",
                stage,
                SstiActiveAction.SEND_MARKER_PROBE,
                None,
                "rejected",
                "Model output is outside the allowed probe list.",
            )
        reason = "Rule chose the probe because the model output was missing or invalid."
        self._trace(
            run_id,
            "rule",
            stage,
            SstiActiveAction.SEND_MARKER_PROBE,
            fallback_id,
            "accepted",
            reason,
        )
        return fallback_id, "rule", reason

    def _send(
        self,
        run_id: str,
        plan: _PlanRecord,
        target: NormalizedInput,
        payload_id: str,
        payload: str,
    ) -> str:
        run = self.get_run(run_id)
        if run.request_budget_used >= run.request_budget_total:
            raise SstiActiveError(
                "SSTI_REQUEST_BUDGET", "SSTI request budget is exhausted."
            )
        try:
            response: _ProbeResponse = self.sender.send(
                plan.transaction, target, payload
            )
        except XssActiveError as exc:
            raise SstiActiveError(exc.code, str(exc)) from exc
        number = None
        if payload_id in MATH_PAYLOADS:
            expression, numbers = MATH_PAYLOADS[payload_id]
            number = _evaluated_number(response.body, expression, numbers)
        observation = (
            f"Evaluated to {number}."
            if number
            else "Probe text was observed without arithmetic evaluation."
            if payload in response.body
            else "Probe text was not observed in the response."
        )
        with self._lock:
            current = self._runs[run_id]
            current.request_budget_used += 1
            current.steps.append(
                SstiProbeStep(
                    request_number=current.request_budget_used,
                    action=SstiActiveAction.SEND_MARKER_PROBE,
                    payload_id=payload_id,
                    payload_family=payload_id,
                    state="sent",
                    observation=observation,
                )
            )
        return response.body

    def _complete(
        self,
        run_id: str,
        parameter: str,
        engine: str | None,
        number: str | None,
        source: str,
        reason: str,
        detail: str | None = None,
        limitation: str | None = None,
        engine_label: str | None = None,
    ) -> None:
        if number:
            classification = SstiActiveClassification.TEMPLATE_EVALUATED
            confidence = 0.9
            explanation = detail or (
                f"Input {parameter} was evaluated"
                + (f" by {engine}" if engine else "")
                + f". The response contains {number} and not the raw probe."
            )
            reflection = "observed_evaluated"
            transformation = "evaluated"
        elif engine_label:
            classification = SstiActiveClassification.REFLECTED_NOT_EVALUATED
            confidence = 0.8
            explanation = detail or (
                f"Technology hint is {engine_label}. "
                "The probe was reflected and not evaluated. "
                "This is an SSTI signal from the engine hint."
            )
            reflection = "observed_literal"
            transformation = "literal"
            engine = engine or engine_label
        else:
            run = self.get_run(run_id)
            reflected = any(
                "observed" in step.observation
                and "not observed" not in step.observation
                for step in run.steps
            )
            classification = (
                SstiActiveClassification.REFLECTED_NOT_EVALUATED
                if reflected
                else SstiActiveClassification.NO_TEMPLATE_SIGNAL
            )
            confidence = 0.55 if reflected else 0.8
            explanation = (
                f"Input {parameter} was probed. The arithmetic result was not observed."
            )
            reflection = "observed_literal" if reflected else "not_observed"
            transformation = "literal" if reflected else "not_observed"
        if run_id in self._comment_pages:
            if not number:
                explanation = (
                    f"Input {parameter} was probed. "
                    "The arithmetic result was not observed on the comment pages. "
                    "Comment on a post, then run again."
                )
            explanation = f"{explanation}\n{_STORED_NOTE}"
        summary = SstiEvidenceSummary(
            reflection_status=reflection,
            transformation_status=transformation,
            engine_hint=engine or "",
            evaluation_status="evaluated" if number else "not_evaluated",
            confirmation_status="evaluated" if number else "not_confirmed",
        )
        with self._lock:
            current = self._runs[run_id]
            current.state = SstiRunState.COMPLETED
            current.stage = SstiRunStage.COMPLETED
            current.evidence_summary = summary
            current.result = SstiActiveRunResult(
                final_classification=classification,
                observation_confidence=confidence,
                explanation=explanation,
                limitations=_limitations(number, limitation),
                evidence_summary=summary,
                ssti_family=engine,
            )
        del source, reason

    def _fail(self, run_id: str, message: str) -> None:
        with self._lock:
            run = self._runs[run_id]
            run.state = SstiRunState.FAILED
            run.stage = SstiRunStage.FAILED
            run.error = message

    def _trace(
        self,
        run_id: str,
        source: str,
        stage: str,
        action: SstiActiveAction,
        payload_id: str | None,
        policy: str,
        reason: str,
    ) -> None:
        with self._lock:
            run = self._runs[run_id]
            run.decision_trace.append(
                SstiDecisionTraceEntry(
                    decision_id=f"d{len(run.decision_trace) + 1}",
                    source=source,  # type: ignore[arg-type]
                    stage=stage,
                    proposed_action=action,
                    proposed_payload_id=payload_id,
                    policy_result=policy,  # type: ignore[arg-type]
                    reason=reason,
                )
            )

    def _client(self):
        if self.llm_client is not None:
            return self.llm_client
        if self.llm_client_factory is None:
            return None
        try:
            self.llm_client = self.llm_client_factory()
        except Exception:
            return None
        return self.llm_client

    def _decisions_left(self, run_id: str) -> bool:
        run = self.get_run(run_id)
        return run.model_decisions_used < self.model_decision_cap

    def _spend_decision(self, run_id: str) -> None:
        with self._lock:
            run = self._runs[run_id]
            run.model_decisions_used += 1
            run.model_decisions_total = run.model_decisions_used

    def _plan(self, plan_id: str) -> _PlanRecord:
        plan = self._stored_plan(plan_id)
        if time.time() > plan.expires_at:
            raise SstiActiveError("SSTI_PLAN_EXPIRED", "SSTI plan expired.")
        return plan

    def _stored_plan(self, plan_id: str) -> _PlanRecord:
        with self._lock:
            plan = self._plans.get(plan_id)
        if plan is None:
            raise SstiActiveError("SSTI_PLAN_NOT_FOUND", "SSTI plan not found.")
        return plan

    def _candidate(self, item: NormalizedInput, families) -> SstiActiveCandidate:
        digest = hashlib.sha256(item.value.encode("utf-8")).hexdigest()
        source = item.location.value
        raw_id = (
            f"{source}:{item.name}:{item.occurrence}:{item.path or ''}:{digest[:12]}"
        )
        preview = item.value[:48] + ("..." if len(item.value) > 48 else "")
        return SstiActiveCandidate(
            candidate_id=hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:24],
            source=source,
            name=item.name,
            occurrence=item.occurrence,
            path=item.path,
            masked_value_preview=preview,
            original_value_hash=digest,
            eligible_probe_families=[family.family_id for family in families],
            initial_observation=(
                "Candidate input can be probed for template evaluation."
            ),
        )

    def _selected_input(
        self, plan: _PlanRecord, candidate: SstiActiveCandidate
    ) -> NormalizedInput:
        for item in plan.normalized_inputs:
            if (
                item.location.value == candidate.source
                and item.name == candidate.name
                and item.occurrence == candidate.occurrence
                and item.path == candidate.path
            ):
                digest = hashlib.sha256(item.value.encode("utf-8")).hexdigest()
                if digest == candidate.original_value_hash:
                    return item
        raise SstiActiveError(
            "SSTI_INPUT_NOT_FOUND", "Selected input no longer matches."
        )

    def _validate_transaction_target(self, transaction: HttpTransaction) -> None:
        split = urlsplit(transaction.request.url)
        if (
            split.scheme not in {"http", "https"}
            or not split.hostname
            or split.username
            or split.password
            or split.fragment
        ):
            raise SstiActiveError(
                "SSTI_ORIGIN_NOT_ALLOWED",
                "SSTI planning supports HTTP/HTTPS targets without URL credentials.",
            )


def _decision_schema(allowed: tuple[str, ...]) -> dict:
    return {
        "type": "object",
        "properties": {
            "payload_id": {"type": "string", "enum": list(allowed)},
            "reason": {"type": "string"},
        },
        "required": ["payload_id", "reason"],
    }


def _choice_prompt(
    target: NormalizedInput,
    hint: str,
    other_names: list[str],
    suggestion: str,
    allowed: tuple[str, ...],
    survived: str,
    excerpt: str,
    first: bool,
) -> str:
    step = "Choose the first probe id." if first else "Choose the next probe id."
    return (
        f"{step} You decide which allowed id is sent. "
        "The rule suggestion is context, not a command. Do not invent a payload.\n"
        f"selected_parameter: {target.location.value}:{target.name}={target.value}\n"
        f"other_parameter_names: {', '.join(other_names) or '(none)'}\n"
        f"technology_hint: {hint or '(none)'}\n"
        f"rule_suggestion: {suggestion}\n"
        f"allowed_ids: {', '.join(allowed)}\n"
        f"surviving_delimiters: {survived or '(none)'}\n"
        f"reflection_excerpt: {excerpt or '(none)'}\n"
    )


def _rule_id(allowed: tuple[str, ...]) -> str:
    for item in allowed:
        if item not in {POLYGLOT_ID, "stop"}:
            return item
    if "stop" in allowed and POLYGLOT_ID not in allowed:
        return "stop"
    return allowed[0]


def _bypass_open(run: SstiActiveRunResponse) -> bool:
    if run.state != SstiRunState.COMPLETED or run.result is None:
        return False
    if run.result.final_classification == SstiActiveClassification.TEMPLATE_EVALUATED:
        return False
    return any(
        entry.proposed_action == SstiActiveAction.REQUEST_BYPASS
        and entry.policy_result == "accepted"
        for entry in run.decision_trace
    )


def _valid_order(order: object, remaining: tuple[str, ...]) -> bool:
    return (
        isinstance(order, list)
        and len(order) == len(remaining)
        and all(isinstance(item, str) for item in order)
        and sorted(order) == sorted(remaining)
    )


def _probe_text(payload_id: str, families: dict) -> tuple[str, tuple[str, ...]]:
    if payload_id == POLYGLOT_ID:
        return families[POLYGLOT_ID].payloads[0], ()
    payload, numbers = MATH_PAYLOADS[payload_id]
    return payload, numbers


def _excerpt(body: str, marker: str, limit: int = 400) -> str:
    if marker and marker in body:
        at = body.find(marker)
        start = max(0, at - limit // 2)
        return body[start : start + limit]
    return body[:limit]


def _surviving_delimiters(body: str) -> str:
    found = []
    if "{{" in body:
        found.append("{{")
    if "${" in body:
        found.append("${")
    if "<%" in body:
        found.append("<%")
    if "{7" in body or "{%" in body or (body.count("{") > body.count("{{") * 2):
        found.append("{")
    return " ".join(found)


def _stored_hit(body: str, payload: str, number: str) -> bool:
    return bool(payload) and payload not in body and _number_token(body, number)


def _comment_targets(origin: str, landing: str) -> list[tuple[str, str]]:
    ids: list[str] = []
    found = [str(item) for item in range(1, 5)]
    found.extend(re.findall(r"/post\?postId=(\d+)", landing))
    for post_id in found:
        if post_id in ids:
            continue
        ids.append(post_id)
        if len(ids) == 8:
            break
    return [(post_id, f"{origin}/post?postId={post_id}") for post_id in ids]


def _number_token(body: str, number: str) -> bool:
    """True when the result is its own number, not a price like $91.49 or $49.00."""
    return _number_match(body, number) is not None


def _number_match(body: str, number: str) -> re.Match[str] | None:
    if not number:
        return None
    # $91.49 and $49.00 are prices. <div>49</div> and Wiener49 are results.
    return re.search(r"(?<![\d.$])" + re.escape(number) + r"(?![\d.])", body)


def _confirm_details(number: str, expression: str, body: str) -> str:
    excerpt = _rendered_excerpt(body, number)
    lines = [
        f"Baseline does not contain {number}.",
        f"Attack probe {expression} rendered {number}.",
    ]
    if excerpt:
        lines.append("Rendered HTML:")
        lines.append(excerpt)
    return "\n".join(lines)


_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_MAX_ELEMENT = 400


def _rendered_excerpt(body: str, number: str) -> str:
    match = _number_match(body, number)
    if match is None:
        return ""
    found = _element_around(body, match.start())
    if found is not None:
        start, snippet = found
        snippet = re.sub(r"\s+", " ", snippet)
        snippet = re.sub(r">\s+", ">", snippet)
        snippet = re.sub(r"\s+<", "<", snippet).strip()
        previous = _dedent(_previous_element(body, start))
        if previous and len(previous) <= _MAX_ELEMENT:
            return previous + "\n" + snippet
        return snippet
    return _nearby_markup(body, match.start(), match.end())


def _element_around(body: str, index: int) -> tuple[int, str] | None:
    cursor = index + 1
    while cursor > 0:
        open_at = body.rfind("<", 0, cursor)
        if open_at < 0 or index - open_at > 2000:
            return None
        cursor = open_at
        if body.startswith(("</", "<!", "<?"), open_at):
            continue
        name = _tag_name(body, open_at).lower()
        if not name or name in _VOID_TAGS or name in {"html", "body"}:
            continue
        close = _closing_at(body, name, open_at)
        if close <= index:
            continue
        snippet = body[open_at:close]
        if len(snippet) <= _MAX_ELEMENT:
            return open_at, snippet
    return None


def _closing_at(body: str, name: str, open_at: int) -> int:
    marker = f"</{name}>"
    close = body.lower().find(marker, open_at)
    if close < 0:
        return -1
    return close + len(marker)


def _nearby_markup(body: str, start: int, end: int) -> str:
    window = max(0, start - 180)
    begin = body.rfind("<", window, start + 1)
    if begin < 0:
        begin = window
    stop = body.find(">", end, min(len(body), end + 160))
    finish = stop + 1 if stop >= 0 else min(len(body), end + 80)
    return _dedent(body[begin:finish])


def _previous_element(body: str, index: int) -> str:
    cursor = index
    while cursor > 0 and body[cursor - 1].isspace():
        cursor -= 1
    if cursor < 2 or body[cursor - 1] != ">":
        return ""
    tag_start = body.rfind("<", 0, cursor)
    closing = re.match(r"</([A-Za-z][\w:-]*)\s*>$", body[tag_start:cursor])
    if closing is None:
        return ""
    name = closing.group(1).lower()
    depth = 1
    pos = tag_start
    while depth > 0 and pos > 0:
        prev = body.rfind("<", 0, pos)
        if prev < 0:
            return ""
        end = body.find(">", prev)
        if end < 0:
            return ""
        chunk = body[prev : end + 1]
        inner = re.match(r"</?([A-Za-z][\w:-]*)", chunk)
        pos = prev
        if inner is None or inner.group(1).lower() != name:
            continue
        if chunk.startswith("</"):
            depth += 1
        elif not chunk.endswith("/>"):
            depth -= 1
        if depth == 0:
            return body[prev:cursor]
    return ""


def _tag_name(body: str, open_at: int) -> str:
    if open_at < 0:
        return ""
    found = re.match(r"<([A-Za-z][\w:-]*)", body[open_at:])
    return found.group(1) if found else ""


def _dedent(text: str) -> str:
    lines = [line for line in text.strip("\n").splitlines()]
    indents = [len(line) - len(line.lstrip(" ")) for line in lines if line.strip()]
    cut = min(indents) if indents else 0
    return "\n".join(line[cut:] if len(line) >= cut else line for line in lines).strip()


def _limitations(number: str | None, extra: str | None) -> list[str]:
    found = [] if number else ["arithmetic_not_evaluated"]
    if extra and extra not in found:
        found.append(extra)
    return found


def _evaluated_number(body: str, payload: str, numbers: tuple[str, ...]) -> str | None:
    if payload in body:
        return None
    for number in numbers:
        if number in body:
            return number
    return None


def _engine_name(payload_id: str, number: str | None) -> str | None:
    if not number:
        return None
    if payload_id == "brace_string_multiply":
        return "Jinja2" if number == "7777777" else "Twig"
    if payload_id == "brace_multiply":
        return None
    return {
        "dollar_multiply": "FreeMarker",
        "erb_multiply": "ERB",
        "smarty_multiply": "Smarty",
        "tornado_breakout": "Tornado",
        "django_widthratio": "Django",
    }.get(payload_id)

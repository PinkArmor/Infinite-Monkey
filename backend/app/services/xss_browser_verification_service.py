import hashlib
import json
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from uuid import uuid4

import httpx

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
    BrowserVerificationResponse,
    BrowserVerificationSignal,
    BrowserVerificationStartRequest,
    BrowserVerificationState,
    BrowserVerificationVerdict,
    XssActiveClassification,
    XssActiveRunResponse,
)
from app.services.http_normalizer import HttpNormalizer, header_entries
from app.services.response_form_inputs import (
    parse_response_forms,
    reflection_candidates,
)
from app.services.xss_active_service import (
    ActiveHttpSender,
    XssActiveService,
    browser_flow_supported,
    stored_render_url,
)
from app.services.xss_lab_sheet import (
    _has_control,
    blog_back_href,
    dom_source_excerpt,
    hidden_value,
    merge_cookie,
    resolve_page,
    set_query_param,
)
from app.services.xss_payload_prompt import (
    build_payload_meta_prompt,
    fallback_templates,
    materialize_payload,
    payload_matches_catalog,
    prepare_payload_client,
    transaction_for_prompt,
)

MAX_PAYLOAD_CANDIDATES = 3
MAX_FALLBACK_PAYLOADS = 6
MAX_BROWSER_ATTEMPTS = MAX_PAYLOAD_CANDIDATES + MAX_FALLBACK_PAYLOADS
MAX_PAYLOAD_CHARS = 500
_BROWSER_CONFIRM_CLASSIFICATIONS = {
    XssActiveClassification.POSSIBLE_XSS_NEEDS_BROWSER_VERIFY,
}
TOKEN_PLACEHOLDER = "__TOKEN__"
EXECUTION_SIGNALS = {
    BrowserSignalType.CONSOLE_MARKER,
    BrowserSignalType.WINDOW_MARKER,
    BrowserSignalType.DIALOG_MARKER,
}


class XssBrowserVerificationError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class BrowserPayloadCandidate:
    payload_id: str
    target_parameter: str
    payload_template: str
    context_assumption: str
    required_encoding: str
    expected_signal: BrowserSignalType
    rationale: str
    payload_source: Literal["qwen", "fallback", "lab_sheet"] = "qwen"


@dataclass(frozen=True)
class BrowserRunResult:
    baseline_signals: tuple[BrowserVerificationSignal, ...]
    attack_signals: tuple[BrowserVerificationSignal, ...]
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class BrowserPayloadExecutionResult:
    attempt: BrowserPayloadAttempt
    baseline_signals: tuple[BrowserVerificationSignal, ...] = ()
    attack_signals: tuple[BrowserVerificationSignal, ...] = ()
    limitations: tuple[str, ...] = ()
    accepted: bool = False
    executed: bool = False
    confirmed: bool = False


class BrowserPayloadGenerator(Protocol):
    def generate(
        self,
        run: XssActiveRunResponse,
        transaction: HttpTransaction,
    ) -> list[BrowserPayloadCandidate]:
        raise NotImplementedError


class BrowserRunner(Protocol):
    def is_available(self) -> bool:
        raise NotImplementedError

    def unavailable_message(self) -> str:
        raise NotImplementedError

    def run(
        self,
        *,
        original_url: str,
        attack_url: str,
        cookie_header: str | None,
        token: str,
        timeout_ms: int,
        gesture: str | None = None,
    ) -> BrowserRunResult:
        del gesture
        raise NotImplementedError


class QwenBrowserPayloadGenerator:
    def __init__(self, llm_client_factory):
        self.llm_client_factory = llm_client_factory

    def generate(
        self,
        run: XssActiveRunResponse,
        transaction: HttpTransaction,
    ) -> list[BrowserPayloadCandidate]:
        client: ConstrainedLLMClient = prepare_payload_client(self.llm_client_factory())
        raw = client.generate_with_schema(
            self._prompt(run, transaction),
            self._schema(),
        )
        return filter_valid_qwen_candidates(
            parse_browser_payload_candidates(raw),
            run.selected_candidate.name,
        )

    def _prompt(self, run: XssActiveRunResponse, transaction: HttpTransaction) -> str:
        return build_payload_meta_prompt(transaction, run)

    def _schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["candidate_payloads"],
            "properties": {
                "candidate_payloads": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_PAYLOAD_CANDIDATES,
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
                                "maxLength": 80,
                            },
                            "required_encoding": {
                                "type": "string",
                                "maxLength": 80,
                            },
                            "expected_signal": {
                                "type": "string",
                                "enum": [
                                    "console_marker",
                                    "window_marker",
                                    "dialog_marker",
                                ],
                            },
                            "rationale": {"type": "string", "maxLength": 120},
                        },
                    },
                }
            },
        }


class PlaywrightBrowserRunner:
    def is_available(self) -> bool:
        try:
            import playwright.sync_api  # noqa: F401
        except Exception:
            return False
        return True

    def unavailable_message(self) -> str:
        return (
            "Playwright Chromium is not installed. Run: "
            "pip install playwright && python -m playwright install chromium"
        )

    def run(
        self,
        *,
        original_url: str,
        attack_url: str,
        cookie_header: str | None,
        token: str,
        timeout_ms: int,
        before_attack=None,
        gesture: str | None = None,
    ) -> BrowserRunResult:
        try:
            from playwright.sync_api import Error as PlaywrightError
            from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
            from playwright.sync_api import sync_playwright
        except Exception as exc:
            raise XssBrowserVerificationError(
                "BROWSER_UNAVAILABLE", self.unavailable_message()
            ) from exc

        limitations: list[str] = []
        baseline: list[BrowserVerificationSignal] = []
        attack: list[BrowserVerificationSignal] = []
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True, timeout=30_000)
                context = browser.new_context()
                context.add_init_script(
                    "window.print = function () { alert('print'); };"
                )
                context.set_default_timeout(timeout_ms)
                _add_cookie(context, original_url, cookie_header, limitations)
                current_phase = {"value": BrowserSignalPhase.BASELINE}
                _block_external_requests(
                    context,
                    original_url,
                    baseline,
                    attack,
                    token,
                    current_phase,
                )
                page = context.new_page()
                _wire_signal_handlers(
                    page, BrowserSignalPhase.BASELINE, baseline, token
                )
                page.goto(
                    original_url,
                    wait_until="domcontentloaded",
                    timeout=timeout_ms,
                )
                _settle_browser_page(page, timeout_ms)
                _trigger_common_dom_events(page)
                _collect_passive_signals(
                    page, BrowserSignalPhase.BASELINE, baseline, token
                )
                page.close()
                current_phase["value"] = BrowserSignalPhase.ATTACK
                attack_target = (
                    before_attack() if before_attack is not None else attack_url
                )
                page = context.new_page()
                _wire_signal_handlers(page, BrowserSignalPhase.ATTACK, attack, token)
                page.goto(
                    attack_target, wait_until="domcontentloaded", timeout=timeout_ms
                )
                _settle_browser_page(page, timeout_ms)
                _wait_for_script_loaded_comments(page)
                _trigger_common_dom_events(page)
                _activate_lab_gesture(page, gesture)
                _collect_passive_signals(page, BrowserSignalPhase.ATTACK, attack, token)
                context.close()
                browser.close()
        except PlaywrightTimeoutError:
            limitations.append("browser_timeout")
        except PlaywrightError as exc:
            limitations.append(f"browser_error:{type(exc).__name__}:{str(exc)[:160]}")
        return BrowserRunResult(tuple(baseline), tuple(attack), tuple(limitations))


class BrowserPayloadAttemptExecutor:
    def __init__(
        self,
        browser_runner: BrowserRunner | None = None,
        *,
        timeout_ms: int = 20000,
        http_sender: ActiveHttpSender | None = None,
    ):
        self.browser_runner = browser_runner or PlaywrightBrowserRunner()
        self.http_sender = http_sender or ActiveHttpSender()
        self.timeout_ms = timeout_ms

    def is_available(self) -> bool:
        return self.browser_runner.is_available()

    def unavailable_message(self) -> str:
        return self.browser_runner.unavailable_message()

    def execute(
        self,
        *,
        transaction: HttpTransaction,
        target: NormalizedInput,
        candidate: BrowserPayloadCandidate,
        attempt_number: int,
        render_url: str | None = None,
    ) -> BrowserPayloadExecutionResult:
        token = f"imxss_{secrets.token_hex(8)}"
        rejection = validate_payload_candidate(candidate, target.name)
        attempt = _attempt_from_candidate(attempt_number, candidate, token, rejection)
        if rejection is not None:
            return BrowserPayloadExecutionResult(attempt=attempt)
        payload = materialize_payload(candidate.payload_template, token)
        if target.location == InputLocation.FORM:
            if not render_url:
                raise XssBrowserVerificationError(
                    "BROWSER_UNSUPPORTED_FLOW",
                    "Stored XSS browser verification needs the redirect target "
                    "recorded by the active probe.",
                )

            def before_attack() -> str:
                followed = self.http_sender.send(transaction, target, payload)
                return followed.final_url or render_url

            result = self.browser_runner.run(
                original_url=render_url,
                attack_url=render_url,
                cookie_header=_cookie_header(transaction),
                token=token,
                timeout_ms=self.timeout_ms,
                before_attack=before_attack,
            )
        else:
            attack_url = mutate_query_value(
                transaction.request.url,
                target,
                payload,
            )
            result = self.browser_runner.run(
                original_url=transaction.request.url,
                attack_url=attack_url,
                cookie_header=_cookie_header(transaction),
                token=token,
                timeout_ms=self.timeout_ms,
            )
        attempt.executed = True
        return self._finish_execution(
            attempt, result, token, attempt_number, candidate.payload_id
        )

    def execute_lab(
        self,
        *,
        transaction: HttpTransaction,
        lab,
        candidate: BrowserPayloadCandidate,
        attempt_number: int,
    ) -> BrowserPayloadExecutionResult:
        token = f"imxss_{secrets.token_hex(8)}"
        rejection = validate_payload_candidate(candidate, lab.parameter)
        attempt = _attempt_from_candidate(attempt_number, candidate, token, rejection)
        if rejection is not None:
            return BrowserPayloadExecutionResult(attempt=attempt)
        payload = materialize_payload(candidate.payload_template, token)
        cookie = _cookie_header(transaction)
        if lab.location == InputLocation.FORM or lab.location == "form":
            page_url = transaction.request.url

            def before_attack() -> str:
                return _post_lab_comment(transaction, lab, payload, cookie) or page_url

            result = self.browser_runner.run(
                original_url=page_url,
                attack_url=page_url,
                cookie_header=cookie,
                token=token,
                timeout_ms=self.timeout_ms,
                before_attack=before_attack,
                gesture=lab.gesture,
            )
        else:
            attack_url = set_query_param(
                transaction.request.url, lab.parameter, payload
            )
            result = self.browser_runner.run(
                original_url=transaction.request.url,
                attack_url=attack_url,
                cookie_header=cookie,
                token=token,
                timeout_ms=self.timeout_ms,
                gesture=lab.gesture,
            )
        attempt.executed = True
        return self._finish_execution(
            attempt, result, token, attempt_number, candidate.payload_id
        )

    def _finish_execution(
        self, attempt, result, token: str, attempt_number: int, payload_id: str
    ) -> BrowserPayloadExecutionResult:
        return BrowserPayloadExecutionResult(
            attempt=attempt,
            baseline_signals=tuple(
                _signals_for_attempt(
                    result.baseline_signals,
                    BrowserSignalPhase.BASELINE,
                    token,
                    attempt_number,
                    payload_id,
                )
            ),
            attack_signals=tuple(
                _signals_for_attempt(
                    result.attack_signals,
                    BrowserSignalPhase.ATTACK,
                    token,
                    attempt_number,
                    payload_id,
                )
            ),
            limitations=result.limitations,
            accepted=True,
            executed=True,
            confirmed=_confirmed(result.baseline_signals, result.attack_signals, token),
        )


class XssBrowserVerificationService:
    def __init__(
        self,
        active_service: XssActiveService,
        *,
        payload_generator: BrowserPayloadGenerator | None = None,
        browser_runner: BrowserRunner | None = None,
        payload_executor: BrowserPayloadAttemptExecutor | None = None,
        llm_client_factory=None,
        normalizer: HttpNormalizer | None = None,
        timeout_ms: int = 20000,
        max_jobs: int = 100,
    ):
        if payload_generator is None and llm_client_factory is not None:
            payload_generator = QwenBrowserPayloadGenerator(llm_client_factory)
        self.active_service = active_service
        self.payload_generator = payload_generator
        self.payload_executor = payload_executor or BrowserPayloadAttemptExecutor(
            browser_runner,
            timeout_ms=timeout_ms,
        )
        self.browser_runner = self.payload_executor.browser_runner
        self.normalizer = normalizer or HttpNormalizer()
        self.timeout_ms = timeout_ms
        self.max_jobs = max_jobs
        self._lock = threading.RLock()
        self._jobs: dict[str, BrowserVerificationResponse] = {}
        self.bypass_service = None
        self._confirm_payloads: dict[str, BrowserPayloadCandidate] = {}
        self._bypass_runs: dict[str, str] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="xss-browser-verify"
        )

    def start(
        self,
        request: BrowserVerificationStartRequest,
        confirm_payload: BrowserPayloadCandidate | None = None,
    ) -> BrowserVerificationResponse:
        if not request.user_confirmed:
            raise XssBrowserVerificationError(
                "BROWSER_VERIFY_CONFIRMATION_REQUIRED",
                "Browser verification requires explicit user confirmation.",
            )
        active_run = self.active_service.get_run(request.source_active_run_id)
        transaction = self.active_service.get_transaction_for_run(
            request.source_active_run_id
        )
        target = self._preflight(
            active_run,
            transaction,
            request.candidate_id,
            after_bypass=confirm_payload is not None,
        )
        now = _now()
        verification = BrowserVerificationResponse(
            verification_id=str(uuid4()),
            source_active_run_id=request.source_active_run_id,
            source_plan_id=active_run.plan_id,
            candidate_id=request.candidate_id,
            state=BrowserVerificationState.QUEUED,
            mode=request.mode,
            target_parameter=target.name,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._jobs[verification.verification_id] = verification
            if confirm_payload is not None:
                self._confirm_payloads[verification.verification_id] = confirm_payload
            if request.bypass_run_id:
                self._bypass_runs[verification.verification_id] = request.bypass_run_id
            self._trim_jobs()
        self._executor.submit(self._execute, verification.verification_id)
        return self.get(verification.verification_id)

    def get(self, verification_id: str) -> BrowserVerificationResponse:
        with self._lock:
            verification = self._jobs.get(verification_id)
            if verification is None:
                raise XssBrowserVerificationError(
                    "BROWSER_VERIFY_NOT_FOUND", "Browser verification job not found."
                )
            return BrowserVerificationResponse.model_validate(verification.model_dump())

    def _execute(self, verification_id: str) -> None:
        try:
            self._set_state(verification_id, BrowserVerificationState.RUNNING)
            job = self.get(verification_id)
            active_run = self.active_service.get_run(job.source_active_run_id)
            transaction = self.active_service.get_transaction_for_run(
                job.source_active_run_id
            )
            target = self._preflight(
                active_run,
                transaction,
                job.candidate_id,
                after_bypass=self._confirm_payloads.get(verification_id) is not None,
            )
            payload = self._confirm_payloads.get(verification_id)
            if payload is not None:
                self._execute_confirm_payload(
                    verification_id, transaction, target, active_run, payload
                )
                return
            sheet = self._try_lab_sheet(verification_id, transaction)
            if sheet is True:
                return
            if _comment_form_without_risky_context(active_run, transaction):
                self._complete(
                    verification_id,
                    BrowserVerificationVerdict.NOT_CONFIRMED,
                    0.55,
                    limitations=(
                        ["no_execution_signal_observed"]
                        if sheet is False
                        else ["stored_form_unmatched"]
                    ),
                )
                return
            if not browser_flow_supported(
                transaction.request.method.upper(),
                target.location,
                stored_render_url(active_run),
            ):
                raise XssBrowserVerificationError(
                    "BROWSER_UNSUPPORTED_FLOW",
                    "Browser verification supports GET query reflection, or a POST "
                    "form whose active probe followed a redirect to the stored page.",
                )
            render_url = stored_render_url(active_run)
            if not self.payload_executor.is_available():
                self._complete(
                    verification_id,
                    BrowserVerificationVerdict.BROWSER_UNAVAILABLE,
                    0.0,
                    limitations=["browser_unavailable"],
                    error=self.payload_executor.unavailable_message(),
                )
                return
            if self.payload_generator is None:
                self._fail(
                    verification_id,
                    "No Qwen payload generator is configured.",
                )
                return
            payload_generation_limitations: list[str] = []
            prompt_transaction = transaction_for_prompt(
                self.active_service, job.source_active_run_id, transaction
            )
            try:
                qwen_candidates = self.payload_generator.generate(
                    active_run, prompt_transaction
                )[:MAX_PAYLOAD_CANDIDATES]
            except (LLMClientError, ValueError, TypeError, json.JSONDecodeError) as exc:
                qwen_candidates = []
                payload_generation_limitations.append(
                    f"qwen_payload_generation_failed: {exc}"
                )
            accepted_seen = False
            executed_seen = False
            next_attempt_number = 1
            for candidate in qwen_candidates:
                accepted, executed, confirmed, limitations = self._try_candidate(
                    verification_id,
                    transaction,
                    target,
                    candidate,
                    next_attempt_number,
                    render_url,
                )
                next_attempt_number += 1
                accepted_seen = accepted_seen or accepted
                executed_seen = executed_seen or executed
                if confirmed:
                    self._complete(
                        verification_id,
                        BrowserVerificationVerdict.CONFIRMED_XSS,
                        1.0,
                        limitations=[
                            *payload_generation_limitations,
                            *limitations,
                        ],
                    )
                    return
            contexts = [item.context for item in active_run.evidence]
            fallback_candidates = fallback_payload_candidates(target.name, contexts)[
                :MAX_FALLBACK_PAYLOADS
            ]
            for candidate in fallback_candidates:
                if next_attempt_number > MAX_BROWSER_ATTEMPTS:
                    break
                accepted, executed, confirmed, limitations = self._try_candidate(
                    verification_id,
                    transaction,
                    target,
                    candidate,
                    next_attempt_number,
                    render_url,
                )
                next_attempt_number += 1
                accepted_seen = accepted_seen or accepted
                executed_seen = executed_seen or executed
                if confirmed:
                    self._complete(
                        verification_id,
                        BrowserVerificationVerdict.CONFIRMED_XSS,
                        1.0,
                        limitations=[
                            *payload_generation_limitations,
                            *limitations,
                        ],
                    )
                    return
            if accepted_seen and executed_seen:
                self._complete(
                    verification_id,
                    BrowserVerificationVerdict.NOT_CONFIRMED,
                    0.6,
                    limitations=[
                        *payload_generation_limitations,
                        "no_execution_signal_observed",
                    ],
                )
                return
            self._complete(
                verification_id,
                BrowserVerificationVerdict.PAYLOAD_REJECTED_BY_POLICY,
                0.0,
                limitations=[
                    *payload_generation_limitations,
                    "all_payloads_rejected_by_policy",
                ],
            )
        except XssBrowserVerificationError as exc:
            if exc.code == "BROWSER_UNSUPPORTED_FLOW":
                self._complete(
                    verification_id,
                    BrowserVerificationVerdict.UNSUPPORTED_BROWSER_FLOW,
                    0.0,
                    limitations=["unsupported_browser_flow"],
                    error=str(exc),
                )
                return
            self._fail(verification_id, str(exc))
        except (LLMClientError, ValueError, TypeError, json.JSONDecodeError) as exc:
            self._fail(verification_id, f"Payload generation failed: {exc}")
        except Exception as exc:
            self._fail(verification_id, f"Browser verification failed: {exc}")

    def _try_lab_sheet(
        self, verification_id: str, transaction: HttpTransaction
    ) -> bool | None:
        """True when the lab payload confirmed, False when it ran, None when no lab matched."""
        lab = _resolve_lab(transaction)
        if lab is None:
            return None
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
        result = self.payload_executor.execute_lab(
            transaction=transaction,
            lab=lab,
            candidate=candidate,
            attempt_number=1,
        )
        self._record_execution_result(verification_id, result)
        if not result.confirmed:
            return False
        self._complete(
            verification_id,
            BrowserVerificationVerdict.CONFIRMED_XSS,
            1.0,
            limitations=[f"lab_sheet:{lab.lab_id}"],
        )
        return True

    def _try_candidate(
        self,
        verification_id: str,
        transaction: HttpTransaction,
        target: NormalizedInput,
        candidate: BrowserPayloadCandidate,
        attempt_number: int,
        render_url: str | None = None,
    ) -> tuple[bool, bool, bool, list[str]]:
        result = self.payload_executor.execute(
            transaction=transaction,
            target=target,
            candidate=candidate,
            attempt_number=attempt_number,
            render_url=render_url,
        )
        self._record_execution_result(verification_id, result)
        return (
            result.accepted,
            result.executed,
            result.confirmed,
            list(result.limitations),
        )

    def _gate(
        self,
        active_run: XssActiveRunResponse,
        transaction: HttpTransaction,
        candidate_id: str,
    ) -> NormalizedInput:
        target = self._preflight(active_run, transaction, candidate_id)
        if not browser_flow_supported(
            transaction.request.method.upper(),
            target.location,
            stored_render_url(active_run),
        ):
            raise XssBrowserVerificationError(
                "BROWSER_UNSUPPORTED_FLOW",
                "Browser verification supports GET query reflection, or a POST "
                "form whose active probe followed a redirect to the stored page.",
            )
        return target

    def _preflight(
        self,
        active_run: XssActiveRunResponse,
        transaction: HttpTransaction,
        candidate_id: str,
        after_bypass: bool = False,
    ) -> NormalizedInput:
        if active_run.state != ActiveRunState.COMPLETED:
            raise XssBrowserVerificationError(
                "ACTIVE_RUN_NOT_COMPLETED",
                "Browser verification requires a completed ACTIVE-01 run.",
            )
        if active_run.result is None:
            raise XssBrowserVerificationError(
                "ACTIVE_RUN_NOT_VERIFIABLE",
                "Active run has no result to verify.",
            )
        if not after_bypass:
            if (
                active_run.result.final_classification
                not in _BROWSER_CONFIRM_CLASSIFICATIONS
            ):
                raise XssBrowserVerificationError(
                    "ACTIVE_RUN_NOT_VERIFIABLE",
                    "This active result cannot enter browser verification.",
                )
            if active_run.evidence_summary.verification_status != "passed":
                raise XssBrowserVerificationError(
                    "ACTIVE_RUN_NOT_VERIFIABLE",
                    "ACTIVE-01 fresh-token verification must pass first.",
                )
        if active_run.selected_candidate.candidate_id != candidate_id:
            raise XssBrowserVerificationError(
                "CANDIDATE_NOT_IN_ACTIVE_RUN",
                "Candidate does not belong to the source active run.",
            )
        target = self._selected_input(transaction, active_run)
        return target

    def _execute_confirm_payload(
        self,
        verification_id: str,
        transaction: HttpTransaction,
        target: NormalizedInput,
        active_run: XssActiveRunResponse,
        payload: BrowserPayloadCandidate,
    ) -> None:
        if not self.payload_executor.is_available():
            self._complete(
                verification_id,
                BrowserVerificationVerdict.BROWSER_UNAVAILABLE,
                0.0,
                limitations=["browser_unavailable"],
                error=self.payload_executor.unavailable_message(),
            )
            return
        render_url = stored_render_url(active_run)
        lab = _resolve_lab(transaction)
        if (
            payload.payload_source == "lab_sheet"
            and lab is not None
            and lab.parameter == target.name
        ):
            result = self.payload_executor.execute_lab(
                transaction=transaction,
                lab=lab,
                candidate=payload,
                attempt_number=1,
            )
        else:
            result = self.payload_executor.execute(
                transaction=transaction,
                target=target,
                candidate=payload,
                attempt_number=1,
                render_url=render_url,
            )
        self._record_execution_result(verification_id, result)
        if result.confirmed:
            self._complete(
                verification_id,
                BrowserVerificationVerdict.CONFIRMED_XSS,
                1.0,
                limitations=["bypass_payload_confirmed"],
            )
            self._record_bypass_confirmation(verification_id, True)
            return
        self._complete(
            verification_id,
            BrowserVerificationVerdict.NOT_CONFIRMED,
            0.6,
            limitations=["bypass_payload_not_confirmed"],
        )
        self._record_bypass_confirmation(verification_id, False)

    def _record_bypass_confirmation(
        self, verification_id: str, confirmed: bool
    ) -> None:
        bypass_run_id = self._bypass_runs.get(verification_id)
        recorder = getattr(self, "bypass_service", None)
        if not bypass_run_id or recorder is None:
            return
        recorder.record_browser_confirmation(bypass_run_id, confirmed)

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
            if candidate.path not in {None, field.form_action}:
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
        raise XssBrowserVerificationError(
            "ACTIVE_INPUT_NOT_FOUND", "Selected input no longer matches."
        )

    def _append_attempt(
        self, verification_id: str, attempt: BrowserPayloadAttempt
    ) -> None:
        with self._lock:
            job = self._jobs[verification_id]
            job.payload_attempts.append(attempt)
            job.updated_at = _now()

    def _record_execution_result(
        self,
        verification_id: str,
        result: BrowserPayloadExecutionResult,
    ) -> None:
        with self._lock:
            job = self._jobs[verification_id]
            job.payload_attempts.append(result.attempt)
            job.baseline_signals.extend(result.baseline_signals)
            job.attack_signals.extend(result.attack_signals)
            for limitation in result.limitations:
                if limitation not in job.limitations:
                    job.limitations.append(limitation)
            job.updated_at = _now()

    def _record_run_result(
        self,
        verification_id: str,
        result: BrowserRunResult,
        attempt_number: int,
        token: str,
    ) -> None:
        with self._lock:
            job = self._jobs[verification_id]
            payload_id = ""
            for attempt in job.payload_attempts:
                if attempt.attempt_number == attempt_number:
                    attempt.executed = True
                    payload_id = attempt.payload_id
                    break
            job.baseline_signals.extend(
                _signals_for_attempt(
                    result.baseline_signals,
                    BrowserSignalPhase.BASELINE,
                    token,
                    attempt_number,
                    payload_id,
                )
            )
            job.attack_signals.extend(
                _signals_for_attempt(
                    result.attack_signals,
                    BrowserSignalPhase.ATTACK,
                    token,
                    attempt_number,
                    payload_id,
                )
            )
            for limitation in result.limitations:
                if limitation not in job.limitations:
                    job.limitations.append(limitation)
            job.updated_at = _now()

    def _complete(
        self,
        verification_id: str,
        verdict: BrowserVerificationVerdict,
        confidence: float,
        *,
        limitations: list[str] | None = None,
        error: str | None = None,
    ) -> None:
        with self._lock:
            job = self._jobs[verification_id]
            job.state = BrowserVerificationState.COMPLETED
            job.verdict = verdict
            job.confidence = confidence
            job.error = error
            for limitation in limitations or []:
                if limitation not in job.limitations:
                    job.limitations.append(limitation)
            job.evidence = [_evidence_from_job(job)]
            job.updated_at = _now()

    def _fail(self, verification_id: str, message: str) -> None:
        with self._lock:
            job = self._jobs[verification_id]
            job.state = BrowserVerificationState.FAILED
            job.verdict = BrowserVerificationVerdict.INCONCLUSIVE
            job.error = message
            job.updated_at = _now()

    def _set_state(self, verification_id: str, state: BrowserVerificationState) -> None:
        with self._lock:
            job = self._jobs[verification_id]
            job.state = state
            job.updated_at = _now()

    def _trim_jobs(self) -> None:
        if len(self._jobs) <= self.max_jobs:
            return
        ordered = sorted(self._jobs.values(), key=lambda item: item.created_at)
        for job in ordered[: len(self._jobs) - self.max_jobs]:
            self._jobs.pop(job.verification_id, None)


def parse_browser_payload_candidates(raw: str) -> list[BrowserPayloadCandidate]:
    payload = json.loads(raw)
    values = payload.get("candidate_payloads")
    if not isinstance(values, list):
        raise ValueError("candidate_payloads must be a list")
    candidates: list[BrowserPayloadCandidate] = []
    for item in values[:MAX_PAYLOAD_CANDIDATES]:
        if not isinstance(item, dict):
            raise ValueError("candidate payload must be an object")
        expected_signal = BrowserSignalType(item["expected_signal"])
        if expected_signal not in EXECUTION_SIGNALS:
            raise ValueError("expected_signal must be an execution-level signal")
        candidates.append(
            BrowserPayloadCandidate(
                payload_id=str(item["payload_id"]),
                target_parameter=str(item["target_parameter"]),
                payload_template=str(item["payload_template"]),
                context_assumption=str(item.get("context_assumption", "")),
                required_encoding=str(item.get("required_encoding", "")),
                expected_signal=expected_signal,
                rationale=str(item.get("rationale", "")),
            )
        )
    return candidates


def filter_valid_qwen_candidates(
    candidates: list[BrowserPayloadCandidate] | tuple[BrowserPayloadCandidate, ...],
    expected_parameter: str,
) -> list[BrowserPayloadCandidate]:
    return [
        candidate
        for candidate in candidates
        if validate_payload_candidate(candidate, expected_parameter) is None
    ]


def fallback_payload_candidates(
    target_parameter: str, contexts: list[str] | None = None
) -> list[BrowserPayloadCandidate]:
    context = (contexts or ["UNKNOWN"])[0]
    return [
        BrowserPayloadCandidate(
            payload_id=(
                "fallback_catalog_family"
                if index == 0
                else f"fallback_catalog_family_{index + 1}"
            ),
            target_parameter=target_parameter,
            payload_template=template,
            context_assumption=context[:80],
            required_encoding="url_component",
            expected_signal=BrowserSignalType.DIALOG_MARKER,
            rationale="Catalog family chosen from the correlator hint.",
            payload_source="fallback",
        )
        for index, template in enumerate(
            fallback_templates(contexts, MAX_FALLBACK_PAYLOADS)
        )
    ]


def validate_payload_candidate(
    candidate: BrowserPayloadCandidate, expected_parameter: str
) -> str | None:
    if candidate.target_parameter != expected_parameter:
        return "TARGET_PARAMETER_MISMATCH"
    if candidate.expected_signal not in EXECUTION_SIGNALS:
        return "EXPECTED_SIGNAL_NOT_ALLOWED"
    if len(candidate.payload_template) > MAX_PAYLOAD_CHARS:
        return "PAYLOAD_TOO_LONG"
    if candidate.payload_source != "lab_sheet" and not payload_matches_catalog(
        candidate.payload_template
    ):
        return "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"
    return None


def mutate_query_value(url: str, target: NormalizedInput, payload: str) -> str:
    split = urlsplit(url)
    pairs = parse_qsl(split.query, keep_blank_values=True)
    updated: list[tuple[str, str]] = []
    seen = 0
    changed = False
    for name, value in pairs:
        if name == target.name:
            seen += 1
            if seen == target.occurrence:
                updated.append((name, payload))
                changed = True
                continue
        updated.append((name, value))
    if not changed:
        raise XssBrowserVerificationError(
            "ACTIVE_INPUT_NOT_FOUND", "Selected query input was not found."
        )
    return urlunsplit(split._replace(query=urlencode(updated, doseq=True)))


def _attempt_from_candidate(
    attempt_number: int,
    candidate: BrowserPayloadCandidate,
    token: str,
    rejection: str | None,
) -> BrowserPayloadAttempt:
    materialized = materialize_payload(candidate.payload_template, token)
    return BrowserPayloadAttempt(
        attempt_number=attempt_number,
        payload_id=candidate.payload_id,
        payload_source=candidate.payload_source,
        target_parameter=candidate.target_parameter,
        expected_signal=candidate.expected_signal,
        payload_template_preview=_preview(candidate.payload_template),
        payload_hash=hashlib.sha256(materialized.encode("utf-8")).hexdigest(),
        encoded_payload_preview=_preview(materialized),
        policy_status=(
            BrowserPayloadPolicyStatus.REJECTED
            if rejection
            else BrowserPayloadPolicyStatus.ACCEPTED
        ),
        reject_reason=rejection,
    )


def _confirmed(
    baseline: tuple[BrowserVerificationSignal, ...],
    attack: tuple[BrowserVerificationSignal, ...],
    token: str,
) -> bool:
    del token

    def dialog(items: tuple[BrowserVerificationSignal, ...]) -> bool:
        return any(
            item.observed and item.signal_type == BrowserSignalType.DIALOG_MARKER
            for item in items
        )

    return dialog(attack) and not dialog(baseline)


def _wire_signal_handlers(page, phase, bucket, token: str) -> None:
    page.on(
        "console",
        lambda message: _append_signal(
            bucket,
            phase,
            BrowserSignalType.CONSOLE_MARKER,
            token,
            token in message.text,
            "console",
            message.text,
        ),
    )
    page.on(
        "dialog",
        lambda dialog: (
            _append_signal(
                bucket,
                phase,
                BrowserSignalType.DIALOG_MARKER,
                token,
                dialog.type in {"alert", "confirm", "prompt"},
                "dialog",
                dialog.message,
            ),
            dialog.dismiss(),
        ),
    )
    page.on(
        "pageerror",
        lambda error: _append_signal(
            bucket,
            phase,
            BrowserSignalType.PAGE_ERROR,
            token,
            token in str(error),
            "pageerror",
            str(error),
        ),
    )


def _settle_browser_page(page, timeout_ms: int) -> None:
    # domcontentloaded can fire before broken-image onerror or SVG onload handlers.
    # Give browser-managed event handlers a short bounded window before reading
    # passive window/DOM signals or closing the page.
    settle_ms = min(max(timeout_ms // 5, 500), 1500)
    try:
        page.wait_for_load_state("load", timeout=settle_ms)
    except Exception:
        pass
    try:
        page.wait_for_timeout(settle_ms)
    except Exception:
        pass


def _wait_for_script_loaded_comments(page) -> None:
    """Stored comments arrive on a later request and are written into the page."""
    try:
        if "loadComments" not in (page.content() or ""):
            return
        page.wait_for_function(
            """() => {
                const node = document.querySelector('#user-comments');
                if (!node) return false;
                return node.querySelector('section, img, p, table') !== null;
            }""",
            timeout=5000,
        )
    except Exception:
        return


def _activate_lab_gesture(page, gesture: str | None) -> None:
    if gesture not in {"click_back", "click_author"}:
        return
    selector = "#backLink" if gesture == "click_back" else 'a[href^="javascript:"]'
    try:
        if gesture == "click_back":
            page.wait_for_function(
                """() => {
                    const link = document.querySelector('#backLink');
                    return !!link && (link.getAttribute('href') || '').startsWith('javascript:');
                }""",
                timeout=3000,
            )
        href = page.locator(selector).first.get_attribute("href") or ""
        if href.startswith("javascript:"):
            page.evaluate(href.removeprefix("javascript:"))
    except Exception:
        return


def _comment_form_without_risky_context(
    active_run: XssActiveRunResponse, transaction: HttpTransaction
) -> bool:
    """A stored comment page whose probed parameter never showed a raw risky context."""
    html = transaction.response.body or "" if transaction.response else ""
    if not (_has_control(html, "comment") and _has_control(html, "csrf")):
        return False
    summary = active_run.evidence_summary
    return summary is None or summary.structural_status != "risky_context_observed"


def _resolve_lab(transaction: HttpTransaction):
    html = transaction.response.body or ""
    url = transaction.request.url
    cookie = _cookie_header(transaction)
    headers = {"Cookie": cookie} if cookie else {}

    def fetch(target: str) -> str:
        try:
            response = httpx.get(
                target, headers=headers, timeout=8, follow_redirects=True
            )
            return response.text
        except Exception:
            return ""

    def post_comment(page_html: str, comment: str, website: str) -> str:
        landed = _post_rendered_comment(url, page_html, comment, website, cookie)
        if not landed:
            return ""
        try:
            response = httpx.get(
                landed, headers=headers, timeout=8, follow_redirects=True
            )
            return response.text
        except Exception:
            return ""

    try:
        return resolve_page(url, html, fetch, post_comment)
    except Exception:
        return None


def _post_lab_comment(
    transaction: HttpTransaction, lab, payload: str, cookie: str | None
) -> str:
    comment = payload if lab.form_field == "comment" else "hello"
    website = payload if lab.form_field == "website" else "http://example.com/"
    return _post_rendered_comment(
        transaction.request.url,
        transaction.response.body or "",
        comment,
        website,
        cookie,
    )


def _post_rendered_comment(
    url: str, html: str, comment: str, website: str, cookie: str | None
) -> str:
    landed = _submit_comment(url, html, comment, website, cookie)
    if _page_has_comment(landed, comment, cookie):
        return landed
    fresh_html, fresh_cookie = _reload_comment_form(url, cookie)
    if not hidden_value(fresh_html, "csrf") or not hidden_value(fresh_html, "postId"):
        return landed
    return _submit_comment(url, fresh_html, comment, website, fresh_cookie)


def _submit_comment(
    url: str, html: str, comment: str, website: str, cookie: str | None
) -> str:
    csrf = hidden_value(html, "csrf")
    post_id = hidden_value(html, "postId")
    if not csrf or not post_id:
        return url
    origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    headers = {"Cookie": cookie} if cookie else {}
    try:
        response = httpx.post(
            origin + "/post/comment",
            data={
                "csrf": csrf,
                "postId": post_id,
                "comment": comment,
                "name": "im",
                "email": "im@example.com",
                "website": website,
            },
            headers=headers,
            timeout=15,
            follow_redirects=True,
        )
    except Exception:
        return url
    href = blog_back_href(response.text)
    if href:
        return urljoin(str(getattr(response, "url", url)), href)
    return url


def _page_has_comment(landed: str, comment: str, cookie: str | None) -> bool:
    if not landed or not comment:
        return False
    headers = {"Cookie": cookie} if cookie else {}
    try:
        response = httpx.get(landed, headers=headers, timeout=15, follow_redirects=True)
    except Exception:
        return False
    return _comment_landed(getattr(response, "text", "") or "", comment)


def _reload_comment_form(url: str, cookie: str | None) -> tuple[str, str | None]:
    headers = {"Cookie": cookie} if cookie else {}
    try:
        response = httpx.get(url, headers=headers, timeout=15, follow_redirects=True)
    except Exception:
        return "", cookie
    fresh_cookie = merge_cookie(cookie, _response_set_cookies(response))
    return getattr(response, "text", "") or "", fresh_cookie


def _comment_landed(html: str, comment: str) -> bool:
    if comment in html:
        return True
    encoded = comment.replace("<", "&lt;").replace(">", "&gt;")
    return encoded != comment and encoded in html


def _response_set_cookies(response: object) -> list[str]:
    headers = getattr(response, "headers", None)
    if headers is None:
        return []
    getter = getattr(headers, "get_list", None)
    if getter is not None:
        return list(getter("set-cookie"))
    value = headers.get("set-cookie") if hasattr(headers, "get") else None
    return [value] if value else []


def _trigger_common_dom_events(page) -> None:
    # Some XSS contexts execute only after user interaction, for example
    # attribute-boundary payloads such as " onmouseover=... . Headless checks
    # should exercise those common events before deciding that a reflected marker
    # is DOM-only.
    try:
        page.evaluate(
            """
            () => {
              const elements = Array.from(document.querySelectorAll('*')).slice(0, 250);
              for (const element of elements) {
                try {
                  if (typeof element.scrollIntoView === 'function') {
                    element.scrollIntoView({block: 'center', inline: 'center'});
                  }
                } catch (error) {}
                try {
                  if (typeof element.focus === 'function') {
                    element.focus({preventScroll: true});
                  }
                } catch (error) {}
                for (const eventName of ['mouseover', 'mouseenter', 'mousemove', 'pointerover']) {
                  try {
                    element.dispatchEvent(new MouseEvent(eventName, {
                      bubbles: true,
                      cancelable: true,
                      view: window
                    }));
                  } catch (error) {}
                }
                try {
                  element.dispatchEvent(new Event('focus', {
                    bubbles: true,
                    cancelable: true
                  }));
                } catch (error) {}
              }
            }
            """
        )
        page.wait_for_timeout(250)
    except Exception:
        pass


def _collect_passive_signals(page, phase, bucket, token: str) -> None:
    try:
        window_value = page.evaluate("() => window.__IM_XSS_TOKEN__ || ''")
    except Exception:
        window_value = ""
    _append_signal(
        bucket,
        phase,
        BrowserSignalType.WINDOW_MARKER,
        token,
        window_value == token,
        "window",
        str(window_value),
    )
    try:
        dom_text = page.evaluate(
            "() => document.documentElement ? document.documentElement.innerHTML : ''"
        )
    except Exception:
        dom_text = ""
    _append_signal(
        bucket,
        phase,
        BrowserSignalType.DOM_MARKER,
        token,
        token in dom_text,
        "dom",
        _preview(str(dom_text), 200),
    )


def _block_external_requests(
    context, original_url, baseline, attack, token: str, current_phase
) -> None:
    allowed = _origin(original_url)

    def handle(route):
        request_url = route.request.url
        phase = current_phase["value"]
        bucket = attack if phase == BrowserSignalPhase.ATTACK else baseline
        if _origin(request_url) != allowed:
            signal_type = (
                BrowserSignalType.EXTERNAL_NAVIGATION_BLOCKED
                if route.request.is_navigation_request()
                else BrowserSignalType.EXTERNAL_REQUEST_BLOCKED
            )
            _append_signal(
                bucket,
                phase,
                signal_type,
                token,
                True,
                "network",
                request_url,
            )
            route.abort()
            return
        route.continue_()

    context.route("**/*", handle)


def _append_signal(
    bucket: list[BrowserVerificationSignal],
    phase: BrowserSignalPhase,
    signal_type: BrowserSignalType,
    token: str,
    observed: bool,
    source: str,
    excerpt: str,
    *,
    attempt_number: int | None = None,
    payload_id: str | None = None,
    notes: str | None = None,
) -> None:
    bucket.append(
        BrowserVerificationSignal(
            signal_id=str(uuid4()),
            attempt_number=attempt_number,
            payload_id=payload_id,
            phase=phase,
            signal_type=signal_type,
            token=token,
            observed=observed,
            source=source,
            excerpt=_preview(excerpt, 500),
            notes=notes,
        )
    )


def _signals_for_attempt(
    signals: tuple[BrowserVerificationSignal, ...],
    phase: BrowserSignalPhase,
    token: str,
    attempt_number: int,
    payload_id: str,
) -> list[BrowserVerificationSignal]:
    tagged = [
        item.model_copy(
            update={
                "attempt_number": item.attempt_number or attempt_number,
                "payload_id": item.payload_id or payload_id,
            }
        )
        for item in signals
    ]
    for signal_type, source in (
        (BrowserSignalType.CONSOLE_MARKER, "console"),
        (BrowserSignalType.WINDOW_MARKER, "window"),
        (BrowserSignalType.DIALOG_MARKER, "dialog"),
    ):
        if any(item.signal_type == signal_type for item in tagged):
            continue
        _append_signal(
            tagged,
            phase,
            signal_type,
            token,
            False,
            source,
            "",
            attempt_number=attempt_number,
            payload_id=payload_id,
            notes="checked_no_marker",
        )
    return tagged


def _add_cookie(context, url: str, cookie_header: str | None, limitations: list[str]):
    if not cookie_header:
        return
    split = urlsplit(url)
    cookies = []
    try:
        for part in cookie_header.split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name:
                cookies.append(
                    {
                        "name": name,
                        "value": value,
                        "domain": split.hostname or "",
                        "path": "/",
                        "secure": split.scheme == "https",
                    }
                )
        if cookies:
            context.add_cookies(cookies)
    except Exception:
        limitations.append("cookie_replay_failed")
        limitations.append("verification_ran_without_cookie")


def _cookie_header(transaction: HttpTransaction) -> str | None:
    for header in header_entries(transaction.request):
        if header.name.lower() == "cookie":
            return header.value
    return None


def _evidence_from_job(
    job: BrowserVerificationResponse,
) -> BrowserVerificationEvidence:
    observed = [
        item.signal_id
        for item in [*job.baseline_signals, *job.attack_signals]
        if item.observed
    ]
    reason = _browser_verdict_reason(job)
    return BrowserVerificationEvidence(
        evidence_id=str(uuid4()),
        signal_ids=observed,
        summary=f"Browser verification verdict: {job.verdict or 'unknown'}",
        details=(
            f"payload_attempts={len(job.payload_attempts)} "
            f"baseline_signals={len(job.baseline_signals)} "
            f"attack_signals={len(job.attack_signals)} "
            f"reason={reason}"
        ),
    )


def _browser_verdict_reason(job: BrowserVerificationResponse) -> str:
    baseline_execution = any(
        item.observed and item.signal_type in EXECUTION_SIGNALS
        for item in job.baseline_signals
    )
    attack_execution = any(
        item.observed and item.signal_type in EXECUTION_SIGNALS
        for item in job.attack_signals
    )
    attack_dom = any(
        item.observed and item.signal_type == BrowserSignalType.DOM_MARKER
        for item in job.attack_signals
    )
    if attack_execution and not baseline_execution:
        return "attack_execution_signal_observed"
    if attack_dom:
        return "dom_marker_observed_but_no_execution_signal"
    return "no_browser_marker_observed"


def _origin(url: str) -> tuple[str, str, int | None]:
    split = urlsplit(url)
    return (split.scheme, split.hostname or "", split.port)


def _preview(value: str, limit: int = 120) -> str:
    return value if len(value) <= limit else value[:limit] + "..."


def _compact(value: str) -> str:
    return "".join(value.lower().split())


def _now() -> str:
    return datetime.now(UTC).isoformat()

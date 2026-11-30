"""Bounded XXE checks that use only benign, loopback entity callbacks."""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx

from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpRequestData
from app.domain.models.xxe_active import (
    XxeActiveCandidate,
    XxeActivePlanRequest,
    XxeActivePlanResponse,
    XxeActiveRequest,
    XxeActiveRunRequest,
    XxeCancelResponse,
)
from app.services.active_http_transport import (
    active_http_client,
    copy_request_headers,
    session_headers,
)

MAX_XML_CHARS = 128 * 1024
MAX_XML_CANDIDATES = 512
MAX_XML_DEPTH = 128
MAX_TRACKED_PLANS = 256
MAX_RESPONSE_BYTES = 64 * 1024
PLAN_TTL_SECONDS = 600
CALLBACK_TTL_SECONDS = 30
CALLBACK_WAIT_SECONDS = 0.75
RUN_TTL_SECONDS = 60
MAX_TRACKED_RUNS = 256
XML_DTD = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)


class XxeActiveError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass
class _Callback:
    created_at: float
    observed: threading.Event = field(default_factory=threading.Event)


@dataclass
class _ActiveRun:
    created_at: float
    cancelled: threading.Event = field(default_factory=threading.Event)
    running: bool = False
    finished: bool = False


@dataclass(frozen=True)
class _CandidateLocator:
    candidate: XxeActiveCandidate
    child_indices: tuple[int, ...]
    slot: str


@dataclass
class _Plan:
    plan_id: str
    request: HttpRequestData
    candidates: tuple[_CandidateLocator, ...]
    recommended_candidate_id: str
    planner_source: str
    planner_reason: str
    created_at: float
    expires_at: float


class XxeActiveService:
    """Runs baseline + internal entity control + two independent callback probes."""

    def __init__(
        self,
        callback_base_url: str | None = None,
        *,
        timeout_seconds: float = 5.0,
        callback_wait_seconds: float = CALLBACK_WAIT_SECONDS,
        transport: httpx.BaseTransport | None = None,
        llm_client_factory=None,
        plan_ttl_seconds: int = PLAN_TTL_SECONDS,
    ):
        self.callback_base_url = (
            callback_base_url
            or os.getenv("XXE_CALLBACK_BASE_URL", "http://127.0.0.1:8000")
        ).rstrip("/")
        self._validate_callback_base(self.callback_base_url)
        self.timeout_seconds = timeout_seconds
        self.callback_wait_seconds = callback_wait_seconds
        self.transport = transport
        self.llm_client_factory = llm_client_factory
        self.plan_ttl_seconds = plan_ttl_seconds
        self._lock = threading.RLock()
        self._callbacks: dict[str, _Callback] = {}
        self._runs: dict[str, _ActiveRun] = {}
        self._plans: dict[str, _Plan] = {}

    def create_plan(self, request: XxeActivePlanRequest) -> XxeActivePlanResponse:
        root, candidates, _root_name = self._parse_xml_request(request.request)
        del root
        if not candidates:
            raise XxeActiveError(
                "XXE_XML_INPUT_NOT_FOUND", "No XML text location can be tested safely."
            )
        ordered, recommended_id, planner_source, reason = self._plan_candidates(
            candidates
        )
        plan_id = str(uuid4())
        now = time.time()
        plan = _Plan(
            plan_id=plan_id,
            request=request.request,
            candidates=tuple(ordered),
            recommended_candidate_id=recommended_id,
            planner_source=planner_source,
            planner_reason=reason,
            created_at=now,
            expires_at=now + self.plan_ttl_seconds,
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
        return XxeActivePlanResponse(
            plan_id=plan_id,
            expires_in_seconds=self.plan_ttl_seconds,
            candidates=[item.candidate for item in ordered],
            recommended_candidate_id=recommended_id,
            planner_source=planner_source,
            planner_reason=reason,
            request_budget_total=4,
            preview=(
                "The selected XML text location receives one benign internal-entity "
                "control and two independent loopback callback probes after a fresh baseline."
            ),
        )

    def run_plan(self, request: XxeActiveRunRequest) -> Finding:
        if not request.user_confirmed:
            raise XxeActiveError(
                "XXE_CONFIRMATION_REQUIRED",
                "Active XXE testing requires explicit user confirmation.",
            )
        plan = self._plan(request.plan_id)
        if not any(
            item.candidate.candidate_id == request.candidate_id
            for item in plan.candidates
        ):
            raise XxeActiveError(
                "XXE_CANDIDATE_NOT_FOUND", "The selected XML input is not in this plan."
            )
        selected = next(
            item
            for item in plan.candidates
            if item.candidate.candidate_id == request.candidate_id
        )
        if not selected.candidate.testable:
            raise XxeActiveError(
                "XXE_CANDIDATE_UNSUPPORTED",
                selected.candidate.reason
                or "This XML location cannot be tested by the XXE probe.",
            )
        return self.analyze(
            XxeActiveRequest(
                run_id=request.run_id,
                candidate_id=request.candidate_id,
                request=plan.request,
                user_confirmed=True,
            )
        )

    def analyze(self, request: XxeActiveRequest) -> Finding:
        if not request.user_confirmed:
            raise XxeActiveError(
                "XXE_CONFIRMATION_REQUIRED",
                "Active XXE testing requires explicit user confirmation.",
            )
        run_id = self._canonical_run_id(request.run_id)
        run = self._begin_run(run_id)
        try:
            if run.cancelled.is_set():
                return self._cancelled_finding([])
            return self._analyze(request, run)
        finally:
            self._finish_run(run_id, run)

    def cancel(self, run_id: str) -> XxeCancelResponse:
        canonical_id = self._canonical_run_id(run_id)
        self._expire_runs()
        with self._lock:
            run = self._runs.get(canonical_id)
            if run is not None and run.finished:
                return XxeCancelResponse(
                    run_id=canonical_id, cancellation_requested=False
                )
            if run is None:
                run = _ActiveRun(created_at=time.monotonic())
                self._runs[canonical_id] = run
                self._bound_run_count()
            run.cancelled.set()
            return XxeCancelResponse(run_id=canonical_id, cancellation_requested=True)

    def _analyze(self, request: XxeActiveRequest, run: _ActiveRun) -> Finding:
        http_request = request.request
        raw_xml = http_request.body or ""
        root, candidates, root_name = self._parse_xml_request(http_request)
        candidate_id = request.candidate_id or candidates[0].candidate.candidate_id
        locator = next(
            (
                item
                for item in candidates
                if item.candidate.candidate_id == candidate_id
            ),
            None,
        )
        if locator is None:
            raise XxeActiveError(
                "XXE_CANDIDATE_NOT_FOUND", "The selected XML input is not available."
            )
        placeholder = f"IMXXEPLACEHOLDER{secrets.token_hex(8)}"
        target_node = root
        for child_index in locator.child_indices:
            target_node = list(target_node)[child_index]
        if locator.slot == "text":
            target_node.text = placeholder
        else:
            target_node.tail = placeholder
        document = ET.tostring(root, encoding="unicode", short_empty_elements=True)
        if document.count(placeholder) != 1:
            raise XxeActiveError(
                "XXE_XML_INPUT_NOT_FOUND", "Could not prepare the XML probe."
            )
        captured_headers = copy_request_headers(http_request)
        headers = list(captured_headers)
        if not any(name.lower() == "content-type" for name, _ in headers):
            headers.append(("Content-Type", "application/xml; charset=utf-8"))
        elif not any(
            name.lower() == "content-type"
            and "+xml" in value.lower()
            or name.lower() == "content-type"
            and value.split(";", 1)[0].strip().lower()
            in {"application/xml", "text/xml"}
            for name, value in headers
        ):
            raise XxeActiveError(
                "XXE_XML_CONTENT_TYPE_REQUIRED",
                "The request Content-Type must identify an XML document.",
            )

        exchanges: list[tuple[str, int | None, int | None, bool, bool, str | None]] = []
        with active_http_client(self.timeout_seconds, self.transport) as client:
            baseline_headers = session_headers(client, http_request)
            headers = [
                (name, value)
                for name, value in baseline_headers
                if name.lower() != "content-length"
            ]
            if not any(name.lower() == "content-type" for name, _ in headers):
                headers.append(("Content-Type", "application/xml; charset=utf-8"))
            exchanges.append(
                self._send(client, http_request, baseline_headers, raw_xml, "baseline")
            )
            if run.cancelled.is_set():
                return self._cancelled_finding(exchanges)

            control_marker = f"IMXXECONTROL{secrets.token_hex(8)}"
            control_xml = self._document_with_entity(
                document, placeholder, root_name, f'<!ENTITY imxxe "{control_marker}">'
            )
            exchanges.append(
                self._send(
                    client,
                    http_request,
                    headers,
                    control_xml,
                    "internal_control",
                    control_marker,
                )
            )
            if run.cancelled.is_set():
                return self._cancelled_finding(exchanges)

            for probe_number in (1, 2):
                if run.cancelled.is_set():
                    break
                token = secrets.token_hex(16)
                self._register_callback(token)
                callback_url = (
                    f"{self.callback_base_url}/api/v1/xxe/active/callback/{token}"
                )
                probe_xml = self._document_with_entity(
                    document,
                    placeholder,
                    root_name,
                    f'<!ENTITY imxxe SYSTEM "{callback_url}">',
                )
                response = self._send(
                    client,
                    http_request,
                    headers,
                    probe_xml,
                    f"external_probe_{probe_number}",
                    f"IMXXE-{token}",
                )
                self._wait_for_callback(token, run)
                callback_observed = self.callback_observed(token)
                exchanges.append(
                    (
                        response[0],
                        response[1],
                        response[2],
                        callback_observed,
                        response[4],
                        response[5],
                    )
                )
                if run.cancelled.is_set():
                    break

        if run.cancelled.is_set():
            return self._cancelled_finding(exchanges)

        callbacks = sum(1 for exchange in exchanges if exchange[3])
        if callbacks == 2:
            weakness = "XXE — confirmed external entity resolution"
            severity = Severity.MEDIUM
            confidence = 0.95
            explanation = (
                "Both independent, unique loopback callback tokens were requested while "
                "processing the modified XML. This confirms external entity resolution "
                "for this request; no file read or arbitrary command was attempted."
            )
        elif callbacks == 1:
            weakness = "Potential XXE — one external entity callback observed"
            severity = Severity.LOW
            confidence = 0.55
            explanation = (
                "One of two independent callback tokens was requested. This is a signal, "
                "but it is not independently confirmed and may be affected by transient "
                "network or application behavior."
            )
        else:
            weakness = "XXE not confirmed — no callback observed"
            severity = Severity.INFO
            confidence = 0.35
            explanation = (
                "Neither external entity probe reached its unique loopback callback. "
                "This does not prove the application is safe: the parser may block "
                "outbound requests, the callback may be unreachable, or another XXE "
                "variant may be required."
            )

        evidence = self._exchange_evidence(exchanges)
        return Finding(
            weakness=weakness,
            cwe="CWE-611",
            severity=severity,
            confidence=confidence,
            evidence=evidence,
            explanation=explanation,
            recommendation=(
                "Disable external general and parameter entities in the XML parser, reject "
                "DOCTYPE declarations when they are unnecessary, and use a hardened parser."
                if callbacks
                else "Review parser configuration and repeat with a callback endpoint reachable "
                "from the target. Do not interpret missing callbacks as proof of safety."
            ),
        )

    @staticmethod
    def _exchange_evidence(exchanges):
        return [
            Evidence(
                location="HTTP exchange",
                description=(
                    f"Request #{index} {kind}: status={status or 'no response'}, "
                    f"elapsed_ms={elapsed if elapsed is not None else 'n/a'}, "
                    f"internal_marker_observed={marker}, "
                    f"callback_observed={callback}, "
                    f"error={error or 'none'}."
                ),
            )
            for index, (kind, status, elapsed, callback, marker, error) in enumerate(
                exchanges, start=1
            )
        ]

    def _cancelled_finding(self, exchanges) -> Finding:
        return Finding(
            weakness="XXE active check cancelled",
            cwe="CWE-611",
            severity=Severity.INFO,
            confidence=0.0,
            evidence=self._exchange_evidence(exchanges),
            explanation=(
                "The user cancelled the active XXE check. Any evidence shown covers only "
                "the exchanges completed before cancellation; this result is not a safety verdict."
            ),
            recommendation="Start a new authorized check if more evidence is needed.",
        )

    def _parse_xml_request(
        self, request: HttpRequestData
    ) -> tuple[ET.Element, tuple[_CandidateLocator, ...], str]:
        self._validate_target(request)
        raw_xml = request.body or ""
        if not raw_xml.strip() or len(raw_xml) > MAX_XML_CHARS:
            raise XxeActiveError(
                "XXE_XML_BODY_REQUIRED", "Provide an XML request body up to 128 KiB."
            )
        if "\x00" in raw_xml or XML_DTD.search(raw_xml):
            raise XxeActiveError(
                "XXE_EXISTING_DTD_UNSUPPORTED",
                "The request already contains a DTD/entity or unsupported encoding.",
            )
        try:
            root = ET.fromstring(raw_xml)
        except (ET.ParseError, ValueError) as exc:
            raise XxeActiveError(
                "XXE_INVALID_XML", "The request body is not valid XML."
            ) from exc

        content_types = [
            value.split(";", 1)[0].strip().lower()
            for name, value in copy_request_headers(request)
            if name.lower() == "content-type"
        ]
        if content_types and not all(
            "+xml" in value or value in {"application/xml", "text/xml"}
            for value in content_types
        ):
            raise XxeActiveError(
                "XXE_XML_CONTENT_TYPE_REQUIRED",
                "The request Content-Type must identify an XML document.",
            )

        candidates = self._xml_candidates(root)
        serialized = ET.tostring(root, encoding="unicode", short_empty_elements=True)
        root_match = re.match(r"<([A-Za-z_:][A-Za-z0-9_.:-]*)\b", serialized)
        if root_match is None:
            raise XxeActiveError(
                "XXE_INVALID_XML", "Could not identify the XML document root."
            )
        return root, tuple(candidates), root_match.group(1)

    @staticmethod
    def _xml_candidates(root: ET.Element) -> list[_CandidateLocator]:
        candidates: list[_CandidateLocator] = []
        sensitive = re.compile(r"pass|secret|token|auth|credential|api.?key", re.I)
        priority_tags = re.compile(
            r"input|value|query|search|file|url|host|path|command", re.I
        )

        def add(node, child_indices, path, slot, value):
            is_attribute = slot.startswith("attribute:")
            candidate_path = (
                f"{path}/@{slot.removeprefix('attribute:')}"
                if is_attribute
                else f"{path}/{slot}()"
            )
            identity = f"{candidate_path}|{slot}|{child_indices}"
            candidate_id = hashlib.sha256(identity.encode()).hexdigest()[:20]
            tag = XxeActiveService._local_name(node.tag)
            preview = (
                "••••••"
                if sensitive.search(candidate_path) and value
                else "(empty)"
                if not value
                else value[:64]
            )
            candidates.append(
                _CandidateLocator(
                    candidate=XxeActiveCandidate(
                        candidate_id=candidate_id,
                        location=(
                            "XML_ATTRIBUTE"
                            if is_attribute
                            else "XML_TEXT"
                            if slot == "text"
                            else "XML_TAIL"
                        ),
                        path=candidate_path,
                        element=tag,
                        priority="high"
                        if priority_tags.search(candidate_path)
                        else "normal",
                        masked_value_preview=preview,
                        testable=not is_attribute,
                        reason=(
                            "External XML entities cannot be referenced in attribute values; "
                            "this location is listed but not probed."
                            if is_attribute
                            else None
                        ),
                    ),
                    child_indices=child_indices,
                    slot=slot,
                )
            )
            if len(candidates) > MAX_XML_CANDIDATES:
                raise XxeActiveError(
                    "XXE_TOO_MANY_XML_LOCATIONS",
                    f"The XML body contains more than {MAX_XML_CANDIDATES} candidate locations.",
                )

        def walk(node, child_indices, path, depth):
            if depth > MAX_XML_DEPTH:
                raise XxeActiveError(
                    "XXE_XML_TOO_DEEP",
                    f"The XML body exceeds the supported depth of {MAX_XML_DEPTH} elements.",
                )
            children = list(node)
            for attribute, value in node.attrib.items():
                add(node, child_indices, path, f"attribute:{attribute}", value)
            if (node.text is not None and node.text.strip()) or not children:
                add(node, child_indices, path, "text", node.text or "")
            sibling_counts: dict[str, int] = {}
            for index, child in enumerate(children):
                tag = XxeActiveService._local_name(child.tag)
                sibling_counts[tag] = sibling_counts.get(tag, 0) + 1
                child_path = f"{path}/{tag}[{sibling_counts[tag]}]"
                child_indices_next = child_indices + (index,)
                walk(child, child_indices_next, child_path, depth + 1)
                if child.tail is not None and child.tail.strip():
                    add(child, child_indices_next, child_path, "tail", child.tail)

        root_tag = XxeActiveService._local_name(root.tag)
        walk(root, (), f"/{root_tag}[1]", 1)
        return candidates

    @staticmethod
    def _local_name(tag) -> str:
        value = str(tag)
        return value.rsplit("}", 1)[-1].split(":")[-1]

    def _plan_candidates(self, candidates):
        ordered = sorted(
            candidates,
            key=lambda item: (
                not item.candidate.testable,
                item.candidate.priority != "high",
                item.candidate.path,
            ),
        )
        testable = [item for item in ordered if item.candidate.testable]
        if not testable:
            raise XxeActiveError(
                "XXE_XML_INPUT_NOT_FOUND", "No XML text location can be tested safely."
            )
        recommended = testable[0]
        source = "rule"
        reason = "The deterministic planner prioritized XML text locations by tag/path shape."
        if self.llm_client_factory is not None:
            try:
                client = self.llm_client_factory()
                if not isinstance(client, ConstrainedLLMClient):
                    raise TypeError(
                        "The planner client does not support constrained output."
                    )
                choices = testable[:50]
                ids = [item.candidate.candidate_id for item in choices]
                prompt_candidates = [
                    {
                        "candidate_id": item.candidate.candidate_id,
                        "path": item.candidate.path,
                        "priority": item.candidate.priority,
                        "preview": item.candidate.masked_value_preview,
                    }
                    for item in choices
                ]
                prompt = (
                    "Select the XML text location to test first in an explicitly authorized XXE check. "
                    "Choose only a candidate_id from the supplied list. Never invent a payload or claim a vulnerability. "
                    "Prefer text locations likely to be application input; backend probes are fixed and bounded.\n"
                    f"candidates: {json.dumps(prompt_candidates, ensure_ascii=False, separators=(',', ':'))}\n"
                    "Return candidate_id and a short reason."
                )
                schema = {
                    "type": "object",
                    "properties": {
                        "candidate_id": {"type": "string", "enum": ids},
                        "reason": {"type": "string", "maxLength": 240},
                    },
                    "required": ["candidate_id", "reason"],
                    "additionalProperties": False,
                }
                answer = json.loads(client.generate_with_schema(prompt, schema))
                recommended = next(
                    item
                    for item in choices
                    if item.candidate.candidate_id == answer.get("candidate_id")
                )
                ordered = [recommended] + [
                    item for item in ordered if item is not recommended
                ]
                source = "qwen"
                reason = str(answer.get("reason", ""))[:240] or reason
            except Exception:
                source = "rule"
                reason = "Qwen planning was unavailable; the deterministic XML-location ranking was used."
        return ordered, recommended.candidate.candidate_id, source, reason

    def _plan(self, plan_id: str) -> _Plan:
        now = time.time()
        with self._lock:
            self._expire_plans_locked(now)
            plan = self._plans.get(plan_id)
            if plan is None:
                raise XxeActiveError(
                    "XXE_PLAN_NOT_FOUND", "The XXE plan is missing or expired."
                )
            return plan

    def _expire_plans_locked(self, now: float) -> None:
        self._plans = {
            plan_id: plan
            for plan_id, plan in self._plans.items()
            if plan.expires_at >= now
        }

    @staticmethod
    def _document_with_entity(
        document: str, placeholder: str, root_name: str, declaration: str
    ) -> str:
        payload = document.replace(placeholder, "&imxxe;", 1)
        return f"<!DOCTYPE {root_name} [{declaration}]>\n{payload}"

    def _send(self, client, request, headers, body, kind, marker=None):
        started = time.perf_counter()
        try:
            with client.stream(
                request.method.upper(),
                request.url,
                headers=headers,
                content=body.encode("utf-8"),
            ) as response:
                sample = bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    remaining = MAX_RESPONSE_BYTES - len(sample)
                    if remaining <= 0:
                        break
                    sample.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        break
                elapsed = int((time.perf_counter() - started) * 1000)
                marker_seen = bool(
                    marker and marker.encode("utf-8", errors="ignore") in bytes(sample)
                )
                return (
                    kind,
                    response.status_code,
                    elapsed,
                    False,
                    marker_seen,
                    None,
                )
        except (httpx.RequestError, ValueError):
            return (
                kind,
                None,
                int((time.perf_counter() - started) * 1000),
                False,
                False,
                "request_error",
            )

    def _register_callback(self, token: str) -> None:
        self._expire_callbacks()
        with self._lock:
            self._callbacks[token] = _Callback(time.monotonic())

    def observe_callback(self, token: str) -> bool:
        self._expire_callbacks()
        with self._lock:
            callback = self._callbacks.get(token)
            if callback is None:
                return False
            callback.observed.set()
            return True

    def callback_observed(self, token: str) -> bool:
        with self._lock:
            callback = self._callbacks.get(token)
            return bool(callback and callback.observed.is_set())

    def _wait_for_callback(self, token: str, run: _ActiveRun) -> None:
        with self._lock:
            callback = self._callbacks.get(token)
        if callback is not None:
            deadline = time.monotonic() + self.callback_wait_seconds
            while not run.cancelled.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or callback.observed.wait(min(0.05, remaining)):
                    break

    def _begin_run(self, run_id: str) -> _ActiveRun:
        self._expire_runs()
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None and (run.running or run.finished):
                raise XxeActiveError(
                    "XXE_RUN_ALREADY_USED", "This XXE run ID is no longer available."
                )
            if run is None:
                run = _ActiveRun(created_at=time.monotonic())
                self._runs[run_id] = run
                self._bound_run_count()
            run.running = True
            return run

    def _finish_run(self, run_id: str, run: _ActiveRun) -> None:
        with self._lock:
            current = self._runs.get(run_id)
            if current is run:
                run.running = False
                run.finished = True
                run.created_at = time.monotonic()

    def _expire_runs(self) -> None:
        cutoff = time.monotonic() - RUN_TTL_SECONDS
        with self._lock:
            self._runs = {
                run_id: run
                for run_id, run in self._runs.items()
                if run.running or run.created_at >= cutoff
            }

    def _bound_run_count(self) -> None:
        if len(self._runs) <= MAX_TRACKED_RUNS:
            return
        completed = sorted(
            (
                (run.created_at, run_id)
                for run_id, run in self._runs.items()
                if not run.running
            )
        )
        for _, run_id in completed[: len(self._runs) - MAX_TRACKED_RUNS]:
            self._runs.pop(run_id, None)

    @staticmethod
    def _canonical_run_id(run_id: str) -> str:
        try:
            return str(UUID(run_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise XxeActiveError(
                "XXE_RUN_ID_INVALID", "The XXE run ID is invalid."
            ) from exc

    def _expire_callbacks(self) -> None:
        cutoff = time.monotonic() - CALLBACK_TTL_SECONDS
        with self._lock:
            self._callbacks = {
                token: callback
                for token, callback in self._callbacks.items()
                if callback.created_at >= cutoff
            }

    @staticmethod
    def _validate_target(request: HttpRequestData) -> None:
        method = request.method.upper()
        if method not in {"POST", "PUT", "PATCH"}:
            raise XxeActiveError(
                "XXE_HTTP_METHOD_UNSUPPORTED", "XXE checks require POST, PUT, or PATCH."
            )
        try:
            parts = urlsplit(request.url)
            host = (parts.hostname or "").lower()
            port = parts.port
            is_loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
            parts = urlsplit("")
            port = None
        if (
            parts.scheme not in {"http", "https"}
            or not is_loopback
            or parts.username is not None
            or parts.password is not None
            or port == 0
        ):
            raise XxeActiveError(
                "XXE_TARGET_NOT_LOOPBACK",
                "XXE active checks are currently limited to HTTP(S) loopback labs.",
            )

    @staticmethod
    def _validate_callback_base(base_url: str) -> None:
        try:
            parts = urlsplit(base_url)
            host = (parts.hostname or "").lower()
            is_loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
            parts = urlsplit("")
        if (
            parts.scheme != "http"
            or not is_loopback
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            raise ValueError("XXE_CALLBACK_BASE_URL must be a loopback HTTP URL")

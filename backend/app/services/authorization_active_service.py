"""Bounded horizontal IDOR runs. The model selects a candidate; the backend sends it."""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import httpx

from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.authorization_active import (
    AuthorizationCandidate,
    AuthorizationChange,
    AuthorizationConfirmResponse,
    AuthorizationEvidence,
    AuthorizationMutation,
    AuthorizationPlanResponse,
    AuthorizationRequestEvidence,
    AuthorizationResponseEvidence,
    AuthorizationRunResponse,
    AuthorizationRunResult,
    AuthorizationSource,
    AuthorizationVariant,
)
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.rag.authorization_query import (
    build_authorization_observation,
    path_object_references,
)
from app.rag.logic_notes import LogicIndexError
from app.rag.prompt_utils import encode_untrusted
from app.services.authorization_target_policy import target_allowed

_PAIRS = {
    "1337": "1338",
    "2337": "2338",
    "3337": "3338",
    "4337": "4338",
    "5337": "5338",
}
_MARKERS = {
    "1338": "bob-order",
    "2338": "bob-document",
    "3338": "bob-message",
    "4338": "bob-report",
    "5338": "bob-receipt",
}
_OWNERS = {value: "bob" for value in _MARKERS.values()}
_QUERY_NAMES = {"id", "user", "user_id", "account", "filename", "document", "file"}
_RISK = {
    "severity": "medium",
    "cwe": "CWE-639",
    "cvss_score": 6.5,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
}
_MAX_REQUESTS = 10
_MAX_VARIANTS = 5
_MAX_DECISIONS = 2


class AuthorizationActiveError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass
class _Prepared:
    variant: AuthorizationVariant
    marker: str
    owner: str
    confirm_username: bool = False


@dataclass
class _Decision:
    candidate_id: str
    variant_ids: list[str]
    used_logic_ids: list[str]
    hypothesis: str
    reason: str


@dataclass
class _Plan:
    transaction: HttpTransaction
    candidate: AuthorizationCandidate
    prepared: tuple[_Prepared, ...]
    selected_variant_ids: tuple[str, ...]
    used_logic_ids: tuple[str, ...]
    expires_at: float
    decisions: int
    hits: tuple = ()
    decision_reason: str = ""
    model_controlled: bool = False


class AuthorizationActiveService:
    def __init__(
        self,
        sender: httpx.Client | None = None,
        retrieval=None,
        planner=None,
        llm_client_factory=None,
        plan_ttl_seconds: int = 600,
    ):
        self._sender = sender
        self._retrieval = retrieval
        self._planner = planner
        self._llm_client_factory = llm_client_factory
        self._model = None
        self.plan_ttl_seconds = plan_ttl_seconds
        self._plans: dict[str, _Plan] = {}
        self._runs: dict[str, AuthorizationRunResponse] = {}
        self._winners: dict[str, tuple[str, str]] = {}
        self._lock = threading.RLock()
        self._requests_sent = 0

    def create_plan(
        self,
        transaction: HttpTransaction,
        victim_object_reference: str = "",
        victim_marker: str = "",
    ) -> AuthorizationPlanResponse:
        if not target_allowed(transaction):
            raise AuthorizationActiveError(
                "AUTHORIZATION_TARGET_NOT_ALLOWED",
                "Only the local lab or a PortSwigger academy host is allowed.",
            )
        reference = victim_object_reference.strip()
        marker = victim_marker.strip()
        confirm_username = False
        if _academy(transaction) and not reference:
            derived = _derive_academy_reference(transaction, self._http_sender())
            if derived is None:
                raise AuthorizationActiveError(
                    "AUTHORIZATION_EXTERNAL_TEST_REQUIRES_CONTEXT",
                    "This Academy page does not show another user's id.",
                )
            reference, marker, confirm_username = derived
        elif _academy(transaction) and not marker:
            raise AuthorizationActiveError(
                "AUTHORIZATION_EXTERNAL_TEST_REQUIRES_CONTEXT",
                "PortSwigger active testing needs a victim reference and marker.",
            )
        prepared = _prepare(transaction, reference, marker, confirm_username)
        if not prepared:
            raise AuthorizationActiveError(
                "AUTHORIZATION_ACTIVE_NO_CANDIDATE",
                "No allowlisted object-reference mutation is available.",
            )
        hits = tuple(self._hits(transaction))
        noted = None
        if hits and _local(transaction):
            noted = _catalog_from_hits(transaction, hits)
        if noted:
            prepared = noted
        model_notes = noted is not None
        decision_hits = hits if model_notes else ()
        try:
            decision = self._decide(
                transaction,
                prepared,
                decision_hits,
                allow_rule=not (self._uses_model() and model_notes),
            )
            if decision.variant_ids:
                self._validate_decision(decision, prepared, decision_hits)
            elif not (self._uses_model() and model_notes):
                raise AuthorizationActiveError(
                    "AUTHORIZATION_VARIANT_REJECTED",
                    "Active planner selected an invalid variant set.",
                )
        except AuthorizationActiveError:
            if self._planner is not None:
                raise
            if self._uses_model() and model_notes:
                decision = _Decision(
                    candidate_id=prepared[0].candidate_id,
                    variant_ids=[],
                    used_logic_ids=[],
                    hypothesis=prepared[0].hypothesis,
                    reason=(
                        "Qwen did not choose a retrieved note. "
                        "Run Active Agent will ask Qwen again."
                    ),
                )
            else:
                decision = _rule_decision(prepared[0], prepared[1], decision_hits)
                self._validate_decision(decision, prepared, decision_hits)
        candidate = prepared[0]
        selected = tuple(decision.variant_ids[:_MAX_VARIANTS])
        plan_id = str(uuid4())
        record = _Plan(
            transaction=transaction,
            candidate=candidate,
            prepared=tuple(prepared[1]),
            selected_variant_ids=selected,
            used_logic_ids=tuple(decision.used_logic_ids),
            expires_at=time.time() + self.plan_ttl_seconds,
            decisions=1,
            hits=hits if model_notes else (),
            decision_reason=decision.reason,
            model_controlled=self._uses_model() and model_notes,
        )
        with self._lock:
            self._plans[plan_id] = record
        sources = [
            AuthorizationSource(
                logic_id=hit.logic_id,
                category=hit.category,
                source_url=hit.source_url,
                score=hit.score,
                mechanism=hit.text,
            )
            for hit in hits
        ]
        return AuthorizationPlanResponse(
            plan_id=plan_id,
            expires_in_seconds=self.plan_ttl_seconds,
            candidates=[candidate],
            selected_candidate_id=decision.candidate_id,
            selected_variant_ids=list(selected),
            used_logic_ids=list(decision.used_logic_ids),
            hypothesis=decision.hypothesis,
            decision_reason=decision.reason,
            retrieved_sources=sources,
            preview=(
                "Qwen chooses one retrieved note, then Run Active Agent sends that "
                "request. Confirm Execution asks Qwen to replay it and judge "
                "the context."
                if model_notes
                else (
                    "Horizontal IDOR active plan. The backend sends only allowlisted "
                    "object-reference mutations and stops at the first confirmed read."
                )
            ),
        )

    def start_run(
        self, plan_id: str, candidate_id: str, user_confirmed: bool = False
    ) -> AuthorizationRunResponse:
        if not user_confirmed:
            raise AuthorizationActiveError(
                "AUTHORIZATION_CONFIRMATION_REQUIRED",
                "Horizontal IDOR active testing requires explicit confirmation.",
            )
        record = self._plan(plan_id)
        if record.candidate.candidate_id != candidate_id:
            raise AuthorizationActiveError(
                "AUTHORIZATION_CANDIDATE_MISMATCH",
                "The requested candidate is not the planned candidate.",
            )
        if record.model_controlled:
            self._choose_for_run(record)
        run_id = str(uuid4())
        try:
            result, winner = self._execute_plan(record)
            run = AuthorizationRunResponse(
                run_id=run_id,
                plan_id=plan_id,
                state="COMPLETED",
                selected_candidate=record.candidate,
                result=result,
            )
            winner_id = winner
        except AuthorizationActiveError:
            raise
        except Exception as exc:
            run = AuthorizationRunResponse(
                run_id=run_id,
                plan_id=plan_id,
                state="FAILED",
                selected_candidate=record.candidate,
                error=type(exc).__name__,
            )
            winner_id = None
        with self._lock:
            self._runs[run_id] = run
            if winner_id:
                self._winners[run_id] = (plan_id, winner_id)
        return run

    def confirm(self, run_id: str) -> AuthorizationConfirmResponse:
        with self._lock:
            run = self._runs.get(run_id)
            winner = self._winners.get(run_id)
        if run is None or run.result is None:
            raise AuthorizationActiveError(
                "AUTHORIZATION_RUN_NOT_FOUND",
                "Authorization active run was not found.",
            )
        if winner is None or run.result.winning_variant_id is None:
            return _confirm_body(run, confirmed=False, evidence=[], explanation="")
        plan_id, variant_id = winner
        record = self._plan(plan_id)
        if record.model_controlled:
            return self._confirm_with_model(run, record)
        prepared = _by_id(record)[variant_id]
        self._reset_local(record.transaction)
        evidence, confirmed = self._send(record, prepared, replay=True)
        return _confirm_body(
            run,
            confirmed=confirmed,
            evidence=[evidence],
            explanation=evidence.description,
        )

    def _execute_plan(self, record: _Plan):
        by_id = _by_id(record)
        tested: list[str] = []
        evidence: list[AuthorizationEvidence] = []
        winner: _Prepared | None = None
        sent = 0
        selected = [
            by_id[item] for item in record.selected_variant_ids if item in by_id
        ]
        winner, sent, tested, evidence = self._run_variants(
            record, selected, tested, evidence, sent
        )
        replanned: list[str] = []
        if winner is None and record.decisions < _MAX_DECISIONS:
            remaining = [
                item
                for item in record.prepared
                if item.variant.variant_id not in tested
            ]
            if remaining:
                try:
                    decision = self._decide(
                        record.transaction,
                        (record.candidate, remaining),
                        record.hits,
                        allow_rule=not record.model_controlled,
                    )
                    self._validate_decision(
                        decision,
                        (record.candidate, remaining),
                        record.hits,
                    )
                except AuthorizationActiveError:
                    decision = None
                record.decisions += 1
                if decision is None:
                    decision_ids: list[str] = []
                else:
                    decision_ids = list(decision.variant_ids)
                replanned = [
                    item
                    for item in decision_ids
                    if item in {row.variant.variant_id for row in remaining}
                ]
                extra = [by_id[item] for item in replanned if item in by_id]
                winner, sent, tested, evidence = self._run_variants(
                    record, extra, tested, evidence, sent
                )
        if winner is None and record.model_controlled and tested:
            leftover = [
                item
                for item in record.prepared
                if item.variant.variant_id not in tested
            ]
            if leftover:
                leftover_ids = [item.variant.variant_id for item in leftover]
                winner, sent, tested, evidence = self._run_variants(
                    record, leftover, tested, evidence, sent
                )
                replanned = list(dict.fromkeys([*replanned, *leftover_ids]))
        mutations = [
            mutation
            for item in record.prepared
            if item.variant.variant_id in tested
            for mutation in item.variant.mutations
        ]
        result = AuthorizationRunResult(
            final_classification=(
                "confirmed_horizontal_idor" if winner else "not_confirmed"
            ),
            bug_type=record.candidate.bug_type,
            severity=_RISK["severity"],
            cwe=_RISK["cwe"],
            cvss_score=_RISK["cvss_score"],
            cvss_vector=_RISK["cvss_vector"],
            explanation=_run_explanation(record, winner),
            mutations=mutations,
            evidence=evidence,
            tested_variant_ids=tested,
            winning_variant_id=None if winner is None else winner.variant.variant_id,
            untested_variant_ids=[
                item.variant.variant_id
                for item in record.prepared
                if item.variant.variant_id not in tested
            ],
            replanned_variant_ids=replanned,
            scenario_ids=[record.candidate.bug_type],
        )
        return result, None if winner is None else winner.variant.variant_id

    def _run_variants(self, record, rows, tested, evidence, sent):
        winner = None
        for prepared in rows:
            if sent >= _MAX_REQUESTS or len(tested) >= _MAX_VARIANTS:
                break
            self._reset_local(record.transaction)
            item, confirmed = self._send(record, prepared, replay=False)
            sent += 1
            tested.append(prepared.variant.variant_id)
            evidence.append(item)
            if confirmed:
                winner = prepared
                break
        return winner, sent, tested, evidence

    def _send(self, record: _Plan, prepared: _Prepared, replay: bool):
        variant = prepared.variant
        _reject_foreign_host(record.transaction, variant.url)
        headers = _outbound_headers(record.transaction, variant.headers)
        response = self._http_sender().request(
            variant.method,
            variant.url,
            headers=headers,
            content=variant.body.encode(),
        )
        body = getattr(response, "text", "") or ""
        status = int(getattr(response, "status_code", 0))
        confirmed = _foreign(body, prepared, record.transaction.response.body or "")
        evidence = _evidence(
            record.transaction,
            variant,
            status,
            body,
            prepared,
            replay,
            record.model_controlled,
        )
        return evidence, confirmed

    def _reset_local(self, transaction: HttpTransaction) -> None:
        parts = urlsplit(transaction.request.url)
        if not _local(transaction):
            return
        reset = urlunsplit((parts.scheme, parts.netloc, "/lab/reset", "", ""))
        try:
            self._http_sender().request("POST", reset, headers={}, content=b"")
        except (httpx.HTTPError, OSError):
            return

    def _plan(self, plan_id: str) -> _Plan:
        with self._lock:
            record = self._plans.get(plan_id)
        if record is None:
            raise AuthorizationActiveError(
                "AUTHORIZATION_PLAN_NOT_FOUND",
                "Authorization active plan was not found.",
            )
        if time.time() > record.expires_at:
            raise AuthorizationActiveError(
                "AUTHORIZATION_PLAN_EXPIRED",
                "Authorization active plan expired.",
            )
        return record

    def _hits(self, transaction: HttpTransaction):
        if self._retrieval is None:
            return []
        try:
            hits = list(self._retrieval.retrieve(transaction))[:5]
            return _with_related_notes(self._retrieval, transaction, hits)
        except LogicIndexError as exc:
            raise AuthorizationActiveError(
                "AUTHORIZATION_INDEX_NOT_READY",
                "Authorization index is not ready.",
            ) from exc

    def _uses_model(self) -> bool:
        return self._llm_client_factory is not None or self._model is not None

    def _choose_for_run(self, record: _Plan) -> None:
        try:
            decision = self._decide(
                record.transaction,
                (record.candidate, list(record.prepared)),
                record.hits,
                allow_rule=False,
            )
            self._validate_decision(
                decision,
                (record.candidate, list(record.prepared)),
                record.hits,
            )
        except AuthorizationActiveError as exc:
            # A wrong candidate id is the same kind of mismatch: the plan has a single
            # candidate, so the model answered but named something that is not on offer.
            if exc.code in {
                "AUTHORIZATION_ACTIVE_CITATION",
                "AUTHORIZATION_VARIANT_REJECTED",
                "AUTHORIZATION_CANDIDATE_MISMATCH",
            }:
                record.selected_variant_ids = tuple(
                    item.variant.variant_id for item in record.prepared
                )
                record.used_logic_ids = tuple(
                    logic_id
                    for item in record.prepared
                    for logic_id in _variant_notes(item)
                )
                record.decision_reason = (
                    "Qwen's choice did not match the retrieved note on that request. "
                    "The agent sent the requests built from the FAISS notes."
                )
                return
            record.selected_variant_ids = ()
            record.used_logic_ids = ()
            record.decision_reason = str(exc)
            return
        record.selected_variant_ids = tuple(decision.variant_ids[:_MAX_VARIANTS])
        record.used_logic_ids = tuple(decision.used_logic_ids)
        record.decision_reason = decision.reason
        record.decisions = 1

    def _confirm_with_model(self, run, record: _Plan):
        variant_id = run.result.winning_variant_id
        prepared = _by_id(record).get(variant_id or "")
        if prepared is None:
            return _confirm_body(
                run,
                confirmed=False,
                evidence=[],
                explanation="No selected request was available to replay.",
            )
        self._reset_local(record.transaction)
        evidence, foreign = self._send(record, prepared, replay=True)
        try:
            verdict = self._model_json(
                _confirm_verdict_prompt(record, evidence, prepared),
                _confirm_verdict_schema(),
            )
            if not isinstance(verdict.get("real_bug"), bool):
                raise AuthorizationActiveError(
                    "AUTHORIZATION_ACTIVE_MODEL_OUTPUT",
                    "Qwen did not return a context judgment.",
                )
            cited = [str(item) for item in verdict["used_logic_ids"]]
            _check_citations(cited, record.hits)
            _check_variant_notes(cited, prepared)
        except (
            AuthorizationActiveError,
            OllamaOutputLimitError,
            LLMClientError,
            json.JSONDecodeError,
            TypeError,
            KeyError,
        ):
            # No usable judgment came back. A judgment that says "not a bug" still
            # rejects the result below; a missing one must not erase what the replay
            # showed, so the replay alone decides.
            return _confirm_body(
                run,
                confirmed=bool(foreign),
                evidence=[evidence],
                explanation=(
                    "The replay returned another user's object. Qwen did not return a "
                    "usable context judgment, so the result rests on the replay alone."
                    if foreign
                    else "Qwen did not judge whether this replay is a real bug."
                ),
            )
        confirmed = bool(foreign and verdict["real_bug"])
        notes = ", ".join(_variant_notes(prepared))
        reason = str(verdict.get("reason") or "")
        if confirmed and notes:
            reason = f"Successful bypass used {notes}. {reason}".strip()
        if verdict["real_bug"] and not foreign:
            reason = (
                "Qwen called this a bug, but the replay did not show "
                "another user's object."
            )
        return _confirm_body(
            run,
            confirmed=confirmed,
            evidence=[evidence],
            explanation=reason or evidence.description,
        )

    def _model_json(self, prompt: str, schema: dict) -> dict:
        generated = self._client().generate_structured(prompt, schema)
        parsed = json.loads(generated.text)
        if not isinstance(parsed, dict):
            raise AuthorizationActiveError(
                "AUTHORIZATION_ACTIVE_MODEL_OUTPUT",
                "Qwen did not return a JSON object.",
            )
        return parsed

    def _decide(
        self, transaction, prepared, hits, allow_rule: bool = True
    ) -> _Decision:
        candidate, rows = prepared
        if self._planner is not None:
            raw = self._planner(candidate, [item.variant for item in rows], hits)
            return _decision_from(raw)
        if not self._uses_model():
            if allow_rule:
                return _rule_decision(candidate, rows, hits)
            raise AuthorizationActiveError(
                "AUTHORIZATION_ACTIVE_MODEL_UNAVAILABLE",
                "Active planner model is unavailable.",
            )
        try:
            prompt, schema = _prompt(transaction, candidate, rows, hits)
            parsed = self._model_json(prompt, schema)
            return _decision_from(parsed)
        except (
            AuthorizationActiveError,
            OllamaOutputLimitError,
            LLMClientError,
            json.JSONDecodeError,
            TypeError,
            KeyError,
        ):
            if not allow_rule:
                raise AuthorizationActiveError(
                    "AUTHORIZATION_ACTIVE_MODEL_OUTPUT",
                    "Qwen did not return a usable choice from the FAISS notes.",
                ) from None
            return _rule_decision(candidate, rows, hits)

    def _validate_decision(self, decision: _Decision, prepared, hits) -> None:
        candidate, rows = prepared
        allowed_variants = {item.variant.variant_id for item in rows}
        cited_pool = _cited_pool(candidate, hits)
        if decision.candidate_id != candidate.candidate_id:
            raise AuthorizationActiveError(
                "AUTHORIZATION_CANDIDATE_MISMATCH",
                "Active planner selected an unknown candidate.",
            )
        if not decision.variant_ids or len(decision.variant_ids) > _MAX_VARIANTS:
            raise AuthorizationActiveError(
                "AUTHORIZATION_VARIANT_REJECTED",
                "Active planner selected an invalid variant set.",
            )
        if any(item not in allowed_variants for item in decision.variant_ids):
            raise AuthorizationActiveError(
                "AUTHORIZATION_VARIANT_REJECTED",
                "Active planner selected an unknown variant.",
            )
        if hits and not decision.used_logic_ids:
            raise AuthorizationActiveError(
                "AUTHORIZATION_ACTIVE_CITATION",
                "Active planner cited a note that was not retrieved.",
            )
        if any(item not in cited_pool for item in decision.used_logic_ids):
            raise AuthorizationActiveError(
                "AUTHORIZATION_ACTIVE_CITATION",
                "Active planner cited a note that was not retrieved.",
            )
        if hits:
            chosen = set(decision.variant_ids)
            attached = {
                logic_id
                for row in rows
                if row.variant.variant_id in chosen
                for mutation in row.variant.mutations
                for logic_id in mutation.logic_ids
            }
            if any(item not in attached for item in decision.used_logic_ids):
                raise AuthorizationActiveError(
                    "AUTHORIZATION_ACTIVE_CITATION",
                    "Active planner cited a note that does not match "
                    "the chosen request.",
                )

    def _client(self):
        if self._model is None:
            if self._llm_client_factory is None:
                raise AuthorizationActiveError(
                    "AUTHORIZATION_ACTIVE_MODEL_UNAVAILABLE",
                    "Active planner model is unavailable.",
                )
            self._model = self._llm_client_factory()
        return self._model

    def _http_sender(self) -> httpx.Client:
        if self._sender is None:
            with self._lock:
                if self._sender is None:
                    self._sender = httpx.Client(
                        timeout=10,
                        follow_redirects=False,
                    )
        return self._sender


def _prepare(
    transaction,
    victim_reference: str,
    victim_marker: str,
    confirm_username: bool = False,
):
    parts = urlsplit(transaction.request.url)
    path = parts.path
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    if path == "/idor/orders" or path.startswith("/idor/orders/"):
        return _local_candidate(
            "direct-object",
            "direct_object_reference",
            "LOGIC-IDOR-001",
            [
                _query_variant(
                    "query-id",
                    f"{origin}/idor/orders?id=1338",
                    "1338",
                    "Replace the id query parameter.",
                    "LOGIC-IDOR-001",
                )
            ],
        )
    if path.startswith("/array/documents"):
        return _local_candidate(
            "collection",
            "collection_parameter_bypass",
            "LOGIC-ARRAY-001",
            [
                _query_variant(
                    "array-brackets",
                    f"{origin}/array/documents?document_id[]=2337&document_id[]=2338",
                    "2338",
                    "Append a second document identifier in a collection.",
                ),
                _query_variant(
                    "array-index",
                    f"{origin}/array/documents?document_id[0]=2337&document_id[1]=2338",
                    "2338",
                    "Place the second document identifier in an indexed field.",
                ),
            ],
        )
    if path.startswith("/hpp/messages"):
        return _local_candidate(
            "pollution",
            "http_parameter_pollution",
            "LOGIC-HPP-001",
            [
                _query_variant(
                    "duplicate-query",
                    f"{origin}/hpp/messages?message_id=3337&message_id=3338",
                    "3338",
                    "Repeat the message identifier.",
                )
            ],
        )
    if path.startswith("/method/reports/"):
        return _local_candidate(
            "method-mismatch",
            "method_authorization_mismatch",
            "LOGIC-METHOD-001",
            [
                _path_variant(
                    "post-report",
                    "POST",
                    f"{origin}/method/reports/4338",
                    "4338",
                    "POST the report identifier that GET would check.",
                )
            ],
        )
    if path.startswith("/override/receipts/"):
        return _local_candidate(
            "method-override",
            "method_override",
            "LOGIC-METHOD-002",
            [
                _header_variant(
                    "override-http",
                    f"{origin}/override/receipts/5338",
                    {"X-HTTP-Method-Override": "GET"},
                    "",
                    "5338",
                    "Send X-HTTP-Method-Override GET.",
                ),
                _header_variant(
                    "override-method",
                    f"{origin}/override/receipts/5338",
                    {"X-Method-Override": "GET"},
                    "",
                    "5338",
                    "Send X-Method-Override GET.",
                ),
                _header_variant(
                    "override-form",
                    f"{origin}/override/receipts/5338",
                    {"Content-Type": "application/x-www-form-urlencoded"},
                    "_method=GET",
                    "5338",
                    "Send form _method GET.",
                ),
            ],
        )
    if _academy(transaction):
        return _academy_candidate(
            transaction, victim_reference, victim_marker, confirm_username
        )
    return None


def _local_candidate(candidate_id, bug_type, logic_id, rows: list[_Prepared]):
    candidate = AuthorizationCandidate(
        candidate_id=candidate_id,
        bug_type=bug_type,
        label=bug_type,
        reason="The request names an object this actor can access.",
        hypothesis=bug_type,
        source_logic_ids=[logic_id],
        variants=[item.variant for item in rows],
    )
    return candidate, rows


def _academy_candidate(
    transaction,
    victim_reference: str,
    victim_marker: str,
    confirm_username: bool = False,
):
    parts = urlsplit(transaction.request.url)
    rows: list[_Prepared] = []
    transcript = re.search(r"/download-transcript/(\d+)\.txt$", parts.path)
    if transcript and victim_reference.endswith(".txt"):
        new_path = re.sub(r"\d+\.txt$", victim_reference, parts.path)
        url = urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))
        rows.append(
            _academy_row(
                "transcript-file",
                transaction.request.method,
                url,
                {},
                "",
                victim_marker,
                "Replace the transcript file number.",
                confirm_username,
            )
        )
    refs = path_object_references(parts.path)
    if refs:
        new_path = _replace_segment(parts.path, refs[-1][0], victim_reference)
        url = urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))
        rows.append(
            _academy_row(
                "path-reference",
                transaction.request.method,
                url,
                {},
                transaction.request.body or "",
                victim_marker,
                "Replace the path object reference.",
            )
        )
    query_rows = _replace_query(parts, victim_reference)
    query_description = "Replace the query object reference."
    stored_marker = victim_marker
    if confirm_username and victim_marker:
        query_description = victim_marker
        stored_marker = ""
    for index, url in enumerate(query_rows[:2]):
        rows.append(
            _academy_row(
                f"query-reference-{index + 1}",
                transaction.request.method,
                url,
                {},
                transaction.request.body or "",
                stored_marker,
                query_description,
                confirm_username,
            )
        )
    if not rows:
        return None
    candidate = AuthorizationCandidate(
        candidate_id="portswigger-horizontal",
        bug_type="direct_object_reference",
        label="PortSwigger horizontal object reference",
        reason="Replace the actor object reference with the supplied victim reference.",
        hypothesis="direct_object_reference",
        source_logic_ids=["LOGIC-IDOR-001", "LOGIC-IDOR-002"],
        variants=[item.variant for item in rows[:_MAX_VARIANTS]],
    )
    return candidate, rows[:_MAX_VARIANTS]


_ACADEMY_USERS = {"wiener": "carlos", "carlos": "wiener"}
_UUID_FIND = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_USER_LINE = re.compile(r"username is:?\s*([A-Za-z0-9_-]+)", re.I)


def _derive_academy_reference(transaction, sender):
    parts = urlsplit(transaction.request.url)
    filename = ""
    identifier = ""
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() == "filename" and re.fullmatch(r"\d+\.txt", value):
            filename = value
        if name.lower() == "id":
            identifier = value
    if filename:
        other = "1.txt" if filename != "1.txt" else "2.txt"
        return other, "FILE_DIFF", False
    transcript = re.search(r"/download-transcript/(\d+)\.txt$", parts.path)
    if transcript:
        current = transcript.group(1) + ".txt"
        other = "1.txt" if current != "1.txt" else "2.txt"
        return other, "FILE_DIFF", False
    lowered = identifier.lower()
    if lowered in _ACADEMY_USERS:
        other = _ACADEMY_USERS[lowered]
        return other, other, False
    if _UUID_FIND.fullmatch(identifier):
        other = _other_uuid(transaction.response.body or "", identifier)
        if other is not None:
            return other, "", True
        if sender is None:
            return None
        found = _author_from_posts(transaction, sender, identifier)
        if found is None:
            return None
        user_id, name, post_id = found
        where = f"/post?postId={post_id}" if post_id else "/"
        return user_id, f"{name} {user_id} from {where}", True
    return None


def _other_uuid(body: str, current: str) -> str | None:
    for found in _UUID_FIND.findall(body or ""):
        if found.lower() != current.lower():
            return found
    return None


_AUTHOR_LINK = re.compile(
    r"""href=['\"]/?blogs\?userId=([0-9a-fA-F-]{36})['\"][^>]*>([^<]+)<""",
    re.I,
)
_POST_LINK = re.compile(r"""/post\?postId=(\d+)""", re.I)


def _author_from_posts(transaction, sender, current: str):
    parts = urlsplit(transaction.request.url)
    headers = _outbound_headers(transaction, {})
    home = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    home_body = _same_origin_get(sender, home, headers)
    post_ids = []
    for post_id in _POST_LINK.findall(home_body):
        if post_id not in post_ids:
            post_ids.append(post_id)
    if not post_ids:
        post_ids = ["1", "2", "3"]
    for post_id in post_ids[:4]:
        post_url = urlunsplit(
            (parts.scheme, parts.netloc, "/post", f"postId={post_id}", "")
        )
        body = _same_origin_get(sender, post_url, headers)
        author = _author_link(body, current)
        if author is not None:
            user_id, name = author
            return user_id, name, post_id
    home_author = _author_link(home_body, current)
    if home_author is None:
        return None
    user_id, name = home_author
    return user_id, name, ""


def _author_link(body: str, current: str):
    for user_id, name in _AUTHOR_LINK.findall(body or ""):
        if user_id.lower() != current.lower():
            return user_id, " ".join(name.split())
    return None


def _same_origin_get(sender, url: str, headers) -> str:
    try:
        response = sender.request("GET", url, headers=headers, content=b"")
    except (httpx.HTTPError, OSError):
        return ""
    return getattr(response, "text", "") or ""


def _page_username(body: str) -> str:
    match = _USER_LINE.search(body or "")
    return match.group(1) if match else ""


def _academy_row(
    variant_id,
    method,
    url,
    headers,
    body,
    marker,
    description,
    confirm_username: bool = False,
):
    mutation = AuthorizationMutation(
        variant_id=variant_id,
        operation="replace_path_id" if "path" in variant_id else "set_query",
        location=variant_id,
        value_preview=urlsplit(url).path,
        description=description,
        logic_ids=["LOGIC-IDOR-001"],
    )
    variant = AuthorizationVariant(
        variant_id=variant_id,
        label=description,
        method=method.upper(),
        url=url,
        headers=headers,
        body=body,
        mutations=[mutation],
    )
    return _Prepared(variant, marker, "", confirm_username)


def _path_variant(variant_id, method, url, identifier, description) -> _Prepared:
    marker = _MARKERS[identifier]
    mutation = AuthorizationMutation(
        variant_id=variant_id,
        operation="replace_path_id" if method == "GET" else "set_method",
        location=urlsplit(url).path,
        value_preview=identifier,
        description=description,
        logic_ids=["LOGIC-IDOR-001"],
    )
    variant = AuthorizationVariant(
        variant_id=variant_id,
        label=description,
        method=method,
        url=url,
        mutations=[mutation],
    )
    return _Prepared(variant, marker, _OWNERS[marker])


def _query_variant(
    variant_id, url, identifier, description, logic_id: str = "LOGIC-ARRAY-001"
) -> _Prepared:
    marker = _MARKERS[identifier]
    mutation = AuthorizationMutation(
        variant_id=variant_id,
        operation="set_query",
        location=urlsplit(url).query,
        value_preview=identifier,
        description=description,
        logic_ids=[logic_id],
    )
    variant = AuthorizationVariant(
        variant_id=variant_id,
        label=description,
        method="GET",
        url=url,
        mutations=[mutation],
    )
    return _Prepared(variant, marker, _OWNERS[marker])


def _header_variant(variant_id, url, headers, body, identifier, description):
    marker = _MARKERS[identifier]
    mutation = AuthorizationMutation(
        variant_id=variant_id,
        operation="set_header" if not body else "set_body",
        location=next(iter(headers)),
        value_preview="GET",
        description=description,
        logic_ids=["LOGIC-METHOD-002"],
    )
    variant = AuthorizationVariant(
        variant_id=variant_id,
        label=description,
        method="POST",
        url=url,
        headers=headers,
        body=body,
        mutations=[mutation],
    )
    return _Prepared(variant, marker, _OWNERS[marker])


def _replace_segment(path: str, old: str, new: str) -> str:
    parts = path.split("/")
    for index, segment in enumerate(parts):
        if segment == old:
            parts[index] = new
            break
    return "/".join(parts)


def _replace_query(parts, victim_reference: str) -> list[str]:
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    urls = []
    for name, _value in pairs:
        if not _query_name(name):
            continue
        updated = [
            (key, victim_reference if key == name else current)
            for key, current in pairs
        ]
        query = urlencode(updated, doseq=True)
        urls.append(urlunsplit((parts.scheme, parts.netloc, parts.path, query, "")))
    return urls


def _query_name(name: str) -> bool:
    lowered = name.lower()
    return lowered in _QUERY_NAMES or lowered.endswith("_id")


def _run_explanation(record: _Plan, winner) -> str:
    if winner and record.model_controlled:
        notes = ", ".join(_variant_notes(winner)) or "a retrieved note"
        return (
            f"Successful bypass used {notes}. The agent sent that request "
            "and the response contained another user's object. "
            "Confirm Execution replays it and Qwen judges the context."
        )
    if winner:
        return "The foreign owner or marker was read."
    if record.model_controlled and not record.selected_variant_ids:
        return record.decision_reason or (
            "Qwen did not choose a retrieved note, so no request was sent."
        )
    if record.model_controlled:
        return (
            "Qwen chose a retrieved note and the agent sent the request. "
            "The response did not show another user's object."
        )
    return "No foreign owner or marker was read."


def _with_related_notes(retrieval, transaction: HttpTransaction, hits: list) -> list:
    search = getattr(retrieval, "search", None)
    if search is None or not hits:
        return hits
    observation = build_authorization_observation(transaction)
    queries = [f"{transaction.request.method} {transaction.request.url}"]
    if "Query object references:" in observation:
        queries.append("duplicate parameter name object reference")
        queries.append("collection parameter bracket identifier")
    found = {hit.logic_id for hit in hits}
    categories = {hit.category for hit in hits}
    related = list(hits)
    for query in queries:
        for hit in search(query, top_k=3):
            if hit.logic_id in found or hit.category in categories:
                continue
            if hit.category not in _NOTE_BUILDERS:
                continue
            related.append(hit)
            found.add(hit.logic_id)
            categories.add(hit.category)
            break
    return related


def _variant_notes(prepared: _Prepared) -> list[str]:
    notes: list[str] = []
    for mutation in prepared.variant.mutations:
        for logic_id in mutation.logic_ids:
            if logic_id not in notes:
                notes.append(logic_id)
    return notes


def _cited_pool(candidate, hits) -> set[str]:
    retrieved = {hit.logic_id for hit in hits}
    if hits:
        return retrieved
    return retrieved | set(candidate.source_logic_ids)


def _check_variant_notes(logic_ids, prepared: _Prepared) -> None:
    attached = {
        logic_id
        for mutation in prepared.variant.mutations
        for logic_id in mutation.logic_ids
    }
    if any(item not in attached for item in logic_ids):
        raise AuthorizationActiveError(
            "AUTHORIZATION_ACTIVE_CITATION",
            "Qwen cited a note that does not match the replayed request.",
        )


def _check_citations(logic_ids, hits) -> None:
    pool = {hit.logic_id for hit in hits}
    if not logic_ids or any(item not in pool for item in logic_ids):
        raise AuthorizationActiveError(
            "AUTHORIZATION_ACTIVE_CITATION",
            "Qwen cited a note that FAISS did not return.",
        )


def _catalog_from_hits(transaction, hits):
    observed = _observed_local(transaction)
    if observed is None:
        return None
    location, name, own, parts = observed
    other = _PAIRS.get(own)
    if not other:
        return None
    rows: list[_Prepared] = []
    seen: set[str] = set()
    for hit in hits:
        if hit.category in seen or hit.category not in _NOTE_BUILDERS:
            continue
        if location != "query" and hit.category in {
            "collection_parameter_bypass",
            "http_parameter_pollution",
        }:
            continue
        seen.add(hit.category)
        logic_ids = [item.logic_id for item in hits if item.category == hit.category][
            :3
        ]
        rows.append(
            _NOTE_BUILDERS[hit.category](parts, location, name, own, other, logic_ids)
        )
        if len(rows) == _MAX_VARIANTS:
            break
    if not rows:
        return None
    logic_ids: list[str] = []
    for row in rows:
        for mutation in row.variant.mutations:
            for logic_id in mutation.logic_ids:
                if logic_id not in logic_ids:
                    logic_ids.append(logic_id)
    category = next(hit.category for hit in hits if hit.category in seen)
    candidate = AuthorizationCandidate(
        candidate_id="faiss-notes",
        bug_type=category,
        label="FAISS note mutations",
        reason="Each request is built from a note FAISS returned.",
        hypothesis=category,
        source_logic_ids=logic_ids,
        variants=[item.variant for item in rows],
    )
    return candidate, rows


def _observed_local(transaction):
    parts = urlsplit(transaction.request.url)
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if value in _PAIRS and _query_name(name):
            return "query", name, value, parts
    for segment in parts.path.split("/"):
        if segment in _PAIRS:
            return "path", segment, segment, parts
    return None


def _swap_url(parts, location, name, other) -> str:
    if location == "query":
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        updated = [(key, other if key == name else value) for key, value in pairs]
        query = urlencode(updated)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    new_path = _replace_segment(parts.path, name, other)
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))


def _noted(
    variant_id,
    method,
    url,
    identifier,
    description,
    logic_ids,
    operation,
    headers=None,
):
    marker = _MARKERS[identifier]
    mutation = AuthorizationMutation(
        variant_id=variant_id,
        operation=operation,
        location=urlsplit(url).query or urlsplit(url).path,
        value_preview=identifier,
        description=description,
        logic_ids=list(logic_ids),
    )
    variant = AuthorizationVariant(
        variant_id=variant_id,
        label=description,
        method=method,
        url=url,
        headers=headers or {},
        body="",
        mutations=[mutation],
    )
    return _Prepared(variant, marker, _OWNERS[marker])


def _direct_from_note(parts, location, name, own, other, logic_ids):
    del own
    return _noted(
        "direct-object",
        "GET",
        _swap_url(parts, location, name, other),
        other,
        "Replace the object reference described by the retrieved note.",
        logic_ids,
        "replace_path_id" if location == "path" else "set_query",
    )


def _collection_from_note(parts, location, name, own, other, logic_ids):
    del location
    query = urlencode([(f"{name}[]", own), (f"{name}[]", other)])
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    return _noted(
        "collection-brackets",
        "GET",
        url,
        other,
        "Send the identifier as a collection, as the retrieved note describes.",
        logic_ids,
        "set_query",
    )


def _hpp_from_note(parts, location, name, own, other, logic_ids):
    del location
    query = urlencode([(name, own), (name, other)])
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    return _noted(
        "duplicate-query",
        "GET",
        url,
        other,
        "Repeat the identifier, as the retrieved note describes.",
        logic_ids,
        "set_query",
    )


def _method_from_note(parts, location, name, own, other, logic_ids):
    del own
    return _noted(
        "post-method",
        "POST",
        _swap_url(parts, location, name, other),
        other,
        "POST the object reference. The retrieved note says this method is unchecked.",
        logic_ids,
        "set_method",
    )


def _override_from_note(parts, location, name, own, other, logic_ids):
    del own
    return _noted(
        "method-override",
        "POST",
        _swap_url(parts, location, name, other),
        other,
        "Send a method override for the other object, as the retrieved note describes.",
        logic_ids,
        "set_header",
        {"X-HTTP-Method-Override": "GET"},
    )


_NOTE_BUILDERS = {
    "direct_object_reference": _direct_from_note,
    "collection_parameter_bypass": _collection_from_note,
    "http_parameter_pollution": _hpp_from_note,
    "method_authorization_mismatch": _method_from_note,
    "method_override": _override_from_note,
}


def _confirm_verdict_prompt(record: _Plan, evidence, prepared: _Prepared) -> str:
    payload = {
        "notes": _note_payload(record.hits),
        "selected_logic_ids": _variant_notes(prepared),
        "selected_request": evidence.request.url,
        "original_status": evidence.original_response.status_code,
        "original_body": (evidence.original_response.body or "")[:500],
        "replay_method": evidence.request.method,
        "replay_url": evidence.request.url,
        "replay_status": evidence.response.status_code,
        "replay_body": (evidence.response.body or "")[:500],
        "owner": evidence.owner,
        "marker": evidence.marker,
    }
    instructions = (
        "Judge the selected replay. The agent already chose this request because "
        "it was the attempt that returned another user's object. "
        "Status 200 is not enough. "
        "Set real_bug true only when this replay shows another actor's object "
        "and that matches a supplied note. "
        "Cite used_logic_ids only from those notes. You do not send HTTP. "
        "Return JSON only.\n"
    )
    return instructions + encode_untrusted(payload)


def _confirm_verdict_schema() -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["real_bug", "used_logic_ids", "reason"],
        "properties": {
            "real_bug": {"type": "boolean"},
            "used_logic_ids": {"type": "array", "items": {"type": "string"}},
            "reason": {"type": "string", "maxLength": 240},
        },
    }


def _note_payload(hits) -> list[dict]:
    return [
        {
            "logic_id": hit.logic_id,
            "category": hit.category,
            "mechanism": (hit.text or "")[:400],
        }
        for hit in hits
    ]


def _rule_decision(candidate, rows, hits) -> _Decision:
    used = list(candidate.source_logic_ids[:1])
    for hit in hits:
        if hit.logic_id not in used and hit.category == candidate.bug_type:
            used.append(hit.logic_id)
        if len(used) == 3:
            break
    for hit in hits:
        if len(used) == 3:
            break
        if hit.logic_id not in used:
            used.append(hit.logic_id)
    if not used:
        used = ["LOGIC-IDOR-001"]
    return _Decision(
        candidate_id=candidate.candidate_id,
        variant_ids=[item.variant.variant_id for item in rows][:_MAX_VARIANTS],
        used_logic_ids=used[:3],
        hypothesis=candidate.hypothesis,
        reason=(
            "Qwen did not return a usable choice. The allowlisted mutation "
            "for this object was kept and cited from the candidate note."
        ),
    )


def _decision_from(raw) -> _Decision:
    if isinstance(raw, _Decision):
        return raw
    return _Decision(
        candidate_id=str(raw["candidate_id"]),
        variant_ids=[str(item) for item in raw["variant_ids"]],
        used_logic_ids=[str(item) for item in raw.get("used_logic_ids", [])],
        hypothesis=str(raw.get("hypothesis") or ""),
        reason=str(raw.get("reason") or ""),
    )


def _prompt(transaction, candidate, rows, hits):
    observation = build_authorization_observation(transaction)
    payload = {
        "observation": observation,
        "notes": [
            {
                "logic_id": hit.logic_id,
                "category": hit.category,
                "mechanism": (hit.text or "")[:400],
            }
            for hit in hits
        ],
        "candidate_id": candidate.candidate_id,
        "variants": [
            {
                "variant_id": item.variant.variant_id,
                "method": item.variant.method,
                "url": item.variant.url,
                "logic_ids": [
                    logic_id
                    for mutation in item.variant.mutations
                    for logic_id in mutation.logic_ids
                ],
            }
            for item in rows
        ],
    }
    instructions = (
        "You control Run Active Agent. FAISS already selected the notes. "
        "Choose variant_ids whose request matches those note mechanisms. "
        "The agent will send each chosen request to the server. "
        "Cite used_logic_ids only from the supplied note ids. "
        "Do not cite a note FAISS did not return. Return JSON only.\n"
    )
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "candidate_id",
            "variant_ids",
            "used_logic_ids",
            "hypothesis",
            "reason",
        ],
        "properties": {
            "candidate_id": {"type": "string"},
            "variant_ids": {
                "type": "array",
                "items": {"type": "string"},
                "maxItems": _MAX_VARIANTS,
            },
            "used_logic_ids": {"type": "array", "items": {"type": "string"}},
            "hypothesis": {"type": "string", "maxLength": 240},
            "reason": {"type": "string", "maxLength": 240},
        },
    }
    return instructions + encode_untrusted(payload), schema


def _by_id(record: _Plan) -> dict[str, _Prepared]:
    return {item.variant.variant_id: item for item in record.prepared}


def _outbound_headers(transaction: HttpTransaction, mutation: dict[str, str]) -> dict:
    merged: dict[str, tuple[str, str]] = {}
    for name, value in transaction.request.headers.items():
        if name.lower() in {"cookie", "authorization"}:
            merged[name.lower()] = (name, value)
    for name, value in mutation.items():
        merged[name.lower()] = (name, value)
    return {name: value for name, value in merged.values()}


def _foreign(body: str, prepared: _Prepared, original_body: str = "") -> bool:
    if prepared.confirm_username:
        new_name = _page_username(body)
        old_name = _page_username(original_body)
        return bool(new_name and old_name and new_name.lower() != old_name.lower())
    if prepared.marker == "FILE_DIFF":
        text = body.strip()
        original = original_body.strip()
        if len(text) < 40 or text == original:
            return False
        lowered = text.lower()
        return "not found" not in lowered and "unauthorized" not in lowered
    if prepared.marker and prepared.marker in body:
        return True
    return bool(prepared.owner) and prepared.owner in body


def _evidence(
    transaction, variant, status, body, prepared, replay: bool, model_controlled=False
):
    original = transaction.request
    changes = []
    if original.method.upper() != variant.method.upper():
        changes.append(
            AuthorizationChange(
                location="method",
                before=original.method.upper(),
                after=variant.method.upper(),
                description="Request method changed.",
            )
        )
    if original.url != variant.url:
        changes.append(
            AuthorizationChange(
                location="url",
                before=original.url,
                after=variant.url,
                description="Object reference changed.",
            )
        )
    if (original.body or "") != variant.body:
        changes.append(
            AuthorizationChange(
                location="body",
                before=original.body or "",
                after=variant.body,
                description="Request body changed.",
            )
        )
    shown_marker = prepared.marker if prepared.marker in body else ""
    shown_owner = prepared.owner if prepared.owner and prepared.owner in body else ""
    return AuthorizationEvidence(
        description=(
            "Independent replay chosen by Qwen from the retrieved notes."
            if replay and model_controlled
            else "Independent replay of the winning variant."
            if replay
            else (
                "Qwen selected this request from a retrieved note. The agent sent it."
                if model_controlled
                else "Allowlisted object-reference mutation."
            )
        ),
        original_request=_request_evidence(
            original.method, original.url, original.body or "", original.headers
        ),
        original_response=AuthorizationResponseEvidence(
            status_code=transaction.response.status_code,
            body=transaction.response.body or "",
            relevant_headers=_public_headers(transaction.response.headers),
        ),
        request=_request_evidence(
            variant.method, variant.url, variant.body, variant.headers
        ),
        response=AuthorizationResponseEvidence(
            status_code=status,
            body=body[:4000],
            relevant_headers=[],
        ),
        changes=changes,
        owner=shown_owner,
        marker=shown_marker,
    )


def _request_evidence(method, url, body, headers) -> AuthorizationRequestEvidence:
    return AuthorizationRequestEvidence(
        method=method,
        url=url,
        body=body,
        relevant_headers=_public_headers(headers),
    )


def _public_headers(headers) -> list[str]:
    shown = []
    for name, value in headers.items():
        if name.lower() in {"cookie", "authorization", "set-cookie"}:
            shown.append(f"{name}: [redacted]")
        elif name.lower() in {
            "content-type",
            "location",
            "x-http-method-override",
            "x-method-override",
        }:
            shown.append(f"{name}: {value}")
    return shown


def _confirm_body(run, confirmed, evidence, explanation):
    result = run.result
    return AuthorizationConfirmResponse(
        run_id=run.run_id,
        confirmed=confirmed,
        classification=("confirmed_horizontal_idor" if confirmed else "not_confirmed"),
        bug_type=result.bug_type,
        severity=result.severity,
        cwe=result.cwe,
        cvss_score=result.cvss_score,
        cvss_vector=result.cvss_vector,
        evidence=evidence,
        run_evidence=result.evidence,
        explanation=explanation
        or "The winning variant did not reproduce a foreign object.",
    )


def _reject_foreign_host(transaction: HttpTransaction, url: str) -> None:
    origin = urlsplit(transaction.request.url)
    target = urlsplit(url)
    if (origin.scheme, (origin.hostname or "").lower(), origin.port) != (
        target.scheme,
        (target.hostname or "").lower(),
        target.port,
    ):
        raise AuthorizationActiveError(
            "AUTHORIZATION_TARGET_NOT_ALLOWED",
            "A mutation must stay on the selected host.",
        )


def _local(transaction: HttpTransaction) -> bool:
    parts = urlsplit(transaction.request.url)
    return parts.scheme == "http" and (parts.hostname or "").lower() in {
        "127.0.0.1",
        "localhost",
    }


def _academy(transaction: HttpTransaction) -> bool:
    parts = urlsplit(transaction.request.url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and host.endswith(".web-security-academy.net")

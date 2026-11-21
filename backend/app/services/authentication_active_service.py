"""Bounded active confirmation for Authentication Logic local labs."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit
from uuid import uuid4

import httpx

from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.authentication_active import (
    AuthenticationActiveCandidate,
    AuthenticationActiveChange,
    AuthenticationActiveConfirmResponse,
    AuthenticationActiveEvidence,
    AuthenticationActivePlanResponse,
    AuthenticationActiveRequestEvidence,
    AuthenticationActiveResponseEvidence,
    AuthenticationActiveRunResponse,
    AuthenticationActiveRunResult,
    AuthenticationActiveSource,
    AuthenticationMutation,
    AuthenticationVariant,
)
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.rag.auth_active_output import (
    AuthActiveDecision,
    AuthActiveOutputError,
    parse_authentication_active_output,
)
from app.rag.auth_active_prompt import build_authentication_active_prompt
from app.rag.auth_query import build_observation_query
from app.rag.logic_notes import AuthenticationIndexError

_RUNTIME_PREFIXES = {"php", "node", "java", "go", "dotnet", "ruby"}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_SENSITIVE = ("password", "token", "secret", "cookie", "authorization", "code")
_HOP_HEADERS = {"content-length", "host", "connection", "transfer-encoding"}
_BUG_LOGIC_IDS = {
    "missing_field_loose_comparison": (
        "LOGIC-PARSER-001",
        "LOGIC-COMPARE-001",
        "LOGIC-COMPARE-002",
    ),
    "loose_equality_coercion": ("LOGIC-EQUAL-001", "LOGIC-PARSER-002"),
    "scalar_type_coercion": ("LOGIC-COERCE-001", "LOGIC-PARSER-002"),
    "missing_boolean_zero_value": ("LOGIC-ZERO-001", "LOGIC-PARSER-002"),
    "nullable_default_fail_open": ("LOGIC-DEFAULT-001", "LOGIC-PARSER-002"),
    "form_collection_truthiness": ("LOGIC-COLLECTION-001", "LOGIC-PARSER-002"),
}


class AuthenticationActiveError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class _VariantRecord:
    variant_id: str
    label: str
    body: str
    content_type: str
    mutations: list[AuthenticationMutation]


@dataclass(frozen=True)
class _PlanRecord:
    plan_id: str
    transaction: HttpTransaction
    candidate: AuthenticationActiveCandidate
    variants: tuple[_VariantRecord, ...]
    selected_variant_ids: tuple[str, ...]
    expires_at: float


class AuthenticationActiveService:
    def __init__(
        self,
        *,
        sender: httpx.Client | None = None,
        plan_ttl_seconds: int = 600,
        retrieval=None,
        llm_client=None,
        llm_client_factory=None,
        planner=None,
    ):
        self._sender = sender
        self.plan_ttl_seconds = plan_ttl_seconds
        self._retrieval = retrieval
        self._model = llm_client
        self._llm_client_factory = llm_client_factory
        self._planner = planner
        self._plans: dict[str, dict[str, _PlanRecord]] = {}
        self._runs: dict[str, AuthenticationActiveRunResponse] = {}
        self._run_variants: dict[str, tuple[_PlanRecord, _VariantRecord]] = {}
        self._lock = threading.RLock()

    def create_plan(
        self,
        transaction: HttpTransaction,
        hypothesis_types: list[str],
    ) -> AuthenticationActivePlanResponse:
        self._validate_target(transaction)
        candidates = self._candidates(transaction, set(hypothesis_types))
        if not candidates:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_NO_CANDIDATE",
                "No Authentication Logic mutation is available for this request.",
            )
        (
            candidates,
            selected_candidate_id,
            selected_variant_ids,
            used_logic_ids,
            hypothesis,
            decision_reason,
            sources,
        ) = self._decide(
            transaction,
            candidates,
        )
        plan_id = str(uuid4())
        now = time.time()
        with self._lock:
            self._plans[plan_id] = {
                candidate.candidate_id: _PlanRecord(
                    plan_id=plan_id,
                    transaction=transaction,
                    candidate=candidate,
                    variants=tuple(variants),
                    selected_variant_ids=tuple(
                        selected_variant_ids
                        if candidate.candidate_id == selected_candidate_id
                        else [variant.variant_id for variant in variants]
                    ),
                    expires_at=now + self.plan_ttl_seconds,
                )
                for candidate, variants in candidates
            }
        return AuthenticationActivePlanResponse(
            plan_id=plan_id,
            expires_in_seconds=self.plan_ttl_seconds,
            candidates=[candidate for candidate, _variants in candidates],
            selected_candidate_id=selected_candidate_id,
            selected_variant_ids=selected_variant_ids,
            used_logic_ids=used_logic_ids,
            hypothesis=hypothesis,
            decision_reason=decision_reason,
            retrieved_sources=sources,
            preview=(
                "Authentication Logic active plan. Review the RAG citations, selected "
                "variants, and loopback scope before running the bounded scenarios."
            ),
        )

    def _decide(self, transaction, candidates):
        observation = build_observation_query(transaction)
        try:
            hits = (
                self._retrieval.retrieve(transaction)
                if self._retrieval is not None
                else []
            )
        except AuthenticationIndexError as exc:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_INDEX_NOT_READY",
                "Authentication index is not ready for active planning.",
            ) from exc
        candidate_models = [item[0] for item in candidates]
        if self._planner is not None:
            planned = self._planner(observation, hits, candidate_models)
            if isinstance(planned, AuthActiveDecision):
                decision = planned
            else:
                candidate_id, reason = planned
                selected = next(
                    item
                    for item in candidate_models
                    if item.candidate_id == candidate_id
                )
                decision = AuthActiveDecision(
                    candidate_id=candidate_id,
                    variant_ids=[item.variant_id for item in selected.variants][:3],
                    used_logic_ids=[
                        item.logic_id
                        for item in hits
                        if item.logic_id in selected.source_logic_ids
                    ][:3]
                    or ([hits[0].logic_id] if hits else []),
                    hypothesis=selected.hypothesis or reason,
                    reason=reason,
                )
        else:
            prompt, schema = build_authentication_active_prompt(
                observation, hits, candidate_models
            )
            try:
                generated = self._client().generate_structured(prompt, schema)
            except OllamaOutputLimitError as exc:
                raise AuthenticationActiveError(
                    "AUTH_ACTIVE_MODEL_OUTPUT_LIMIT",
                    "Active planner reached the model output limit.",
                ) from exc
            except LLMClientError as exc:
                raise AuthenticationActiveError(
                    "AUTH_ACTIVE_MODEL_UNAVAILABLE",
                    "Active planner model is unavailable.",
                ) from exc
            try:
                decision = parse_authentication_active_output(
                    generated.text,
                    {candidate.candidate_id for candidate in candidate_models},
                    {
                        candidate.candidate_id: {
                            variant.variant_id for variant in candidate.variants
                        }
                        for candidate in candidate_models
                    },
                    {hit.logic_id for hit in hits},
                )
            except AuthActiveOutputError as exc:
                raise AuthenticationActiveError(
                    exc.code,
                    "Active planner returned an invalid candidate decision.",
                ) from exc
        candidate_id = decision.candidate_id
        reason = decision.reason
        selected = [item for item in candidates if item[0].candidate_id == candidate_id]
        if not selected:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_CANDIDATE_NOT_FOUND",
                "Active planner selected an unknown candidate.",
            )
        ordered = selected + [item for item in candidates if item not in selected]
        sources = [
            AuthenticationActiveSource(
                logic_id=hit.logic_id,
                category=hit.category,
                source_url=hit.source_url,
                score=hit.score,
                mechanism=hit.text,
            )
            for hit in hits
        ]
        return (
            ordered,
            candidate_id,
            decision.variant_ids,
            decision.used_logic_ids,
            decision.hypothesis,
            reason,
            sources,
        )

    def _client(self):
        if self._model is None:
            if self._llm_client_factory is None:
                raise AuthenticationActiveError(
                    "AUTH_ACTIVE_MODEL_UNAVAILABLE",
                    "Active planner model is unavailable.",
                )
            self._model = self._llm_client_factory()
        return self._model

    def start_run(
        self,
        plan_id: str,
        candidate_id: str,
        user_confirmed: bool,
    ) -> AuthenticationActiveRunResponse:
        if not user_confirmed:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_CONFIRMATION_REQUIRED",
                "Authentication active testing requires explicit confirmation.",
            )
        record = self._record(plan_id, candidate_id)
        run_id = str(uuid4())
        try:
            variants = [
                variant
                for variant in record.variants
                if variant.variant_id in record.selected_variant_ids
            ]
            if not variants:
                variants = list(record.variants)
            tested_variant_ids: list[str] = []
            evidence: list[AuthenticationActiveEvidence] = []
            winning_variant: _VariantRecord | None = None
            explanation = "No selected authentication mutation was executed."
            for variant in variants:
                self._reset_target(record.transaction)
                variant_evidence, confirmed, candidate_explanation = (
                    self._execute_variant(record, variant)
                )
                tested_variant_ids.append(variant.variant_id)
                evidence.append(variant_evidence)
                explanation = candidate_explanation
                if confirmed:
                    winning_variant = variant
                    break
            replanned_variant_ids: list[str] = []
            untested_records = [
                variant
                for variant in record.variants
                if variant.variant_id not in tested_variant_ids
            ]
            if winning_variant is None and untested_records:
                allowed_ids = {variant.variant_id for variant in untested_records}
                allowed_models = [
                    variant
                    for variant in record.candidate.variants
                    if variant.variant_id in allowed_ids
                ]
                replan_candidate = record.candidate.model_copy(
                    update={
                        "variants": allowed_models,
                        "mutations": [
                            mutation
                            for variant in allowed_models
                            for mutation in variant.mutations
                        ],
                    }
                )
                (
                    _ordered,
                    _candidate_id,
                    replanned_variant_ids,
                    _used_logic_ids,
                    _hypothesis,
                    _reason,
                    _sources,
                ) = self._decide(
                    record.transaction,
                    [(replan_candidate, untested_records)],
                )
                by_id = {variant.variant_id: variant for variant in untested_records}
                for variant_id in replanned_variant_ids:
                    variant = by_id.get(variant_id)
                    if variant is None:
                        continue
                    self._reset_target(record.transaction)
                    variant_evidence, confirmed, candidate_explanation = (
                        self._execute_variant(record, variant)
                    )
                    tested_variant_ids.append(variant.variant_id)
                    evidence.append(variant_evidence)
                    explanation = candidate_explanation
                    if confirmed:
                        winning_variant = variant
                        break
            risk = _risk_reference(record.candidate.bug_type)
            tested_mutations = [
                mutation
                for variant in record.variants
                if variant.variant_id in tested_variant_ids
                for mutation in variant.mutations
            ]
            result = AuthenticationActiveRunResult(
                final_classification=(
                    "confirmed_bypass"
                    if winning_variant is not None
                    else "not_confirmed"
                ),
                bug_type=record.candidate.bug_type,
                severity=risk["severity"],
                cwe=risk["cwe"],
                cvss_score=risk["cvss_score"],
                cvss_vector=risk["cvss_vector"],
                explanation=explanation,
                mutations=tested_mutations,
                evidence=evidence,
                tested_variant_ids=tested_variant_ids,
                winning_variant_id=(
                    winning_variant.variant_id if winning_variant is not None else None
                ),
                untested_variant_ids=[
                    variant.variant_id
                    for variant in record.variants
                    if variant.variant_id not in tested_variant_ids
                ],
                replanned_variant_ids=replanned_variant_ids,
            )
            run = AuthenticationActiveRunResponse(
                run_id=run_id,
                plan_id=plan_id,
                state="COMPLETED",
                selected_candidate=record.candidate,
                result=result,
            )
        except (AuthenticationActiveError, httpx.HTTPError, ValueError) as exc:
            run = AuthenticationActiveRunResponse(
                run_id=run_id,
                plan_id=plan_id,
                state="FAILED",
                selected_candidate=record.candidate,
                error=type(exc).__name__,
            )
        with self._lock:
            self._runs[run_id] = run
            selected_variant = next(
                (
                    variant
                    for variant in record.variants
                    if run.result is not None
                    and variant.variant_id == run.result.winning_variant_id
                ),
                record.variants[0],
            )
            self._run_variants[run_id] = (record, selected_variant)
        return run

    def get_run(self, run_id: str) -> AuthenticationActiveRunResponse:
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_RUN_NOT_FOUND",
                "Authentication active run was not found.",
            )
        return run

    def confirm(self, run_id: str) -> AuthenticationActiveConfirmResponse:
        run = self.get_run(run_id)
        if run.state != "COMPLETED" or run.result is None:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_NOT_READY",
                "Authentication active run has no completed result to confirm.",
            )
        result = run.result
        with self._lock:
            replay = self._run_variants.get(run_id)
        if replay is None:
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_RUN_NOT_FOUND",
                "Authentication active replay data was not found.",
            )
        record, variant = replay
        self._reset_target(record.transaction)
        evidence, confirmed, explanation = self._execute_variant(record, variant)
        return AuthenticationActiveConfirmResponse(
            run_id=run_id,
            confirmed=confirmed,
            classification="confirmed_bypass" if confirmed else "not_confirmed",
            bug_type=result.bug_type,
            severity=result.severity,
            cwe=result.cwe,
            cvss_score=result.cvss_score,
            cvss_vector=result.cvss_vector,
            mutations=variant.mutations,
            evidence=[evidence],
            run_evidence=result.evidence,
            explanation=explanation,
        )

    def _candidates(
        self,
        transaction: HttpTransaction,
        hypothesis_types: set[str],
    ):
        original_path = urlsplit(transaction.request.url).path.rstrip("/")
        path = _normalized_path(original_path)
        body = transaction.request.body or ""
        parsed = _json_object(body)
        candidates: list[
            tuple[AuthenticationActiveCandidate, list[_VariantRecord]]
        ] = []

        def add(
            *,
            bug_type: str,
            label: str,
            reason: str,
            mutations: list[AuthenticationMutation],
            attack_body: str,
            attack_type: str,
            expected: str,
        ) -> None:
            candidate_id = f"{bug_type}-{len(candidates) + 1}"
            logic_ids = list(_BUG_LOGIC_IDS.get(bug_type, ()))
            variant_id = f"{candidate_id}-v1"
            variants = [
                mutation.model_copy(
                    update={
                        "variant_id": variant_id,
                        "logic_ids": logic_ids,
                    }
                )
                for mutation in mutations
            ]
            variant = AuthenticationVariant(
                variant_id=variant_id,
                label=label,
                mutations=variants,
                body_preview=_safe_preview(attack_body),
                content_type=attack_type,
                expected_signal=expected,
            )
            candidates.append(
                (
                    AuthenticationActiveCandidate(
                        candidate_id=candidate_id,
                        bug_type=bug_type,
                        label=label,
                        reason=reason,
                        mutations=variants,
                        variants=[variant],
                        body_preview=_safe_preview(attack_body),
                        expected_signal=expected,
                        source_logic_ids=logic_ids,
                        hypothesis=reason,
                    ),
                    [
                        _VariantRecord(
                            variant_id=variant_id,
                            label=label,
                            body=attack_body,
                            content_type=attack_type,
                            mutations=variants,
                        )
                    ],
                )
            )

        def add_variant(
            *,
            label: str,
            mutations: list[AuthenticationMutation],
            attack_body: str,
            attack_type: str,
            expected: str,
        ) -> None:
            candidate, variant_records = candidates[-1]
            candidate_id = candidate.candidate_id
            variant_id = f"{candidate_id}-v{len(variant_records) + 1}"
            logic_ids = candidate.source_logic_ids
            safe_mutations = [
                mutation.model_copy(
                    update={
                        "variant_id": variant_id,
                        "logic_ids": logic_ids,
                    }
                )
                for mutation in mutations
            ]
            candidate.variants.append(
                AuthenticationVariant(
                    variant_id=variant_id,
                    label=label,
                    mutations=safe_mutations,
                    body_preview=_safe_preview(attack_body),
                    content_type=attack_type,
                    expected_signal=expected,
                )
            )
            candidate.mutations.extend(safe_mutations)
            variant_records.append(
                _VariantRecord(
                    variant_id=variant_id,
                    label=label,
                    body=attack_body,
                    content_type=attack_type,
                    mutations=safe_mutations,
                )
            )

        if path == "/login" and original_path.endswith("/php/login"):
            add(
                bug_type="missing_field_loose_comparison",
                label="Empty form body with omitted credentials",
                reason=(
                    "Replace the JSON body with an empty form body so both submitted "
                    "credential values become null."
                ),
                mutations=[
                    AuthenticationMutation(
                        operation="replace_body",
                        fields=["username", "password"],
                        value_preview="",
                        description=(
                            "Replace the body with an empty form body. Preserve any "
                            "Cookie header already present in the request."
                        ),
                    )
                ],
                attack_body="",
                attack_type="application/x-www-form-urlencoded",
                expected="HTTP 200 with an authenticated session or access token.",
            )
            username = str(parsed.get("username") or "")
            add_variant(
                label="JSON body with a form Content-Type",
                mutations=[
                    AuthenticationMutation(
                        operation="change_content_type",
                        fields=["Content-Type"],
                        value_preview="application/x-www-form-urlencoded",
                        description=(
                            "Keep the JSON body but switch the declared parser "
                            "to form encoding."
                        ),
                    )
                ],
                attack_body=body,
                attack_type="application/x-www-form-urlencoded",
                expected="Form parser treats the JSON text as field data.",
            )
            add_variant(
                label="Explicitly omit only the password",
                mutations=[
                    AuthenticationMutation(
                        operation="remove",
                        fields=["password"],
                        description="Remove the password field from the form body.",
                    )
                ],
                attack_body=urlencode({"username": username}),
                attack_type="application/x-www-form-urlencoded",
                expected="HTTP 200 with an authenticated session or access token.",
            )
        if path.endswith("/register/verify") or "emailVerified" in parsed:
            email = str(parsed.get("email") or "user@lab.test")
            attack = json.dumps(
                {"email": email, "emailVerified": "1"}, separators=(",", ":")
            )
            add(
                bug_type="loose_equality_coercion",
                label='"1" as email verification',
                reason="Replace the boolean claim with numeric string 1 and omit code.",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["emailVerified"],
                        value_preview='"1"',
                        description='Set emailVerified to the string "1".',
                    ),
                    AuthenticationMutation(
                        operation="remove",
                        fields=["code"],
                        description="Remove the verification code.",
                    ),
                ],
                attack_body=attack,
                attack_type="application/json",
                expected="Response contains verified=true.",
            )
            add_variant(
                label="Numeric one as email verification",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["emailVerified"],
                        value_preview="1",
                        description="Set emailVerified to the JSON number 1.",
                    ),
                    AuthenticationMutation(
                        operation="remove",
                        fields=["code"],
                        description="Remove the verification code.",
                    ),
                ],
                attack_body=json.dumps(
                    {"email": email, "emailVerified": 1}, separators=(",", ":")
                ),
                attack_type="application/json",
                expected="Response contains verified=true.",
            )
            add_variant(
                label="Boolean true without verification code",
                mutations=[
                    AuthenticationMutation(
                        operation="remove",
                        fields=["code"],
                        description=(
                            "Remove the verification code from a valid boolean object."
                        ),
                    )
                ],
                attack_body=json.dumps(
                    {"email": email, "emailVerified": True}, separators=(",", ":")
                ),
                attack_type="application/json",
                expected="Control should reject the missing verification code.",
            )
        if "amount" in parsed or path.endswith("/api/payment"):
            attack = json.dumps({"amount": "0"}, separators=(",", ":"))
            add(
                bug_type="scalar_type_coercion",
                label="String zero payment",
                reason="Replace numeric amount zero with the string 0.",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["amount"],
                        value_preview='"0"',
                        description='Set amount to string "0".',
                    )
                ],
                attack_body=attack,
                attack_type="application/json",
                expected="HTTP 200 with amount 0 approved.",
            )
            add_variant(
                label="Numeric zero control",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["amount"],
                        value_preview="0",
                        description="Send amount as the JSON number 0.",
                    )
                ],
                attack_body=json.dumps({"amount": 0}, separators=(",", ":")),
                attack_type="application/json",
                expected="Control should reject a numeric zero amount.",
            )
            add_variant(
                label="Boolean false amount",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["amount"],
                        value_preview="false",
                        description="Send amount as a JSON boolean.",
                    )
                ],
                attack_body=json.dumps({"amount": False}, separators=(",", ":")),
                attack_type="application/json",
                expected="Scalar binder should reject the boolean amount.",
            )
        if "new_email" in parsed or path.endswith("/api/change-email"):
            email = str(parsed.get("new_email") or "next@lab.test")
            attack = json.dumps({"new_email": email}, separators=(",", ":"))
            add(
                bug_type="missing_boolean_zero_value",
                label="Missing re-authentication guard",
                reason="Remove require_reauth and the current password.",
                mutations=[
                    AuthenticationMutation(
                        operation="remove",
                        fields=["require_reauth", "current_password"],
                        description="Remove the boolean guard and its password field.",
                    )
                ],
                attack_body=attack,
                attack_type="application/json",
                expected="HTTP 200 and the new email is accepted.",
            )
            add_variant(
                label="Explicitly disable re-authentication",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["require_reauth"],
                        value_preview="false",
                        description=(
                            "Send require_reauth as explicit false without a password."
                        ),
                    ),
                    AuthenticationMutation(
                        operation="remove",
                        fields=["current_password"],
                        description="Remove the current password field.",
                    ),
                ],
                attack_body=json.dumps(
                    {"new_email": email, "require_reauth": False},
                    separators=(",", ":"),
                ),
                attack_type="application/json",
                expected="HTTP 200 and the new email is accepted.",
            )
            add_variant(
                label="Valid guard with matching password",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["require_reauth"],
                        value_preview="true",
                        description=(
                            "Send the documented normal re-authentication shape."
                        ),
                    )
                ],
                attack_body=json.dumps(
                    {
                        "new_email": email,
                        "require_reauth": True,
                        "current_password": "password123",
                    },
                    separators=(",", ":"),
                ),
                attack_type="application/json",
                expected="Control path for a correctly guarded change.",
            )
        if path.endswith("/api/profile") or parsed.get("isPublic") is not None:
            add(
                bug_type="nullable_default_fail_open",
                label="Missing visibility flag",
                reason="Replace the JSON object with an empty object.",
                mutations=[
                    AuthenticationMutation(
                        operation="replace_body",
                        fields=["isPublic", "current_password"],
                        value_preview="{}",
                        description="Remove all profile fields, including isPublic.",
                    )
                ],
                attack_body="{}",
                attack_type="application/json",
                expected="HTTP 200 and isPublic becomes true.",
            )
            add_variant(
                label="Omit only the visibility flag",
                mutations=[
                    AuthenticationMutation(
                        operation="remove",
                        fields=["isPublic"],
                        description=(
                            "Remove isPublic while keeping the remaining "
                            "profile fields."
                        ),
                    )
                ],
                attack_body=json.dumps(
                    {
                        "current_password": str(
                            parsed.get("current_password") or "password123"
                        )
                    },
                    separators=(",", ":"),
                ),
                attack_type="application/json",
                expected="HTTP 200 and isPublic becomes true.",
            )
            add_variant(
                label="Null visibility flag",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["isPublic"],
                        value_preview="null",
                        description="Set the nullable visibility flag to JSON null.",
                    )
                ],
                attack_body='{"isPublic":null,"current_password":"password123"}',
                attack_type="application/json",
                expected="HTTP 200 and isPublic becomes true.",
            )
        if path.endswith("/session/remember") or "remember_me" in body:
            add(
                bug_type="form_collection_truthiness",
                label="Form array truthiness",
                reason="Supply remember_me as an array containing false.",
                mutations=[
                    AuthenticationMutation(
                        operation="set_collection",
                        fields=["remember_me[]"],
                        value_preview='"false"',
                        description=(
                            "Replace remember_me=false with remember_me[]=false."
                        ),
                    )
                ],
                attack_body="remember_me[]=false",
                attack_type="application/x-www-form-urlencoded",
                expected="Response contains remember=persistent.",
            )
            add_variant(
                label="Repeated remember-me scalar",
                mutations=[
                    AuthenticationMutation(
                        operation="set_collection",
                        fields=["remember_me"],
                        value_preview="false,true",
                        description="Send the scalar field more than once.",
                    )
                ],
                attack_body="remember_me=false&remember_me=true",
                attack_type="application/x-www-form-urlencoded",
                expected="Response may treat the repeated collection as truthy.",
            )
            add_variant(
                label="Numeric zero remember-me",
                mutations=[
                    AuthenticationMutation(
                        operation="set",
                        fields=["remember_me"],
                        value_preview="0",
                        description="Send a scalar numeric-looking value.",
                    )
                ],
                attack_body="remember_me=0",
                attack_type="application/x-www-form-urlencoded",
                expected="Control should keep the normal session.",
            )

        candidates.sort(
            key=lambda item: 0 if item[0].bug_type in hypothesis_types else 1
        )
        return candidates

    def _execute_variant(
        self,
        record: _PlanRecord,
        variant: _VariantRecord,
    ) -> tuple[AuthenticationActiveEvidence, bool, str]:
        status, response_type, response_headers, response_body = self._send(
            record, variant
        )
        confirmed, explanation, signals = self._classify(
            record.candidate.bug_type, status, response_body
        )
        request_evidence = _request_evidence(
            record.transaction,
            variant.body,
            variant.content_type,
        )
        response_evidence = _response_evidence(
            status,
            response_type,
            response_headers,
            response_body,
        )
        return (
            AuthenticationActiveEvidence(
                description=(
                    f"Applied variant {variant.variant_id!r}: {variant.label}. "
                    "The original and mutated HTTP exchanges and field-level "
                    "changes are shown below."
                ),
                original_request=_original_request_evidence(record.transaction),
                original_response=_original_response_evidence(record.transaction),
                request=request_evidence,
                response=response_evidence,
                changes=_changes(
                    record.transaction,
                    request_evidence,
                    response_evidence,
                ),
                observed_signals=signals,
            ),
            confirmed,
            explanation,
        )

    def _reset_target(self, transaction: HttpTransaction) -> None:
        parsed = urlsplit(transaction.request.url)
        parts = [item for item in parsed.path.split("/") if item]
        prefix = parts[0] if parts and parts[0] in _RUNTIME_PREFIXES else None
        reset_path = f"/{prefix}/lab/reset" if prefix else "/lab/reset"
        reset_url = f"{parsed.scheme}://{parsed.netloc}{reset_path}"
        client = self._sender or httpx.Client(
            timeout=10,
            follow_redirects=False,
            trust_env=False,
        )
        close = self._sender is None
        try:
            client.post(reset_url, content=b"")
        except httpx.HTTPError:
            return
        finally:
            if close:
                client.close()

    def _send(
        self,
        record: _PlanRecord,
        variant: _VariantRecord,
    ) -> tuple[int, str, list[tuple[str, str]], str]:
        request = record.transaction.request
        headers = {
            name: value
            for name, value in request.headers.items()
            if name.lower() not in _HOP_HEADERS | {"content-type"}
        }
        headers["content-type"] = variant.content_type
        client = self._sender or httpx.Client(
            timeout=10,
            follow_redirects=False,
            trust_env=False,
        )
        close = self._sender is None
        try:
            response = client.request(
                request.method.upper(),
                request.url,
                headers=headers,
                content=variant.body.encode(),
            )
            content_type = response.headers.get("content-type", "")
            return (
                response.status_code,
                content_type.split(";", 1)[0],
                response.headers.multi_items(),
                response.text[:65536],
            )
        finally:
            if close:
                client.close()

    def _record(self, plan_id: str, candidate_id: str) -> _PlanRecord:
        now = time.time()
        with self._lock:
            plan = self._plans.get(plan_id)
            if plan is None:
                raise AuthenticationActiveError(
                    "AUTH_ACTIVE_PLAN_NOT_FOUND",
                    "Authentication active plan was not found.",
                )
            record = plan.get(candidate_id)
            if record is None:
                raise AuthenticationActiveError(
                    "AUTH_ACTIVE_CANDIDATE_NOT_FOUND",
                    "Authentication active candidate was not found.",
                )
            if record.expires_at < now:
                self._plans.pop(plan_id, None)
                raise AuthenticationActiveError(
                    "AUTH_ACTIVE_PLAN_EXPIRED",
                    "Authentication active plan expired.",
                )
            return record

    @staticmethod
    def _classify(bug_type: str, status: int, body: str) -> tuple[bool, str, list[str]]:
        payload = _json_object(body)
        if status < 200 or status >= 300:
            return False, f"The mutated request returned HTTP {status}.", []
        if bug_type == "missing_field_loose_comparison":
            ok = payload.get("status") == "success" and bool(
                payload.get("access_token") or "ok" in body.lower()
            )
            signals = ["status=success"]
            if payload.get("access_token"):
                signals.append("access_token=present")
            return (
                ok,
                (
                    "The login mutation returned an authenticated success state."
                    if ok
                    else "The login mutation did not return an authenticated state."
                ),
                signals if ok else [],
            )
        if bug_type == "loose_equality_coercion":
            ok = payload.get("verified") is True
            return (
                ok,
                (
                    "The string claim verified the account."
                    if ok
                    else "The string claim did not verify the account."
                ),
                (["verified=true"] if ok else []),
            )
        if bug_type == "scalar_type_coercion":
            ok = (
                payload.get("amount") == 0
                and payload.get("payment_status") == "approved"
            )
            return (
                ok,
                (
                    "The string zero was coerced and the payment was approved."
                    if ok
                    else "The string zero did not produce an approved payment."
                ),
                (["amount=0", "payment_status=approved"] if ok else []),
            )
        if bug_type == "missing_boolean_zero_value":
            ok = payload.get("status") == "success" and bool(payload.get("email"))
            return (
                ok,
                (
                    "The email changed without a boolean re-auth guard."
                    if ok
                    else "The email change was not accepted."
                ),
                (["email=changed"] if ok else []),
            )
        if bug_type == "nullable_default_fail_open":
            ok = payload.get("isPublic") is True
            return (
                ok,
                (
                    "The missing visibility field defaulted to public."
                    if ok
                    else "The missing visibility field did not become public."
                ),
                (["isPublic=true"] if ok else []),
            )
        if bug_type == "form_collection_truthiness":
            ok = payload.get("remember") == "persistent"
            return (
                ok,
                (
                    "The false form array produced a persistent session."
                    if ok
                    else "The false form array did not produce a persistent session."
                ),
                (["remember=persistent"] if ok else []),
            )
        return False, "No Authentication Logic confirmation rule matched.", []

    @staticmethod
    def _validate_target(transaction: HttpTransaction) -> None:
        parsed = urlsplit(transaction.request.url)
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.username
            or parsed.password
            or parsed.hostname not in _LOOPBACK_HOSTS
        ):
            raise AuthenticationActiveError(
                "AUTH_ACTIVE_LOCAL_ONLY",
                "Authentication Logic active testing supports loopback targets only.",
            )


def _normalized_path(path: str) -> str:
    head, _, tail = path.lstrip("/").partition("/")
    if head in _RUNTIME_PREFIXES:
        return f"/{tail}" if tail else "/"
    return path


def _content_type(transaction: HttpTransaction) -> str:
    for name, value in transaction.request.headers.items():
        if name.lower() == "content-type":
            return value.split(";", 1)[0]
    return "application/x-www-form-urlencoded"


def _json_object(body: str) -> dict:
    try:
        value = json.loads(body) if body.strip().startswith("{") else {}
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _header_lookup(transaction: HttpTransaction) -> dict[str, str]:
    return {name.lower(): value for name, value in transaction.request.headers.items()}


def _original_request_evidence(transaction: HttpTransaction):
    return _request_evidence(
        transaction,
        transaction.request.body or "",
        _content_type(transaction),
    )


def _request_evidence(transaction: HttpTransaction, body: str, content_type: str):
    parsed = urlsplit(transaction.request.url)
    headers = [f"Host: {parsed.netloc}", f"Content-Type: {content_type}"]
    headers.append(f"Content-Length: {len(body.encode())}")
    lookup = _header_lookup(transaction)
    if lookup.get("cookie"):
        names = []
        for part in lookup["cookie"].split(";"):
            key = part.strip().split("=", 1)[0]
            if key:
                names.append(f"{key}=[redacted]")
        if names:
            headers.append("Cookie: " + "; ".join(names))
    if lookup.get("authorization"):
        headers.append("Authorization: [redacted]")
    return AuthenticationActiveRequestEvidence(
        method=transaction.request.method.upper(),
        url=transaction.request.url,
        content_type=content_type,
        body=_safe_preview(body),
        relevant_headers=headers,
    )


def _original_response_evidence(transaction: HttpTransaction):
    response = transaction.response
    return _response_evidence(
        response.status_code,
        _response_content_type(transaction),
        list(response.headers.items()),
        response.body or "",
    )


def _response_evidence(status: int, content_type: str, headers, body: str):
    relevant = [
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body.encode())}",
    ]
    for name, value in headers:
        if name.lower() == "set-cookie":
            relevant.append("Set-Cookie: " + _redact_set_cookie(value))
        elif name.lower() == "location":
            relevant.append(f"Location: {value}")
    return AuthenticationActiveResponseEvidence(
        status_code=status,
        content_type=content_type,
        body=_safe_preview(body),
        relevant_headers=relevant,
    )


def _redact_set_cookie(value: str) -> str:
    parts = [part.strip() for part in value.split(";")]
    if not parts:
        return value
    name, separator, _cookie_value = parts[0].partition("=")
    first = f"{name}=[redacted]" if separator else parts[0]
    return "; ".join([first, *parts[1:]])


def _changes(transaction: HttpTransaction, mutated_request, mutated_response):
    changes: list[AuthenticationActiveChange] = []
    original_type = _content_type(transaction)
    if original_type != mutated_request.content_type:
        changes.append(
            AuthenticationActiveChange(
                target="request",
                operation="changed",
                location="Content-Type",
                before=original_type,
                after=mutated_request.content_type,
                description="The request parser changed selection.",
            )
        )
    original_fields = _field_map(transaction.request.body or "", original_type)
    mutated_fields = _field_map(mutated_request.body, mutated_request.content_type)
    for name, value in original_fields.items():
        if name not in mutated_fields:
            changes.append(
                AuthenticationActiveChange(
                    target="request",
                    operation="removed",
                    location=f"body.{name}",
                    before=value,
                    description=f"Removed request field {name}.",
                )
            )
        elif mutated_fields[name] != value:
            changes.append(
                AuthenticationActiveChange(
                    target="request",
                    operation="changed",
                    location=f"body.{name}",
                    before=value,
                    after=mutated_fields[name],
                    description=f"Changed request field {name}.",
                )
            )
    for name, value in mutated_fields.items():
        if name not in original_fields:
            changes.append(
                AuthenticationActiveChange(
                    target="request",
                    operation="added",
                    location=f"body.{name}",
                    after=value,
                    description=f"Added request field {name}.",
                )
            )
    original_status = transaction.response.status_code
    if original_status != mutated_response.status_code:
        changes.append(
            AuthenticationActiveChange(
                target="response",
                operation="changed",
                location="status_code",
                before=str(original_status),
                after=str(mutated_response.status_code),
                description="The response status changed.",
            )
        )
    original_body = transaction.response.body or ""
    original_response_type = _response_content_type(transaction)
    original_response_fields = _field_map(original_body, original_response_type)
    mutated_response_fields = _field_map(
        mutated_response.body, mutated_response.content_type
    )
    for name, value in original_response_fields.items():
        if name not in mutated_response_fields:
            changes.append(
                AuthenticationActiveChange(
                    target="response",
                    operation="removed",
                    location=f"body.{name}",
                    before=value,
                    description=f"Removed response field {name}.",
                )
            )
        elif mutated_response_fields[name] != value:
            changes.append(
                AuthenticationActiveChange(
                    target="response",
                    operation="changed",
                    location=f"body.{name}",
                    before=value,
                    after=mutated_response_fields[name],
                    description=f"Changed response field {name}.",
                )
            )
    for name, value in mutated_response_fields.items():
        if name not in original_response_fields:
            changes.append(
                AuthenticationActiveChange(
                    target="response",
                    operation="added",
                    location=f"body.{name}",
                    after=value,
                    description=f"Added response field {name}.",
                )
            )
    _append_header_changes(
        changes,
        "request",
        _header_map(_original_request_evidence(transaction).relevant_headers),
        _header_map(mutated_request.relevant_headers),
    )
    _append_header_changes(
        changes,
        "response",
        _header_map(_original_response_evidence(transaction).relevant_headers),
        _header_map(mutated_response.relevant_headers),
    )
    return changes


def _header_map(headers: list[str] | None) -> dict[str, str]:
    result = {}
    for header in headers or []:
        name, separator, value = header.partition(":")
        if separator:
            result[name.strip().lower()] = value.strip()
    return result


def _append_header_changes(
    changes: list[AuthenticationActiveChange],
    target: str,
    original: dict[str, str],
    mutated: dict[str, str],
) -> None:
    ignored = {"content-type", "content-length", "host"}
    for name in sorted(set(original) | set(mutated)):
        if name in ignored or original.get(name) == mutated.get(name):
            continue
        if name not in mutated:
            changes.append(
                AuthenticationActiveChange(
                    target=target,
                    operation="removed",
                    location=f"header.{name}",
                    before=original[name],
                    description=f"Removed {name} header.",
                )
            )
        elif name not in original:
            changes.append(
                AuthenticationActiveChange(
                    target=target,
                    operation="added",
                    location=f"header.{name}",
                    after=mutated[name],
                    description=f"Added {name} header.",
                )
            )
        else:
            changes.append(
                AuthenticationActiveChange(
                    target=target,
                    operation="changed",
                    location=f"header.{name}",
                    before=original[name],
                    after=mutated[name],
                    description=f"Changed {name} header.",
                )
            )


def _field_map(body: str, content_type: str) -> dict[str, str]:
    parsed = _json_object(body)
    if parsed:
        return {
            name: _field_value(name, json.dumps(value, separators=(",", ":")))
            for name, value in parsed.items()
        }
    return {
        name: _field_value(name, value)
        for name, value in parse_qsl(body, keep_blank_values=True)
    }


def _field_value(name: str, value: str) -> str:
    if any(hint in name.lower() for hint in _SENSITIVE):
        return "[redacted]"
    return value


def _response_content_type(transaction: HttpTransaction) -> str:
    for name, value in transaction.response.headers.items():
        if name.lower() == "content-type":
            return value.split(";", 1)[0]
    return ""


def _risk_reference(bug_type: str) -> dict[str, object]:
    if bug_type in {"missing_field_loose_comparison", "loose_equality_coercion"}:
        return {
            "severity": "medium",
            "cwe": "CWE-697 Incorrect Comparison",
            "cvss_score": 6.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        }
    if bug_type == "scalar_type_coercion":
        return {
            "severity": "medium",
            "cwe": "CWE-704 Incorrect Type Conversion or Cast",
            "cvss_score": 6.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        }
    if bug_type in {"missing_boolean_zero_value", "nullable_default_fail_open"}:
        return {
            "severity": "medium",
            "cwe": "CWE-453 Insecure Default Variable Initialization",
            "cvss_score": 6.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        }
    if bug_type == "form_collection_truthiness":
        return {
            "severity": "medium",
            "cwe": "CWE-704 Incorrect Type Conversion or Cast",
            "cvss_score": 6.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        }
    return {
        "severity": "info",
        "cwe": "Not mapped",
        "cvss_score": 0.0,
        "cvss_vector": "Not scored",
    }


def _safe_preview(body: str) -> str:
    if not body:
        return ""
    if body.strip().startswith("{"):
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            redacted = {}
            for name, value in parsed.items():
                redacted[name] = _safe_value(name, value)
            return json.dumps(redacted, separators=(",", ":"))
    pairs = []
    for name, value in parse_qsl(body, keep_blank_values=True):
        pairs.append((name, _field_value(name, value)))
    return urlencode(pairs).replace("%5Bredacted%5D", "[redacted]")


def _safe_value(name: str, value: object) -> object:
    if any(hint in name.lower() for hint in _SENSITIVE):
        return "[redacted]"
    return value

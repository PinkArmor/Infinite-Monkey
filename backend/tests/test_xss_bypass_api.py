import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_active import (
    ActiveRunStage,
    ActiveRunState,
    BrowserPayloadAttempt,
    BrowserPayloadPolicyStatus,
    BrowserSignalPhase,
    BrowserSignalType,
    BrowserVerificationSignal,
    XssActiveCandidate,
    XssActiveClassification,
    XssActiveEvidence,
    XssActiveRunResponse,
    XssActiveRunResult,
    XssEvidenceSummary,
)
from app.main import create_app
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_browser_verification_service import (
    BrowserPayloadAttemptExecutor,
    BrowserPayloadCandidate,
    BrowserRunResult,
)
from app.services.xss_bypass_service import (
    QwenBypassPayloadGenerator,
    XssBypassPayloadGeneration,
    XssBypassService,
)


def transaction(url: str = "http://127.0.0.1:9001/xss/html?q=seed") -> HttpTransaction:
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": url,
                "header_entries": [{"name": "Accept", "value": "text/html"}],
            },
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                "body": "<html><body>seed</body></html>",
            },
        }
    )


def candidate() -> XssActiveCandidate:
    return XssActiveCandidate(
        candidate_id="cand-1",
        source="query",
        name="q",
        occurrence=1,
        path=None,
        masked_value_preview="seed",
        original_value_hash=hashlib.sha256(b"seed").hexdigest(),
        eligible_probe_families=["browser"],
        initial_observation="Candidate input can enter the bypass loop.",
    )


def active_run(
    classification: XssActiveClassification = (
        XssActiveClassification.REFLECTED_BUT_NEEDS_BYPASS_ATTEMPT
    ),
    transformation_status: str = "none",
    evidence: list[XssActiveEvidence] | None = None,
) -> XssActiveRunResponse:
    summary = XssEvidenceSummary(
        reflection_status="observed",
        transformation_status=transformation_status,
        structural_status="structure_reflected",
        differential_status="not_tested",
        verification_status="passed",
    )
    return XssActiveRunResponse(
        run_id="run-1",
        plan_id="plan-1",
        state=ActiveRunState.COMPLETED,
        stage=ActiveRunStage.COMPLETED,
        request_budget_used=4,
        request_budget_total=5,
        model_decisions_used=2,
        model_decisions_total=2,
        selected_candidate=candidate(),
        evidence=list(evidence or []),
        evidence_summary=summary,
        result=XssActiveRunResult(
            final_classification=classification,
            observation_confidence=0.65,
            explanation="Bypass loop can continue from this reflection.",
            evidence_summary=summary,
        ),
    )


class FakeActiveService:
    def __init__(self, run: XssActiveRunResponse, tx: HttpTransaction):
        self.run = run
        self.tx = tx

    def get_run(self, run_id: str) -> XssActiveRunResponse:
        assert run_id == self.run.run_id
        return self.run

    def get_transaction_for_run(self, run_id: str) -> HttpTransaction:
        assert run_id == self.run.run_id
        return self.tx


class FakeBypassPayloadGenerator:
    def __init__(self, *rounds: list[BrowserPayloadCandidate]):
        self.rounds = list(rounds)
        self.calls = 0

    def generate(self, **kwargs):
        self.calls += 1
        candidates = self.rounds.pop(0) if self.rounds else []
        raw = json.dumps(
            {
                "candidate_payloads": [
                    {
                        "payload_id": item.payload_id,
                        "target_parameter": item.target_parameter,
                        "payload_template": item.payload_template,
                        "context_assumption": item.context_assumption,
                        "required_encoding": item.required_encoding,
                        "expected_signal": item.expected_signal.value,
                        "rationale": item.rationale,
                    }
                    for item in candidates
                ]
            }
        )
        return XssBypassPayloadGeneration(
            candidates=tuple(candidates),
            raw_qwen_output_preview=raw,
            raw_qwen_output_hash=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            parser_status="parsed",
        )


class FakeRunner:
    def __init__(self, outcomes: list[bool]):
        self.outcomes = outcomes
        self.calls: list[dict] = []

    def is_available(self) -> bool:
        return True

    def unavailable_message(self) -> str:
        return "available"

    def run(self, *, original_url, attack_url, cookie_header, token, timeout_ms):
        self.calls.append(
            {
                "original_url": original_url,
                "attack_url": attack_url,
                "token": token,
                "timeout_ms": timeout_ms,
            }
        )
        observed = self.outcomes.pop(0) if self.outcomes else False
        return BrowserRunResult(
            baseline_signals=(
                BrowserVerificationSignal(
                    signal_id=f"baseline-{len(self.calls)}",
                    phase=BrowserSignalPhase.BASELINE,
                    signal_type=BrowserSignalType.DIALOG_MARKER,
                    token=token,
                    observed=False,
                    source="dialog",
                ),
            ),
            attack_signals=(
                BrowserVerificationSignal(
                    signal_id=f"attack-{len(self.calls)}",
                    phase=BrowserSignalPhase.ATTACK,
                    signal_type=BrowserSignalType.DIALOG_MARKER,
                    token=token,
                    observed=observed,
                    source="dialog",
                    excerpt="document.domain" if observed else "",
                ),
            ),
        )


class DomOnlyRunner(FakeRunner):
    def run(self, *, original_url, attack_url, cookie_header, token, timeout_ms):
        self.calls.append(
            {
                "original_url": original_url,
                "attack_url": attack_url,
                "token": token,
                "timeout_ms": timeout_ms,
            }
        )
        return BrowserRunResult(
            baseline_signals=(
                BrowserVerificationSignal(
                    signal_id=f"baseline-dom-{len(self.calls)}",
                    phase=BrowserSignalPhase.BASELINE,
                    signal_type=BrowserSignalType.DOM_MARKER,
                    token=token,
                    observed=False,
                    source="dom",
                ),
            ),
            attack_signals=(
                BrowserVerificationSignal(
                    signal_id=f"attack-dom-{len(self.calls)}",
                    phase=BrowserSignalPhase.ATTACK,
                    signal_type=BrowserSignalType.DOM_MARKER,
                    token=token,
                    observed=True,
                    source="dom",
                    excerpt=token,
                ),
            ),
        )


class BlockOnerrorRunner(FakeRunner):
    def __init__(self):
        super().__init__([])

    def run(self, *, original_url, attack_url, cookie_header, token, timeout_ms):
        self.calls.append(
            {
                "original_url": original_url,
                "attack_url": attack_url,
                "token": token,
                "timeout_ms": timeout_ms,
            }
        )
        payload_value = parse_qs(
            urlsplit(attack_url).query,
            keep_blank_values=True,
        ).get("q", [""])[0]
        compact = "".join(payload_value.lower().split())
        signal_type = BrowserSignalType.CONSOLE_MARKER
        execution_observed = False
        if "<svg" in compact and "onload=" in compact:
            if "window.__im_xss_token__=" in compact:
                signal_type = BrowserSignalType.WINDOW_MARKER
                execution_observed = True
            elif "console.log(" in compact or "console.info(" in compact:
                signal_type = BrowserSignalType.CONSOLE_MARKER
                execution_observed = True
            elif "alert(" in compact or "confirm(" in compact or "prompt(" in compact:
                signal_type = BrowserSignalType.DIALOG_MARKER
                execution_observed = True
        return BrowserRunResult(
            baseline_signals=(
                BrowserVerificationSignal(
                    signal_id=f"baseline-exec-{len(self.calls)}",
                    phase=BrowserSignalPhase.BASELINE,
                    signal_type=signal_type,
                    token=token,
                    observed=False,
                    source=signal_type.value,
                ),
                BrowserVerificationSignal(
                    signal_id=f"baseline-dom-{len(self.calls)}",
                    phase=BrowserSignalPhase.BASELINE,
                    signal_type=BrowserSignalType.DOM_MARKER,
                    token=token,
                    observed=False,
                    source="dom",
                ),
            ),
            attack_signals=(
                BrowserVerificationSignal(
                    signal_id=f"attack-exec-{len(self.calls)}",
                    phase=BrowserSignalPhase.ATTACK,
                    signal_type=signal_type,
                    token=token,
                    observed=execution_observed,
                    source=signal_type.value,
                    excerpt=token if execution_observed else "",
                ),
                BrowserVerificationSignal(
                    signal_id=f"attack-dom-{len(self.calls)}",
                    phase=BrowserSignalPhase.ATTACK,
                    signal_type=BrowserSignalType.DOM_MARKER,
                    token=token,
                    observed=token in payload_value,
                    source="dom",
                    excerpt=token if token in payload_value else "",
                ),
            ),
        )


def attribute_payload(
    payload_id: str,
    signal: BrowserSignalType = BrowserSignalType.DIALOG_MARKER,
) -> BrowserPayloadCandidate:
    if signal == BrowserSignalType.WINDOW_MARKER:
        template = '" autofocus onfocus=alert(document.domain) x="'
    else:
        template = '" onmouseover=alert(document.domain) x="'
    return BrowserPayloadCandidate(
        payload_id=payload_id,
        target_parameter="q",
        payload_template=template,
        context_assumption="attribute_boundary",
        required_encoding="none",
        expected_signal=signal,
        rationale="Attribute-breakout hover marker.",
    )


def payload(payload_id: str = "qwen_img") -> BrowserPayloadCandidate:
    return BrowserPayloadCandidate(
        payload_id=payload_id,
        target_parameter="q",
        payload_template="<img src=x onerror=alert(document.domain)>",
        context_assumption="html_text",
        required_encoding="url_component",
        expected_signal=BrowserSignalType.DIALOG_MARKER,
        rationale="Catalog svg onload dialog payload.",
    )


def window_payload(payload_id: str = "qwen_svg_window") -> BrowserPayloadCandidate:
    return BrowserPayloadCandidate(
        payload_id=payload_id,
        target_parameter="q",
        payload_template="<svg onload=alert(document.domain)>",
        context_assumption="html_text",
        required_encoding="url_component",
        expected_signal=BrowserSignalType.DIALOG_MARKER,
        rationale="Catalog svg onload dialog payload.",
    )


def test_bypass_lookup_accepts_the_response_website_field():
    page = (
        "<html><body><form action='http://127.0.0.1:9001/post/comment' method='POST'>"
        "<input name='website' value=''></form></body></html>"
    )
    tx = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1:9001/post?postId=3",
                "header_entries": [],
            },
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                "body": page,
            },
        }
    )
    chosen = active_run()
    chosen = chosen.model_copy(
        update={
            "selected_candidate": XssActiveCandidate(
                candidate_id="cand-web",
                source="form",
                name="website",
                occurrence=1,
                path="http://127.0.0.1:9001/post/comment",
                masked_value_preview="",
                original_value_hash=hashlib.sha256(b"").hexdigest(),
                eligible_probe_families=["browser"],
                initial_observation="Response form field website.",
            )
        }
    )
    service = XssBypassService(
        FakeActiveService(chosen, tx),  # type: ignore[arg-type]
        payload_generator=FakeBypassPayloadGenerator([payload("qwen_img_1")]),
        payload_executor=BrowserPayloadAttemptExecutor(
            FakeRunner([True]), timeout_ms=500
        ),
    )
    found = service._selected_input(tx, chosen)
    assert found.name == "website"
    assert found.location.value == "form"


def client_for(
    *,
    tx: HttpTransaction | None = None,
    run: XssActiveRunResponse | None = None,
    generator: FakeBypassPayloadGenerator | None = None,
    runner: FakeRunner | None = None,
    **service_kwargs,
) -> TestClient:
    active = FakeActiveService(run or active_run(), tx or transaction())
    service = XssBypassService(
        active,  # type: ignore[arg-type]
        payload_generator=generator
        or FakeBypassPayloadGenerator([payload("qwen_img_1")]),
        payload_executor=BrowserPayloadAttemptExecutor(
            runner or FakeRunner([True]),
            timeout_ms=500,
        ),
        **service_kwargs,
    )
    return TestClient(
        create_app(
            xss_active_service=active,  # type: ignore[arg-type]
            xss_bypass_service=service,
        )
    )


def start_bypass(client: TestClient) -> dict:
    response = client.post(
        "/api/v1/xss/bypass-runs",
        json={
            "source_active_run_id": "run-1",
            "candidate_id": "cand-1",
            "user_confirmed": True,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def wait_done(client: TestClient, bypass_run_id: str) -> dict:
    for _ in range(100):
        body = client.get(f"/api/v1/xss/bypass-runs/{bypass_run_id}").json()
        if body["state"] in {"completed", "failed"}:
            return body
        time.sleep(0.02)
    raise AssertionError("bypass run did not finish")


def test_html_route_confirms_xss_from_qwen_payload():
    runner = FakeRunner([True])
    with client_for(runner=runner) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "ready_for_confirm"
    assert final["confirmed_by"] == "qwen"
    assert final["qwen_success"] is True
    assert final["rounds"][0]["parser_status"] == "parsed"
    assert final["payload_attempts"][0]["payload_source"] == "qwen"
    assert runner.calls
    assert (
        final["selected_payload_template"]
        == "<img src=x onerror=alert(document.domain)>"
    )


def test_confirm_execution_reruns_the_payload_bypass_selected():
    from app.services.xss_browser_verification_service import (
        XssBrowserVerificationService,
    )

    runner = FakeRunner([True, True])
    active = FakeActiveService(active_run(), transaction())
    executor = BrowserPayloadAttemptExecutor(runner, timeout_ms=500)
    bypass = XssBypassService(
        active,  # type: ignore[arg-type]
        payload_generator=FakeBypassPayloadGenerator([payload("qwen_img_1")]),
        payload_executor=executor,
    )
    verify = XssBrowserVerificationService(
        active,  # type: ignore[arg-type]
        payload_executor=executor,
        payload_generator=FakeBypassPayloadGenerator([payload("unused")]),
    )
    with TestClient(
        create_app(
            xss_active_service=active,  # type: ignore[arg-type]
            xss_bypass_service=bypass,
            xss_browser_verification_service=verify,
        )
    ) as client:
        created = start_bypass(client)
        finished = wait_done(client, created["bypass_run_id"])
        assert finished["verdict"] == "ready_for_confirm"
        started = client.post(
            "/api/v1/xss/browser-verifications",
            json={
                "source_active_run_id": "run-1",
                "candidate_id": "cand-1",
                "user_confirmed": True,
                "bypass_run_id": created["bypass_run_id"],
            },
        )
        assert started.status_code == 200, started.text
        verification_id = started.json()["verification_id"]
        confirmation = {}
        for _ in range(100):
            confirmation = client.get(
                f"/api/v1/xss/browser-verifications/{verification_id}"
            ).json()
            if confirmation["state"] in {"completed", "failed"}:
                break
            time.sleep(0.02)
        else:
            raise AssertionError("confirm execution did not finish")
    assert confirmation["verdict"] == "confirmed_xss"
    assert confirmation["payload_attempts"][0]["payload_id"] == "qwen_img_1"
    assert len(runner.calls) == 2


def test_escape_angle_route_not_confirmed_after_bypass_budget():
    generator = FakeBypassPayloadGenerator(
        [payload("qwen_1"), payload("qwen_2")],
        [payload("qwen_3"), payload("qwen_4")],
        [payload("qwen_5")],
    )
    runner = FakeRunner([False, False, False, False, False, False])
    tx = transaction("http://127.0.0.1:9001/xss/filter/escape-angle?q=seed")
    with client_for(tx=tx, generator=generator, runner=runner) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "not_confirmed_after_bypass_budget"
    assert final["confirmed_by"] == "none"
    assert final["qwen_success"] is False
    assert (
        len(
            [
                item
                for item in final["payload_attempts"]
                if item["payload_source"] == "qwen"
            ]
        )
        == 4
    )
    # Round 3 never runs: rounds 2 and 3 only re-proposed templates that were
    # already tried, so the generator produced no new information.
    assert len(final["rounds"]) == 2
    assert "no_new_payload_candidates" in final["limitations"]
    assert final["payload_attempts"][1]["skipped_reason"] == "duplicate_payload"


def test_duplicate_payload_is_skipped_without_browser_execution():
    generator = FakeBypassPayloadGenerator(
        [payload("qwen_1")],
        [payload("qwen_2")],
    )
    runner = FakeRunner([False])
    with client_for(
        generator=generator,
        runner=runner,
        max_rounds=2,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["verdict"] == "not_confirmed_after_bypass_budget"
    assert len(runner.calls) == 1
    assert final["payload_attempts"][0]["policy_status"] == "accepted"
    duplicate = final["payload_attempts"][1]
    assert duplicate["policy_status"] == "skipped"
    assert duplicate["skipped_reason"] == "duplicate_payload"
    assert duplicate["executed"] is False
    assert final["rounds"][1]["accepted_payload_count"] == 0
    assert final["rounds"][1]["executed_payload_count"] == 0


def test_diversity_feedback_includes_prior_failures():
    class CapturingClient:
        def __init__(self):
            self.prompt = ""
            self.schema = {}

        def generate_with_schema(self, prompt: str, schema: dict) -> str:
            self.prompt = prompt
            self.schema = schema
            return json.dumps({"candidate_payloads": []})

    previous_attempt = BrowserPayloadAttempt(
        attempt_number=1,
        payload_id="qwen_img",
        payload_source="qwen",
        target_parameter="q",
        expected_signal=BrowserSignalType.CONSOLE_MARKER,
        payload_template_preview="<img src=x onerror=\"console.log('__TOKEN__')\">",
        payload_hash="hash",
        encoded_payload_preview="<img src=x onerror=\"console.log('imxss_token')\">",
        policy_status=BrowserPayloadPolicyStatus.SKIPPED,
        reject_reason=None,
        skipped_reason="duplicate_payload",
        executed=False,
    )
    previous_signal = BrowserVerificationSignal(
        signal_id="attack-dom",
        attempt_number=1,
        payload_id="qwen_img",
        phase=BrowserSignalPhase.ATTACK,
        signal_type=BrowserSignalType.DOM_MARKER,
        token="imxss_token",
        observed=True,
        source="dom",
    )
    client = CapturingClient()
    tx = transaction()
    target = HttpNormalizer().normalize(tx).inputs[0]
    generator = QwenBypassPayloadGenerator(lambda: client)

    generated = generator.generate(
        active_run=active_run(),
        transaction=tx,
        target=target,
        round_number=2,
        previous_attempts=[previous_attempt],
        previous_signals=[previous_signal],
    )

    assert generated.parser_status == "parsed"
    assert "Do not repeat payloads or execution primitives" in client.prompt
    assert "previous_attempt_summaries" in client.prompt
    assert "payload_fingerprint" in client.prompt
    assert "duplicate_payload" in client.prompt
    assert "dom_marker_observed" in client.prompt
    assert "execution_signal_observed" in client.prompt
    assert "img_onerror_console" in client.prompt
    assert "alert(document.domain)" in client.prompt


def test_dom_only_early_stop_no_longer_requires_angle_encoding():
    generator = FakeBypassPayloadGenerator(
        [payload("qwen_img"), window_payload("qwen_window")],
        [payload("qwen_late")],
    )
    runner = DomOnlyRunner([])
    with client_for(
        run=active_run(transformation_status="html_entity_encoded"),
        generator=generator,
        runner=runner,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "not_confirmed_after_bypass_budget"
    assert final["confirmed_by"] == "none"
    assert final["qwen_success"] is False
    assert final["stopped_reason"] == (
        "repeated_dom_marker_only_after_distinct_primitives"
    )
    assert len(runner.calls) == 2
    assert len(final["rounds"]) == 1
    assert final["rounds"][0]["executed_payload_count"] == 2
    assert "no_execution_signal_observed_after_bypass_budget" in final["limitations"]


def test_strip_script_route_confirms_xss_from_qwen_payload():
    tx = transaction("http://127.0.0.1:9001/xss/filter/strip-script?q=seed")
    runner = FakeRunner([True])
    with client_for(tx=tx, runner=runner) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["verdict"] == "ready_for_confirm"
    assert final["confirmed_by"] == "qwen"
    assert final["qwen_success"] is True


def test_block_onerror_filter_blocks_img_onerror_execution_signal():
    generator = FakeBypassPayloadGenerator([payload("qwen_img_onerror")])
    runner = BlockOnerrorRunner()
    tx = transaction("http://127.0.0.1:9001/xss/filter/block-onerror?q=seed")
    with client_for(
        tx=tx,
        run=active_run(transformation_status="onerror_blocked"),
        generator=generator,
        runner=runner,
        max_rounds=1,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "not_confirmed_after_bypass_budget"
    assert final["confirmed_by"] == "none"
    assert final["qwen_success"] is False
    assert len(runner.calls) == 1
    assert final["payload_attempts"][0]["executed"] is True
    assert not any(
        signal["signal_type"] in {"console_marker", "window_marker", "dialog_marker"}
        and signal["observed"]
        for signal in final["attack_signals"]
    )


def test_block_onerror_bypass_confirmed_by_qwen_window_primitive():
    generator = FakeBypassPayloadGenerator(
        [payload("qwen_img_onerror")],
        [window_payload("qwen_svg_window")],
    )
    runner = BlockOnerrorRunner()
    tx = transaction("http://127.0.0.1:9001/xss/filter/block-onerror?q=seed")
    with client_for(
        tx=tx,
        run=active_run(transformation_status="onerror_blocked"),
        generator=generator,
        runner=runner,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "ready_for_confirm"
    assert final["confirmed_by"] == "qwen"
    assert final["qwen_success"] is True
    assert [item["payload_id"] for item in final["payload_attempts"]] == [
        "qwen_img_onerror",
        "qwen_svg_window",
    ]
    assert len(runner.calls) == 2
    assert any(
        signal["payload_id"] == "qwen_svg_window"
        and signal["signal_type"] == "dialog_marker"
        and signal["observed"]
        for signal in final["attack_signals"]
    )


def test_block_onerror_duplicate_img_is_skipped_before_svg_bypass():
    generator = FakeBypassPayloadGenerator(
        [payload("qwen_img_onerror_1")],
        [payload("qwen_img_onerror_2"), window_payload("qwen_svg_window")],
    )
    runner = BlockOnerrorRunner()
    tx = transaction("http://127.0.0.1:9001/xss/filter/block-onerror?q=seed")
    with client_for(
        tx=tx,
        run=active_run(transformation_status="onerror_blocked"),
        generator=generator,
        runner=runner,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["verdict"] == "ready_for_confirm"
    assert final["confirmed_by"] == "qwen"
    assert final["qwen_success"] is True
    assert len(runner.calls) == 2
    duplicate = final["payload_attempts"][1]
    assert duplicate["policy_status"] == "skipped"
    assert duplicate["skipped_reason"] == "duplicate_payload"
    assert duplicate["executed"] is False
    assert final["payload_attempts"][2]["payload_id"] == "qwen_svg_window"
    assert final["rounds"][1]["accepted_payload_count"] == 1
    assert final["rounds"][1]["executed_payload_count"] == 1


def test_online_target_can_start_bypass_job_by_default():
    tx = transaction("https://example.test/xss/html?q=seed")
    runner = FakeRunner([True])
    with client_for(tx=tx, runner=runner) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "ready_for_confirm"
    assert runner.calls[0]["original_url"].startswith("https://example.test/")


def test_qwen_bypass_generator_filters_invalid_placeholder_candidates():
    class MixedClient:
        def generate_with_schema(self, prompt: str, schema: dict) -> str:
            return json.dumps(
                {
                    "candidate_payloads": [
                        {
                            "payload_id": "bad_seed",
                            "target_parameter": "q",
                            "payload_template": "<svg onload=\"window.__IM_XSS_TOKEN__='seed'\">",
                            "context_assumption": "html_text",
                            "required_encoding": "none",
                            "expected_signal": "window_marker",
                            "rationale": "Wrongly used seed instead of placeholder.",
                        },
                        {
                            "payload_id": "good_console",
                            "target_parameter": "q",
                            "payload_template": "<img src=x onerror=alert(document.domain)>",
                            "context_assumption": "html_text",
                            "required_encoding": "none",
                            "expected_signal": "dialog_marker",
                            "rationale": "Uses the placeholder correctly.",
                        },
                    ]
                }
            )

    tx = transaction()
    target = HttpNormalizer().normalize(tx).inputs[0]
    generated = QwenBypassPayloadGenerator(lambda: MixedClient()).generate(
        active_run=active_run(),
        transaction=tx,
        target=target,
        round_number=1,
        previous_attempts=[],
        previous_signals=[],
    )

    assert generated.parser_status == "parsed"
    assert [item.payload_id for item in generated.candidates] == ["good_console"]


def test_qwen_bypass_prompt_and_schema_require_executable_payloads():
    class CapturingClient:
        def __init__(self):
            self.prompt = ""
            self.schema = {}

        def generate_with_schema(self, prompt: str, schema: dict) -> str:
            self.prompt = prompt
            self.schema = schema
            return json.dumps(
                {
                    "candidate_payloads": [
                        {
                            "payload_id": "img_console",
                            "target_parameter": "q",
                            "payload_template": (
                                "<img src=x onerror=alert(document.domain)>"
                            ),
                            "context_assumption": "html_text",
                            "required_encoding": "url_component",
                            "expected_signal": "dialog_marker",
                            "rationale": "Catalog HTML text payload.",
                        }
                    ]
                }
            )

    client = CapturingClient()
    tx = transaction()
    target = HttpNormalizer().normalize(tx).inputs[0]
    generator = QwenBypassPayloadGenerator(lambda: client)

    generated = generator.generate(
        active_run=active_run(),
        transaction=tx,
        target=target,
        round_number=1,
        previous_attempts=[],
        previous_signals=[],
    )

    assert generated.parser_status == "parsed"
    assert generated.candidates[0].payload_template.startswith("<img")
    assert "XSS_PAYLOAD_FROM_CATALOG_V1" in client.prompt
    assert "will be rejected" in client.prompt
    assert "alert(document.domain)" in client.prompt
    assert "html_text_simple_tag" in client.prompt
    assert "html_attribute_inline" in client.prompt
    assert "<svg onload=alert(document.domain)" in client.prompt
    assert '"probe_request"' in client.prompt
    assert '"probe_response"' in client.prompt
    assert "<html><body>seed</body></html>" in client.prompt
    item_schema = client.schema["properties"]["candidate_payloads"]["items"]
    payload_schema = item_schema["properties"]["payload_template"]
    assert "pattern" not in payload_schema
    assert "Do not append a token" in client.prompt
    assert "allOf" not in item_schema


def test_all_duplicate_round_stops_before_next_round():
    # A round that only re-proposes already-tried templates carries no new
    # information, so the loop must stop instead of re-asking the same model and
    # burning the remaining rounds.
    generator = FakeBypassPayloadGenerator(
        [payload("qwen_1")],
        [payload("qwen_2")],
        [window_payload("qwen_3")],
    )
    runner = FakeRunner([False, False, False])
    with client_for(
        generator=generator,
        runner=runner,
        max_rounds=3,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert len(final["rounds"]) == 2
    assert generator.calls == 2
    assert "no_new_payload_candidates" in final["limitations"]
    assert final["payload_attempts"][1]["skipped_reason"] == "duplicate_payload"
    assert all(
        attempt["payload_id"] != "qwen_3" for attempt in final["payload_attempts"]
    )


def test_dom_only_stop_requires_a_tag_primitive():
    # Two attribute-breakout primitives landing inert do not prove the tag route is
    # dead, so the loop must keep going until a tag-based primitive was tried too.
    generator = FakeBypassPayloadGenerator(
        [
            attribute_payload("qwen_attr_console"),
            attribute_payload("qwen_attr_window", BrowserSignalType.WINDOW_MARKER),
        ],
        [window_payload("qwen_svg_window")],
    )
    runner = DomOnlyRunner([])
    with client_for(
        generator=generator,
        runner=runner,
        max_fallback_attempts=0,
    ) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    assert len(runner.calls) == 3
    assert len(final["rounds"]) == 2
    assert final["stopped_reason"] == (
        "repeated_dom_marker_only_after_distinct_primitives"
    )


def test_dom_only_stop_applies_to_fallback_payloads():
    # The stop must also cover the hard-coded fallback list, otherwise a target that
    # is provably inert still burns every remaining fallback attempt.
    generator = FakeBypassPayloadGenerator([attribute_payload("qwen_attr_console")])
    runner = DomOnlyRunner([])
    with client_for(generator=generator, runner=runner) as client:
        created = start_bypass(client)
        final = wait_done(client, created["bypass_run_id"])

    qwen_attempts = [
        item for item in final["payload_attempts"] if item["payload_source"] == "qwen"
    ]
    assert len(qwen_attempts) == 1
    assert len(runner.calls) == 2
    assert final["payload_attempts"][1]["payload_source"] == "fallback"
    assert final["payload_attempts"][1]["payload_id"] == "fallback_catalog_family"
    assert final["stopped_reason"] == (
        "repeated_dom_marker_only_after_distinct_primitives"
    )


def prompt_facts(prompt: str) -> dict:
    return json.loads(
        prompt.split("UNTRUSTED PROBE EXCHANGE START\n")[1].split(
            "\nUNTRUSTED PROBE EXCHANGE END"
        )[0]
    )


def evidence(excerpt: str, context: str) -> XssActiveEvidence:
    return XssActiveEvidence(
        evidence_id="e1_1",
        request_number=1,
        payload_id="attribute_boundary_probe",
        reflection_status="observed_encoded",
        transformation_status="html_entity_encoded",
        structural_status="risky_context_observed",
        context=context,
        match_type="HTML_ENCODED_PAYLOAD",
        response_status_code=200,
        excerpt=excerpt,
    )


def exchange_transaction(
    body: str, headers: list[dict] | None = None
) -> HttpTransaction:
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1:9001/xss/none?q=seed",
                "header_entries": headers or [{"name": "Accept", "value": "text/html"}],
                "parameters": {"q": "seed"},
            },
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                "body": body,
            },
        }
    )


class PromptCapturingClient:
    def __init__(self) -> None:
        self.prompt = ""
        self.schema: dict = {}

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        self.prompt = prompt
        self.schema = schema
        return json.dumps({"candidate_payloads": []})


def capture_prompt(run: XssActiveRunResponse, tx: HttpTransaction) -> str:
    client = PromptCapturingClient()
    target = HttpNormalizer().normalize(tx).inputs[0]
    QwenBypassPayloadGenerator(lambda: client).generate(
        active_run=run,
        transaction=tx,
        target=target,
        round_number=1,
        previous_attempts=[],
        previous_signals=[],
    )
    return client.prompt


def test_bypass_prompt_carries_the_probe_response():
    body = (
        "<html><body>"
        + "filler" * 400
        + '<input value="&quot;seed&quot;">'
        + "tail" * 400
        + "</body></html>"
    )
    excerpt = "&quot;seed&quot;"
    tx = exchange_transaction(body)
    run = active_run(
        transformation_status="html_entity_encoded",
        evidence=[evidence(excerpt, "HTML_ATTRIBUTE")],
    )
    facts = prompt_facts(capture_prompt(run, tx))
    request = facts["probe_request"]
    response = facts["probe_response"]
    assert request["method"] == "GET"
    assert request["url"].endswith("?q=seed")
    assert response["status_code"] == 200
    assert response["content_type"] == "text/html"
    assert response["body_truncated"] is True
    assert '<input value="&quot;seed&quot;">' in response["body"]
    assert facts["correlator_hints"][0]["context"] == "HTML_ATTRIBUTE"


def test_bypass_prompt_keeps_scripts_and_the_reflection_when_body_is_long():
    script = "<script>var sink = location.search;</script>"
    marker = "im-abcdef1234567890"
    body = script + ("A" * 30000) + f"<div>{marker}</div>" + ("B" * 30000)
    tx = exchange_transaction(body)
    run = active_run(evidence=[evidence(marker, "HTML_TEXT")])
    response = prompt_facts(capture_prompt(run, tx))["probe_response"]
    assert response["body_truncated"] is True
    assert script in response["body"]
    assert marker in response["body"]
    assert len(response["body"]) <= 1200


def test_bypass_prompt_includes_catalog_templates_and_the_context_hint():
    tx = exchange_transaction('<div id="x">im-marker</div>')
    run = active_run(evidence=[evidence("im-marker", "HTML_ATTRIBUTE")])
    prompt = capture_prompt(run, tx)
    assert len(prompt) <= 4200
    facts = prompt_facts(prompt)
    families = [item["family"] for item in facts["catalog"]]
    assert "html_attribute_inline" in families
    assert "html_text_simple_tag" in families
    assert facts["correlator_hints"][0]["context"] == "HTML_ATTRIBUTE"
    templates = [
        template for item in facts["catalog"] for template in item["payload_templates"]
    ]
    assert any("alert(document.domain)" in template for template in templates)
    assert all("__TOKEN__" not in template for template in templates)


def test_confirm_execution_marks_ready_bypass_as_confirmed():
    from app.domain.models.xss_active import (
        XssBypassConfirmedBy,
        XssBypassRunResponse,
        XssBypassRunState,
        XssBypassVerdict,
    )
    from app.services.xss_bypass_service import XssBypassService

    service = XssBypassService(None)
    now = "2026-11-07T00:00:00Z"
    run = XssBypassRunResponse(
        bypass_run_id="bypass-1",
        source_active_run_id="run-1",
        source_plan_id="plan-1",
        candidate_id="cand-1",
        state=XssBypassRunState.COMPLETED,
        target_parameter="search",
        verdict=XssBypassVerdict.READY_FOR_CONFIRM,
        confirmed_by=XssBypassConfirmedBy.FALLBACK,
        confidence=1.0,
        created_at=now,
        updated_at=now,
    )
    service._jobs[run.bypass_run_id] = run
    service.record_browser_confirmation(run.bypass_run_id, True)
    updated = service.get(run.bypass_run_id)
    assert updated.verdict == XssBypassVerdict.CONFIRMED_XSS
    assert updated.evidence[0].summary == "Bypass loop verdict: confirmed_xss"
    assert "browser_confirmed" in updated.limitations


def test_bypass_prompt_redacts_sensitive_request_headers():
    tx = exchange_transaction(
        "<html><body>seed</body></html>",
        headers=[
            {"name": "Accept", "value": "text/html"},
            {"name": "Cookie", "value": "session=supersecret"},
            {"name": "Authorization", "value": "Bearer topsecret"},
        ],
    )
    prompt = capture_prompt(active_run(), tx)
    headers = {
        item["name"]: item["value"]
        for item in prompt_facts(prompt)["probe_request"]["headers"]
    }
    assert headers["Accept"] == "text/html"
    assert headers["Cookie"] == "[redacted]"
    assert headers["Authorization"] == "[redacted]"
    assert "supersecret" not in prompt
    assert "topsecret" not in prompt

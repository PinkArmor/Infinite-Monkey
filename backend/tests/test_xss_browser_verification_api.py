import hashlib
import json
import time

from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HeaderEntry, HttpTransaction
from app.domain.models.xss_active import (
    ActiveRunStage,
    ActiveRunState,
    BrowserSignalPhase,
    BrowserSignalType,
    BrowserVerificationSignal,
    XssActiveCandidate,
    XssActiveClassification,
    XssActiveRunResponse,
    XssActiveRunResult,
    XssEvidenceSummary,
)
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.main import create_app
from app.services.xss_browser_verification_service import (
    BrowserPayloadCandidate,
    BrowserRunResult,
    QwenBrowserPayloadGenerator,
    XssBrowserVerificationService,
    fallback_payload_candidates,
    validate_payload_candidate,
)


def transaction(
    *,
    method: str = "GET",
    url: str = "http://127.0.0.1:9001/search?q=seed",
    cookie: str | None = "sid=abc",
    body: str = "<html><body>seed</body></html>",
) -> HttpTransaction:
    headers = [{"name": "Accept", "value": "text/html"}]
    if cookie:
        headers.append({"name": "Cookie", "value": cookie})
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": url,
                "header_entries": headers,
            },
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                "body": body,
            },
        }
    )


def candidate(source: str = "query", name: str = "q") -> XssActiveCandidate:
    return XssActiveCandidate(
        candidate_id="cand-1",
        source=source,
        name=name,
        occurrence=1,
        path=None,
        masked_value_preview="seed",
        original_value_hash=hashlib.sha256(b"seed").hexdigest(),
        eligible_probe_families=["browser"],
        initial_observation="Candidate input can be browser verified.",
    )


def active_run(
    *,
    state: ActiveRunState = ActiveRunState.COMPLETED,
    classification: XssActiveClassification = (
        XssActiveClassification.POSSIBLE_XSS_NEEDS_BROWSER_VERIFY
    ),
    verification_status: str = "passed",
    structural_status: str = "risky_context_observed",
    selected: XssActiveCandidate | None = None,
) -> XssActiveRunResponse:
    summary = XssEvidenceSummary(
        reflection_status="observed",
        transformation_status="none",
        structural_status=structural_status,
        differential_status="not_tested",
        verification_status=verification_status,
    )
    return XssActiveRunResponse(
        run_id="run-1",
        plan_id="plan-1",
        state=state,
        stage=ActiveRunStage.COMPLETED,
        request_budget_used=3,
        request_budget_total=5,
        model_decisions_used=1,
        model_decisions_total=2,
        selected_candidate=selected or candidate(),
        evidence_summary=summary,
        result=XssActiveRunResult(
            final_classification=classification,
            observation_confidence=0.7,
            explanation="Browser verification is needed.",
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


class FakePayloadGenerator:
    def __init__(self, *payloads: BrowserPayloadCandidate):
        self.payloads = list(payloads)
        self.calls = 0

    def generate(self, run, transaction):
        self.calls += 1
        return self.payloads


class RaisingPayloadGenerator:
    def __init__(self, error: Exception):
        self.error = error
        self.calls = 0

    def generate(self, run, transaction):
        self.calls += 1
        raise self.error


class FakeRunner:
    def __init__(self, *, available: bool = True, confirmed: bool = True):
        self.available = available
        self.confirmed = confirmed
        self.calls: list[dict] = []

    def is_available(self) -> bool:
        return self.available

    def unavailable_message(self) -> str:
        return "Playwright Chromium is not installed."

    def run(
        self,
        *,
        original_url,
        attack_url,
        cookie_header,
        token,
        timeout_ms,
        before_attack=None,
        gesture=None,
    ):
        landed = before_attack() if before_attack is not None else attack_url
        self.calls.append(
            {
                "original_url": original_url,
                "attack_url": landed,
                "cookie_header": cookie_header,
                "token": token,
                "timeout_ms": timeout_ms,
                "gesture": gesture,
            }
        )
        attack_observed = self.confirmed
        return BrowserRunResult(
            baseline_signals=(
                BrowserVerificationSignal(
                    signal_id="baseline-dialog",
                    phase=BrowserSignalPhase.BASELINE,
                    signal_type=BrowserSignalType.DIALOG_MARKER,
                    token=token,
                    observed=False,
                    source="dialog",
                ),
            ),
            attack_signals=(
                BrowserVerificationSignal(
                    signal_id="attack-dialog",
                    phase=BrowserSignalPhase.ATTACK,
                    signal_type=BrowserSignalType.DIALOG_MARKER,
                    token=token,
                    observed=attack_observed,
                    source="dialog",
                    excerpt="document.domain" if attack_observed else "",
                ),
            ),
        )


class DomOnlyRunner(FakeRunner):
    def run(self, *, original_url, attack_url, cookie_header, token, timeout_ms):
        self.calls.append(
            {
                "original_url": original_url,
                "attack_url": attack_url,
                "cookie_header": cookie_header,
                "token": token,
                "timeout_ms": timeout_ms,
            }
        )
        return BrowserRunResult(
            baseline_signals=(
                BrowserVerificationSignal(
                    signal_id="baseline-dom",
                    phase=BrowserSignalPhase.BASELINE,
                    signal_type=BrowserSignalType.DOM_MARKER,
                    token=token,
                    observed=False,
                    source="dom",
                ),
            ),
            attack_signals=(
                BrowserVerificationSignal(
                    signal_id="attack-dom",
                    phase=BrowserSignalPhase.ATTACK,
                    signal_type=BrowserSignalType.DOM_MARKER,
                    token=token,
                    observed=True,
                    source="dom",
                    excerpt=token,
                ),
            ),
        )


def payload(
    template: str = "<img src=x onerror=alert(document.domain)>",
    *,
    target_parameter: str = "q",
    expected_signal: BrowserSignalType = BrowserSignalType.DIALOG_MARKER,
) -> BrowserPayloadCandidate:
    return BrowserPayloadCandidate(
        payload_id="llm_candidate_1",
        target_parameter=target_parameter,
        payload_template=template,
        context_assumption="html_text",
        required_encoding="url_component",
        expected_signal=expected_signal,
        rationale="Try a console marker.",
    )


def client_for(
    *,
    run: XssActiveRunResponse | None = None,
    tx: HttpTransaction | None = None,
    generator=None,
    runner: FakeRunner | None = None,
) -> TestClient:
    active = FakeActiveService(run or active_run(), tx or transaction())
    service = XssBrowserVerificationService(
        active,  # type: ignore[arg-type]
        payload_generator=generator or FakePayloadGenerator(payload()),
        browser_runner=runner or FakeRunner(),
    )
    return TestClient(
        create_app(
            xss_active_service=active,  # type: ignore[arg-type]
            xss_browser_verification_service=service,
        )
    )


def start_verification(client: TestClient, candidate_id: str = "cand-1") -> dict:
    response = client.post(
        "/api/v1/xss/browser-verifications",
        json={
            "source_active_run_id": "run-1",
            "candidate_id": candidate_id,
            "user_confirmed": True,
            "mode": "headless",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def wait_done(client: TestClient, verification_id: str) -> dict:
    for _ in range(100):
        body = client.get(f"/api/v1/xss/browser-verifications/{verification_id}").json()
        if body["state"] in {"completed", "failed", "cancelled"}:
            return body
        time.sleep(0.02)
    raise AssertionError("browser verification did not finish")


def test_matched_lab_sheet_payload_confirms_before_qwen():
    runner = FakeRunner(confirmed=True)
    tx = transaction(body="<html><body ng-app><h1>search</h1></body></html>")
    with client_for(tx=tx, runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["verdict"] == "confirmed_xss"
    assert len(final["payload_attempts"]) == 1
    attempt = final["payload_attempts"][0]
    assert attempt["payload_source"] == "lab_sheet"
    assert attempt["payload_id"] == "lab_sheet_angular_expression"
    assert "{{$on.constructor('alert(1)')()}}" in attempt["payload_template_preview"]
    assert "search=" in runner.calls[0]["attack_url"]


COMMENT_FORM = (
    "<html><body><form>"
    '<input type="hidden" name="csrf" value="tok">'
    '<input type="hidden" name="postId" value="3">'
    '<textarea name="comment"></textarea>'
    "</form></body></html>"
)


class _HttpText:
    def __init__(self, text: str, url: str):
        self.text = text
        self.url = url


def test_browser_lookup_accepts_the_response_comment_field():
    service = XssBrowserVerificationService(active_service=None)
    page = "http://lab.example/post?postId=10"
    tx = transaction(url=page, body=COMMENT_FORM)
    selected = candidate(source="form", name="comment")
    selected = selected.model_copy(
        update={
            "path": page,
            "masked_value_preview": "",
            "original_value_hash": hashlib.sha256(b"").hexdigest(),
        }
    )
    found = service._selected_input(tx, active_run(selected=selected))
    assert found.name == "comment"
    assert found.location.value == "form"
    assert found.path == page


def test_stored_comment_form_confirms_lab_payload_before_qwen(monkeypatch):
    def post(url, **kwargs):
        del kwargs
        return _HttpText(
            '<a href="/post?postId=3">Back to the blog</a>',
            url,
        )

    def get(url, **kwargs):
        del kwargs
        return _HttpText("<section>zxq9<b>x</section>", url)

    monkeypatch.setattr(
        "app.services.xss_browser_verification_service.httpx.post", post
    )
    monkeypatch.setattr("app.services.xss_browser_verification_service.httpx.get", get)
    runner = FakeRunner(confirmed=True)
    generator = FakePayloadGenerator(payload())
    tx = transaction(
        url="http://lab.example/post?postId=seed",
        body=COMMENT_FORM,
    )
    run = active_run(
        structural_status="structure_reflected",
        selected=candidate(name="postId"),
    )
    with client_for(run=run, tx=tx, generator=generator, runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert generator.calls == 0
    assert final["verdict"] == "confirmed_xss"
    attempt = final["payload_attempts"][0]
    assert attempt["payload_source"] == "lab_sheet"
    assert attempt["payload_id"] == "lab_sheet_stored_html"
    assert "<script>alert(1)</script>" in attempt["payload_template_preview"]
    assert runner.calls[0]["attack_url"].endswith("/post?postId=3")


def test_stale_comment_csrf_is_refreshed_before_the_lab_payload(monkeypatch):
    def post(url, **kwargs):
        csrf = (kwargs.get("data") or {}).get("csrf")
        if csrf == "fresh":
            return _HttpText(
                '<a href="/post?postId=3">Back to the blog</a>',
                url,
            )
        return _HttpText("Invalid CSRF token", url)

    def get(url, **kwargs):
        del kwargs
        if "postId=3" in str(url):
            return _HttpText("<section>zxq9<b>x</section>", url)
        fresh = COMMENT_FORM.replace('value="tok"', 'value="fresh"')
        return _HttpText(fresh, url)

    monkeypatch.setattr(
        "app.services.xss_browser_verification_service.httpx.post", post
    )
    monkeypatch.setattr("app.services.xss_browser_verification_service.httpx.get", get)
    runner = FakeRunner(confirmed=True)
    tx = transaction(
        url="http://lab.example/post?postId=seed",
        body=COMMENT_FORM,
    )
    run = active_run(
        structural_status="dom_sink",
        selected=candidate(name="postId"),
    )
    with client_for(
        tx=tx,
        run=run,
        generator=FakePayloadGenerator(payload()),
        runner=runner,
    ) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["verdict"] == "confirmed_xss"
    attempt = final["payload_attempts"][0]
    assert attempt["payload_id"] == "lab_sheet_stored_html"
    assert runner.calls[0]["attack_url"].endswith("/post?postId=3")


def test_unmatched_comment_form_does_not_attack_encoded_post_id(monkeypatch):
    def post(url, **kwargs):
        del kwargs
        return _HttpText(
            '<a href="/post?postId=3">Back to the blog</a>',
            url,
        )

    def get(url, **kwargs):
        del kwargs
        return _HttpText("<p>comment was encoded</p>", url)

    monkeypatch.setattr(
        "app.services.xss_browser_verification_service.httpx.post", post
    )
    monkeypatch.setattr("app.services.xss_browser_verification_service.httpx.get", get)
    generator = FakePayloadGenerator(payload())
    tx = transaction(
        url="http://lab.example/post?postId=seed",
        body=COMMENT_FORM,
    )
    run = active_run(
        structural_status="structure_reflected",
        selected=candidate(name="postId"),
    )
    with client_for(tx=tx, run=run, generator=generator, runner=FakeRunner()) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert generator.calls == 0
    assert final["verdict"] == "not_confirmed"
    assert "stored_form_unmatched" in final["limitations"]


def test_browser_verification_confirms_only_with_attack_execution_signal():
    runner = FakeRunner(confirmed=True)
    with client_for(runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "confirmed_xss"
    assert final["confidence"] == 1.0
    assert final["payload_attempts"][0]["policy_status"] == "accepted"
    assert final["payload_attempts"][0]["executed"] is True
    assert final["payload_attempts"][0]["payload_source"] == "qwen"
    assert len(final["payload_attempts"]) == 1
    assert runner.calls[0]["cookie_header"] == "sid=abc"
    assert "q=" in runner.calls[0]["attack_url"]


def test_no_filter_local_confirmed_from_qwen_execution_payload():
    runner = FakeRunner(confirmed=True)
    tx = transaction(url="http://127.0.0.1:9001/xss/html?q=seed")
    with client_for(tx=tx, runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["verdict"] == "confirmed_xss"
    assert final["payload_attempts"][0]["payload_source"] == "qwen"
    assert final["payload_attempts"][0]["policy_status"] == "accepted"


def test_browser_verification_does_not_confirm_without_execution_signal():
    with client_for(runner=FakeRunner(confirmed=False)) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "not_confirmed"
    assert "no_execution_signal_observed" in final["limitations"]
    attack_signal_types = {item["signal_type"] for item in final["attack_signals"]}
    assert "dialog_marker" in attack_signal_types
    sources = [item["payload_source"] for item in final["payload_attempts"]]
    assert sources[0] == "qwen"
    assert 1 <= len(sources[1:]) <= 6
    assert set(sources[1:]) == {"fallback"}
    assert {item["attempt_number"] for item in final["attack_signals"]} == set(
        range(1, len(sources) + 1)
    )


def test_escaped_angle_filter_not_confirmed_without_execution_signal():
    tx = transaction(url="http://127.0.0.1:9001/xss/filter/escape-angle?q=seed")
    with client_for(tx=tx, runner=FakeRunner(confirmed=False)) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "not_confirmed"
    assert "no_execution_signal_observed" in final["limitations"]


def test_script_strip_filter_bypass_local_with_qwen_payload():
    tx = transaction(url="http://127.0.0.1:9001/xss/filter/strip-script?q=seed")
    generator = FakePayloadGenerator(
        payload("<img src=x onerror=alert(document.domain)>")
    )
    with client_for(tx=tx, generator=generator, runner=FakeRunner()) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "confirmed_xss"
    assert final["payload_attempts"][0]["payload_source"] == "qwen"
    assert final["payload_attempts"][0]["executed"] is True


def test_browser_unavailable_returns_contract_verdict_without_generating_payloads():
    generator = FakePayloadGenerator(payload())
    with client_for(generator=generator, runner=FakeRunner(available=False)) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "browser_unavailable"
    assert "Playwright Chromium is not installed" in final["error"]
    assert generator.calls == 0


def test_policy_rejects_expected_signal_payload_mismatch():
    bad = payload("<p>__TOKEN__</p>")

    assert validate_payload_candidate(bad, "q") == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"


def test_policy_rejects_text_only_javascript_words_without_execution_context():
    bad = payload("rrrrr console.log(__TOKEN__)")

    assert validate_payload_candidate(bad, "q") == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"


def test_policy_allows_script_string_boundary_payloads():
    boundary = payload("';alert(document.domain);//")

    assert validate_payload_candidate(boundary, "q") is None


def test_static_payload_keywords_are_not_rejected_by_policy():
    catalog_payload = payload("<img src=x onerror=alert(document.domain)>")
    navigation = payload(
        "<img src=x onerror=\"console.log('__TOKEN__');"
        "window.location='https://example.test/?t=__TOKEN__'\">"
    )
    fetch = payload(
        "<img src=x onerror=\"fetch('/?t=__TOKEN__');console.log('__TOKEN__')\">"
    )

    assert validate_payload_candidate(catalog_payload, "q") is None
    assert (
        validate_payload_candidate(navigation, "q")
        == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"
    )
    assert validate_payload_candidate(fetch, "q") == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"


def test_cookie_and_domain_markers_are_policy_allowed():
    cookie_marker = payload(
        "<svg onload=\"alert(document.cookie+'__TOKEN__')\">",
        expected_signal=BrowserSignalType.DIALOG_MARKER,
    )
    domain_marker = payload("<img src=x onerror=alert(document.domain)>")
    cookie_write = payload(
        "<svg onload=\"document.cookie='x=__TOKEN__';alert('__TOKEN__')\">",
        expected_signal=BrowserSignalType.DIALOG_MARKER,
    )

    assert (
        validate_payload_candidate(cookie_marker, "q")
        == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"
    )
    assert validate_payload_candidate(domain_marker, "q") is None
    assert (
        validate_payload_candidate(cookie_write, "q")
        == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"
    )


def test_browser_verification_allows_online_target_by_default():
    tx = transaction(url="https://example.test/search?q=seed")
    runner = FakeRunner()
    with client_for(tx=tx, runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["verdict"] == "confirmed_xss"
    assert runner.calls[0]["original_url"].startswith("https://example.test/")


def test_dom_marker_not_confirmed():
    with client_for(runner=DomOnlyRunner()) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "not_confirmed"
    assert any(
        item["signal_type"] == "dom_marker" and item["observed"]
        for item in final["attack_signals"]
    )
    assert not any(
        item["signal_type"] in {"console_marker", "window_marker", "dialog_marker"}
        and item["observed"]
        for item in final["attack_signals"]
    )


def test_bad_qwen_payloads_are_rejected_then_deterministic_fallback_runs():
    runner = FakeRunner()
    generator = FakePayloadGenerator(payload("<p>__TOKEN__</p>"))
    with client_for(generator=generator, runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "confirmed_xss"
    assert final["payload_attempts"][0]["policy_status"] == "rejected"
    assert (
        final["payload_attempts"][0]["reject_reason"]
        == "EXPECTED_SIGNAL_PAYLOAD_MISMATCH"
    )
    assert final["payload_attempts"][1]["payload_source"] == "fallback"
    assert final["payload_attempts"][1]["executed"] is True
    assert runner.calls


def test_browser_attempt_budget_is_three_qwen_plus_six_fallbacks():
    rejected = payload("<p>__TOKEN__</p>")
    generator = FakePayloadGenerator(rejected, rejected, rejected)
    with client_for(generator=generator, runner=FakeRunner(confirmed=False)) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    # Three model payloads, then the catalog fallbacks of the observed context.
    assert len(final["payload_attempts"]) == 9
    assert [item["payload_source"] for item in final["payload_attempts"]] == [
        "qwen",
        "qwen",
        "qwen",
        *["fallback"] * 6,
    ]
    assert final["payload_attempts"][-1]["executed"] is True
    assert final["verdict"] == "not_confirmed"


def test_fallback_payloads_use_the_correlator_catalog_family():
    fallbacks = fallback_payload_candidates("q", ["HTML_TEXT"])

    assert 1 <= len(fallbacks) <= 6
    assert fallbacks[0].payload_id == "fallback_catalog_family"
    templates = [item.payload_template for item in fallbacks]
    assert len(set(templates)) == len(templates)
    assert all("alert(document.domain)" in item for item in templates)
    assert all("__TOKEN__" not in item for item in templates)
    assert fallbacks[0].expected_signal == BrowserSignalType.DIALOG_MARKER
    assert all(validate_payload_candidate(item, "q") is None for item in fallbacks)


def test_fallback_payloads_include_the_breakout_each_context_needs():
    # The first family of an attribute context only has payloads that need a click, and the
    # first family of a script context assumes quotes are not escaped.
    attribute = fallback_payload_candidates("q", ["HTML_ATTRIBUTE", "UNKNOWN"])
    script = fallback_payload_candidates("q", ["JAVASCRIPT"])

    assert '"><svg onload=alert(document.domain)>' in [
        item.payload_template for item in attribute
    ]
    assert "</script><script>alert(document.domain)</script>" in [
        item.payload_template for item in script
    ]
    for item in [*attribute, *script]:
        assert validate_payload_candidate(item, "q") is None


def test_payload_generation_output_limit_falls_back_to_deterministic_payloads():
    runner = FakeRunner()
    generator = RaisingPayloadGenerator(
        OllamaOutputLimitError("Ollama output reached its token limit.")
    )
    with client_for(generator=generator, runner=runner) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "confirmed_xss"
    assert final["error"] is None
    assert final["limitations"] == [
        "qwen_payload_generation_failed: Ollama output reached its token limit."
    ]
    assert final["payload_attempts"][0]["payload_source"] == "fallback"
    assert final["payload_attempts"][0]["executed"] is True
    assert generator.calls == 1
    assert runner.calls


def test_unsupported_non_query_candidate_becomes_verdict_not_500():
    selected = candidate(source="form")
    tx = transaction(
        method="POST",
        url="http://127.0.0.1:9001/search",
        cookie=None,
    )
    tx.request.body = "q=seed"
    tx.request.header_entries.append(
        HeaderEntry(name="Content-Type", value="application/x-www-form-urlencoded")
    )
    with client_for(run=active_run(selected=selected), tx=tx) as client:
        created = start_verification(client)
        final = wait_done(client, created["verification_id"])

    assert final["state"] == "completed"
    assert final["verdict"] == "unsupported_browser_flow"


def test_encoded_reflection_stays_out_of_browser_verification():
    run = active_run(
        classification=XssActiveClassification.HARMLESS_ENCODED_REFLECTION,
        verification_status="passed",
    )
    with client_for(run=run) as client:
        response = client.post(
            "/api/v1/xss/browser-verifications",
            json={
                "source_active_run_id": "run-1",
                "candidate_id": "cand-1",
                "user_confirmed": True,
            },
        )
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "ACTIVE_RUN_NOT_VERIFIABLE"


def test_non_verifiable_active_run_is_rejected_before_job_creation():
    run = active_run(
        classification=XssActiveClassification.ACTIVE_REFLECTION_EVIDENCE,
        verification_status="not_run",
    )
    with client_for(run=run) as client:
        response = client.post(
            "/api/v1/xss/browser-verifications",
            json={
                "source_active_run_id": "run-1",
                "candidate_id": "cand-1",
                "user_confirmed": True,
            },
        )

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "ACTIVE_RUN_NOT_VERIFIABLE"


def test_qwen_browser_generator_filters_invalid_placeholder_candidates():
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

    candidates = QwenBrowserPayloadGenerator(lambda: MixedClient()).generate(
        active_run(), transaction()
    )

    assert [item.payload_id for item in candidates] == ["good_console"]


def test_qwen_payload_prompt_requires_executable_fragments():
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
                            "payload_id": "console_img",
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
    generator = QwenBrowserPayloadGenerator(lambda: client)
    candidates = generator.generate(active_run(), transaction())

    assert candidates[0].payload_template.startswith("<img")
    assert "XSS_PAYLOAD_FROM_CATALOG_V1" in client.prompt
    assert "probe_request" in client.prompt
    assert "probe_response" in client.prompt
    assert "alert(document.domain)" in client.prompt
    assert "html_text_simple_tag" in client.prompt
    assert "will be rejected" in client.prompt
    item_schema = client.schema["properties"]["candidate_payloads"]["items"]
    payload_schema = item_schema["properties"]["payload_template"]
    assert "pattern" not in payload_schema
    assert "Do not append a token" in client.prompt
    assert "allOf" not in item_schema

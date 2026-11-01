from fastapi.testclient import TestClient

from app.domain.models.bug_boundary import BugTriageRequest
from app.main import create_app
from app.services.bug_boundary_service import BugBoundaryService


def transaction(url: str, body: str | None = None) -> BugTriageRequest:
    payload = {"request": {"method": "GET", "url": url}}
    if body is not None:
        payload["response"] = {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": body,
        }
    return BugTriageRequest.model_validate(payload)


def families(result) -> set[tuple[str, str]]:
    return {(hint.domain, hint.family) for hint in result.bug_boundary.review_hints}


def test_reflection_enables_only_supported_xss_action_and_keeps_other_hints():
    result = BugBoundaryService().triage(
        transaction("https://example.test/login?q=monkey", "<p>monkey</p>"),
        "rule",
    )
    assert ("injection", "xss") in families(result)
    assert ("authentication", "login_flow") in families(result)
    assert {item.family for item in result.family_catalog} >= {
        "xss",
        "sql_injection",
        "os_command_injection",
        "ssti",
        "ssrf",
        "login_flow",
        "object_access",
    }
    assert result.bug_boundary.actions.run_xss_analysis.state == "enabled"
    assert not result.bug_boundary.actions.run_xss_analysis.requires_confirmation
    assert result.bug_boundary.actions.analyze_xss_anyway.requires_confirmation
    xss = next(h for h in result.bug_boundary.review_hints if h.family == "xss")
    assert xss.support_status == "supported_now"
    assert xss.evidence_ids
    assert set(xss.evidence_ids) <= {e.id for e in result.bug_boundary.evidence}
    assert result.backend_capabilities.analyzer_mode == "rule"


def test_short_match_is_not_enough_to_enable_xss():
    result = BugBoundaryService().triage(
        transaction("https://example.test/search?q=a", "<p>a</p>"),
    )
    assert result.bug_boundary.actions.run_xss_analysis.state == "disabled"
    assert result.bug_boundary.actions.analyze_xss_anyway.state == "enabled"
    assert ("injection", "xss") not in families(result)


def test_encoded_reflection_is_review_signal_not_bug_verdict():
    result = BugBoundaryService().triage(
        transaction(
            "https://example.test/search?q=%3Csvg%20onload%3Dalert(1)%3E",
            "<p>&lt;svg onload=alert(1)&gt;</p>",
        )
    )
    assert result.bug_boundary.actions.run_xss_analysis.state == "enabled"
    assert any("HTML_ENCODED" in e.description for e in result.bug_boundary.evidence)
    xss = next(h for h in result.bug_boundary.review_hints if h.family == "xss")
    assert "review" in xss.reason.lower()


def test_request_only_triage_keeps_review_hints_but_blocks_xss_actions():
    result = BugBoundaryService().triage(
        transaction(
            "https://example.test/login?user_id=123&url=https://site.test&cmd=ping"
        )
    )
    observed = families(result)
    assert ("authentication", "login_flow") in observed
    assert ("authorization", "object_access") in observed
    assert ("injection", "ssrf") in observed
    assert ("injection", "os_command_injection") in observed
    assert ("injection", "sql_injection") in observed
    assert result.bug_boundary.actions.run_xss_analysis.reason_code == "no_response"
    assert result.bug_boundary.actions.analyze_xss_anyway.state == "disabled"


def test_unknown_input_has_no_bug_claim_and_no_xss_primary_action():
    result = BugBoundaryService().triage(
        transaction("https://example.test/unknown?zz=abc", "<p>hello</p>")
    )
    assert not result.bug_boundary.review_hints
    assert result.bug_boundary.actions.run_xss_analysis.state == "disabled"
    assert result.bug_boundary.actions.analyze_xss_anyway.state == "enabled"


def test_template_name_only_gives_planned_review_hint():
    result = BugBoundaryService().triage(
        transaction("https://example.test/render?template=welcome", "<p>done</p>")
    )
    assert ("injection", "ssti") in families(result)
    assert result.bug_boundary.actions.run_xss_analysis.state == "disabled"
    assert (
        next(
            h for h in result.bug_boundary.review_hints if h.family == "ssti"
        ).support_status
        == "triage_only"
    )


def test_route_name_repeated_in_navigation_does_not_enable_xss():
    result = BugBoundaryService().triage(
        transaction(
            "https://example.test/dvwa/vulnerabilities/xss_r/",
            '<a href="/dvwa/vulnerabilities/xss_r/">XSS reflected</a>',
        )
    )
    assert result.bug_boundary.actions.run_xss_analysis.state == "disabled"
    assert ("injection", "xss") not in families(result)


def test_triage_endpoint_accepts_request_only_without_changing_analyze_contract():
    client = TestClient(create_app())
    payload = {"request": {"method": "GET", "url": "https://example.test/login"}}
    triage = client.post("/api/v1/triage", json=payload)
    analyze = client.post("/api/v1/analyze", json=payload)
    assert triage.status_code == 200
    action = triage.json()["bug_boundary"]["actions"]["run_xss_analysis"]
    assert action["state"] == "disabled"
    assert analyze.status_code == 422
    assert analyze.json()["error"]["code"] == "INVALID_HTTP_TRANSACTION"

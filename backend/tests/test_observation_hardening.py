import json
from dataclasses import asdict
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.context import build_analysis_context_preview
from app.observation.fingerprint import TechnologyFingerprintEngine
from app.observation.models import TechnologyEvidence, TechnologyFingerprintResult


def transaction(
    *,
    url="https://lab.test/?q=monkey",
    request_headers=(),
    response_headers=(),
    body="<html>ok</html>",
    content_type="text/html",
):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": url,
                "header_entries": list(request_headers),
            },
            "response": {
                "status_code": 200,
                "header_entries": [
                    {"name": "Content-Type", "value": content_type},
                    *response_headers,
                ],
                "body": body,
            },
        }
    )


def header(name, value):
    return {"name": name, "value": value}


def test_direct_and_derived_support_merge_without_fake_http_evidence():
    tx = transaction(
        request_headers=[header("Cookie", "PHPSESSID=old-session")],
        body='<meta name="generator" content="WordPress 6">',
    )
    result = TechnologyFingerprintEngine().fingerprint(
        TargetObservationBuilder().build(tx)
    )
    php = next(item for item in result.conclusions if item.technology == "PHP")
    assert php.confidence == "HIGH"
    assert [(item.type, item.confidence) for item in php.provenance] == [
        ("DIRECT_EVIDENCE", "POSSIBLE"),
        ("DERIVED_RELATION", "HIGH"),
    ]
    assert php.provenance[1].rule_id == "wordpress.requires.php"
    assert php.evidence_rule_ids == ("php.session.request",)
    assert all(item.rule_id != "wordpress.requires.php" for item in result.evidence)


def test_direct_react_and_nextjs_derived_react_have_one_conclusion(tmp_path):
    catalog = json.loads(
        Path("app/observation/fingerprint_rules.json").read_text(encoding="utf-8")
    )
    catalog["rules"].append(
        {
            "rule_id": "react.test_header",
            "technology": "React",
            "category": "FRONTEND_FRAMEWORK",
            "source": "RESPONSE_HEADER",
            "locator": "X-Frontend",
            "matcher": {"type": "CASE_INSENSITIVE_EQUALS", "value": "React"},
            "strength": "EXPLICIT",
            "evidence_group": "react.test_header",
        }
    )
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    tx = transaction(
        response_headers=[header("X-Frontend", "React")],
        body="/_next/static/app.js __NEXT_DATA__",
    )
    result = TechnologyFingerprintEngine(path).fingerprint(
        TargetObservationBuilder().build(tx)
    )
    react = [item for item in result.conclusions if item.technology == "React"]
    assert len(react) == 1
    assert [item.type for item in react[0].provenance] == [
        "DIRECT_EVIDENCE",
        "DERIVED_RELATION",
    ]
    assert react[0].evidence_rule_ids == ("react.test_header",)
    assert react[0].confidence == "HIGH"


def test_derived_confidence_never_exceeds_source_and_output_is_deterministic():
    tx = transaction(body="/_next/static/app.js")
    observation = TargetObservationBuilder().build(tx)
    engine = TechnologyFingerprintEngine()
    result = engine.fingerprint(observation)
    by_name = {item.technology: item for item in result.conclusions}
    assert by_name["Next.js"].confidence == "PROBABLE"
    assert by_name["React"].confidence == "PROBABLE"
    assert by_name["React"].provenance[0].confidence == "PROBABLE"
    assert asdict(result) == asdict(engine.fingerprint(observation))


def test_webforms_compound_evidence_lists_both_distant_original_offsets():
    view = '<input name="__VIEWSTATE" value="v">'
    event = '<input name="__EVENTVALIDATION" value="e">'
    body = view + ("x" * 220_000) + event
    tx = transaction(body=body)
    result = TechnologyFingerprintEngine().fingerprint(
        TargetObservationBuilder().build(tx)
    )
    evidence = next(
        item for item in result.evidence if item.rule_id == "aspnet.webforms.markers"
    )
    view_offset = body.index("__VIEWSTATE")
    event_offset = body.index("__EVENTVALIDATION")
    assert evidence.locators == (
        f"response.body[{view_offset}:{view_offset + len('__VIEWSTATE')}]",
        f"response.body[{event_offset}:{event_offset + len('__EVENTVALIDATION')}]",
    )
    assert "__VIEWSTATE" in evidence.matched_excerpt
    assert "__EVENTVALIDATION" in evidence.matched_excerpt
    assert len(evidence.matched_excerpt) <= 120


def test_webforms_compound_match_works_across_head_and_tail_segments():
    view = '<input name="__VIEWSTATE" value="v">'
    event = '<input name="__EVENTVALIDATION" value="e">'
    body = view + ("x" * 400_000) + event
    observation = TargetObservationBuilder().build(transaction(body=body))
    assert observation.response.body_scan.truncated
    result = TechnologyFingerprintEngine().fingerprint(observation)
    evidence = next(
        item for item in result.evidence if item.rule_id == "aspnet.webforms.markers"
    )
    assert len(evidence.locators) == 2
    assert evidence.locators[1].startswith(
        f"response.body[{body.index('__EVENTVALIDATION')}"
    )


def test_response_set_cookie_secret_reflection_is_masked_without_losing_fingerprint():
    body = "<p>debug: server-session-123</p><script src='/_next/static/a.js'></script>"
    tx = transaction(
        response_headers=[
            header("Set-Cookie", "connect.sid=server-session-123; HttpOnly; Secure")
        ],
        body=body,
    )
    observation = TargetObservationBuilder().build(tx)
    assert observation.response.body_scan.segments[0].text.index(
        "/_next/static/"
    ) == body.index("/_next/static/")
    context = build_analysis_context_preview(tx)
    output = json.dumps(asdict(context))
    assert "server-session-123" not in output
    assert "connect.sid" in output
    assert "<REDACTED>" in output
    assert "nextjs.static_asset" in output


def test_response_cookie_encoded_value_and_sensitive_header_are_redacted():
    tx = transaction(
        response_headers=[
            header("Set-Cookie", "session=server+cookie; HttpOnly; Secure"),
            header("X-Api-Key", "server-key-456"),
        ],
        body="<p>server%2Bcookie server-key-456 Secure</p>",
    )
    context = build_analysis_context_preview(tx)
    output = json.dumps(asdict(context))
    assert "server%2Bcookie" not in output
    assert "server-key-456" not in output
    assert "Secure" in context.http_evidence.response_excerpt


def test_context_bounds_long_values_without_mutating_observation():
    value = "x" * 500_000
    tx = transaction(url=f"https://lab.test/?q={value}")
    observation = TargetObservationBuilder().build(tx)
    before = asdict(observation)
    context = build_analysis_context_preview(tx)
    assert asdict(observation) == before
    assert len(observation.request.inputs[0].value) == len(value)
    assert len(context.observation["request"]["inputs"][0]["value"]) == 512
    assert len(context.observation["request"]["url"]) <= 2048
    assert len(context.http_evidence.request_excerpt) <= 2048
    assert "request.inputs.value" in context.preview_truncated_fields
    assert "request.url" in context.preview_truncated_fields


def test_context_bounds_many_inputs_and_headers_with_explicit_counts():
    query = "&".join(f"p{i}=value{i}" for i in range(200))
    request_headers = [header(f"X-Req-{i}", f"value-{i}") for i in range(90)]
    response_headers = [header(f"X-Resp-{i}", f"value-{i}") for i in range(90)]
    tx = transaction(
        url=f"https://lab.test/?{query}",
        request_headers=request_headers,
        response_headers=response_headers,
    )
    context = build_analysis_context_preview(tx)
    assert len(context.observation["request"]["inputs"]) == 128
    assert len(context.observation["request"]["headers"]) == 64
    assert len(context.observation["response"]["headers"]) == 64
    assert context.preview_lists["request.inputs"].original_count == 290
    assert context.preview_lists["request.inputs"].emitted_count == 128
    assert context.preview_lists["request.inputs"].truncated
    assert context.preview_lists["request.headers"].original_count == 90
    assert context.preview_lists["response.headers"].original_count == 91
    assert asdict(context) == asdict(build_analysis_context_preview(tx))


def test_context_bounds_technology_evidence_list(monkeypatch):
    evidence = tuple(
        TechnologyEvidence(
            rule_id=f"test.{index}",
            source="RESPONSE_BODY",
            locator="response.body[0:1]",
            matched_excerpt="x" * 500,
            technology="Synthetic",
            category="DATABASE",
            strength="STRONG",
            evidence_group=f"group.{index}",
        )
        for index in range(150)
    )

    class FakeEngine:
        def fingerprint(self, observation):
            return TechnologyFingerprintResult(evidence, (), ())

    monkeypatch.setattr(
        "app.observation.context.TechnologyFingerprintEngine", FakeEngine
    )
    context = build_analysis_context_preview(transaction())
    assert len(context.technology.evidence) == 128
    assert context.preview_lists["technology.evidence"].original_count == 150
    assert context.preview_lists["technology.evidence"].truncated
    assert all(len(item.matched_excerpt) <= 120 for item in context.technology.evidence)

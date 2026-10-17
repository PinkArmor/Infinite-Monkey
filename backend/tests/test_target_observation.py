import json
from dataclasses import asdict

import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import BODY_SCAN_LIMIT_CHARS, TargetObservationBuilder
from app.observation.context import build_analysis_context_preview
from app.observation.fingerprint import TechnologyFingerprintEngine


def transaction(
    *,
    url="https://lab.test/search?q=monkey",
    request_headers=None,
    response_headers=None,
    request_body=None,
    response_body="<html>ok</html>",
):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": url,
                "header_entries": request_headers
                if request_headers is not None
                else [],
                "body": request_body,
            },
            "response": {
                "status_code": 200,
                "header_entries": (
                    response_headers
                    if response_headers is not None
                    else [{"name": "Content-Type", "value": "text/html"}]
                ),
                "body": response_body,
            },
        }
    )


def header(name, value):
    return {"name": name, "value": value}


def result(tx):
    observation = TargetObservationBuilder().build(tx)
    return observation, TechnologyFingerprintEngine().fingerprint(observation)


def confidence(fingerprint, technology):
    return next(
        (
            item.confidence
            for item in fingerprint.conclusions
            if item.technology == technology
        ),
        None,
    )


@pytest.mark.parametrize(
    ("technology", "headers", "body", "expected"),
    [
        ("PHP", [header("X-Powered-By", "PHP/8.3")], "", "HIGH"),
        ("WordPress", [], '<meta name="generator" content="WordPress 6">', "HIGH"),
        (
            "Java Servlet",
            [header("Set-Cookie", "JSESSIONID=secret; Path=/")],
            "",
            "POSSIBLE",
        ),
        ("Apache Tomcat", [header("Server", "Apache-Coyote/1.1")], "", "PROBABLE"),
        ("ASP.NET Framework", [header("X-Powered-By", "ASP.NET")], "", "HIGH"),
        (
            "ASP.NET WebForms",
            [],
            '<input name="__VIEWSTATE" value="a">'
            '<input name="__EVENTVALIDATION" value="b">',
            "PROBABLE",
        ),
        ("ASP.NET Core", [header("X-Powered-By", "ASP.NET Core")], "", "HIGH"),
        ("Express", [header("X-Powered-By", "Express")], "", "HIGH"),
        ("Next.js", [header("X-Powered-By", "Next.js")], "", "HIGH"),
        ("Vercel", [header("Server", "Vercel")], "", "HIGH"),
        ("Cloudflare", [header("Server", "cloudflare")], "", "HIGH"),
    ],
)
def test_positive_fingerprint_fixtures(technology, headers, body, expected):
    _, fingerprint = result(
        transaction(
            response_headers=[header("Content-Type", "text/html"), *headers],
            response_body=body,
        )
    )
    assert confidence(fingerprint, technology) == expected


@pytest.mark.parametrize(
    ("technology", "headers", "body"),
    [
        ("PHP", [header("Server", "nginx")], ""),
        ("WordPress", [], "/wp-content-not/a.css"),
        ("WordPress", [], '<meta name="generator" content="NotWordPress">'),
        ("Java Servlet", [header("Set-Cookie", "MYJSESSIONID=secret")], ""),
        ("Apache Tomcat", [header("Server", "Apache")], ""),
        ("ASP.NET Framework", [header("Server", "Microsoft-IIS/10")], ""),
        ("ASP.NET WebForms", [], "__VIEWSTATE=a"),
        ("ASP.NET WebForms", [], "Article mentions __VIEWSTATE and __EVENTVALIDATION"),
        ("ASP.NET Core", [header("Server", "Kestrel")], ""),
        ("Express", [header("X-Powered-By", "Express-like")], ""),
        ("Next.js", [], "/_next/image"),
        ("Vercel", [header("X-Vercel-Id", "id")], ""),
        ("Cloudflare", [header("CF-Ray", "id")], ""),
    ],
)
def test_confusing_fingerprint_fixtures_never_claim_high(technology, headers, body):
    _, fingerprint = result(
        transaction(
            response_headers=[header("Content-Type", "text/html"), *headers],
            response_body=body,
        )
    )
    assert confidence(fingerprint, technology) != "HIGH"


def test_duplicate_inputs_nested_json_and_unknown_timing():
    tx = transaction(
        url="https://lab.test/search?q=first&q=second",
        request_headers=[header("Content-Type", "application/json")],
        request_body='{"user":{"name":"monkey"}}',
    )
    observation, _ = result(tx)
    queries = [item for item in observation.request.inputs if item.location == "QUERY"]
    assert [(item.name, item.value, item.occurrence) for item in queries] == [
        ("q", "first", 1),
        ("q", "second", 2),
    ]
    nested = next(
        item for item in observation.request.inputs if item.location == "JSON"
    )
    assert nested.path == '$["user"]["name"]'
    assert nested.value == "monkey"
    assert observation.response.timing_state == "UNAVAILABLE"
    assert observation.response.body_size_bytes_state == "UNAVAILABLE"
    assert observation.request.body_media_type_state == "OBSERVED"


def test_unsupported_body_is_not_reported_as_complete():
    tx = transaction(
        request_headers=[header("Content-Type", "multipart/form-data; boundary=x")],
        request_body="--x\r\ncontent\r\n--x--",
        response_headers=[
            header("Content-Type", "text/html"),
            header("Server", "Vercel"),
        ],
    )
    observation, fingerprint = result(tx)
    assert observation.request.input_coverage == "UNSUPPORTED"
    assert "request_body_input_extraction_not_supported" in observation.warnings
    assert confidence(fingerprint, "Vercel") == "HIGH"


def test_malformed_json_is_incomplete_and_headers_still_work():
    tx = transaction(
        request_headers=[header("Content-Type", "application/json")],
        request_body='{"broken":',
        response_headers=[header("X-Powered-By", "Express")],
    )
    observation, fingerprint = result(tx)
    assert observation.request.input_coverage == "INCOMPLETE"
    assert confidence(fingerprint, "Express") == "HIGH"


def test_missing_response_body_and_unknown_media_type_are_explicit():
    absent, fingerprint = result(transaction(response_body=None))
    assert absent.response.body_scan.status == "UNAVAILABLE"
    assert fingerprint.conclusions == ()
    unknown, _ = result(
        transaction(response_headers=[], response_body="/_next/static/a.js")
    )
    assert unknown.response.content_type_state == "UNKNOWN"
    assert unknown.response.body_scan.status == "UNSUPPORTED_MEDIA_TYPE"
    assert "response_body_scan_unsupported_media_type" in unknown.warnings


def test_request_cookie_is_only_a_hint_and_response_corroborates():
    tx = transaction(request_headers=[header("Cookie", "JSESSIONID=old")])
    _, fingerprint = result(tx)
    assert confidence(fingerprint, "Java Servlet") == "POSSIBLE"
    tx = transaction(
        request_headers=[header("Cookie", "JSESSIONID=old")],
        response_headers=[
            header("Server", "Apache-Coyote/1.1"),
            header("Set-Cookie", "JSESSIONID=new"),
        ],
    )
    _, fingerprint = result(tx)
    assert confidence(fingerprint, "Java Servlet") == "HIGH"


def test_nextjs_two_independent_markers_and_derived_react():
    _, fingerprint = result(
        transaction(response_body="/_next/static/a.js __NEXT_DATA__")
    )
    assert confidence(fingerprint, "Next.js") == "HIGH"
    react = next(item for item in fingerprint.conclusions if item.technology == "React")
    assert react.confidence == "HIGH"
    assert [support.type for support in react.provenance] == ["DERIVED_RELATION"]
    assert all(item.technology != "React" for item in fingerprint.evidence)
    assert confidence(fingerprint, "Node.js ecosystem") is None


def test_html_asset_markers_inside_json_data_do_not_claim_nextjs():
    tx = transaction(
        response_headers=[header("Content-Type", "application/json")],
        response_body='{"text":"/_next/static/ and __NEXT_DATA__"}',
    )
    observation, fingerprint = result(tx)
    assert observation.response.body_scan.status == "COMPLETE"
    assert confidence(fingerprint, "Next.js") is None


def test_frontend_backend_and_infrastructure_remain_separate():
    _, fingerprint = result(
        transaction(
            response_headers=[
                header("Content-Type", "text/html"),
                header("X-Powered-By", "Express"),
                header("Server", "cloudflare"),
            ],
            response_body="/_next/static/a.js __NEXT_DATA__",
        )
    )
    by_name = {item.technology: item.category for item in fingerprint.conclusions}
    assert by_name["Next.js"] == "FULLSTACK_FRAMEWORK"
    assert by_name["React"] == "FRONTEND_FRAMEWORK"
    assert by_name["Express"] == "BACKEND_FRAMEWORK"
    assert by_name["Cloudflare"] == "CDN_WAF"
    assert by_name["Node.js ecosystem"] == "RUNTIME"


def test_duplicate_headers_and_conflict_preserved():
    observation, fingerprint = result(
        transaction(
            response_headers=[
                header("Server", "Vercel"),
                header("Server", "cloudflare"),
            ]
        )
    )
    assert [item.value for item in observation.response.headers] == [
        "Vercel",
        "cloudflare",
    ]
    assert confidence(fingerprint, "Vercel") == "HIGH"
    assert confidence(fingerprint, "Cloudflare") == "HIGH"
    assert "conflicting_response_server_headers" in fingerprint.warnings


def test_head_tail_scan_preserves_original_offsets_and_coverage():
    body = "A" * 196_608 + "B" * 400_000 + "/_next/static/a.js"
    observation, fingerprint = result(transaction(response_body=body))
    scan = observation.response.body_scan
    assert scan.original_length_chars == len(body)
    assert scan.scanned_length_chars == BODY_SCAN_LIMIT_CHARS
    assert scan.truncated
    assert scan.segments[-1].start == len(body) - 65_536
    marker = next(
        item for item in fingerprint.evidence if item.rule_id == "nextjs.static_asset"
    )
    offset = body.index("/_next/static/")
    assert marker.locator == f"response.body[{offset}:{offset + len('/_next/static/')}]"


def test_body_offsets_use_python_character_positions():
    _, fingerprint = result(transaction(response_body="😀/_next/static/a.js"))
    marker = next(
        item for item in fingerprint.evidence if item.rule_id == "nextjs.static_asset"
    )
    assert marker.locator == "response.body[1:15]"


def test_middle_of_large_body_is_unobserved_with_warning():
    body = "A" * 196_608 + "/_next/static/a.js" + "B" * 400_000
    observation, fingerprint = result(transaction(response_body=body))
    assert observation.response.body_scan.truncated
    assert "response_body_scan_truncated" in observation.warnings
    assert confidence(fingerprint, "Next.js") is None


def test_llm_preview_omits_scanned_body_text_and_bounds_excerpts():
    body = "A" * 196_608 + "B" * 400_000 + "/_next/static/a.js"
    context = build_analysis_context_preview(transaction(response_body=body))
    assert all(
        "text" not in segment
        for segment in context.observation["response"]["body_scan"]["segments"]
    )
    assert len(context.http_evidence.response_excerpt) <= 2048
    assert context.http_evidence.response_excerpt_truncated
    assert context.observation["response"]["body_scan"]["truncated"]


def test_secret_values_never_enter_observation_evidence_or_preview():
    tx = transaction(
        url="https://lab.test/search?q=monkey&api_key=very-secret-key",
        request_headers=[
            header("Authorization", "Bearer my-auth-token-123"),
            header("Cookie", "JSESSIONID=my-session-456; csrftoken=my-csrf-789"),
            header("Content-Type", "application/x-www-form-urlencoded"),
        ],
        request_body="name=monkey&password=my-password-000",
        response_headers=[
            header("Content-Type", "text/html"),
            header("Set-Cookie", "connect.sid=response-session-1"),
        ],
        response_body=(
            "<p>my-auth-token-123 my-session-456 my-csrf-789</p>"
            "<script src='/_next/static/a.js'></script>"
        ),
    )
    context = build_analysis_context_preview(tx)
    serialized = json.dumps(asdict(context))
    for secret in [
        "very-secret-key",
        "my-auth-token-123",
        "my-session-456",
        "my-csrf-789",
        "my-password-000",
        "response-session-1",
    ]:
        assert secret not in serialized
    assert "monkey" in serialized
    assert "JSESSIONID" in serialized
    assert "nextjs.static_asset" in serialized


def test_encoded_reflection_of_request_secret_is_redacted():
    tx = transaction(
        url="https://lab.test/?api_key=ab%26cd",
        response_body="<p>ab&amp;cd ab%26cd ab&cd</p>",
    )
    serialized = json.dumps(asdict(build_analysis_context_preview(tx)))
    assert "ab&amp;cd" not in serialized
    assert "ab%26cd" not in serialized
    assert "ab&cd" not in serialized


def test_known_response_only_token_field_is_redacted():
    tx = transaction(
        response_headers=[header("Content-Type", "application/json")],
        response_body='{"access_token":"server-issued-secret"}',
    )
    serialized = json.dumps(asdict(build_analysis_context_preview(tx)))
    assert "server-issued-secret" not in serialized
    assert "access_token" in serialized


def test_redaction_budget_overflow_masks_text_instead_of_leaking():
    cookies = "; ".join(f"session{i}=secret-value-{i}" for i in range(90))
    tx = transaction(
        request_headers=[header("Cookie", cookies)],
        response_body="<p>secret-value-89</p>",
    )
    context = build_analysis_context_preview(tx)
    serialized = json.dumps(asdict(context))
    assert "secret-value-89" not in serialized
    assert "secret_redaction_budget_exceeded; text values masked" in serialized


def test_same_transaction_produces_same_json_and_no_fingerprint_is_valid():
    tx = transaction()
    first = json.dumps(asdict(build_analysis_context_preview(tx)), sort_keys=True)
    second = json.dumps(asdict(build_analysis_context_preview(tx)), sort_keys=True)
    assert first == second
    assert json.loads(first)["technology"]["conclusions"] == []


def test_duplicate_rules_in_one_evidence_group_do_not_boost_confidence(tmp_path):
    from pathlib import Path

    catalog = json.loads(
        Path("app/observation/fingerprint_rules.json").read_text(encoding="utf-8")
    )
    original = next(
        rule for rule in catalog["rules"] if rule["rule_id"] == "tomcat.apache_coyote"
    )
    catalog["rules"].append(dict(original, rule_id="tomcat.same_header_variant"))
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    observation = TargetObservationBuilder().build(
        transaction(response_headers=[header("Server", "Apache-Coyote/1.1")])
    )
    fingerprint = TechnologyFingerprintEngine(path).fingerprint(observation)
    assert confidence(fingerprint, "Apache Tomcat") == "PROBABLE"


def test_catalog_rejects_invalid_matcher_source_pair(tmp_path):
    from pathlib import Path

    catalog = json.loads(
        Path("app/observation/fingerprint_rules.json").read_text(encoding="utf-8")
    )
    catalog["rules"][0]["matcher"] = {"type": "HEADER_PRESENT"}
    catalog["rules"][0]["source"] = "RESPONSE_BODY"
    path = tmp_path / "invalid_rules.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="Header-present matcher"):
        TechnologyFingerprintEngine(path)

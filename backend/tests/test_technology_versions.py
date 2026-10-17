"""Versions must be directly supported by the captured response."""

import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.context import build_analysis_context_preview
from app.observation.fingerprint import TechnologyFingerprintEngine


def fingerprint(*, headers=(), body="", request_headers=()):
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/",
                "header_entries": [
                    {"name": name, "value": value} for name, value in request_headers
                ],
            },
            "response": {
                "status_code": 200,
                "header_entries": [
                    {"name": "Content-Type", "value": "text/html"},
                    *({"name": name, "value": value} for name, value in headers),
                ],
                "body": body,
            },
        }
    )
    result = TechnologyFingerprintEngine().fingerprint(
        TargetObservationBuilder().build(transaction)
    )
    return transaction, result


def conclusion(result, name):
    return next(item for item in result.conclusions if item.technology == name)


@pytest.mark.parametrize(
    ("name", "headers", "body", "version"),
    [
        ("PHP", (("X-Powered-By", "PHP/5.2.4-2ubuntu5.10"),), "", "5.2.4-2ubuntu5.10"),
        ("nginx", (("Server", "nginx/1.24.0 (Ubuntu)"),), "", "1.24.0"),
        ("Apache HTTP Server", (("Server", "Apache/2.4.58 (Unix)"),), "", "2.4.58"),
        ("OpenResty", (("Server", "openresty/1.25.3"),), "", "1.25.3"),
        ("Microsoft IIS", (("Server", "Microsoft-IIS/10.0"),), "", "10.0"),
        ("Jetty", (("Server", "Jetty(12.0)"),), "", "12.0"),
        ("Uvicorn", (("Server", "uvicorn/0.34.0"),), "", "0.34.0"),
        ("Puma", (("Server", "Puma/6.4.2"),), "", "6.4.2"),
        ("Caddy", (("Server", "Caddy/2.8.4"),), "", "2.8.4"),
        ("ASP.NET Core", (("X-Powered-By", "ASP.NET Core/8.0"),), "", "8.0"),
        ("Express", (("X-Powered-By", "Express/4.18.2"),), "", "4.18.2"),
        ("Next.js", (("X-Powered-By", "Next.js/15.2.3"),), "", "15.2.3"),
        ("Drupal", (("X-Generator", "Drupal 10.3"),), "", "10.3"),
        ("Joomla", (("X-Content-Encoded-By", "Joomla! 5.1"),), "", "5.1"),
        (
            "WordPress",
            (),
            '<meta name="generator" content="WordPress 6.4.3">',
            "6.4.3",
        ),
        (
            "Drupal",
            (),
            '<meta name="generator" content="Drupal 10.2">',
            "10.2",
        ),
        (
            "Joomla",
            (),
            '<meta name="generator" content="Joomla! 5.0">',
            "5.0",
        ),
        ("Angular", (), '<app-root ng-version="18.0.0"></app-root>', "18.0.0"),
    ],
)
def test_directly_advertised_version_has_evidence(name, headers, body, version):
    transaction, result = fingerprint(headers=headers, body=body)
    item = conclusion(result, name)
    assert item.version == version
    assert item.version_state == "OBSERVED"
    assert item.version_evidence_rule_ids
    assert any(
        evidence.observed_version == version
        and evidence.rule_id in item.version_evidence_rule_ids
        for evidence in result.evidence
    )
    preview = build_analysis_context_preview(transaction)
    assert conclusion(preview.technology, name).version == version


def test_no_advertised_version_is_unknown_and_relations_do_not_inherit_version():
    _, result = fingerprint(
        headers=(("X-Powered-By", "Next.js"), ("Server", "Kestrel")),
        body='<meta name="generator" content="WordPress">',
    )
    for name in ("Next.js", "React", "Kestrel", "WordPress", "PHP"):
        item = conclusion(result, name)
        assert item.version is None
        assert item.version_state == "UNKNOWN"
        assert item.version_evidence_rule_ids == ()


def test_repeated_conflicting_server_headers_do_not_pick_one_version():
    _, result = fingerprint(
        headers=(("Server", "nginx/1.24.0"), ("Server", "nginx/1.25.1"))
    )
    item = conclusion(result, "nginx")
    assert item.version is None
    assert item.version_state == "CONFLICT"
    assert item.version_evidence_rule_ids == ("nginx.server",)
    assert {e.observed_version for e in result.evidence if e.technology == "nginx"} == {
        "1.24.0",
        "1.25.1",
    }


def test_request_controlled_banner_and_unrelated_product_do_not_assign_version():
    _, result = fingerprint(
        headers=(("Server", "nginx"),),
        request_headers=(("User-Agent", "nginx/9.9.9"),),
        body="<p>WordPress 6.9 and PHP/8.4 are discussed here.</p>",
    )
    nginx = conclusion(result, "nginx")
    assert nginx.version is None
    assert nginx.version_state == "UNKNOWN"
    assert all(
        item.technology not in {"WordPress", "PHP"} for item in result.conclusions
    )


def test_product_prefix_without_complete_version_keeps_name_only():
    _, result = fingerprint(headers=(("Server", "nginx/1.2oops"),))
    item = conclusion(result, "nginx")
    assert item.version is None
    assert item.version_state == "UNKNOWN"


def test_more_than_version_evidence_limit_does_not_claim_first_version():
    _, result = fingerprint(
        headers=(("Server", "nginx/1.24.0"),) * 16 + (("Server", "nginx/1.25.1"),)
    )
    item = conclusion(result, "nginx")
    assert item.version is None
    assert item.version_state == "UNKNOWN"
    assert "version_evidence_truncated:nginx" in result.warnings

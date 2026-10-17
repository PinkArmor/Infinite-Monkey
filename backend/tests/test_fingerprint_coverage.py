"""Positive and confusing passive HTTP fingerprints for the expanded catalog."""

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.context import build_analysis_context_preview
from app.observation.fingerprint import TechnologyFingerprintEngine


def fingerprint(
    *,
    headers: tuple[tuple[str, str], ...] = (),
    body: str = "",
    content_type: str = "text/html",
):
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/",
                "header_entries": [],
            },
            "response": {
                "status_code": 200,
                "header_entries": [
                    {"name": "Content-Type", "value": content_type},
                    *({"name": name, "value": value} for name, value in headers),
                ],
                "body": body,
            },
        }
    )
    return TechnologyFingerprintEngine().fingerprint(
        TargetObservationBuilder().build(transaction)
    )


POSITIVE = [
    ("Laravel", (), "Illuminate\\Foundation\\Application", "HIGH"),
    ("Symfony", (), "Symfony\\Component\\HttpKernel", "HIGH"),
    ("CodeIgniter", (), "CodeIgniter\\HTTP\\Response", "HIGH"),
    ("Drupal", (("X-Generator", "Drupal 10"),), "", "HIGH"),
    ("Joomla", (("X-Content-Encoded-By", "Joomla!"),), "", "HIGH"),
    ("Spring Boot", (), "org.springframework.boot.web", "HIGH"),
    (
        "Spring ecosystem",
        (),
        "org.springframework.web.servlet.DispatcherServlet",
        "HIGH",
    ),
    (
        "Jakarta Faces",
        (),
        '<input name="jakarta.faces.ViewState">'
        '<script src="jakarta.faces.resource/x.js"></script>',
        "HIGH",
    ),
    ("Jetty", (("Server", "Jetty(12.0)"),), "", "HIGH"),
    ("ASP.NET MVC", (), "System.Web.Mvc.Controller", "HIGH"),
    ("ASP.NET Core", (), "Microsoft.AspNetCore.Routing", "HIGH"),
    ("Kestrel", (("Server", "Kestrel"),), "", "HIGH"),
    (
        "Blazor Server",
        (),
        '<script src="_framework/blazor.server.js"></script>',
        "HIGH",
    ),
    (
        "Blazor WebAssembly",
        (),
        '<script src="_framework/blazor.webassembly.js"></script>',
        "HIGH",
    ),
    ("Microsoft IIS", (("Server", "Microsoft-IIS/10.0"),), "", "HIGH"),
    ("NestJS", (), "at @nestjs/core/router", "HIGH"),
    ("Fastify", (), "FST_ERR_BAD_STATUS_CODE", "HIGH"),
    ("Angular", (), '<app-root ng-version="18.0.0"></app-root>', "HIGH"),
    ("Vue", (), "<div data-v-app></div>", "PROBABLE"),
    (
        "Nuxt",
        (),
        '<script>window.__NUXT__={}</script><script src="/_nuxt/app.js">',
        "HIGH",
    ),
    ("Astro", (), '<astro-island></astro-island><script src="/_astro/app.js">', "HIGH"),
    ("Django", (), "django.core.exceptions.ImproperlyConfigured", "HIGH"),
    ("Flask", (), "flask.app.Flask.full_dispatch_request", "HIGH"),
    ("FastAPI", (), "fastapi.routing.run_endpoint_function", "HIGH"),
    ("Uvicorn", (("Server", "uvicorn"),), "", "HIGH"),
    ("Ruby on Rails", (), "ActionController::RoutingError", "HIGH"),
    ("Puma", (("Server", "Puma"),), "", "HIGH"),
    ("nginx", (("Server", "nginx/1.27"),), "", "HIGH"),
    ("Apache HTTP Server", (("Server", "Apache/2.4"),), "", "HIGH"),
    ("OpenResty", (("Server", "openresty/1.25"),), "", "HIGH"),
    ("Caddy", (("Server", "Caddy"),), "", "HIGH"),
    ("Envoy", (("Server", "envoy"),), "", "HIGH"),
    (
        "AWS CloudFront",
        (("Via", "1.1 example.cloudfront.net (CloudFront)"),),
        "",
        "PROBABLE",
    ),
    ("Netlify", (("X-Nf-Request-Id", "abc123"),), "", "PROBABLE"),
]


@pytest.mark.parametrize(("technology", "headers", "body", "expected"), POSITIVE)
def test_positive_fingerprint(technology, headers, body, expected):
    result = fingerprint(headers=headers, body=body)
    matches = [item for item in result.conclusions if item.technology == technology]
    assert len(matches) == 1
    assert matches[0].confidence == expected
    assert any(item.type == "DIRECT_EVIDENCE" for item in matches[0].provenance)


NEGATIVE = [
    ("Laravel", (), "XSRF-TOKEN"),
    ("Symfony", (), "/_profiler/not-proof"),
    ("CodeIgniter", (), "session cookie"),
    ("Drupal", (), "/drupal/help"),
    ("Joomla", (), "joomla article"),
    ("Spring Boot", (("Set-Cookie", "JSESSIONID=abc"),), ""),
    ("Spring ecosystem", (("Set-Cookie", "JSESSIONID=abc"),), ""),
    ("Jakarta Faces", (("Set-Cookie", "JSESSIONID=abc"),), ""),
    ("Jetty", (("Server", "Apache-Coyote/1.1"),), ""),
    ("ASP.NET MVC", (("Server", "Microsoft-IIS/10"),), ""),
    ("ASP.NET Core", (("Server", "Kestrel"),), ""),
    ("Kestrel", (("X-Powered-By", "ASP.NET Core"),), ""),
    ("Blazor Server", (("Server", "Kestrel"),), ""),
    ("Blazor WebAssembly", (), '<script src="/_framework/other.js"></script>'),
    ("Microsoft IIS", (("Server", "Kestrel"),), ""),
    (
        "NestJS",
        (("X-Powered-By", "Express"),),
        '{"statusCode":404,"message":"Not Found"}',
    ),
    ("Fastify", (), '{"statusCode":404,"message":"Not Found"}'),
    ("Angular", (), "<script src='/app.js'></script>"),
    ("Vue", (), "<div data-v-12345678></div>"),
    ("Nuxt", (), '<script src="/_next/static/app.js"></script>'),
    ("Astro", (), '<script src="/_nuxt/app.js"></script>'),
    ("Django", (("Set-Cookie", "sessionid=abc"),), ""),
    ("Flask", (("Set-Cookie", "session=abc"),), ""),
    ("FastAPI", (), 'OpenAPI served from <a href="/docs">/docs</a>'),
    ("Uvicorn", (), "fastapi.routing.run_endpoint_function"),
    ("Ruby on Rails", (("Server", "Puma"),), ""),
    ("Puma", (), "ActionController::RoutingError"),
    ("nginx", (("Server", "openresty/1.25"),), ""),
    ("Apache HTTP Server", (("Server", "Apache-Coyote/1.1"),), ""),
    ("OpenResty", (("Server", "nginx/1.27"),), ""),
    ("Caddy", (("Server", "nginx/1.27"),), ""),
    ("Envoy", (("Server", "nginx/1.27"),), ""),
    ("AWS CloudFront", (("Server", "nginx"),), ""),
    ("Netlify", (("Server", "Vercel"),), ""),
]


@pytest.mark.parametrize(("technology", "headers", "body"), NEGATIVE)
def test_confusing_marker_does_not_claim_technology(technology, headers, body):
    result = fingerprint(headers=headers, body=body)
    assert technology not in {item.technology for item in result.conclusions}


def test_every_new_technology_has_positive_and_negative_case():
    assert {case[0] for case in POSITIVE} == {case[0] for case in NEGATIVE}


def test_mixed_stack_keeps_categories_and_one_hop_provenance():
    result = fingerprint(
        headers=(("Server", "nginx/1.27"), ("CF-Ray", "abc-CDG")),
        body=(
            '<app-root ng-version="18.0.0"></app-root>'
            "org.springframework.boot.web"
            "org.postgresql.util.PSQLException"
        ),
    )
    by_name = {item.technology: item for item in result.conclusions}
    assert {
        name: by_name[name].category
        for name in (
            "Angular",
            "Spring Boot",
            "Java/JVM ecosystem",
            "nginx",
            "Cloudflare",
            "PostgreSQL",
        )
    } == {
        "Angular": "FRONTEND_FRAMEWORK",
        "Spring Boot": "BACKEND_FRAMEWORK",
        "Java/JVM ecosystem": "RUNTIME",
        "nginx": "WEB_SERVER",
        "Cloudflare": "CDN_WAF",
        "PostgreSQL": "DATABASE",
    }
    assert by_name["Java/JVM ecosystem"].evidence_rule_ids == ()
    assert by_name["Java/JVM ecosystem"].provenance[0].type == "DERIVED_RELATION"
    assert asdict(result) == asdict(
        fingerprint(
            headers=(("Server", "nginx/1.27"), ("CF-Ray", "abc-CDG")),
            body=(
                '<app-root ng-version="18.0.0"></app-root>'
                "org.springframework.boot.web"
                "org.postgresql.util.PSQLException"
            ),
        )
    )


def test_drupal_only_derives_php_and_not_mysql():
    result = fingerprint(headers=(("X-Generator", "Drupal 10"),))
    by_name = {item.technology: item for item in result.conclusions}
    assert by_name["PHP"].provenance[0].type == "DERIVED_RELATION"
    assert by_name["PHP"].confidence == "HIGH"
    assert not any(item.category == "DATABASE" for item in result.conclusions)


def test_nuxt_derives_vue_but_does_not_infer_node_backend():
    result = fingerprint(body='<script src="/_nuxt/app.js"></script>')
    by_name = {item.technology: item for item in result.conclusions}
    assert by_name["Nuxt"].confidence == "PROBABLE"
    assert by_name["Vue"].confidence == "PROBABLE"
    assert by_name["Vue"].provenance[0].type == "DERIVED_RELATION"
    assert "Node.js ecosystem" not in by_name


@pytest.mark.parametrize(
    ("technology", "headers"),
    [
        ("Laravel", (("Set-Cookie", "laravel_session=secret; HttpOnly"),)),
        ("CodeIgniter", (("Set-Cookie", "ci_session=secret; HttpOnly"),)),
        ("Django", (("Set-Cookie", "csrftoken=secret; HttpOnly"),)),
    ],
)
def test_framework_cookie_alone_only_gives_possible(technology, headers):
    result = fingerprint(headers=headers)
    conclusion = next(
        item for item in result.conclusions if item.technology == technology
    )
    assert conclusion.confidence == "POSSIBLE"


@pytest.mark.parametrize(
    ("technology", "body"),
    [
        ("Angular", '<app-root ng-version="18.0.0"></app-root>'),
        ("Nuxt", '<script src="/_nuxt/app.js"></script>'),
        ("Astro", "<astro-island></astro-island>"),
    ],
)
def test_html_artifacts_do_not_match_plain_text(technology, body):
    result = fingerprint(body=body, content_type="text/plain")
    assert technology not in {item.technology for item in result.conclusions}


@pytest.mark.parametrize(
    ("technology", "headers"),
    [
        ("Jetty", (("Server", "Jettyish"),)),
        ("Puma", (("Server", "PumaFake"),)),
        ("nginx", (("Server", "nginxish"),)),
        ("Drupal", (("X-Generator", "DrupalFake"),)),
    ],
)
def test_header_name_prefix_without_boundary_does_not_match(technology, headers):
    result = fingerprint(headers=headers)
    assert technology not in {item.technology for item in result.conclusions}


def test_vue_direct_and_nuxt_derived_support_merge_once():
    result = fingerprint(body='<div data-v-app></div><script src="/_nuxt/app.js">')
    vue = [item for item in result.conclusions if item.technology == "Vue"]
    assert len(vue) == 1
    assert {item.type for item in vue[0].provenance} == {
        "DIRECT_EVIDENCE",
        "DERIVED_RELATION",
    }
    assert vue[0].evidence_rule_ids == ("vue.app",)


def test_mixed_stack_preview_fixture_keeps_independent_categories():
    path = Path("tests/fixtures/observation_technology_stack.json")
    transaction = HttpTransaction.model_validate_json(path.read_text(encoding="utf-8"))
    preview = build_analysis_context_preview(transaction)
    serialized = json.dumps(asdict(preview), sort_keys=True)
    assert json.loads(serialized)["technology"]["conclusions"]
    by_name = {item.technology: item for item in preview.technology.conclusions}
    assert by_name["Angular"].category == "FRONTEND_FRAMEWORK"
    assert by_name["Spring Boot"].category == "BACKEND_FRAMEWORK"
    assert by_name["Java/JVM ecosystem"].category == "RUNTIME"
    assert by_name["nginx"].category == "WEB_SERVER"
    assert by_name["Cloudflare"].category == "CDN_WAF"
    assert by_name["PostgreSQL"].category == "DATABASE"


@pytest.mark.parametrize(
    ("technology", "body"),
    [
        ("Drupal", '<meta name="generator" content="Drupal 10">'),
        ("Joomla", '<meta content="Joomla! 5" name="generator">'),
    ],
)
def test_cms_meta_generator_requires_html_tag(technology, body):
    result = fingerprint(body=body)
    assert technology in {item.technology for item in result.conclusions}
    prose = fingerprint(body=f"Article about {technology} generator")
    assert technology not in {item.technology for item in prose.conclusions}


def test_legacy_javax_faces_markers_match_without_tomcat_inference():
    result = fingerprint(
        body=(
            '<input name="javax.faces.ViewState">'
            '<script src="javax.faces.resource/app.js"></script>'
        )
    )
    by_name = {item.technology: item for item in result.conclusions}
    assert by_name["Jakarta Faces"].confidence == "HIGH"
    assert by_name["Java/JVM ecosystem"].provenance[0].type == "DERIVED_RELATION"
    assert "Apache Tomcat" not in by_name

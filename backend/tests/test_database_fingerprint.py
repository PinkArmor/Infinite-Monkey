import json
from dataclasses import asdict
from pathlib import Path

import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.context import build_analysis_context_preview
from app.observation.fingerprint import TechnologyFingerprintEngine


def transaction(
    body: str,
    *,
    headers: list[dict[str, str]] | None = None,
    request_headers: list[dict[str, str]] | None = None,
):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.test/api/items?q=monkey",
                "header_entries": request_headers or [],
            },
            "response": {
                "status_code": 500,
                "header_entries": [
                    {"name": "Content-Type", "value": "text/plain"},
                    *(headers or []),
                ],
                "body": body,
            },
        }
    )


def fingerprint(tx):
    observation = TargetObservationBuilder().build(tx)
    return observation, TechnologyFingerprintEngine().fingerprint(observation)


def databases(result):
    return {
        item.technology: item.confidence
        for item in result.conclusions
        if item.category == "DATABASE"
    }


@pytest.mark.parametrize(
    ("name", "body", "expected"),
    [
        ("PostgreSQL", "org.postgresql.util.PSQLException: connection failed", "HIGH"),
        ("MySQL", "com.mysql.cj.jdbc.exceptions.MysqlDataTruncation", "HIGH"),
        ("MariaDB", "org.mariadb.jdbc.internal.util.exceptions", "HIGH"),
        ("Microsoft SQL Server", "Microsoft.Data.SqlClient.SqlException", "HIGH"),
        ("Oracle Database", "oracle.jdbc.OracleDatabaseException", "HIGH"),
        ("SQLite", "sqlite3.OperationalError: no such table", "HIGH"),
        ("MongoDB", "MongoServerError: connection failed", "HIGH"),
        ("MySQL/MariaDB", "You have an error in your SQL syntax", "PROBABLE"),
        ("Oracle Database", "ORA-00933: SQL command not properly ended", "PROBABLE"),
    ],
)
def test_database_high_signal_markers(name, body, expected):
    _, result = fingerprint(transaction(body))
    assert databases(result)[name] == expected


@pytest.mark.parametrize(
    "body",
    [
        "SQLSTATE[23000] integrity constraint violation",
        "We support PostgreSQL, MySQL and MongoDB.",
        "The site uses Hibernate, Prisma, Sequelize and SQLAlchemy.",
        "Database error occurred, please retry.",
        "The article explains that Express can connect to MongoDB.",
        "ORA-0093 is an incomplete Oracle error code.",
        "The web app has a /wp-admin/ route and a database.",
    ],
)
def test_generic_or_confusing_body_does_not_infer_database(body):
    _, result = fingerprint(transaction(body))
    assert databases(result) == {}


@pytest.mark.parametrize(
    ("headers", "body"),
    [
        ([{"name": "X-Powered-By", "value": "Express"}], "ok"),
        ([{"name": "X-Powered-By", "value": "PHP/8.3"}], "ok"),
        ([{"name": "Server", "value": "Apache-Coyote/1.1"}], "ok"),
        ([], '<meta name="generator" content="WordPress 6">'),
    ],
)
def test_framework_or_runtime_does_not_imply_database(headers, body):
    tx = transaction(body, headers=headers)
    if "WordPress" in body:
        tx.response.header_entries[0].value = "text/html"
    _, result = fingerprint(tx)
    assert databases(result) == {}


def test_generic_mysql_syntax_stays_family_not_specific_engine():
    _, result = fingerprint(transaction("You have an error in your SQL syntax"))
    assert databases(result) == {"MySQL/MariaDB": "PROBABLE"}


def test_mixed_stack_database_fixture_has_independent_categories():
    tx = HttpTransaction.model_validate_json(
        Path("tests/fixtures/observation_mixed_database.json").read_text(
            encoding="utf-8"
        )
    )
    _, result = fingerprint(tx)
    by_name = {item.technology: item for item in result.conclusions}
    assert by_name["Express"].confidence == "HIGH"
    assert by_name["Node.js ecosystem"].confidence == "HIGH"
    assert by_name["Node.js ecosystem"].provenance[0].type == "DERIVED_RELATION"
    assert by_name["Vercel"].category == "HOSTING_PLATFORM"
    assert databases(result) == {"MongoDB": "HIGH"}
    assert "MERN" not in by_name
    assert "React" not in by_name


def test_java_tomcat_with_postgres_does_not_merge_layers():
    tx = transaction(
        "org.postgresql.util.PSQLException: connection refused",
        headers=[{"name": "Server", "value": "Apache-Coyote/1.1"}],
        request_headers=[{"name": "Cookie", "value": "JSESSIONID=old"}],
    )
    _, result = fingerprint(tx)
    categories = {item.technology: item.category for item in result.conclusions}
    assert categories["Java Servlet"] == "RUNTIME"
    assert categories["Apache Tomcat"] == "APPLICATION_SERVER"
    assert categories["PostgreSQL"] == "DATABASE"


def test_database_marker_in_middle_of_truncated_body_is_only_unobserved():
    body = "A" * 196_608 + "MongoServerError" + "B" * 400_000
    observation, result = fingerprint(transaction(body))
    assert observation.response.body_scan.truncated
    assert "response_body_scan_truncated" in observation.warnings
    assert databases(result) == {}


def test_database_marker_in_tail_keeps_original_offset():
    body = "A" * 196_608 + "B" * 400_000 + "MongoServerError"
    _, result = fingerprint(transaction(body))
    evidence = next(
        item for item in result.evidence if item.rule_id == "mongodb.server_error"
    )
    start = body.index("MongoServerError")
    assert (
        evidence.locator == f"response.body[{start}:{start + len('MongoServerError')}]"
    )


def test_database_exception_evidence_redacts_response_cookie_secret():
    tx = transaction(
        "psycopg2.errors.UniqueViolation: password=server-secret-777",
        headers=[
            {"name": "Set-Cookie", "value": "session=server-secret-777; HttpOnly"}
        ],
    )
    context = build_analysis_context_preview(tx)
    output = json.dumps(asdict(context))
    assert databases(context.technology) == {"PostgreSQL": "HIGH"}
    assert "server-secret-777" not in output
    evidence = next(
        item
        for item in context.technology.evidence
        if item.rule_id == "postgres.psycopg2"
    )
    assert "server-secret-777" not in evidence.matched_excerpt


def test_oracle_regex_invalid_pattern_fails_catalog_load(tmp_path):
    catalog = json.loads(
        Path("app/observation/fingerprint_rules.json").read_text(encoding="utf-8")
    )
    rule = next(
        item for item in catalog["rules"] if item["rule_id"] == "oracle.error_code"
    )
    rule["matcher"]["value"] = "("
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid regex in oracle.error_code"):
        TechnologyFingerprintEngine(path)


def test_oracle_regex_evidence_uses_original_character_offset():
    body = "😀 Error ORA-00933 from Oracle"
    _, result = fingerprint(transaction(body))
    evidence = next(
        item for item in result.evidence if item.rule_id == "oracle.error_code"
    )
    start = body.index("ORA-00933")
    assert evidence.locator == f"response.body[{start}:{start + len('ORA-00933')}]"


def test_negative_database_preview_fixture_keeps_database_unknown():
    tx = HttpTransaction.model_validate_json(
        Path("tests/fixtures/observation_database_negative.json").read_text(
            encoding="utf-8"
        )
    )
    context = build_analysis_context_preview(tx)
    assert databases(context.technology) == {}
    assert any(
        item.technology == "WordPress" for item in context.technology.conclusions
    )
    assert "SQLSTATE[23000]" in context.http_evidence.response_excerpt

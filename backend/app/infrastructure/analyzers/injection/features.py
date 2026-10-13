"""Passive feature extraction shared by the SQL and NoSQL injection analyzers.

Only the submitted transaction is inspected; nothing here sends probes.
"""

import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from app.domain.models.http_transaction import HttpTransaction

MAX_EXCERPT = 160


@dataclass(frozen=True)
class InputValue:
    """One user-controlled value and where it came from (e.g. ``query.id``)."""

    location: str
    name: str
    value: str


@dataclass(frozen=True)
class Marker:
    """A pattern match: which input or response region, which rule, what text."""

    location: str
    kind: str
    excerpt: str


@dataclass
class InjectionFeatures:
    inputs: list[InputValue] = field(default_factory=list)
    sql_payloads: list[Marker] = field(default_factory=list)
    sql_errors: list[Marker] = field(default_factory=list)
    nosql_operators: list[Marker] = field(default_factory=list)
    nosql_errors: list[Marker] = field(default_factory=list)
    auth_endpoint: bool = False
    auth_success: list[str] = field(default_factory=list)
    status_code: int = 0


# --- Request-side indicators -------------------------------------------------

SQL_PAYLOAD_PATTERNS: dict[str, re.Pattern[str]] = {
    "quote-boolean": re.compile(
        r"['\"`)]\s*(?:or|and|\|\||&&)\s+['\"`(]?\w*['\"`]?\s*(?:=|like|>|<)",
        re.IGNORECASE,
    ),
    "numeric-boolean": re.compile(r"\b(?:or|and)\s+(\d+)\s*=\s*\1\b", re.IGNORECASE),
    "quote-comment": re.compile(r"['\"`)]\s*(?:--|#|/\*)"),
    "union-select": re.compile(r"\bunion\b(?:\s+all)?\s+select\b", re.IGNORECASE),
    "stacked-query": re.compile(
        r";\s*(?:select|insert|update|delete|drop|exec|declare|waitfor)\b",
        re.IGNORECASE,
    ),
    "time-delay": re.compile(
        r"\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|"
        r"dbms_pipe\.receive_message",
        re.IGNORECASE,
    ),
    "error-function": re.compile(
        r"\b(?:extractvalue|updatexml|cast)\s*\(.*\bselect\b", re.IGNORECASE
    ),
    "trailing-quote": re.compile(r"^[^'\"]*['\"]$"),
}

NOSQL_OPERATORS = (
    "ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|not|nor|"
    "elemMatch|function|accumulator"
)
# qs/PHP-style bracket syntax: username[$ne]=x
NOSQL_PARAM_OPERATOR = re.compile(rf"\[\s*\$(?:{NOSQL_OPERATORS})\s*\]")
NOSQL_JSON_OPERATOR = re.compile(rf"^\$(?:{NOSQL_OPERATORS})$")
NOSQL_VALUE_PATTERNS: dict[str, re.Pattern[str]] = {
    "embedded-operator": re.compile(rf"\{{\s*\"?\$(?:{NOSQL_OPERATORS})\"?\s*:"),
    "js-boolean": re.compile(
        r"['\"]\s*(?:\|\||&&)\s*['\"]?\w*['\"]?\s*={2,3}\s*['\"]?\w*", re.IGNORECASE
    ),
    "js-return": re.compile(r";\s*return\s+(?:true|1|this)\b", re.IGNORECASE),
    "js-this-property": re.compile(r"\bthis\.\w+\s*(?:\.match\(|==|!=|\[)"),
}

AUTH_PATH = re.compile(
    r"/(?:log-?in|sign-?in|auth\w*|session|token|oauth|account/verify)\b",
    re.IGNORECASE,
)
AUTH_BODY_SUCCESS = re.compile(
    r"\"(?:access_?token|token|jwt|session_?id)\"\s*:\s*\"[^\"]+\"|"
    r"\"(?:success|authenticated|logged_?in)\"\s*:\s*true|"
    r"\bwelcome(?:\s+back)?\b|\blog\s*out\b|\bmy[- ]account\b",
    re.IGNORECASE,
)
SESSION_COOKIE = re.compile(r"(?:sess|sid|token|auth|jwt)", re.IGNORECASE)

# --- Response-side indicators ------------------------------------------------

# Subset of well-known DBMS error signatures (cf. sqlmap errors.xml).
SQL_ERROR_PATTERNS: dict[str, re.Pattern[str]] = {
    "MySQL": re.compile(
        r"You have an error in your SQL syntax|SQL syntax.{0,80}MySQL|"
        r"check the manual that (?:corresponds|fits) to your (?:MySQL|MariaDB)|"
        r"Warning.{0,40}\Wmysqli?_|MySQLSyntaxErrorException|com\.mysql\.jdbc|"
        r"Unknown column '[^']+' in '[^']+'",
        re.IGNORECASE | re.DOTALL,
    ),
    "PostgreSQL": re.compile(
        r"PostgreSQL.{0,80}ERROR|Warning.{0,40}\Wpg_|PG::SyntaxError|"
        r"org\.postgresql\.util\.PSQLException|psycopg2?\.errors\.|"
        r"ERROR:\s+syntax error at or near|unterminated quoted string at or near",
        re.IGNORECASE | re.DOTALL,
    ),
    "Microsoft SQL Server": re.compile(
        r"Unclosed quotation mark after the character string|"
        r"Incorrect syntax near|System\.Data\.SqlClient\.SqlException|"
        r"Microsoft\.Data\.SqlClient|OLE DB.{0,40}SQL Server|"
        r"Driver.{0,40}SQL[\-_ ]*Server|Warning.{0,40}\W(?:mssql|sqlsrv)_",
        re.IGNORECASE | re.DOTALL,
    ),
    "Oracle": re.compile(
        r"\bORA-\d{5}\b|Oracle error|quoted string not properly terminated|"
        r"SQL command not properly ended|oracle\.jdbc",
        re.IGNORECASE,
    ),
    "SQLite": re.compile(
        r"sqlite3\.OperationalError|SQLite(?:\.Exception|Exception|/JDBCDriver)|"
        r"SQLITE_ERROR|unrecognized token:|near \"[^\"]{0,40}\": syntax error",
        re.IGNORECASE,
    ),
    "Generic SQL": re.compile(
        r"SQLSTATE\[[A-Z0-9]+\]|java\.sql\.SQLException|"
        r"ODBC.{0,40}Driver|Hibernate.{0,40}(?:SQLGrammarException|QueryException)|"
        r"SequelizeDatabaseError|PDOException",
        re.IGNORECASE | re.DOTALL,
    ),
}

NOSQL_ERROR_PATTERNS: dict[str, re.Pattern[str]] = {
    "MongoDB": re.compile(
        r"Mongo(?:Server)?Error|MongoDB\\Driver\\Exception|com\.mongodb\.|"
        r"pymongo\.errors\.|unknown (?:top level )?operator:\s*\$\w+|"
        r"\$where.{0,60}(?:SyntaxError|ReferenceError)|"
        r"(?:SyntaxError|ReferenceError).{0,60}\$where|"
        r"Can't canonicalize query|BSON(?:Type)?Error|"
        r"CastError: Cast to \w+ failed",
        re.IGNORECASE | re.DOTALL,
    ),
    "CouchDB": re.compile(r"\"error\"\s*:\s*\"query_parse_error\""),
}


def _excerpt(text: str, start: int, end: int) -> str:
    left = max(0, start - 40)
    snippet = text[left : min(len(text), max(end, start) + 80)]
    snippet = " ".join(snippet.split())
    return snippet[:MAX_EXCERPT]


def _flatten_json(value: object, path: str, out: list[InputValue]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if NOSQL_JSON_OPERATOR.match(str(key)):
                out.append(InputValue(child_path, str(key), json.dumps(child)))
            _flatten_json(child, child_path, out)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _flatten_json(child, f"{path}[{index}]", out)
    elif value is not None:
        name = path.rsplit(".", 1)[-1]
        out.append(InputValue(path, name, str(value)))


def extract_inputs(transaction: HttpTransaction) -> list[InputValue]:
    """Collect user-controlled values from parameters, query, and request body."""
    request = transaction.request
    found: list[InputValue] = []
    for name, value in request.parameters.items():
        found.append(InputValue(f"parameter.{name}", name, value))
    for name, value in parse_qsl(urlsplit(request.url).query, keep_blank_values=True):
        found.append(InputValue(f"query.{name}", name, value))
    body = request.body or ""
    content_type = next(
        (v for k, v in request.headers.items() if k.lower() == "content-type"), ""
    ).lower()
    stripped = body.lstrip()
    if "json" in content_type or stripped[:1] in {"{", "["}:
        try:
            _flatten_json(json.loads(body), "body", found)
        except ValueError:
            pass
    elif "x-www-form-urlencoded" in content_type or (
        "=" in body and "\n" not in body.strip()
    ):
        for name, value in parse_qsl(body, keep_blank_values=True):
            found.append(InputValue(f"body.{name}", name, value))

    unique: dict[tuple[str, str], InputValue] = {}
    for item in found:
        # Montoya parameters overlap with query/body; keep the first location.
        unique.setdefault((item.name, unquote_plus(item.value)), item)
    return list(unique.values())


def _scan_inputs(
    inputs: list[InputValue], patterns: dict[str, re.Pattern[str]]
) -> list[Marker]:
    markers: list[Marker] = []
    for item in inputs:
        decoded = unquote_plus(item.value)
        for kind, pattern in patterns.items():
            if pattern.search(decoded):
                markers.append(Marker(item.location, kind, decoded[:MAX_EXCERPT]))
    return markers


def _scan_text(
    location: str, text: str, patterns: dict[str, re.Pattern[str]]
) -> list[Marker]:
    markers: list[Marker] = []
    for kind, pattern in patterns.items():
        match = pattern.search(text)
        if match:
            markers.append(
                Marker(location, kind, _excerpt(text, match.start(), match.end()))
            )
    return markers


def _nosql_operator_markers(
    transaction: HttpTransaction, inputs: list[InputValue]
) -> list[Marker]:
    markers: list[Marker] = []
    names = set(transaction.request.parameters)
    names.update(n for n, _ in parse_qsl(urlsplit(transaction.request.url).query))
    names.update(n for n, _ in parse_qsl(transaction.request.body or ""))
    for name in sorted(names):
        if NOSQL_PARAM_OPERATOR.search(unquote_plus(name)):
            markers.append(Marker(f"parameter.{name}", "bracket-operator", name))
    for item in inputs:
        if NOSQL_JSON_OPERATOR.match(item.name):
            markers.append(
                Marker(item.location, "json-operator", f"{item.name}: {item.value}")
            )
    markers.extend(_scan_inputs(inputs, NOSQL_VALUE_PATTERNS))
    return markers


def _auth_success(transaction: HttpTransaction) -> list[str]:
    response = transaction.response
    signals: list[str] = []
    headers = {k.lower(): v for k, v in response.headers.items()}
    cookie = headers.get("set-cookie", "")
    if cookie and SESSION_COOKIE.search(cookie.split("=", 1)[0]):
        signals.append(f"Set-Cookie issues {cookie.split('=', 1)[0].strip()!r}")
    location = headers.get("location", "")
    if (
        300 <= response.status_code < 400
        and location
        and not AUTH_PATH.search(location)
    ):
        signals.append(f"redirect to {location[:80]!r}")
    if 200 <= response.status_code < 300:
        match = AUTH_BODY_SUCCESS.search(response.body or "")
        if match:
            signals.append(f"body contains {match.group(0)[:60]!r}")
    return signals


def extract_features(transaction: HttpTransaction) -> InjectionFeatures:
    inputs = extract_inputs(transaction)
    body = transaction.response.body or ""
    return InjectionFeatures(
        inputs=inputs,
        sql_payloads=_scan_inputs(inputs, SQL_PAYLOAD_PATTERNS),
        sql_errors=_scan_text("response.body", body, SQL_ERROR_PATTERNS),
        nosql_operators=_nosql_operator_markers(transaction, inputs),
        nosql_errors=_scan_text("response.body", body, NOSQL_ERROR_PATTERNS),
        auth_endpoint=bool(AUTH_PATH.search(urlsplit(transaction.request.url).path)),
        auth_success=_auth_success(transaction),
        status_code=transaction.response.status_code,
    )

"""Passive feature extraction shared by the SQL and NoSQL injection analyzers.

Only the submitted transaction is inspected; nothing here sends probes.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.http import (
    MAX_EXCERPT,
    InputValue,
    Marker,
    excerpt,
)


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
    # Oracle/Postgres concatenation into a subquery: x' || (SELECT ...) || '
    "concat-subquery": re.compile(
        r"(?:\|\||\+)\s*\(\s*select\b", re.IGNORECASE | re.DOTALL
    ),
    # Conditional error oracle: CASE WHEN (...) THEN TO_CHAR(1/0) ELSE '' END
    "case-when": re.compile(
        r"\bcase\s+when\b.{0,80}\bthen\b|\bto_char\s*\(\s*\d+\s*/\s*0\s*\)",
        re.IGNORECASE | re.DOTALL,
    ),
    # Dấu nháy lẻ ở cuối giá trị, có thể kèm ngoặc/semicolon đóng cho khớp cú
    # pháp truy vấn: qwert')) — vẫn đòi không có dấu nháy nào trước đó nên
    # "it's" hay "O'Brien'" không khớp.
    "trailing-quote": re.compile(r"^[^'\"]*['\"][)\];\s]*$"),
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
    # Gifts'||1||'  /  x' && 0 && 'x  (PortSwigger "Detecting NoSQL injection")
    "js-logic": re.compile(
        r"['\"]\s*(?:\|\||&&)\s*(?:\d+|true|false|['\"][^'\"]*['\"])\s*(?:\|\||&&)",
        re.IGNORECASE,
    ),
    "null-byte": re.compile(r"['\"]\x00"),
    "js-return": re.compile(r";\s*return\s+(?:true|1|this)\b", re.IGNORECASE),
    # this.password.length == 20 / this.passwordResetToken.match('^a')
    "js-this-property": re.compile(
        r"\bthis\.\w+(?:\.\w+)*\s*(?:\.match\(|={2,3}|!=|<|>|\[)"
    ),
    # sleep(100) ở chỗ chờ một id: một lời gọi JavaScript được $where đánh giá.
    # Danh sách đóng, chỉ các primitive dùng để kéo dài hoặc thực thi, nên một
    # giá trị văn bản như "apple (2020)" không khớp.
    "js-call": re.compile(
        r"\b(?:sleep|usleep|eval|while|for|setTimeout|setInterval|Function|"
        r"require|process)\s*\(",
        re.IGNORECASE,
    ),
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
# A rejection names itself. Without this check the nav bar's "My account" link
# reads as a successful login on a page that says the account is locked.
AUTH_BODY_FAILURE = re.compile(
    r"\binvalid\s+(?:username|password|credentials|security\s+code|token)|"
    r"\bincorrect\s+(?:username|password|security\s+code)|"
    r"\baccount\s+(?:locked|disabled|suspended)|"
    r"too\s+many\s+incorrect|"
    r"\"(?:success|authenticated|logged_?in)\"\s*:\s*false|"
    r"\b(?:login|authentication)\s+failed",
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
        r"ERROR:\s+syntax error at or near|unterminated quoted string at or near|"
        r"ERROR:\s+invalid input syntax for (?:type )?\w+|"
        r"ERROR:\s+(?:column|relation) \"[^\"]+\" does not exist",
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
        r"SequelizeDatabaseError|PDOException|"
        # Engines that echo the statement: "... at position 52 in SQL SELECT ..."
        r"(?:Unterminated|Unclosed) (?:string|quoted) literal.{0,60}in SQL\b|"
        r"\bin SQL (?:SELECT|INSERT|UPDATE|DELETE)\b",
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
        r"CastError: Cast to \w+ failed"
        r"|JSInterpreterFailure|Command failed with error \d+ \(\w+\)|"
        r"SyntaxError: unterminated string literal",
        re.IGNORECASE | re.DOTALL,
    ),
    "CouchDB": re.compile(r"\"error\"\s*:\s*\"query_parse_error\""),
}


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
                Marker(location, kind, excerpt(text, match.start(), match.end()))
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
    if AUTH_BODY_FAILURE.search(response.body or ""):
        return signals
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


def extract_features(context: TransactionContext) -> InjectionFeatures:
    """SQL + NoSQL features; memoised so both injection analyzers share one scan."""
    return context.memo("injection", lambda: _extract(context))


def _extract(context: TransactionContext) -> InjectionFeatures:
    transaction, inputs = context.transaction, context.inputs
    body = transaction.response.body or ""
    return InjectionFeatures(
        inputs=inputs,
        sql_payloads=_scan_inputs(inputs, SQL_PAYLOAD_PATTERNS),
        sql_errors=_scan_text("response.body", body, SQL_ERROR_PATTERNS),
        nosql_operators=_nosql_operator_markers(transaction, inputs),
        nosql_errors=_scan_text("response.body", body, NOSQL_ERROR_PATTERNS),
        auth_endpoint=bool(AUTH_PATH.search(context.path)),
        auth_success=_auth_success(transaction),
        status_code=transaction.response.status_code,
    )

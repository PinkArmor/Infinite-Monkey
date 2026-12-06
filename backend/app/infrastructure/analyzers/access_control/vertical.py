"""Passive vertical access control analysis of one captured transaction.

Vertical flaws let a lower-privileged user reach administrative functions. From
one request/response pair this analyzer can see: privilege carried in a client
value, role attributes in account updates (mass assignment), admin paths leaked
in robots.txt or scripts, URL-override headers, and admin pages served to a
request with no admin credential. Comparing two roles, Referer-based checks and
multi-step workflows need several requests and are out of scope.
"""

import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

from app.domain.models.finding import Evidence, Finding, Severity
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.common.family_analyzer import (
    FamilyAnalyzer,
    marker_evidence,
)
from app.infrastructure.analyzers.common.http import (
    InputValue,
    Marker,
    bearer_claims,
    excerpt,
    has_credentials,
    header,
)

VAC_ROLE_PARAM = "Privilege level controlled by client-supplied value"
VAC_MASS_ASSIGNMENT = "Role attribute accepted in account update (mass assignment)"
VAC_ROLE_EXPOSED = (
    "Role attribute returned by account update (mass assignment candidate)"
)
VAC_ADMIN_PATH_DISCLOSED = "Administrative interface path disclosed"
VAC_URL_OVERRIDE = "Access control bypass via URL override header (unverified)"
VAC_ADMIN_REACHABLE = "Administrative function reachable without admin credentials"

ROLE_NAME = re.compile(
    r"^(?:role|roles|role[-_]?id|roleid|user[-_]?role|admin|is[-_]?admin|"
    r"administrator|privileges?|access[-_]?level|accesslevel|user[-_]?type|"
    r"usertype|account[-_]?type|is[-_]?staff|is[-_]?superuser|superuser|"
    r"permissions?)$",
    re.IGNORECASE,
)
ROLE_WORDS = (
    "admin|administrator|root|superuser|staff|manager|moderator|editor|owner|"
    "user|guest|member|customer|viewer|basic"
)
PRIVILEGED_VALUE = re.compile(
    r"^(?:true|1|yes|on|admin|administrator|root|superuser|staff|manager|owner)$",
    re.IGNORECASE,
)
ROLE_VALUE = re.compile(
    rf"^(?:true|false|yes|no|on|off|\d{{1,3}}|{ROLE_WORDS})$", re.IGNORECASE
)
ADMIN_SEGMENT = re.compile(
    r"^(?:admin(?:istrator)?|adm|manage(?:ment|r)?|internal|staff|superuser|"
    r"sysadmin|backoffice|back-office|control-?panel|cpanel)(?:[-_]\w+)?$|"
    r"^\w+[-_]admin$",
    re.IGNORECASE,
)
UPDATE_PATH = re.compile(
    r"account|profile|user|/me\b|settings|change-email|register|sign-?up|preferences",
    re.IGNORECASE,
)
SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
PATH_LITERAL = re.compile(r"[\"'](/[\w\-./]{2,80})[\"']")
ROBOTS_RULE = re.compile(r"^\s*(?:Dis)?allow:\s*(/\S*)", re.IGNORECASE | re.MULTILINE)
OVERRIDE_HEADERS = ("x-original-url", "x-rewrite-url")
LOGIN_FORM = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.IGNORECASE)
DENIED_TEXT = re.compile(
    r"access denied|forbidden|not authori[sz]ed|unauthori[sz]ed|only available if "
    r"logged in|permission denied|log ?in to continue",
    re.IGNORECASE,
)
ROLE_CLAIMS = ("role", "roles", "isadmin", "is_admin", "admin", "scope", "groups")
UPDATE_METHODS = {"POST", "PUT", "PATCH"}


@dataclass
class VerticalFeatures:
    role_inputs: list[InputValue] = field(default_factory=list)
    privileged_inputs: list[InputValue] = field(default_factory=list)
    mass_assignment: list[InputValue] = field(default_factory=list)
    exposed_roles: list[Marker] = field(default_factory=list)
    disclosed_paths: list[Marker] = field(default_factory=list)
    url_overrides: list[Marker] = field(default_factory=list)
    admin_path: bool = False
    admin_served: bool = False
    account_records: int = 0
    # Why the request is known not to carry an admin identity.
    low_privilege: list[str] = field(default_factory=list)
    status_code: int = 0


def is_admin_path(path: str) -> bool:
    return any(ADMIN_SEGMENT.match(segment) for segment in path.split("/") if segment)


def _role_inputs(inputs: list[InputValue]) -> list[InputValue]:
    return [
        i
        for i in inputs
        if ROLE_NAME.match(i.name.rsplit(".", 1)[-1])
        and ROLE_VALUE.match(unquote_plus(i.value).strip().strip('"'))
    ]


def _json_role_keys(body: str, privileged_only: bool = False) -> list[str]:
    """Role-like keys anywhere in a JSON body ("roleid": 1).

    ``privileged_only`` bỏ qua role mà chính server tự đặt cho người dùng thường
    ("role": "customer" trong response đăng ký): giá trị không đặc quyền thì
    không phải ứng viên mass assignment, chỉ là tiếng ồn.
    """
    try:
        data = json.loads(body)
    except ValueError:
        return []
    found: list[str] = []

    def walk(value: object, path: str) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                child_path = f"{path}.{key}" if path else str(key)
                if ROLE_NAME.match(str(key)) and not isinstance(child, (dict, list)):
                    if not privileged_only or PRIVILEGED_VALUE.match(
                        str(child).strip()
                    ):
                        found.append(f"{child_path}={json.dumps(child)[:40]}")
                walk(child, child_path)
        elif isinstance(value, list):
            for child in value[:20]:
                walk(child, path)

    walk(data, "")
    return found


ACCOUNT_FIELD = re.compile(r"^(?:email|username|user_?name|login|password|role|roleid)$", re.I)


def account_records(body: str) -> int:
    """How many distinct account records the response lists.

    A customer endpoint returns the caller's own record; a directory of other
    people's accounts is administrative output whatever the path is called.
    Juice Shop serves its user list from /api/Users, so a name-based admin-path
    test never sees it.
    """
    try:
        data = json.loads(body)
    except ValueError:
        return 0
    identities: set[str] = set()

    def walk(value: object) -> None:
        if isinstance(value, list):
            for child in value[:200]:
                walk(child)
        elif isinstance(value, dict):
            fields = {key for key in value if ACCOUNT_FIELD.match(str(key))}
            if len(fields) >= 2:
                identity = value.get("email") or value.get("username") or value.get("id")
                if identity not in (None, ""):
                    identities.add(str(identity))
            for child in list(value.values())[:50]:
                walk(child)

    walk(data)
    return len(identities)


def _disclosed_paths(context: TransactionContext) -> list[Marker]:
    """Admin paths in robots.txt or scripts, not in ordinary navigation links."""
    response = context.transaction.response
    body = response.body or ""
    regions: list[tuple[str, str]] = []
    if context.path.lower() == "/robots.txt":
        regions = [("robots", m.group(1)) for m in ROBOTS_RULE.finditer(body)]
    else:
        content_type = header(response.headers, "content-type").lower()
        scripts = [body] if "javascript" in content_type else SCRIPT_BLOCK.findall(body)
        regions = [
            ("script", m.group(1))
            for code in scripts
            for m in PATH_LITERAL.finditer(code)
        ]
    markers: list[Marker] = []
    seen: set[str] = set()
    for kind, path in regions:
        if path in seen or path.rstrip("/") == context.path.rstrip("/"):
            continue
        if is_admin_path(path):
            seen.add(path)
            index = body.find(path)
            markers.append(
                Marker("response.body", kind, excerpt(body, index, index + len(path)))
            )
    return markers


def _low_privilege(
    context: TransactionContext, role_inputs: list[InputValue]
) -> list[str]:
    transaction = context.transaction
    reasons: list[str] = []
    if not has_credentials(transaction):
        reasons.append("request has no Cookie or Authorization header")
    claims = bearer_claims(transaction) or {}
    for key, value in claims.items():
        if key.lower() in ROLE_CLAIMS and not PRIVILEGED_VALUE.match(
            str(value).strip()
        ):
            if "admin" not in json.dumps(value).lower():
                reasons.append(f"token claim {key}={json.dumps(value)[:40]}")
    reasons += [
        f"{i.location}={i.value[:20]}"
        for i in role_inputs
        if not PRIVILEGED_VALUE.match(unquote_plus(i.value).strip())
    ]
    return reasons


def extract_vertical_features(context: TransactionContext) -> VerticalFeatures:
    transaction, inputs = context.transaction, context.inputs
    request, response = transaction.request, transaction.response
    role_inputs = _role_inputs(inputs)
    is_update = request.method.upper() in UPDATE_METHODS and bool(
        UPDATE_PATH.search(context.path)
    )
    mass = [i for i in role_inputs if is_update and i.location.startswith("body.")]
    exposed: list[Marker] = []
    # An update that answers 303/302 can still return the updated object in its
    # body; only 4xx/5xx means the role field was never echoed back.
    if is_update and not mass and 200 <= response.status_code < 400:
        exposed = [
            Marker("response.body", "role-field", key)
            for key in _json_role_keys(response.body or "", privileged_only=True)
        ]
    body = response.body or ""
    admin_path = is_admin_path(context.path)
    overrides = [
        Marker(f"request.headers.{name}", name, value)
        for name in OVERRIDE_HEADERS
        if (value := header(request.headers, name).strip()) and is_admin_path(value)
    ]
    return VerticalFeatures(
        role_inputs=[i for i in role_inputs if i not in mass],
        privileged_inputs=[
            i
            for i in role_inputs
            if i not in mass and PRIVILEGED_VALUE.match(unquote_plus(i.value).strip())
        ],
        mass_assignment=mass,
        exposed_roles=exposed,
        disclosed_paths=_disclosed_paths(context),
        url_overrides=overrides,
        account_records=account_records(body)
        if 200 <= response.status_code < 300
        else 0,
        admin_path=admin_path or bool(overrides),
        admin_served=(admin_path or bool(overrides))
        and 200 <= response.status_code < 300
        and not LOGIN_FORM.search(body)
        and not DENIED_TEXT.search(body),
        low_privilege=_low_privilege(context, role_inputs),
        status_code=response.status_code,
    )


def _input_evidence(items: list[InputValue], what: str) -> list[Evidence]:
    return [
        Evidence(location=i.location, description=f"{what}: {i.name}={i.value[:40]}")
        for i in items
    ]


class VerticalAccessControlAnalyzer(FamilyAnalyzer[VerticalFeatures]):
    """Vertical privilege escalation signals visible in one transaction."""

    prompt_name = "vertical_access_control.md"
    allowed_cwes = {
        "CWE-200",
        "CWE-269",
        "CWE-284",
        "CWE-285",
        "CWE-565",
        "CWE-915",
    }
    weaknesses = {
        VAC_ROLE_PARAM,
        VAC_MASS_ASSIGNMENT,
        VAC_ROLE_EXPOSED,
        VAC_ADMIN_PATH_DISCLOSED,
        VAC_URL_OVERRIDE,
        VAC_ADMIN_REACHABLE,
    }
    rag_topic = "vertical access control privilege escalation admin"

    def extract(self, context: TransactionContext) -> VerticalFeatures:
        return extract_vertical_features(context)

    def is_relevant(self, features: VerticalFeatures) -> bool:
        return bool(
            features.role_inputs
            or features.mass_assignment
            or features.exposed_roles
            or features.disclosed_paths
            or features.admin_path
        )

    def rule_findings(self, features: VerticalFeatures) -> list[Finding]:
        findings: list[Finding] = []
        if features.role_inputs:
            escalated = features.privileged_inputs and features.admin_served
            cookie_only = all(
                i.location.startswith("cookie.") for i in features.role_inputs
            )
            findings.append(
                Finding(
                    weakness=VAC_ROLE_PARAM,
                    cwe="CWE-565" if cookie_only else "CWE-269",
                    severity=Severity.HIGH if escalated else Severity.MEDIUM,
                    confidence=0.8 if escalated else 0.5,
                    evidence=_input_evidence(features.role_inputs, "Role value")
                    + (
                        [
                            Evidence(
                                location="response.status_code",
                                description=(
                                    "Administrative page served with status "
                                    f"{features.status_code}"
                                ),
                            )
                        ]
                        if escalated
                        else []
                    ),
                    explanation=(
                        "The request carries the user's privilege level in a "
                        "value the client can edit. "
                        + (
                            "With a privileged value the administrative page was "
                            "served, so the server trusts it."
                            if escalated
                            else "If the server trusts it, changing it (e.g. to "
                            "true/admin) grants administrative access."
                        )
                    ),
                    recommendation=(
                        "Keep roles server-side (session or database) and check "
                        "them on every privileged request; never read them from "
                        "cookies, parameters or hidden fields."
                    ),
                )
            )
        if features.mass_assignment:
            findings.append(
                Finding(
                    weakness=VAC_MASS_ASSIGNMENT,
                    cwe="CWE-915",
                    severity=Severity.HIGH
                    if 200 <= features.status_code < 300
                    else Severity.MEDIUM,
                    confidence=0.6 if 200 <= features.status_code < 300 else 0.4,
                    evidence=_input_evidence(features.mass_assignment, "Role field"),
                    explanation=(
                        "An account update request sets a role attribute. If the "
                        "server binds request fields to the user object without an "
                        "allow-list, a user can promote themselves."
                    ),
                    recommendation=(
                        "Bind only an explicit allow-list of editable fields; "
                        "change roles only through an admin-only endpoint."
                    ),
                )
            )
        if features.exposed_roles:
            findings.append(
                Finding(
                    weakness=VAC_ROLE_EXPOSED,
                    cwe="CWE-915",
                    severity=Severity.LOW,
                    confidence=0.4,
                    evidence=marker_evidence(features.exposed_roles, "Role field"),
                    explanation=(
                        "The account update response returns the user's role "
                        "attribute. Resend the update with that field changed to "
                        "check whether it is mass-assignable."
                    ),
                    recommendation=(
                        "Do not bind role attributes from user requests and avoid "
                        "returning internal authorization fields."
                    ),
                )
            )
        if features.disclosed_paths:
            findings.append(
                Finding(
                    weakness=VAC_ADMIN_PATH_DISCLOSED,
                    cwe="CWE-200",
                    severity=Severity.LOW,
                    confidence=0.5,
                    evidence=marker_evidence(features.disclosed_paths, "Admin path"),
                    explanation=(
                        "An administrative path is revealed in robots.txt or in "
                        "client-side script, where every visitor can read it. A "
                        "hidden URL is not access control; request it with a "
                        "low-privileged session."
                    ),
                    recommendation=(
                        "Protect admin functions with server-side role checks and "
                        "do not ship admin URLs to non-admin users."
                    ),
                )
            )
        if features.account_records >= 3 and not features.admin_path:
            # Đo được trên Juice Shop: /api/Users và /rest/user/authentication-details
            # trả danh bạ 24 tài khoản cho token của một customer. Tên path không
            # có chữ "admin" nên luật dựa trên tên path không bao giờ thấy.
            # Giá phải trả: một administrator tự liệt kê người dùng cũng nhận
            # đúng response này, nên mức confidence để ở 0,5 và bước xác nhận là
            # so cùng endpoint giữa hai vai trò (đường sequence).
            findings.append(
                Finding(
                    weakness=VAC_ADMIN_REACHABLE,
                    cwe="CWE-285",
                    severity=Severity.HIGH,
                    confidence=0.5,
                    evidence=[
                        Evidence(
                            location="response.body",
                            description=(
                                f"{features.account_records} account records returned "
                                "(email/username/role fields for several identities)"
                            ),
                        ),
                        Evidence(
                            location="request.url",
                            description=f"from a path with no admin marker: {features.status_code}",
                        ),
                    ],
                    explanation=(
                        "The response lists the identities of several accounts, which "
                        "is administrative output no matter what the path is called. "
                        "Confirm by replaying the same request with an ordinary and "
                        "with an administrative session: if both succeed, the check "
                        "is missing."
                    ),
                    recommendation=(
                        "Authorise this endpoint by role server-side and return only "
                        "the caller's own record to non-administrators."
                    ),
                )
            )
        if features.url_overrides and features.admin_served:
            findings.append(
                Finding(
                    weakness=VAC_URL_OVERRIDE,
                    cwe="CWE-284",
                    severity=Severity.MEDIUM,
                    confidence=0.6,
                    evidence=marker_evidence(features.url_overrides, "Override header"),
                    explanation=(
                        "The request names an admin path in X-Original-URL / "
                        "X-Rewrite-URL and was answered with a page, not a block. "
                        "A front-end check on the request line may be bypassed by "
                        "the back end routing on this header."
                    ),
                    recommendation=(
                        "Strip X-Original-URL / X-Rewrite-URL at the edge and "
                        "enforce access control in the application on the "
                        "routed path."
                    ),
                )
            )
        elif features.admin_served and features.low_privilege:
            findings.append(
                Finding(
                    weakness=VAC_ADMIN_REACHABLE,
                    cwe="CWE-285",
                    severity=Severity.HIGH,
                    confidence=0.6,
                    evidence=[
                        Evidence(
                            location="response.status_code",
                            description=(
                                f"Admin path answered with {features.status_code}"
                            ),
                        )
                    ]
                    + [
                        Evidence(location="request.headers", description=reason)
                        for reason in features.low_privilege[:3]
                    ],
                    explanation=(
                        "An administrative page was served to a request that "
                        "carries no admin identity, so the function is not "
                        "protected by a role check."
                    ),
                    recommendation=(
                        "Deny by default: require an authenticated admin role on "
                        "every administrative route and API."
                    ),
                )
            )
        return findings

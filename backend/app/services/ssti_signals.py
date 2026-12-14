"""Facts the SSTI rule reads from a captured transaction.

Parameter names come from plan/blog_ssti_ahihi.md. A technology hint is only
a string that already appears in headers or the body. Payload text is not a
technology.
"""

from __future__ import annotations

import os

from app.domain.models.http_transaction import HttpResponseData

SSTI_PARAMETER_NAMES = frozenset(
    {
        "template",
        "tmpl",
        "content",
        "body",
        "message",
        "msg",
        "preview",
        "preview_template",
        "email",
        "email_body",
        "subject",
        "html",
        "markup",
        "text",
        "description",
        "bio",
        "comment",
        "note",
        "page",
        "view",
        "layout",
        "theme",
        "format",
        "name",
        "q",
        "search",
        "title",
    }
)

_ENGINE_NEEDLES = (
    ("Jinja2", ("jinja2", "werkzeug")),
    ("Flask", ("flask",)),
    ("Twig", ("twig",)),
    ("Symfony", ("symfony",)),
    ("PHP", ("php/",)),
    ("FreeMarker", ("freemarker",)),
    ("ERB", ("erb template", "engine:erb")),
    ("Smarty", ("smarty",)),
    ("Tornado", ("tornado",)),
    ("Django", ("django",)),
)

# First match wins. PHP is visible technology, not an SSTI engine family.
_ENGINE_FAMILIES = (
    ("Jinja2", ("jinja2", "flask", "werkzeug"), ("polyglot", "brace_multiply")),
    ("Twig", ("twig",), ("polyglot", "brace_multiply")),
    ("Symfony", ("symfony",), ("polyglot", "brace_multiply")),
    ("FreeMarker", ("freemarker",), ("polyglot", "dollar_multiply")),
    ("ERB", ("erb template", "engine:erb"), ("polyglot", "erb_multiply")),
    ("Smarty", ("smarty",), ("polyglot", "smarty_multiply")),
    ("Tornado", ("tornado",), ("polyglot", "tornado_breakout")),
    ("Django", ("django",), ("polyglot", "django_widthratio")),
)

MATH_PAYLOADS = {
    "brace_multiply": ("{{7*7}}", ("49",)),
    "brace_string_multiply": ("{{7*'7'}}", ("7777777", "49")),
    "dollar_multiply": ("${7*7}", ("49",)),
    "erb_multiply": ("<%= 7*7 %>", ("49",)),
    "smarty_multiply": ("{7*7}", ("49",)),
    "tornado_breakout": ("user.name}}{{7*7}}", ("49}}",)),
    "django_widthratio": ("{% widthratio 7 1 7 %}", ("49",)),
}


def header_text(response: HttpResponseData | None) -> str:
    if response is None:
        return ""
    lines = [f"{name}: {value}" for name, value in response.headers.items()]
    if response.header_entries:
        lines.extend(f"{item.name}: {item.value}" for item in response.header_entries)
    return "\n".join(lines)


def engine_family(
    response: HttpResponseData | None, *extra: str
) -> tuple[str, tuple[str, ...]] | None:
    """Return the first SSTI engine named in the response, plus its probe ids."""
    parts = [header_text(response)]
    if response is not None:
        parts.append(response.body or "")
    parts.extend(extra)
    haystack = "\n".join(parts).lower()
    for label, needles, probe_ids in _ENGINE_FAMILIES:
        if any(needle in haystack for needle in needles):
            return label, probe_ids
    return None


def technology_hint(response: HttpResponseData | None) -> str:
    """Engine names visible in the captured response, not from a probe."""
    if response is None:
        return ""
    haystack = f"{header_text(response)}\n{response.body or ''}".lower()
    found: list[str] = []
    for label, needles in _ENGINE_NEEDLES:
        if any(needle in haystack for needle in needles):
            found.append(label)
    return ", ".join(found)


def suggest_opened_family(
    hints, *, xss_enabled: bool, ssti_param: bool, hint: str
) -> str | None:
    """Pick a test from the rules that matched this request only."""
    opened: list[str] = []
    if xss_enabled:
        opened.append("xss")
    families = {item.family for item in hints}
    if "ssti" in families or (hint and ssti_param):
        opened.append("ssti")
    if "os_command_injection" in families:
        opened.append("os_command_injection")
    if "xxe" in families:
        opened.append("xxe")
    if "authentication_logic" in families:
        opened.append("authentication_logic")
    if "jwt_oauth" in families:
        opened.append("jwt_oauth")
    if "authorization_logic" in families:
        opened.append("authorization_logic")
    if "context_access_control" in families:
        opened.append("context_access_control")
    if (
        hint
        and "ssti" in opened
        and "authorization_logic" not in opened
        and "context_access_control" not in opened
        and "authentication_logic" not in opened
        and "jwt_oauth" not in opened
    ):
        return "ssti"
    for family in (
        "context_access_control",
        "authorization_logic",
        "jwt_oauth",
        "authentication_logic",
        "xxe",
        "ssti",
        "os_command_injection",
        "xss",
    ):
        if family in opened:
            return family
    return None


def suggest_family(*, xss_enabled: bool, ssti_param: bool, hint: str) -> str | None:
    if hint and (ssti_param or not xss_enabled):
        return "ssti"
    if xss_enabled:
        return "xss"
    if ssti_param:
        return "ssti"
    return None


def choose_family_with_model(
    client, prompt: str, choices: tuple[str, ...] = ("xss", "ssti")
) -> str | None:
    """One triage decision. Pytest keeps the deterministic suggestion."""
    if os.getenv("PYTEST_CURRENT_TEST"):
        return None
    schema = {
        "type": "object",
        "properties": {
            "family": {"type": "string", "enum": list(choices)},
            "reason": {"type": "string"},
        },
        "required": ["family", "reason"],
    }
    try:
        raw = client.generate_with_schema(prompt, schema)
    except Exception:
        return None
    import json

    try:
        family = json.loads(raw).get("family")
    except (TypeError, ValueError):
        return None
    if family in choices:
        return family
    return None

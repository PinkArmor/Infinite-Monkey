"""Local labs and the PortSwigger labs named in plan/ssti_portswigger.md.

A matched PortSwigger request uses that lab's arithmetic probe. The notes
also describe a shell command and a framework secret. Those strings are not
lab payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

Location = Literal["query", "form"]
NOTES_PATH = Path(__file__).resolve().parents[3] / "plan" / "blog_ssti_ahihi.md"


@dataclass(frozen=True)
class SstiLabEntry:
    lab_id: str
    title: str
    parameter: str
    location: Location
    payload: str
    probe_id: str
    path: str


LABS: tuple[SstiLabEntry, ...] = (
    SstiLabEntry(
        "jinja2",
        "Jinja2 brace arithmetic",
        "message",
        "query",
        "{{7*7}}",
        "brace_multiply",
        "/ssti/jinja",
    ),
    SstiLabEntry(
        "twig",
        "Twig brace arithmetic",
        "content",
        "query",
        "{{7*7}}",
        "brace_multiply",
        "/ssti/twig",
    ),
    SstiLabEntry(
        "freemarker",
        "FreeMarker dollar arithmetic",
        "template",
        "query",
        "${7*7}",
        "dollar_multiply",
        "/ssti/freemarker",
    ),
    SstiLabEntry(
        "erb",
        "ERB arithmetic",
        "preview",
        "query",
        "<%= 7*7 %>",
        "erb_multiply",
        "/ssti/erb",
    ),
    SstiLabEntry(
        "smarty",
        "Smarty arithmetic",
        "body",
        "query",
        "{7*7}",
        "smarty_multiply",
        "/ssti/smarty",
    ),
)


def notes_path() -> Path:
    return NOTES_PATH


def labs() -> tuple[SstiLabEntry, ...]:
    return LABS


def match_lab(url: str) -> SstiLabEntry | None:
    path = urlsplit(url).path.rstrip("/") or "/"
    for lab in LABS:
        if path == lab.path:
            return lab
    return None


@dataclass(frozen=True)
class PortswiggerSstiLab:
    lab_id: str
    title: str
    parameter: str
    location: Location
    payload: str
    probe_id: str
    engine: str
    marker: str
    follow_posts: bool = False
    identify_only: bool = False


PORTSWIGGER_LABS: tuple[PortswiggerSstiLab, ...] = (
    PortswiggerSstiLab(
        "academy_erb",
        "Basic server-side template injection",
        "message",
        "query",
        "<%= 7*7 %>",
        "erb_multiply",
        "ERB",
        "49",
    ),
    PortswiggerSstiLab(
        "academy_tornado",
        "Basic server-side template injection (code context)",
        "blog-post-author-display",
        "form",
        "user.name}}{{7*7}}",
        "tornado_breakout",
        "Tornado",
        "49}}",
        follow_posts=True,
    ),
    PortswiggerSstiLab(
        "academy_freemarker",
        "Server-side template injection using documentation",
        "template",
        "form",
        "${7*7}",
        "dollar_multiply",
        "FreeMarker",
        "49",
    ),
    PortswiggerSstiLab(
        "academy_django",
        (
            "Server-side template injection with information disclosure "
            "via user-supplied objects"
        ),
        "template",
        "form",
        "${{<%[%'\"}}%\\",
        "polyglot",
        "Django",
        "",
        identify_only=True,
    ),
)


def match_portswigger(url: str, body: str, response: str) -> PortswiggerSstiLab | None:
    """Match the request the user sent. Login stays outside the tool."""
    path = urlsplit(url).path.rstrip("/") or "/"
    if path.startswith("/ssti/"):
        return None
    query = urlsplit(url).query.lower()
    request_body = body or ""
    response_l = (response or "").lower()
    by_id = {item.lab_id: item for item in PORTSWIGGER_LABS}
    if (
        path.endswith("/my-account/change-blog-post-author-display")
        or "blog-post-author-display=" in request_body
    ):
        return by_id["academy_tornado"]
    if path.endswith("/product/template"):
        if "django" in response_l:
            return by_id["academy_django"]
        if "freemarker" in response_l or "${" in request_body:
            return by_id["academy_freemarker"]
        return None
    if "message=" in query and "out of stock" in f"{query} {response_l}":
        return by_id["academy_erb"]
    return None

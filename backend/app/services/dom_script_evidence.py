"""DOM XSS sink text from an inline script or a same-origin script file.

PortSwigger DOM labs keep the source and sink in the page, or in a file such
as resources/js/searchResults.js. The HTML response often only names that file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from app.domain.models.finding import Evidence, Finding, Severity

_SCRIPT = re.compile(r"(?is)<script\b([^>]*)>(.*?)</script>")
_SRC = re.compile(r"""(?i)\bsrc\s*=\s*(['"])(.*?)\1""")
_SINK = (
    ("eval", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("document.write", re.compile(r"document\.write", re.IGNORECASE)),
    ("innerHTML", re.compile(r"\.innerHTML", re.IGNORECASE)),
    ("outerHTML", re.compile(r"\.outerHTML", re.IGNORECASE)),
    ("attr", re.compile(r"\.attr\s*\(", re.IGNORECASE)),
)
_SOURCE = (
    ("window.location.search", re.compile(r"location\.search", re.IGNORECASE)),
    ("URLSearchParams", re.compile(r"URLSearchParams", re.IGNORECASE)),
    ("responseText", re.compile(r"responseText", re.IGNORECASE)),
    ("ng-app", re.compile(r"\bng-app\b", re.IGNORECASE)),
)
_LIBRARY = re.compile(
    r"(?i)(?:^|/)(?:jquery|angular|labheader|academylabheader|prototype|"
    r"react|vue|polyfill|analytics)[^/]*\.js$"
)
_NG_APP = re.compile(r"(?is)<[^>]*\bng-app\b[^>]*>")
_MAX_SCRIPT_CHARS = 12000


@dataclass(frozen=True)
class DomScript:
    location: str
    sink: str
    source: str
    body: str


def fetch_script(url: str) -> str | None:
    """GET one same-origin lab script. Unit-test hosts are not contacted."""
    host = (urlsplit(url).hostname or "").lower()
    if host.endswith(".test") or host in {"localhost", "127.0.0.1"}:
        return None
    try:
        response = httpx.get(
            url,
            timeout=4.0,
            follow_redirects=False,
            headers={"User-Agent": "InfiniteMonkey"},
        )
    except httpx.HTTPError:
        return None
    if response.status_code != 200:
        return None
    return response.text[:_MAX_SCRIPT_CHARS]


def collect_dom_scripts(
    html: str,
    page_url: str,
    fetch=None,
) -> tuple[DomScript, ...]:
    getter = fetch_script if fetch is None else fetch
    """Inline DOM sinks, Angular ng-app, and same-origin sink script files."""
    text = html or ""
    found: list[DomScript] = []
    seen: set[str] = set()
    for match in _SCRIPT.finditer(text):
        attrs, body = match.group(1), match.group(2)
        src_match = _SRC.search(attrs or "")
        if src_match:
            _add_external(found, seen, page_url, src_match.group(2), getter)
            continue
        script = _from_text("inline", body)
        if script is not None and script.location not in seen:
            seen.add(script.location)
            found.append(script)
    angular = _NG_APP.search(text)
    if angular and "script:inline:ng-app" not in seen:
        found.append(
            DomScript(
                "script:inline:ng-app",
                "AngularJS ng-app",
                "search query rendered inside the Angular template",
                angular.group(0).strip(),
            )
        )
    return tuple(found)


def enrich_dom_scripts(
    findings: list[Finding],
    html: str,
    page_url: str,
    fetch=None,
) -> list[Finding]:
    """Attach DOM script evidence without dropping the search finding."""
    scripts = collect_dom_scripts(html, page_url, fetch)
    if not scripts:
        return findings
    findings.extend(_finding(item) for item in scripts)
    return findings


def _add_external(found, seen, page_url: str, src: str, fetch) -> None:
    url = _script_url(page_url, src)
    if url is None or url in seen or _LIBRARY.search(urlsplit(url).path or ""):
        return
    seen.add(url)
    body = fetch(url) if fetch is not None else None
    script = _from_text(url, body or "")
    if script is None:
        if not _named_dom_file(url):
            return
        script = DomScript(
            f"script:{url}",
            "external script",
            "location.search or responseText",
            (
                f"{url}\nThe script file was not retrieved. "
                "Open this URL from the site map."
            ),
        )
    found.append(script)


def _from_text(label: str, text: str) -> DomScript | None:
    if not text or not text.strip():
        return None
    sink = _first(_SINK, text)
    source = _first(_SOURCE, text)
    if sink is None or source is None:
        return None
    location = label if label.startswith("script:") else f"script:{label}"
    return DomScript(location, sink, source, text.strip()[:_MAX_SCRIPT_CHARS])


def _finding(script: DomScript) -> Finding:
    name = script.location.removeprefix("script:")
    file_name = name.rsplit("/", 1)[-1]
    weakness = (
        f"DOM Sink {file_name}"
        if file_name.endswith(".js")
        else f"DOM Sink {script.sink}"
    )
    return Finding(
        weakness=weakness,
        cwe="CWE-79",
        severity=Severity.INFO,
        confidence=0.55,
        evidence=[_evidence(script)],
        explanation=(
            f"The page source {script.source} reaches the {script.sink} sink. "
            "This is separate from the reflected-input finding."
        ),
        recommendation=(
            "On an authorized target, confirm this sink in the browser "
            "before treating the reflection as XSS."
        ),
    )


def _evidence(script: DomScript) -> Evidence:
    return Evidence(
        location=script.location,
        description=(f"Sink: {script.sink}\nSource: {script.source}\n\n{script.body}"),
    )


def _script_url(page_url: str, src: str) -> str | None:
    if not page_url or not src or src.lower().startswith(("javascript:", "data:")):
        return None
    absolute = urljoin(page_url, src)
    page = urlsplit(page_url)
    script = urlsplit(absolute)
    if script.scheme not in {"http", "https"}:
        return None
    if (script.hostname or "").lower() != (page.hostname or "").lower():
        return None
    if not (script.path or "").lower().endswith(".js"):
        return None
    return absolute


def _named_dom_file(url: str) -> bool:
    name = (urlsplit(url).path or "").rsplit("/", 1)[-1].lower()
    return "searchresults" in name or "loadcomments" in name


def _first(pairs, text: str) -> str | None:
    for name, pattern in pairs:
        if pattern.search(text):
            return name
    return None

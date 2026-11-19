"""Findings for query parameters that exist only in a response script."""

from app.domain.models.finding import Evidence, Finding, Severity
from app.services.response_form_inputs import parse_response_forms
from app.services.xss_lab_sheet import (
    dom_source_excerpt,
    hidden_added_parameter,
    match_static,
)


def stored_comment_finding(html: str) -> Finding | None:
    """A blog comment form is a stored input, not a reflected or DOM sink."""
    fields = parse_response_forms(html or "", "https://lab.local/")
    by_name = {field.name.lower(): field for field in fields}
    if "comment" not in by_name:
        return None
    shown = [
        by_name[name]
        for name in ("comment", "website", "name", "email")
        if name in by_name
    ]
    lines = [
        f"Form field: {field.name}\nControl: {field.control}\n{field.excerpt}".strip()
        for field in shown
    ]
    return Finding(
        weakness="Stored Comment Form",
        cwe="CWE-79",
        severity=Severity.INFO,
        confidence=0.45,
        evidence=[
            Evidence(location="response.form", description=line) for line in lines
        ],
        explanation=(
            "This page accepts a comment that is stored and shown later. "
            "The path word and a short numeric post id are not XSS inputs. "
            "This is not a DOM XSS sink."
        ),
        recommendation=(
            "On an authorized target, submit the comment and website fields, "
            "then analyze the post page that renders them."
        ),
    )


def hidden_parameter_finding(html: str, request_names: set[str]) -> Finding | None:
    """Report storeId or returnPath when the page script names it."""
    lab = hidden_added_parameter(html or "")
    if lab is None:
        return None
    excerpt = dom_source_excerpt(html or "", lab.parameter) or ""
    absent = lab.parameter not in request_names
    where = (
        f"{lab.parameter} is not in the request. "
        if absent
        else f"{lab.parameter} is not a visible page control. "
    )
    script = excerpt or f".get('{lab.parameter}')"
    return Finding(
        weakness=f"Hidden DOM Parameter {lab.parameter}",
        cwe="CWE-79",
        severity=Severity.INFO,
        confidence=0.6,
        evidence=[
            Evidence(
                location="response.body",
                description=(
                    f"{where}The response script reads it from the URL and "
                    f"writes it in the browser:\n{script}"
                ),
            )
        ],
        explanation=(
            f"The parameter {lab.parameter} appears in the response HTML, not "
            f"as a form field. {where}Probe {lab.parameter} with the lab payload."
        ),
        recommendation=(
            f"On an authorized target, add {lab.parameter} to the query and "
            "confirm execution in the browser."
        ),
    )


def dom_script_finding(html: str, inputs: list[tuple[str, str]]) -> Finding | None:
    """Report a DOM sink when the parameter value is absent from the HTTP body.

    Reflected DOM XSS keeps search in the URL and evaluates it from
    searchResults.js. The page HTML does not echo the search text, so the
    reflection analyzer has nothing to show.
    """
    lab = match_static(html or "")
    if lab is None or lab.add_parameter:
        return None
    value = next((item for name, item in inputs if name == lab.parameter), None)
    if value is None or (value and value in (html or "")):
        return None
    excerpt = dom_source_excerpt(html or "", lab.parameter) or ""
    if not excerpt:
        return None
    return Finding(
        weakness=f"DOM Sink {lab.parameter}",
        cwe="CWE-79",
        severity=Severity.INFO,
        confidence=0.6,
        evidence=[
            Evidence(
                location="response.body",
                description=(
                    f"{lab.parameter} is not echoed in the HTTP body. The "
                    "response script reads it from the URL and writes it in "
                    f"the browser:\n{excerpt}"
                ),
            )
        ],
        explanation=(
            f"The parameter {lab.parameter} is handled in the browser. This "
            "response does not contain its value, so reflected-XSS analysis "
            f"has no HTTP reflection to score. Script evidence: {excerpt}"
        ),
        recommendation=(
            f"On an authorized target, probe {lab.parameter} and confirm "
            "execution in the browser."
        ),
    )

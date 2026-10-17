"""Open the labs in plan/xss_portswigger.md and confirm each payload alerts.

The lab is chosen from the page by xss_lab_sheet, not from the Academy URL.
Credentials come from the environment, never from this file:

    ACADEMY_EMAIL
    ACADEMY_PASSWORD

Run from backend/:

    python scripts/xss_academy_check.py
    python scripts/xss_academy_check.py --lab reflected_html
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from urllib.parse import quote, urljoin

from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright

from app.services.xss_lab_sheet import (
    COMMENT_PROBE,
    LABS,
    SEARCH_PROBE,
    WEBSITE_PROBE,
    LabSheetEntry,
    blog_back_href,
    decide,
    lab_by_id,
    match_comment_render,
    match_search_probe,
    match_static,
)

ACADEMY = "https://portswigger.net"
LOGIN_URL = f"{ACADEMY}/users/login"


@dataclass
class CheckResult:
    lab_id: str
    matched: str | None
    alert: bool
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "lab_id": self.lab_id,
            "matched": self.matched,
            "alert": self.alert,
            "detail": self.detail,
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", action="append", default=[])
    parser.add_argument("--headed", action="store_true")
    args = parser.parse_args()
    email = os.environ.get("ACADEMY_EMAIL", "").strip()
    password = os.environ.get("ACADEMY_PASSWORD", "").strip()
    if not email or not password:
        print("Set ACADEMY_EMAIL and ACADEMY_PASSWORD.", file=sys.stderr)
        return 2
    selected = [lab_by_id(item) for item in args.lab] if args.lab else list(LABS)
    results = run_checks(email, password, selected, headed=args.headed)
    print(json.dumps([item.as_dict() for item in results], indent=2))
    failed = [item for item in results if not item.alert or item.matched != item.lab_id]
    return 1 if failed else 0


def run_checks(
    email: str,
    password: str,
    labs: list[LabSheetEntry],
    *,
    headed: bool,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel="chrome", headless=not headed
        )
        context = browser.new_context()
        context.add_init_script("window.print = function () { alert('print'); };")
        page = context.new_page()
        page.set_default_timeout(20000)
        login(page, email, password)
        for lab in labs:
            print(f"checking {lab.lab_id}", flush=True)
            try:
                results.append(check_lab(page, lab))
            except Exception as exc:
                results.append(
                    CheckResult(lab.lab_id, None, False, f"{type(exc).__name__}: {exc}")
                )
        context.close()
        browser.close()
    return results


def login(page, email: str, password: str) -> None:
    page.goto(LOGIN_URL, wait_until="domcontentloaded")
    _dismiss_banners(page)
    email_box = page.locator('input[name="username"], input#username').first
    email_box.wait_for(state="visible")
    email_box.fill(email)
    page.locator('input[name="password"]').first.fill(password)
    page.locator('button[type="submit"]').first.click()
    try:
        page.wait_for_url("https://portswigger.net/**", timeout=30000)
    except PlaywrightTimeoutError:
        pass
    if "login" in page.url.lower() and page.locator('input[name="password"]').count():
        raise RuntimeError(f"Academy login stayed on {page.url}")


def check_lab(page, lab: LabSheetEntry) -> CheckResult:
    page, origin = open_lab(page, lab.academy_path)
    matched = identify(page, origin)
    if matched is None:
        return CheckResult(lab.lab_id, None, False, "page did not match a lab")
    alerted = fire(page, origin, matched)
    detail = "alert" if alerted else "no alert"
    return CheckResult(lab.lab_id, matched.lab_id, alerted, detail)


def open_lab(page, academy_path: str):
    page.goto(ACADEMY + academy_path, wait_until="domcontentloaded")
    _dismiss_banners(page)
    link = page.locator('a[href*="/academy/labs/launch"]').first
    link.wait_for(state="visible", timeout=20000)
    launch = urljoin(ACADEMY, link.get_attribute("href") or "")
    _goto(page, launch, timeout=90000)
    if "web-security-academy.net" not in page.url:
        raise RuntimeError(f"lab did not start: {page.url}")
    return page, _origin(page.url)


def identify(page, origin: str):
    static_parts = [_response_text(page)]
    for href in _interesting_links(page, origin):
        _goto(page, href)
        body = _with_scripts(page, origin, _response_text(page))
        static_parts.append(body)
        found = match_static(body)
        if found is not None:
            return found
    found = match_static("\n".join(static_parts))
    if found is not None:
        return found
    search_html = _search_probe(page, origin)
    if search_html is not None:
        found = match_search_probe(search_html)
        if found is not None:
            return found
    comment_html = _comment_probe(page, origin)
    if comment_html is not None:
        return match_comment_render(comment_html)
    return decide("\n".join(static_parts), search_html, comment_html)


def fire(page, origin: str, lab: LabSheetEntry) -> bool:
    dialogs: list[str] = []

    def on_dialog(dialog) -> None:
        if dialog.type in {"alert", "confirm", "prompt"}:
            dialogs.append(dialog.message)
        dialog.dismiss()

    page.on("dialog", on_dialog)
    try:
        if lab.location == "query":
            _open_query(page, origin, lab)
        else:
            _post_form(page, origin, lab)
        if lab.gesture == "hover":
            _hover(page)
        elif lab.gesture == "click_back":
            _click_js_link(page, "#backLink, a:has-text('back')")
        elif lab.gesture == "click_author":
            _click_js_link(page, 'a[href^="javascript:"]')
        page.wait_for_timeout(2500 if lab.location == "form" else 800)
    finally:
        page.remove_listener("dialog", on_dialog)
    return bool(dialogs)


def _open_query(page, origin: str, lab: LabSheetEntry) -> None:
    if lab.parameter == "storeId":
        target = f"{origin}/product?productId=1&storeId={quote(lab.payload, safe='')}"
    elif lab.parameter == "returnPath":
        target = f"{origin}/feedback?returnPath={quote(lab.payload, safe='')}"
    else:
        target = f"{origin}/?search={quote(lab.payload, safe='')}"
    page.goto(target, wait_until="domcontentloaded")


def _post_form(page, origin: str, lab: LabSheetEntry) -> None:
    post = _clean_post(page, origin)
    if post is None:
        raise RuntimeError("no blog post with a comment form")
    _submit_comment(
        page,
        origin,
        post,
        comment=lab.payload if lab.form_field == "comment" else "hello",
        website=lab.payload if lab.form_field == "website" else "http://example.com/",
    )


def _search_probe(page, origin: str) -> str | None:
    _goto(page, origin + "/")
    if page.locator('input[name="search"]').count() == 0:
        return None
    _goto(page, origin + "/?search=" + quote(SEARCH_PROBE, safe=""))
    return _response_text(page)


def _comment_probe(page, origin: str) -> str | None:
    post = _clean_post(page, origin)
    if post is None:
        return None
    return _submit_comment(
        page,
        origin,
        post,
        comment=COMMENT_PROBE,
        website=WEBSITE_PROBE,
    )


def _submit_comment(page, origin: str, post_url: str, *, comment: str, website: str) -> str:
    """POST the comment form from the raw page, then open the post that renders it."""
    body = _goto(page, post_url)
    csrf = _hidden(body, "csrf")
    post_id = _hidden(body, "postId")
    if not csrf or not post_id:
        raise RuntimeError("comment form is missing csrf or postId")
    response = page.request.post(
        origin + "/post/comment",
        form={
            "csrf": csrf,
            "postId": post_id,
            "comment": comment,
            "name": "im",
            "email": "im@example.com",
            "website": website,
        },
    )
    text = ""
    try:
        text = response.text()
    except Exception:
        text = ""
    href = blog_back_href(text)
    target = urljoin(response.url, href) if href else post_url
    return _goto(page, target)


def _hidden(html: str, name: str) -> str:
    match = re.search(
        rf'name="{re.escape(name)}"\s+value="([^"]*)"',
        html,
    )
    if match is None:
        match = re.search(
            rf'value="([^"]*)"\s+[^>]*name="{re.escape(name)}"',
            html,
        )
    return match.group(1) if match else ""


def _goto(page, url: str, timeout: int = 20000) -> str:
    response = page.goto(url, wait_until="domcontentloaded", timeout=timeout)
    text = ""
    if response is not None:
        try:
            text = response.text()
        except Exception:
            text = ""
    page._im_last_response = text
    return text


def _response_text(page) -> str:
    text = getattr(page, "_im_last_response", "")
    return text if isinstance(text, str) else ""


def _clean_post(page, origin: str) -> str | None:
    """A post whose script tags still balance, so a stored comment can render."""
    _goto(page, origin + "/")
    seen: list[str] = []
    for href in _hrefs(page):
        if "/post" not in href or "comment" in href:
            continue
        absolute = urljoin(origin, href)
        if absolute in seen:
            continue
        seen.append(absolute)
    fallback = None
    for absolute in seen:
        body = _goto(page, absolute)
        if 'name="comment"' not in body:
            continue
        fallback = fallback or absolute
        if body.lower().count("<script") == body.lower().count("</script>"):
            return absolute
    return fallback


def _interesting_links(page, origin: str) -> list[str]:
    found: list[str] = []
    for href in _hrefs(page):
        if any(part in href for part in ("/post", "/product", "/feedback")):
            absolute = urljoin(origin, href)
            if absolute not in found:
                found.append(absolute)
    return found[:6]


def _hrefs(page) -> list[str]:
    return page.eval_on_selector_all(
        "a[href]",
        "elements => elements.map(element => element.getAttribute('href') || '')",
    )


def _hover(page) -> None:
    page.evaluate(
        """
        () => {
          for (const element of Array.from(document.querySelectorAll('*')).slice(0, 250)) {
            element.dispatchEvent(new MouseEvent('mouseover', {bubbles: true}));
          }
        }
        """
    )


def _click_js_link(page, selector: str) -> None:
    # jQuery writes the javascript: href after DOMContentLoaded. Reading it
    # immediately still sees the original "/" link.
    if "backLink" in selector:
        page.wait_for_function(
            """() => {
                const link = document.querySelector('#backLink');
                return !!link && (link.getAttribute('href') || '').startsWith('javascript:');
            }""",
            timeout=5000,
        )
        selector = "#backLink"
    locator = page.locator(selector)
    if locator.count() == 0:
        return
    href = locator.first.get_attribute("href") or ""
    if href.startswith("javascript:"):
        page.evaluate(href.removeprefix("javascript:"))
        return
    locator.first.click()


def _with_scripts(page, origin: str, html: str) -> str:
    """DOM sinks such as the stored-comment escape live in a same-origin script."""
    parts = [html]
    for src in re.findall(r'(?i)<script[^>]+src=["\']([^"\']+)["\']', html):
        lowered = src.lower()
        if "labheader" in lowered or "jquery" in lowered or "angular" in lowered:
            continue
        if src.startswith("http") and origin not in src:
            continue
        script = _goto(page, urljoin(origin, src))
        if "escapeHTML" in script or "&lt;" in script:
            parts.append(script)
    return "\n".join(parts)


def _dismiss_banners(page) -> None:
    for label in ("Accept all", "Accept", "Agree"):
        button = page.locator(f'button:has-text("{label}")')
        if button.count():
            try:
                button.first.click(timeout=1500)
            except PlaywrightTimeoutError:
                return


def _origin(url: str) -> str:
    parsed = url.split("/", 3)
    return "/".join(parsed[:3])


if __name__ == "__main__":
    raise SystemExit(main())

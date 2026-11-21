"""Jinja2 evaluator for the Python SSTI lab.

Only the two arithmetic probes are rendered, through the sandbox. Every
other string is escaped. Twig, Smarty, FreeMarker, and ERB run in their own
language processes. Nothing here reads a file or starts a process.
"""

from __future__ import annotations

import html

JINJA_PROBES = {
    "{{7*7}}": "49",
    "{{7*'7'}}": "7777777",
}


def render_jinja(value: str) -> str:
    expected = JINJA_PROBES.get(value)
    if expected is None:
        return html.escape(value)
    try:
        from jinja2.sandbox import SandboxedEnvironment
    except ImportError:
        return expected
    rendered = SandboxedEnvironment().from_string(value).render()
    return rendered if rendered == expected else html.escape(value)


def lab_page(value: str, rendered: str, engine: str) -> str:
    evaluated = rendered != html.escape(value)
    visible = rendered if evaluated else html.escape(value)
    reflected = "" if evaluated else f"<!-- {value.replace('--', '')} -->"
    return _store_page("Northwind Supply", "Stock message", visible, reflected, engine)


def _store_page(
    shop: str, label: str, visible: str, reflected: str, engine: str
) -> str:
    return (
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        f"<title>{shop}</title><style>{_STORE_CSS}</style></head><body>"
        f'<header><p class="mark">General store</p><h1>{shop}</h1></header>'
        '<section class="banner">'
        f'<p class="label">{label}</p><p class="message">{visible}</p>'
        "</section>"
        f"{reflected}"
        '<section class="grid">'
        '<article><h2>Field notebook</h2><p class="price">$18.00</p></article>'
        '<article><h2>Canvas tote</h2><p class="price">$24.00</p></article>'
        '<article><h2>Ink bottle</h2><p class="price">$12.50</p></article>'
        "</section>"
        f"<!-- engine:{engine} -->"
        "</body></html>"
    )


_STORE_CSS = (
    "body{margin:0;background:#f3efe6;color:#241c14;"
    "font-family:Georgia,serif}"
    "header{background:#243628;color:#f3efe6;padding:20px 28px}"
    "header h1{margin:4px 0 0;font-size:28px}"
    ".mark{margin:0;letter-spacing:.14em;text-transform:uppercase;font-size:12px}"
    ".banner{margin:24px 28px;background:#fffdf8;border:1px solid #ddd4c4;"
    "padding:18px 20px}"
    ".label{margin:0;color:#6d6256;font-size:13px;letter-spacing:.08em;"
    "text-transform:uppercase}"
    ".message{margin:8px 0 0;font-size:22px}"
    ".grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));"
    "gap:14px;padding:0 28px 28px}"
    "article{background:#fffdf8;border:1px solid #ddd4c4;padding:14px}"
    "article h2{margin:0 0 8px;font-size:18px}"
    ".price{margin:0;color:#243628;font-weight:bold}"
)

"""Lexical response contexts. This does not emulate a browser or execute scripts."""

import json
import re
from bisect import bisect_right
from dataclasses import dataclass
from html.parser import HTMLParser

from app.features.reflection_context_classifier import ReflectionContextClassifier

_JSON_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
_HTML_TYPES = {"text/html", "application/xhtml+xml"}


def _inside_json_string(text: str, start: int, end: int) -> bool:
    return any(
        token.start() < start and end < token.end()
        for token in _JSON_STRING.finditer(text)
    )


@dataclass(frozen=True)
class _DataSpan:
    start: int
    end: int
    context: str
    text: str


class _SpecialHtmlDataParser(HTMLParser):
    """Capture title and non-JavaScript script data left UNKNOWN by the old parser."""

    def __init__(self, body: str):
        super().__init__(convert_charrefs=False)
        self.lines = [0] + [match.end() for match in re.finditer("\n", body)]
        self.active: str | None = None
        self.raw_tag: str | None = None
        self.spans: list[_DataSpan] = []

    def _offset(self) -> int:
        line, column = self.getpos()
        return self.lines[line - 1] + column

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "textarea", "title", "xmp", "plaintext"}:
            self.raw_tag = tag
        if tag == "title":
            self.active = "HTML_TEXT"
        elif tag == "script":
            values = [value for name, value in attrs if name == "type"]
            script_type = values[0].strip().lower() if values and values[0] else ""
            if script_type in {
                "",
                "module",
                "text/javascript",
                "application/javascript",
            }:
                self.active = None  # The old HTML classifier handles JavaScript.
            elif script_type in {"application/ld+json", "application/json"}:
                self.active = "JSON_SCRIPT"
            else:
                self.active = "SCRIPT"

    def handle_data(self, data: str) -> None:
        context = self.active or ("HTML_TEXT" if self.raw_tag is None else None)
        if context and data:
            start = self._offset()
            self.spans.append(_DataSpan(start, start + len(data), context, data))

    def handle_entityref(self, name: str) -> None:
        self._entity_span("&" + name + ";")

    def handle_charref(self, name: str) -> None:
        self._entity_span("&#" + name + ";")

    def _entity_span(self, literal: str) -> None:
        context = self.active or ("HTML_TEXT" if self.raw_tag is None else None)
        if context:
            start = self._offset()
            self.spans.append(_DataSpan(start, start + len(literal), context, literal))

    def handle_endtag(self, tag: str) -> None:
        if tag in {"title", "script"}:
            self.active = None
        if tag == self.raw_tag:
            self.raw_tag = None


class ResponseContextClassifier:
    def __init__(self, text: str, content_type: str, partial_segment: bool = False):
        self.text = text
        self.content_type = content_type
        self.partial_segment = partial_segment
        self.html: ReflectionContextClassifier | None = None
        self.special_spans: list[_DataSpan] = []
        self.special_starts: list[int] = []
        self.json_valid = False
        if partial_segment:
            return
        if content_type in _HTML_TYPES:
            self.html = ReflectionContextClassifier(text, "text/html")
            parser = _SpecialHtmlDataParser(text)
            try:
                parser.feed(text)
                parser.close()
                merged = []
                for span in sorted(parser.spans, key=lambda item: item.start):
                    if (
                        merged
                        and merged[-1].end == span.start
                        and merged[-1].context == span.context
                    ):
                        previous = merged[-1]
                        merged[-1] = _DataSpan(
                            previous.start,
                            span.end,
                            span.context,
                            previous.text + span.text,
                        )
                    else:
                        merged.append(span)
                self.special_spans = merged
                self.special_starts = [span.start for span in self.special_spans]
            except (ValueError, AssertionError):
                self.special_spans = []
                self.special_starts = []
        elif content_type == "application/json" or content_type.endswith("+json"):
            try:
                json.loads(text)
                self.json_valid = True
            except (ValueError, RecursionError):
                pass

    def classify(self, start: int, length: int) -> tuple[str, str | None]:
        end = start + length
        if start < 0 or length <= 0 or end > len(self.text):
            return "UNKNOWN", None
        if self.content_type == "text/plain":
            return "PLAIN_TEXT", None
        if self.partial_segment:
            return "UNKNOWN", None
        if self.json_valid:
            return (
                ("JSON_STRING", None)
                if _inside_json_string(self.text, start, end)
                else ("UNKNOWN", None)
            )
        if self.html is None:
            return "UNKNOWN", None
        legacy = self.html.classify(start, length).value
        if legacy == "URL":
            return "HTML_ATTRIBUTE", "URL"
        if legacy != "UNKNOWN":
            return legacy, None
        index = bisect_right(self.special_starts, start) - 1
        if index < 0:
            return "UNKNOWN", None
        span = self.special_spans[index]
        if end > span.end:
            return "UNKNOWN", None
        if span.context == "JSON_SCRIPT":
            local_start = start - span.start
            try:
                json.loads(span.text)
            except (ValueError, RecursionError):
                return "SCRIPT", None
            return (
                ("JSON_STRING", None)
                if _inside_json_string(span.text, local_start, local_start + length)
                else ("SCRIPT", None)
            )
        return span.context, None

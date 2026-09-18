import re
from bisect import bisect_right
from dataclasses import dataclass
from enum import StrEnum
from html.parser import HTMLParser


class ReflectionContext(StrEnum):
    HTML_TEXT = "HTML_TEXT"
    HTML_ATTRIBUTE = "HTML_ATTRIBUTE"
    JAVASCRIPT = "JAVASCRIPT"
    URL = "URL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    context: ReflectionContext


_ATTRIBUTE = re.compile(
    r"""\s+([^\s/=>"'<`]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"'<=`]+)))?"""
)
_URL_ATTRIBUTES = {"href", "src", "action", "formaction", "poster", "cite", "data"}


class _ContextParser(HTMLParser):
    def __init__(self, body: str):
        super().__init__(convert_charrefs=False)
        self.body = body
        self.lines = [0] + [m.end() for m in re.finditer("\n", body)]
        self.spans: list[_Span] = []
        self.raw_tag: str | None = None
        self.script_is_js = False

    def absolute_offset(self) -> int:
        line, column = self.getpos()
        return self.lines[line - 1] + column

    def handle_starttag(self, tag, attrs):
        if self.raw_tag:
            return
        if tag in {
            "script",
            "style",
            "textarea",
            "title",
            "xmp",
            "iframe",
            "noembed",
            "noframes",
            "noscript",
            "plaintext",
        }:
            self.raw_tag = tag
            types = [value for key, value in attrs if key == "type"]
            self.script_is_js = not types or (
                len(types) == 1
                and (types[0] or "").strip().lower()
                in {
                    "",
                    "module",
                    "text/javascript",
                    "application/javascript",
                }
            )
        raw = self.get_starttag_text()
        start = self.absolute_offset()
        tag_match = re.match(r"<[a-zA-Z][^\s/>]*", raw)
        if tag_match is None:
            return
        cursor = tag_match.end()
        spans = []
        while cursor < len(raw):
            if raw[cursor:].strip() in {">", "/>"}:
                break
            match = _ATTRIBUTE.match(raw, cursor)
            if match is None:
                # Ambiguous syntax: discard every attribute classification in this tag.
                return
            name = match.group(1).lower()
            group = next((g for g in (2, 3, 4) if match.group(g) is not None), None)
            if group is not None:
                context = ReflectionContext.HTML_ATTRIBUTE
                if name in _URL_ATTRIBUTES:
                    context = ReflectionContext.URL
                elif name.startswith("on"):
                    context = ReflectionContext.JAVASCRIPT
                elif name in {"style", "srcdoc"}:
                    context = ReflectionContext.UNKNOWN
                spans.append(
                    _Span(start + match.start(group), start + match.end(group), context)
                )
            cursor = match.end()
        self.spans.extend(spans)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == self.raw_tag:
            self.raw_tag = None

    def handle_data(self, data):
        context = ReflectionContext.HTML_TEXT
        if self.raw_tag == "script":
            context = (
                ReflectionContext.JAVASCRIPT
                if self.script_is_js
                else ReflectionContext.UNKNOWN
            )
        elif self.raw_tag or "<" in data:
            context = ReflectionContext.UNKNOWN
        start = self.absolute_offset()
        self.spans.append(_Span(start, start + len(data), context))


class ReflectionContextClassifier:
    """Lexical HTML context, not a browser/JS parser or XSS verdict.

    Offsets always address the original Python string (Unicode code points).
    Comments, syntax, entities and matches crossing a context boundary are UNKNOWN.
    JAVASCRIPT includes script strings/comments; execution is never inferred.
    """

    def __init__(self, body: str, content_type: str):
        self.body = body
        self.spans: list[_Span] = []
        if content_type == "text/html":
            parser = _ContextParser(body)
            try:
                parser.feed(body)
                parser.close()
                self.spans = sorted(parser.spans, key=lambda span: span.start)
            except (ValueError, AssertionError):
                self.spans = []
        self.starts = [span.start for span in self.spans]

    def classify(self, offset: int, length: int) -> ReflectionContext:
        if offset < 0 or length <= 0 or offset + length > len(self.body):
            return ReflectionContext.UNKNOWN
        index = bisect_right(self.starts, offset) - 1
        if index >= 0:
            span = self.spans[index]
            if offset + length <= span.end:
                return span.context
        return ReflectionContext.UNKNOWN

"""Deterministic local HTTP target for the Tài family integration demo.

This server is intentionally vulnerable and must bind to loopback only. It does
not execute payloads, access a database, or make outbound requests; responses
only contain stable markers that the passive analyzers can inspect.
"""

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "InfiniteMonkeyDemo/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/":
            self._html(
                HTTPStatus.OK,
                """<h1>Infinite Monkey - Tài demo target</h1>
                <ul>
                  <li><a href="/product?productId=1">Benign product</a></li>
                  <li><a href="/product?productId=1%27">SQL error case</a></li>
                  <li><a href="/filter?category=Gifts%27%7C%7C1%7C%7C%27">
                    NoSQL case
                  </a></li>
                  <li><a href="/admin">Admin page</a></li>
                  <li><a href="/my-account">Account page</a></li>
                </ul>
                <form method="POST" action="/login">
                  <button type="submit">Start MFA login</button>
                </form>
                <form method="POST" action="/forgot-password">
                  <input name="username" value="wiener">
                  <button type="submit">Request password reset</button>
                </form>""",
            )
            return
        if parsed.path == "/product":
            product_id = query.get("productId", [""])[0]
            if "'" in product_id or '"' in product_id:
                self._text(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    "You have an error in your SQL syntax near productId='1'' (MySQL)",
                )
            else:
                self._html(HTTPStatus.OK, f"<h1>Product {product_id or 'unknown'}</h1>")
            return
        if parsed.path == "/filter":
            category = query.get("category", [""])[0]
            marker = "Unreleased product visible" if "||1||" in category else "Gifts"
            self._html(HTTPStatus.OK, f"<h1>{marker}</h1>")
            return
        if parsed.path == "/admin":
            self._html(
                HTTPStatus.OK,
                "<h1>Administrator panel</h1><a href='/admin/users'>Manage users</a>",
            )
            return
        if parsed.path == "/my-account":
            self._html(
                HTTPStatus.OK,
                "<h1>My account</h1><a href='/logout'>Log out</a>",
            )
            return
        if parsed.path == "/login2":
            # debug=1 plants the one-time code in the page, the single-transaction
            # MFA case; without it the page is only the second-factor prompt.
            if query.get("debug", [""])[0] == "1":
                self._html(
                    HTTPStatus.OK,
                    "<form method='POST'><input name='mfa-code'></form>"
                    "<!-- debug payload: {\"mfa-code\": \"739104\"} -->",
                )
            else:
                self._html(
                    HTTPStatus.OK,
                    "<form method='POST'><input name='mfa-code'></form>",
                )
            return
        self._text(HTTPStatus.NOT_FOUND, "Not found")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        if parsed.path == "/login":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/login2")
            self.send_header("Set-Cookie", "session=preauth-demo; HttpOnly; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parsed.path == "/forgot-password":
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
            self._html(
                HTTPStatus.OK,
                f"Reset requested for {body}. Link: http://{host}/reset?token=123456",
            )
            return
        self._text(HTTPStatus.NOT_FOUND, "Not found")

    def _html(self, status: HTTPStatus, body: str) -> None:
        self._respond(status, "text/html; charset=utf-8", body)

    def _text(self, status: HTTPStatus, body: str) -> None:
        self._respond(status, "text/plain; charset=utf-8", body)

    def _respond(self, status: HTTPStatus, content_type: str, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format_string: str, *args: object) -> None:
        print(f"[demo-target] {self.address_string()} {format_string % args}")


def main() -> None:
    address = ("127.0.0.1", 9000)
    print(f"Tài demo target: http://{address[0]}:{address[1]}")
    ThreadingHTTPServer(address, DemoHandler).serve_forever()


if __name__ == "__main__":
    main()

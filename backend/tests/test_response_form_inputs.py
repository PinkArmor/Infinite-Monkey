import httpx

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.services.response_form_inputs import (
    form_probe,
    generalization_is_reflectable,
    parameter_matches_xss_rule,
    parameter_rule_tags,
    parse_response_forms,
    reflection_candidates,
    should_replace_selected,
)
from app.services.xss_active_service import ActiveHttpSender

BLOG = """
<html><body>
<form action="/post/comment" method="POST">
<input type="hidden" name="csrf" value="tok">
<input type="hidden" name="postId" value="3">
<textarea name="comment"></textarea>
<input type="text" name="name">
<input type="email" name="email">
<input type="text" name="website">
<button type="submit">Post Comment</button>
</form>
</body></html>
"""


def test_response_form_rules_keep_comment_and_drop_id_and_csrf():
    fields = parse_response_forms(BLOG, "https://lab.example/post?postId=3")
    names = [field.name for field in reflection_candidates(fields)]

    assert names[0] == "comment"
    assert "website" in names
    assert "postId" not in names
    assert "csrf" not in names
    assert not parameter_matches_xss_rule("postId")
    assert parameter_rule_tags("postId") == frozenset({"IDENTIFIER_LIKE"})
    assert parameter_rule_tags("keywords") == frozenset()
    assert parameter_matches_xss_rule("search")
    assert parameter_matches_xss_rule("comment")
    assert generalization_is_reflectable({"reflectable": "yes", "tag": "SEARCH_LIKE"})
    assert not generalization_is_reflectable(
        {"reflectable": "yes", "tag": "TOKEN_LIKE"}
    )
    assert not generalization_is_reflectable({"reflectable": "no", "tag": "NONE"})
    assert should_replace_selected("postId", fields)
    assert not should_replace_selected("search", fields)


def test_form_probe_fetches_the_page_that_renders_the_comment():
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url)))
        if request.method == "POST":
            return httpx.Response(
                302,
                headers={"Location": "/post/comment/confirmation"},
            )
        if request.url.path.endswith("/confirmation"):
            return httpx.Response(
                200,
                text='<a href="/post?postId=3">Back to the blog</a>',
                headers={"Content-Type": "text/html"},
            )
        return httpx.Response(
            200,
            text="<p>im-marker&lt;im-x data-im=&quot;marker&quot;&gt;</p>",
            headers={"Content-Type": "text/html"},
        )

    fields = parse_response_forms(BLOG, "http://127.0.0.1:9001/post?postId=3")
    comment = next(field for field in fields if field.name == "comment")
    response = ActiveHttpSender(transport=httpx.MockTransport(handler)).send(
        HttpTransaction.model_validate(
            {
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:9001/post?postId=3",
                    "header_entries": [{"name": "Cookie", "value": "session=abc"}],
                },
                "response": {
                    "status_code": 200,
                    "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                    "body": BLOG,
                },
            }
        ),
        NormalizedInput("postId", "3", InputLocation.QUERY, 1),
        'im-marker<im-x data-im="marker">safe</im-x>',
        form=form_probe(comment, fields),
    )

    assert seen[0][0] == "POST"
    assert seen[0][1].endswith("/post/comment")
    assert seen[-1][0] == "GET"
    assert "postId=3" in seen[-1][1]
    assert response.redirect_hops == 2
    assert "im-marker" in response.body
    assert "comment=im-marker" in response.request_body
    assert "csrf=tok" in response.request_body
    assert "name=im" in response.request_body
    assert "email=im%40example.com" in response.request_body
    assert "website=http%3A%2F%2Fexample.com%2F" in response.request_body


def test_form_probe_refreshes_a_rejected_csrf_token():
    posted: list[str] = []
    form_reads = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            raw = request.content.decode()
            posted.append(raw)
            if "csrf=tok" in raw:
                return httpx.Response(400, text="Invalid CSRF token")
            return httpx.Response(
                302,
                headers={"Location": "/post/comment/confirmation"},
            )
        if request.url.path.endswith("/confirmation"):
            return httpx.Response(
                200,
                text='<a href="/post?postId=3">Back to blog</a>',
            )
        form_reads["count"] += 1
        if form_reads["count"] == 1:
            return httpx.Response(200, text=BLOG.replace("tok", "fresh"))
        return httpx.Response(200, text="<p>im-marker</p>")

    fields = parse_response_forms(BLOG, "http://127.0.0.1:9001/post?postId=3")
    comment = next(field for field in fields if field.name == "comment")
    response = ActiveHttpSender(transport=httpx.MockTransport(handler)).send(
        HttpTransaction.model_validate(
            {
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:9001/post?postId=3",
                    "header_entries": [{"name": "Cookie", "value": "session=abc"}],
                },
                "response": {
                    "status_code": 200,
                    "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                    "body": BLOG,
                },
            }
        ),
        NormalizedInput("postId", "3", InputLocation.QUERY, 1),
        "im-marker",
        form=form_probe(comment, fields),
    )

    assert any("csrf=tok" in item for item in posted)
    assert any("csrf=fresh" in item for item in posted)
    assert "im-marker" in response.body


def test_form_probe_reads_the_original_page_when_the_back_link_is_missing():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.method == "POST":
            return httpx.Response(
                302,
                headers={"Location": "/post/comment/confirmation"},
            )
        if request.url.path.endswith("/confirmation"):
            return httpx.Response(200, text="<p>Thanks</p>")
        return httpx.Response(200, text="<p>im-marker</p>")

    fields = parse_response_forms(BLOG, "http://127.0.0.1:9001/post?postId=3")
    comment = next(field for field in fields if field.name == "comment")
    response = ActiveHttpSender(transport=httpx.MockTransport(handler)).send(
        HttpTransaction.model_validate(
            {
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:9001/post?postId=3",
                    "header_entries": [],
                },
                "response": {
                    "status_code": 200,
                    "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                    "body": BLOG,
                },
            }
        ),
        NormalizedInput("postId", "3", InputLocation.QUERY, 1),
        "im-marker",
        form=form_probe(comment, fields),
    )

    assert seen[-1].endswith("/post?postId=3")
    assert "im-marker" in response.body
    assert response.redirect_hops == 2

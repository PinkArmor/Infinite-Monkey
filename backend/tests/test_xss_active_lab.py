from fastapi.testclient import TestClient

from scripts.xss_active_lab import app

client = TestClient(app)


def test_no_filter_lab_reflects_raw_html_text():
    response = client.get(
        "/xss/html",
        params={"q": '<img src=x onerror="console.log(1)">'},
    )

    assert response.status_code == 200
    assert '<img src=x onerror="console.log(1)">' in response.text


def test_escape_angle_filter_encodes_angle_brackets():
    response = client.get(
        "/xss/filter/escape-angle",
        params={"q": '<img src=x onerror="console.log(1)">'},
    )

    assert response.status_code == 200
    assert response.headers["x-infinite-monkey-transform"] == "escape-angle"
    assert "&lt;img src=x onerror=" in response.text
    assert "<img src=x onerror=" not in response.text


def test_strip_script_filter_leaves_non_script_execution_primitive():
    response = client.get(
        "/xss/filter/strip-script",
        params={
            "q": (
                "<script>alert(1)</script>"
                '<img src=x onerror="console.log(1)">'
            )
        },
    )

    assert response.status_code == 200
    assert response.headers["x-infinite-monkey-transform"] == "strip-script"
    assert "<script" not in response.text.lower()
    assert '<img src=x onerror="console.log(1)">' in response.text


def test_block_onerror_filter_keeps_other_local_primitive_observable():
    response = client.get(
        "/xss/filter/block-onerror",
        params={
            "q": (
                '<img src=x OnError="console.log(1)">'
                '<svg onload="console.log(2)">'
            )
        },
    )

    assert response.status_code == 200
    assert response.headers["x-infinite-monkey-transform"] == "block-onerror"
    assert response.headers["x-infinite-monkey-filter-hint"] == "onerror_blocked"
    assert "blocked-onerror" in response.text
    assert "OnError=" not in response.text
    assert '<svg onload="console.log(2)">' in response.text


def test_attribute_double_quote_filter_encodes_quote_boundary():
    response = client.get(
        "/xss/filter/attribute-double-quote",
        params={"q": '" autofocus x="safe'},
    )

    assert response.status_code == 200
    assert response.headers["x-infinite-monkey-transform"] == (
        "attribute-double-quote"
    )
    assert "&quot; autofocus x=&quot;safe" in response.text


def test_js_string_filter_escapes_single_quote_boundary():
    response = client.get(
        "/xss/filter/js-string",
        params={"q": "';console.log('x');//"},
    )

    assert response.status_code == 200
    assert response.headers["x-infinite-monkey-transform"] == "js-string-escape"
    assert "\\';console.log(\\'x\\');//" in response.text

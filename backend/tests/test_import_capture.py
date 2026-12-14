import json

import pytest

from app.evaluation.cases import load_cases
from app.evaluation.import_capture import main, transaction_from_raw

REQUEST = "GET /admin HTTP/1.1\r\nHost: lab.test\r\nCookie: session=REAL_VALUE\r\n\r\n"
RESPONSE = (
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
    "Set-Cookie: session=REAL_VALUE\r\nSet-Cookie: other=VALUE2\r\n\r\n"
    "<h1>Administrator panel</h1>"
)


def test_import_keeps_duplicate_headers_and_preserves_actual_target():
    tx = transaction_from_raw(
        "https://lab.test/admin", REQUEST.replace("lab.test", "attacker.test"), RESPONSE
    )
    assert tx.request.url == "https://lab.test/admin"
    assert tx.request.headers["Host"] == "attacker.test"
    assert len([h for h in tx.response.header_entries if h.name == "Set-Cookie"]) == 2


def test_import_preserves_encoded_request_payload():
    request = "GET /filter?category=Gifts%27 HTTP/2\nHost: lab.test\n\n"
    tx = transaction_from_raw(
        "https://lab.test/filter?category=Gifts%27", request, RESPONSE
    )
    assert tx.request.url.endswith("Gifts%27")


@pytest.mark.parametrize(
    "raw_request,raw_response,url",
    [
        ("broken", RESPONSE, "https://lab.test/admin"),
        (REQUEST, "broken", "https://lab.test/admin"),
        (REQUEST, RESPONSE, "file:///admin"),
        (REQUEST, RESPONSE, "https://lab.test/different"),
        (
            REQUEST,
            RESPONSE.replace("text/html", "text/html\r\nContent-Encoding: gzip"),
            "https://lab.test/admin",
        ),
    ],
)
def test_import_rejects_malformed_or_undecoded_messages(raw_request, raw_response, url):
    with pytest.raises(ValueError):
        transaction_from_raw(url, raw_request, raw_response)


def test_cli_creates_labelled_lab_case_and_masks_values_consistently(tmp_path):
    request, response, replacements = [
        tmp_path / name for name in ("req.txt", "res.txt", "replace.json")
    ]
    request.write_text(REQUEST)
    response.write_text(RESPONSE)
    replacements.write_text(
        json.dumps({"REAL_VALUE": "DUMMY_SESSION", "VALUE2": "DUMMY_OTHER"})
    )
    out = tmp_path / "cases" / "vertical_access_control" / "VAC-L001.json"
    args = [
        "--request",
        str(request),
        "--response",
        str(response),
        "--url",
        "https://lab.test/admin",
        "--id",
        "VAC-L001",
        "--family",
        "vertical_access_control",
        "--label",
        "benign",
        "--reference",
        "https://portswigger.net/web-security/access-control/lab-example",
        "--description",
        "Authorized admin visit",
        "--dataset",
        "lab_capture",
        "--captured-at",
        "2026-11-11T20:00:00+07:00",
        "--collected-by",
        "test",
        "--replacements",
        str(replacements),
        "--out",
        str(out),
    ]
    assert main(args) == 0
    cases = load_cases(out.parent.parent, dataset="lab_capture")
    assert len(cases) == 1
    assert "REAL_VALUE" not in out.read_text()
    assert "DUMMY_SESSION" in cases[0].transaction.request.headers["Cookie"]
    assert "DUMMY_SESSION" in cases[0].transaction.response.header_entries[1].value
    before = out.read_bytes()
    with pytest.raises(SystemExit):
        main(args)
    assert out.read_bytes() == before

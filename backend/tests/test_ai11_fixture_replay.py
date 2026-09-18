import json

import httpx
import pytest

from scripts import ai11_fixture_replay as replay_script


def test_fixture_requires_sanitization_and_exact_selected_query(tmp_path, monkeypatch):
    fixture = tmp_path / "transaction.json"
    meta = tmp_path / "meta.md"
    monkeypatch.setattr(replay_script, "FIXTURE", fixture)
    monkeypatch.setattr(replay_script, "META", meta)
    fixture.write_text(
        json.dumps(
            {
                "request": {
                    "method": "GET",
                    "url": "https://example.test/?search=a",
                },
                "response": {"status_code": 200, "body": "<p>a</p>"},
            }
        ),
        encoding="utf-8",
    )
    meta.write_text("sanitized = false\n", encoding="utf-8")
    with pytest.raises(ValueError, match="sanitization"):
        replay_script.load_fixture()
    meta.write_text("sanitized = true\n", encoding="utf-8")
    assert replay_script.load_fixture()["request"]["method"] == "GET"
    fixture.write_text(
        fixture.read_text(encoding="utf-8").replace("search=a", "search=abc"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="search=a"):
        replay_script.load_fixture()


def test_replay_posts_twice_without_reporting_raw_findings():
    calls = []

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        assert request.url == replay_script.ENDPOINT
        assert request.headers["X-Infinite-Monkey-Job-Id"]
        return httpx.Response(
            200,
            json={
                "status": "success",
                "findings": [{"weakness": "PRIVATE SOURCE TEXT"}],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = replay_script.replay({"request": {}, "response": {}}, client)
    assert len(calls) == 2
    assert calls[0].headers["X-Infinite-Monkey-Job-Id"] != calls[1].headers[
        "X-Infinite-Monkey-Job-Id"
    ]
    assert [r["run"] for r in result] == [2, 3]
    assert "PRIVATE SOURCE TEXT" not in json.dumps(result)
    assert all(r["classifications"] == ["unknown"] for r in result)

"""Observation rules: what each probe may and may not conclude."""

import httpx
from probe_support import LAB, Recorder, lab_respond, query_of, transaction, wait_for

from app.domain.models.preliminary import PreliminaryRunStartRequest
from app.services.behavior_analysis import BodyComparator, neutralize
from app.services.bug_boundary_service import BugBoundaryService
from app.services.preliminary_test_service import PreliminaryTestService

FAMILIES = {
    "xss",
    "sql_injection",
    "nosql_injection",
    "os_command_injection",
    "ssti",
    "xxe",
    "authentication_logic",
    "jwt_oauth",
    "mfa",
    "password_reset",
    "authorization_logic",
    "context_access_control",
    "vertical_access_control",
}
DEFAULT_PROFILES = ["reflection", "special_characters", "type_validation"]


def survey(url: str, respond, profiles=None, input_ids=None, **extra):
    recorder = Recorder(respond)
    service = PreliminaryTestService(
        BugBoundaryService(), "rule", transport=recorder.transport
    )
    captured = transaction(url, respond)
    surface = service.map_inputs(
        PreliminaryRunStartRequest(transaction=captured).transaction
    )
    recorder.requests.clear()
    started = service.start(
        PreliminaryRunStartRequest(
            transaction=captured,
            input_ids=input_ids
            or [item.input_id for item in surface.inputs if item.suggested],
            profiles=DEFAULT_PROFILES if profiles is None else profiles,
            user_confirmed=True,
            **extra,
        )
    )
    return wait_for(service, started.run_id), recorder


def priority(run, family: str) -> str:
    return next(r.priority for r in run.recommendations if r.family == family)


def recommendation(run, family: str):
    return next(r for r in run.recommendations if r.family == family)


def kinds(run) -> list[tuple[str, tuple[str, ...], str]]:
    return [(o.kind, tuple(o.possible_families), o.strength) for o in run.observations]


def test_comparator_ignores_what_differs_between_two_baselines():
    lines = [f"<p>line {index}</p>" for index in range(30)]
    first = "\n".join(lines + ["<input name=csrf value=AAA>"])
    second = "\n".join(lines + ["<input name=csrf value=BBB>"])
    comparator = BodyComparator(first, second)

    assert comparator.raw_similarity > 0.9
    assert (
        comparator.similarity("\n".join(lines + ["<input name=csrf value=CCC>"])) == 1.0
    )
    changed = "\n".join(
        ["<p>different</p>"] + lines[1:] + ["<input name=csrf value=DDD>"]
    )
    assert comparator.similarity(changed) < 1.0
    assert BodyComparator(first).similarity(second) < 1.0


def test_echoed_input_is_put_back_before_comparing():
    body = "<h1>Results for Gifts&#x27;&lt;x&gt;</h1><p>q=Gifts%27%3Cx%3E</p>"
    assert neutralize(body, "Gifts'<x>", "Gifts", "'<x>") == (
        "<h1>Results for Gifts</h1><p>q=Gifts</p>"
    )


def test_vulnerable_numeric_route_recommends_sql_injection_only():
    run, recorder = survey(f"{LAB}/vulnerable/product?productId=1", lab_respond)

    assert run.state == "COMPLETED"
    assert run.request_budget_used == len(recorder.requests) == 9
    assert ("error_signature", ("sql_injection",), "strong") in kinds(run)
    assert priority(run, "sql_injection") == "recommended"
    assert priority(run, "xss") == "insufficient_evidence"
    assert priority(run, "ssti") == "insufficient_evidence"
    assert run.recommendations[0].family == "sql_injection"
    sql = recommendation(run, "sql_injection")
    assert "single quote" in sql.reason and "SQLite" in sql.reason
    assert sql.supporting_observations
    strong = next(
        o
        for o in run.observations
        if o.observation_id == sql.supporting_observations[0]
    )
    assert (
        strong.exchange_numbers
        and "sqlite3.OperationalError" in strong.evidence_excerpt
    )
    assert {r.family for r in run.recommendations} == FAMILIES
    assert len(run.recommendations) == 13


def test_composite_reaction_alone_never_names_a_family():
    run, _ = survey(f"{LAB}/vulnerable/product?productId=1", lab_respond)
    composite = {e.number for e in run.exchanges if e.probe_id == "composite"}
    marker = {e.number for e in run.exchanges if e.probe_id == "marker"}

    touched = [
        o for o in run.observations if set(o.exchange_numbers) & (composite | marker)
    ]
    assert touched, "the composite did react on this route"
    assert all(o.possible_families == [] for o in touched)
    assert {o.kind for o in touched} <= {
        "reflection",
        "status_differential",
        "content_differential",
    }


def test_composite_only_run_gives_no_recommendation_from_the_error():
    # The composite triggers the database error, but the split probes are what name
    # SQL injection; with the budget ending after the composite nothing is suggested.
    run, recorder = survey(
        f"{LAB}/vulnerable/product?productId=1",
        lab_respond,
        profiles=["special_characters"],
        request_budget=3,
    )

    assert run.state == "STOPPED_BY_LIMIT"
    assert len(recorder.requests) == 3
    assert [e.probe_id for e in run.exchanges] == [
        "baseline_1",
        "baseline_2",
        "composite",
    ]
    assert all(o.possible_families == [] for o in run.observations)
    assert priority(run, "sql_injection") != "recommended"
    assert any("budget" in item for item in run.limitations)


def test_no_reaction_to_the_composite_sends_no_split_probes():
    def inert(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>Static</h1>"
        )

    run, recorder = survey("http://lab.test/static?x=hello", inert)

    assert [e.probe_id for e in run.exchanges] == [
        "baseline_1",
        "baseline_2",
        "marker",
        "composite",
    ]
    assert kinds(run) == [("no_reaction", (), "weak")]
    assert run.observations[0].exchange_numbers == [3, 4]
    assert priority(run, "sql_injection") == "insufficient_evidence"
    assert priority(run, "xss") == "insufficient_evidence"
    assert len(recorder.requests) == 4


def test_patched_routes_do_not_recommend_sql_injection():
    for path in ("/patched/product?productId=1", "/patched/search?category=Gifts"):
        run, _ = survey(f"{LAB}{path}", lab_respond)
        assert priority(run, "sql_injection") == "insufficient_evidence", path
        assert not any("sql_injection" in o.possible_families for o in run.observations)
    # Seven identical 404s are folded into one observation.
    run, _ = survey(f"{LAB}/patched/product?productId=1", lab_respond)
    assert len(run.observations) == 1
    assert run.observations[0].kind == "status_differential"
    assert run.observations[0].exchange_numbers == [3, 4, 5, 6, 7, 8, 9]
    assert run.observations[0].summary.startswith("7 probes on productId (query)")


def test_raw_markup_reflection_recommends_xss_and_encoded_does_not():
    raw, _ = survey(f"{LAB}/vulnerable/echo?msg=hello", lab_respond)
    assert ("transformation", ("xss",), "strong") in kinds(raw)
    assert priority(raw, "xss") == "recommended"
    assert "returned unchanged" in recommendation(raw, "xss").reason
    assert priority(raw, "sql_injection") == "insufficient_evidence"
    # The echo is not a content change once the input is put back.
    assert not any(o.kind == "content_differential" for o in raw.observations)
    reflection = next(o for o in raw.observations if o.kind == "reflection")
    assert "HTML text" in reflection.summary

    encoded, _ = survey(f"{LAB}/patched/echo?msg=hello", lab_respond)
    assert ("transformation", ("xss",), "weak") in kinds(encoded)
    assert priority(encoded, "xss") == "low_priority"


def test_expression_evaluation_recommends_ssti():
    def template(request: httpx.Request) -> httpx.Response:
        name = query_of(request).get("name", "")
        rendered = name.replace("{{191*7}}", "1337")
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text=f"<p>Hello {rendered}</p>"
        )

    run, _ = survey("http://lab.test/greet?name=bob", template)

    assert ("expression_evaluated", ("ssti",), "strong") in kinds(run)
    assert priority(run, "ssti") == "recommended"


def test_quote_server_error_without_signature_is_moderate_for_sql_and_weak_for_nosql():
    def opaque(request: httpx.Request) -> httpx.Response:
        if "'" in query_of(request).get("id", ""):
            return httpx.Response(
                500,
                headers={"content-type": "text/html"},
                text="<h1>Internal Server Error</h1>",
            )
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>Item</h1>"
        )

    run, _ = survey("http://lab.test/item?id=abc", opaque)

    assert ("status_differential", ("sql_injection",), "moderate") in kinds(run)
    assert ("status_differential", ("nosql_injection",), "weak") in kinds(run)
    assert priority(run, "sql_injection") == "recommended"
    assert priority(run, "nosql_injection") == "low_priority"


def test_unstable_baseline_disables_content_comparison():
    counter = iter(range(10_000))

    def unstable(request: httpx.Request) -> httpx.Response:
        body = "\n".join(f"<p>row {next(counter)}</p>" for _ in range(8))
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    run, _ = survey("http://lab.test/feed?tag=news", unstable)

    assert run.baseline.stable is False
    assert "varies between identical requests" in run.baseline.note
    assert not any(o.kind == "content_differential" for o in run.observations)
    assert all(o.possible_families == [] for o in run.observations)


def test_type_boundary_encoding_and_custom_profiles():
    def strict(request: httpx.Request) -> httpx.Response:
        value = query_of(request).get("n", "")
        html = {"content-type": "text/html"}
        if value == "abc" or value == "" or len(value) > 1000:
            return httpx.Response(500, headers=html, text="<h1>Server error</h1>")
        if "%3C" in value:
            from urllib.parse import unquote

            return httpx.Response(
                200, headers=html, text=f"<h1>n</h1><p>{unquote(value)}</p>"
            )
        return httpx.Response(200, headers=html, text="<h1>n</h1>")

    run, recorder = survey(
        "http://lab.test/calc?n=5",
        strict,
        profiles=["type_validation", "encoding", "boundary"],
        custom_payloads=["zz-custom"],
        custom_mode="replace",
    )

    assert [e.probe_id for e in run.exchanges] == [
        "baseline_1",
        "baseline_2",
        "wrong_type",
        "negative",
        "double_encoded_marker",
        "empty",
        "long",
        "custom_1",
    ]
    assert [e.profile_id for e in run.exchanges][-1] == "custom"
    observed = {o.kind for o in run.observations}
    assert {"type_validation", "boundary", "transformation"} <= observed
    twice = next(o for o in run.observations if o.kind == "transformation")
    assert "decoded twice" in twice.summary and twice.possible_families == ["xss"]
    long_exchange = next(e for e in run.exchanges if e.probe_id == "long")
    assert "2000 characters" in long_exchange.sent_value
    custom = recorder.requests[-1]
    assert query_of(custom) == {"n": "zz-custom"}
    # Wrong type, boundary and the double decoding are weak: nothing is recommended.
    assert not any(r.priority == "recommended" for r in run.recommendations)


def test_auth_and_access_families_ask_for_context_and_xxe_needs_xml():
    run, _ = survey(f"{LAB}/patched/echo?msg=hello", lab_respond)

    for family in ("mfa", "password_reset", "vertical_access_control"):
        item = recommendation(run, family)
        assert item.priority == "context_required"
        assert item.required_context
        assert item.verification_requirement
    assert priority(run, "xxe") == "unsupported"
    assert priority(run, "os_command_injection") == "insufficient_evidence"
    order = [r.priority for r in run.recommendations]
    rank = [
        "recommended",
        "low_priority",
        "insufficient_evidence",
        "context_required",
        "unsupported",
    ]
    assert order == sorted(order, key=rank.index)

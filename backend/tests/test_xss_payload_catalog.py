import json

import pytest

from app.services.xss_payload_catalog import (
    EXECUTION_SIGNALS,
    AttemptOutcome,
    AttemptResult,
    PayloadCatalog,
    PayloadCatalogError,
    apply_transform,
    next_attempt,
    render_payload,
)

TOKEN = "imxss_0a1b2c3d"


def catalog() -> PayloadCatalog:
    return PayloadCatalog()


def test_catalog_loads_and_splits_kept_and_deferred_families():
    loaded = catalog()
    kept = [family for family in loaded.families if not family.deferred]
    deferred = [family for family in loaded.families if family.deferred]
    assert len(kept) == 20
    assert len(deferred) == 8
    assert {family.id for family in deferred} == {
        "postmessage_dom",
        "file_upload",
        "xml_based_xss",
        "client_side_template_injection",
        "crlf_header_xss",
        "mobile_specific_event",
        "second_order",
        "stored_render_surface",
    }


def test_every_kept_family_has_one_or_two_execution_representatives():
    for family in catalog().families:
        if family.deferred:
            continue
        assert 1 <= len(family.representatives) <= 2, family.id
        for representative in family.representatives:
            assert representative.expected_signal in EXECUTION_SIGNALS
            assert "/*{token}*/" not in representative.payload_template
            assert "{token}" not in representative.payload_template
            assert representative.emitter


def test_detection_probes_keep_the_original_five_templates():
    probes = catalog().detection_probes
    assert [probe.probe_id for probe in probes] == [
        "marker_probe",
        "html_text_inert_structure_probe",
        "attribute_boundary_probe",
        "javascript_string_boundary_probe",
        "url_encoding_probe",
    ]
    assert probes[0].template == "im-{token}"


def test_render_payload_substitutes_token_and_extra_placeholders():
    assert (
        render_payload("<svg onload=window.__IM_XSS_TOKEN__='{token}'>", TOKEN)
        == f"<svg onload=window.__IM_XSS_TOKEN__='{TOKEN}'>"
    )
    assert (
        render_payload("</{closing_tag}><img src=x>", TOKEN, closing_tag="textarea")
        == "</textarea><img src=x>"
    )


def test_render_uses_the_family_representative_and_closing_tag():
    rendered = catalog().render(
        "block_breakout_svg_onload_window", TOKEN, closing_tag="title"
    )
    assert rendered == "</title><svg onload=alert(document.domain)>"


def test_render_rejects_transform_not_enabled_for_the_family():
    with pytest.raises(PayloadCatalogError):
        catalog().render("html_text_svg_onload_window", TOKEN, "js_template_call")


def test_render_rejects_unknown_representative_and_family():
    with pytest.raises(PayloadCatalogError):
        catalog().render("does_not_exist", TOKEN)
    with pytest.raises(PayloadCatalogError):
        catalog().family("does_not_exist")


def test_url_component_transform_percent_encodes_the_payload():
    transformed = apply_transform("<svg onload=x('t')>", "url_component", "t")
    assert "%3Csvg" in transformed
    assert "<" not in transformed


def test_html_entity_and_zero_padded_entity_transforms():
    payload = "<img src=x onerror=console.log('t')>"
    assert "&#60;img" in apply_transform(payload, "html_entity", "t")
    assert "&#0000060;img" in apply_transform(payload, "zero_padded_entity", "t")


def test_js_comment_insert_and_template_call_transforms():
    payload = "';console.log('t');//"
    assert "console/**/.log(" in apply_transform(payload, "js_comment_insert", "t")
    assert "console.log`t`" in apply_transform(payload, "js_template_call", "t")


def test_js_unicode_identifier_transform():
    payload = "';console.log('t');//"
    assert "\\u0063onsole" in apply_transform(payload, "js_unicode_identifier", "t")


def test_mixed_case_transform_never_alters_the_token():
    payload = f"<svg onload=window.__IM_XSS_TOKEN__='{TOKEN}'>"
    transformed = apply_transform(payload, "mixed_case", TOKEN)
    assert TOKEN in transformed
    assert transformed != payload


def test_context_families_are_priority_ordered_and_filter_deferred():
    families = catalog().context_families(["HTML_TEXT"])
    assert families
    assert all(not family.deferred for family in families)
    assert [family.priority for family in families] == sorted(
        family.priority for family in families
    )
    assert families[0].id == "html_text_simple_tag"


def test_unknown_context_selects_all_non_deferred_families():
    families = catalog().context_families(["UNKNOWN"])
    assert len(families) == 20


def test_plan_run_starts_with_the_plain_auto_representative():
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    assert plan
    first = plan[0]
    assert first.family_id == "html_text_simple_tag"
    assert first.representative_id == "html_text_svg_onload_window"
    assert first.transform_id == "none"
    assert first.payload == "<svg onload=alert(document.domain)>"
    assert first.requires_interaction is False


def test_plan_family_runs_interaction_representatives_after_auto_ones():
    family = catalog().family("html_attribute_inline")
    plan = catalog().plan_family(family, TOKEN)
    plain = [attempt for attempt in plan if attempt.transform_id == "none"]
    assert plain[0].representative_id == "attr_breakout_mouseover_window"
    assert all(attempt.requires_interaction for attempt in plain)


def test_next_attempt_skips_finished_attempts():
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    history = [AttemptResult(plan[0], AttemptOutcome.NOT_REFLECTED)]
    assert next_attempt(plan, history) == plan[1]


def test_next_attempt_advances_the_transform_chain_after_encoded_reflection():
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    history = [AttemptResult(plan[0], AttemptOutcome.REFLECTED_ENCODED)]
    result = next_attempt(plan, history)
    assert result is not None
    assert result.family_id == plan[0].family_id
    assert result.representative_id == plan[0].representative_id
    assert result.transform_id == "html_entity"


def test_next_attempt_stops_after_execution():
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    history = [AttemptResult(plan[0], AttemptOutcome.EXECUTED)]
    assert next_attempt(plan, history) is None


def test_next_attempt_treats_raw_string_outcomes_from_the_wire_as_executed():
    # Outcomes arrive as plain JSON strings on the request body, not as enum
    # members. Identity comparison would silently keep attacking after a hit.
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    history = [AttemptResult(plan[0], "EXECUTED")]
    assert next_attempt(plan, history) is None


def test_next_attempt_treats_raw_string_outcomes_as_encoded_reflection():
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    history = [AttemptResult(plan[0], "REFLECTED_ENCODED")]
    result = next_attempt(plan, history)
    assert result is not None
    assert result.transform_id == "html_entity"


def test_next_attempt_returns_none_when_plan_is_exhausted():
    plan = catalog().plan_run(["HTML_TEXT"], TOKEN)
    history = [
        AttemptResult(attempt, AttemptOutcome.NOT_REFLECTED) for attempt in plan
    ]
    assert next_attempt(plan, history) is None


def test_loader_rejects_unsupported_catalog_version(tmp_path):
    bad = tmp_path / "catalog.json"
    bad.write_text(json.dumps({"version": 2}), encoding="utf-8")
    with pytest.raises(PayloadCatalogError):
        PayloadCatalog(bad)

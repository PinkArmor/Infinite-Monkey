"""Keep an active plan consistent with the analysis step that precedes it.

The analysis step ranks hypotheses from the retrieved notes and the observation. The planner
model then picks one candidate and one to three of its variants. Two things made a run depend
on that pick rather than on the target: a candidate that ignores the top hypothesis leaves
the mechanism the analysis pointed at untested, and a subset of variants leaves the others
unsent. Both are closed here by rules, inside the existing budget of three variants.
"""

MAX_VARIANTS = 3
MAX_REASON_CHARS = 240


def align_with_analysis(
    ordered, selected_candidate_id, selected_variant_ids, reason, hypothesis_types
):
    """Return ``(ordered, candidate_id, variant_ids, reason)`` for the plan to store.

    ``ordered`` is a list of ``(candidate, variants)`` pairs. The candidate of the
    highest-ranked hypothesis that has one runs; without such a hypothesis the planner's
    pick stands. The planner's variants go first and the candidate's remaining variants
    follow, up to ``MAX_VARIANTS``.
    """
    by_type = {}
    for item in ordered:
        by_type.setdefault(item[0].bug_type, item)
    chosen = next(
        item for item in ordered if item[0].candidate_id == selected_candidate_id
    )
    preferred = next(
        (by_type[kind] for kind in hypothesis_types if kind in by_type), None
    )
    picked = list(selected_variant_ids)
    if preferred is not None and preferred is not chosen:
        reason = (
            f"The analysis ranked {preferred[0].bug_type} first, so that candidate "
            f"replaces the planner's pick. {reason}"
        )[:MAX_REASON_CHARS]
        chosen, picked = preferred, []
    available = [variant.variant_id for variant in chosen[1]]
    variant_ids = [item for item in picked if item in available]
    variant_ids += [item for item in available if item not in variant_ids]
    ordered = [chosen] + [item for item in ordered if item is not chosen]
    return ordered, chosen[0].candidate_id, variant_ids[:MAX_VARIANTS], reason

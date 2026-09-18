from urllib.parse import urlsplit

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import NormalizedHttpTransaction
from app.domain.models.xss_analysis_input import (
    XssAnalysisInput,
    XssParameter,
    XssReflection,
    XssReflectionLocation,
    XssResponseMetadata,
)
from app.features.evidence_selector import (
    MAX_EVIDENCE_PER_CANDIDATE,
    EvidenceSelection,
)
from app.features.injection_feature_extractor import (
    REFLECTION_LIMIT_WARNING,
    InjectionFeatures,
)


class XssAnalysisInputBuilder:
    """Select evidence only; never invoke a model, create a prompt or classify risk."""

    def build(
        self,
        transaction: HttpTransaction,
        normalized: NormalizedHttpTransaction,
        features: InjectionFeatures,
        *,
        input_index: int,
        evidence_selection: EvidenceSelection | None = None,
    ) -> XssAnalysisInput:
        # Catch accidentally mixing jobs before data reaches a future prompt/parser.
        if (
            normalized.method != transaction.request.method
            or normalized.url != transaction.request.url
            or normalized.response_status != transaction.response.status_code
            or normalized.response_body != (transaction.response.body or "")
            or [feature.input for feature in features.inputs] != normalized.inputs
            or features.response.status_code != normalized.response_status
            or features.response.content_type != normalized.content_type
            or features.response.body_length != len(normalized.response_body)
        ):
            raise ValueError("Source transaction, normalization and features disagree")
        if (
            isinstance(input_index, bool)
            or not isinstance(input_index, int)
            or not 0 <= input_index < len(features.inputs)
        ):
            raise ValueError("input_index must select an existing normalized input")

        feature = features.inputs[input_index]
        parameter = feature.input
        body = normalized.response_body
        matches = (
            evidence_selection.selected
            if evidence_selection is not None
            else feature.reflection_locations
        )
        if evidence_selection is not None:
            source_keys = {
                (item.offset, item.length, item.context, item.excerpt)
                for item in feature.reflection_locations
            }
            selected_keys = [
                (item.offset, item.length, item.context, item.excerpt)
                for item in matches
            ]
            if (
                evidence_selection.observed_count != len(source_keys)
                or len(matches) > MAX_EVIDENCE_PER_CANDIDATE
                or len(set(selected_keys)) != len(selected_keys)
                or any(key not in source_keys for key in selected_keys)
            ):
                raise ValueError("Evidence selection disagrees with source features")
        for match in feature.reflection_locations:
            if (
                not parameter.value
                or match.offset < 0
                or match.length != len(parameter.value)
                or match.offset + match.length > len(body)
                or body[match.offset : match.offset + match.length] != parameter.value
                or not match.excerpt
                or match.excerpt not in body
            ):
                raise ValueError("Reflection does not match the supplied response body")

        return XssAnalysisInput(
            method=normalized.method,
            path=urlsplit(normalized.url).path or "/",
            parameter=XssParameter(
                name=parameter.name,
                value=parameter.value,
                location=parameter.location,
                occurrence=parameter.occurrence,
                path=parameter.path,
            ),
            reflection=XssReflection(
                found=bool(matches),
                locations=[
                    XssReflectionLocation(
                        context=match.context.value,
                        offset=match.offset,
                        length=match.length,
                        excerpt=match.excerpt,
                    )
                    for match in matches
                ],
                truncated=feature.truncated,
                observed_count=(
                    evidence_selection.observed_count
                    if evidence_selection is not None
                    else len(feature.reflection_locations)
                ),
                evidence_sampled=(
                    evidence_selection.evidence_sampled
                    if evidence_selection is not None
                    else False
                ),
            ),
            response=XssResponseMetadata(
                status=features.response.status_code,
                content_type=features.response.content_type,
            ),
            warnings=list(
                dict.fromkeys(
                    normalized.warnings
                    + [
                        warning
                        for warning in features.warnings
                        if warning != REFLECTION_LIMIT_WARNING or feature.truncated
                    ]
                )
            ),
        )

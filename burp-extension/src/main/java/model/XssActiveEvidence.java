package model;

import com.google.gson.annotations.SerializedName;

public record XssActiveEvidence(
    @SerializedName("evidence_id") String evidenceId,
    @SerializedName("request_number") int requestNumber,
    @SerializedName("payload_id") String payloadId,
    @SerializedName("reflection_status") String reflectionStatus,
    @SerializedName("transformation_status") String transformationStatus,
    @SerializedName("structural_status") String structuralStatus,
    String context,
    @SerializedName("match_type") String matchType,
    @SerializedName("response_status_code") Integer responseStatusCode,
    String excerpt,
    @SerializedName("render_url") String renderUrl) {}

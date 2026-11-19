package model;

import com.google.gson.annotations.SerializedName;

public record SstiActiveEvidence(
    @SerializedName("evidence_id") String evidenceId,
    @SerializedName("request_number") int requestNumber,
    @SerializedName("payload_id") String payloadId,
    @SerializedName("reflection_status") String reflectionStatus,
    @SerializedName("engine_hint") String engineHint,
    @SerializedName("evaluation_status") String evaluationStatus,
    @SerializedName("response_status_code") Integer responseStatusCode,
    String excerpt) {}

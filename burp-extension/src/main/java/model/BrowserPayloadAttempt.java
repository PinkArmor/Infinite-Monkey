package model;

import com.google.gson.annotations.SerializedName;

public record BrowserPayloadAttempt(
    @SerializedName("attempt_number") int attemptNumber,
    @SerializedName("payload_id") String payloadId,
    @SerializedName("payload_source") String payloadSource,
    @SerializedName("target_parameter") String targetParameter,
    @SerializedName("expected_signal") String expectedSignal,
    @SerializedName("payload_template_preview") String payloadTemplatePreview,
    @SerializedName("payload_hash") String payloadHash,
    @SerializedName("encoded_payload_preview") String encodedPayloadPreview,
    @SerializedName("policy_status") String policyStatus,
    @SerializedName("reject_reason") String rejectReason,
    @SerializedName("skipped_reason") String skippedReason,
    boolean executed) {}

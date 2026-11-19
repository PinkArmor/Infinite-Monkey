package model;

import com.google.gson.annotations.SerializedName;

public record SstiEvidenceSummary(
    @SerializedName("reflection_status") String reflectionStatus,
    @SerializedName("engine_hint") String engineHint,
    @SerializedName("evaluation_status") String evaluationStatus,
    @SerializedName("confirmation_status") String confirmationStatus) {}

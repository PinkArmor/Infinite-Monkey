package model;

import com.google.gson.annotations.SerializedName;

public record XssEvidenceSummary(
    @SerializedName("reflection_status") String reflectionStatus,
    @SerializedName("transformation_status") String transformationStatus,
    @SerializedName("structural_status") String structuralStatus,
    @SerializedName("differential_status") String differentialStatus,
    @SerializedName("verification_status") String verificationStatus) {}

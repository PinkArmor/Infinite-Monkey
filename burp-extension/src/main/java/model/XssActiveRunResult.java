package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record XssActiveRunResult(
    @SerializedName("final_classification") String finalClassification,
    @SerializedName("observation_confidence") double observationConfidence,
    String explanation,
    List<String> limitations,
    @SerializedName("evidence_summary") XssEvidenceSummary evidenceSummary) {}

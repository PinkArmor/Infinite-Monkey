package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record SstiActiveRunResult(
    @SerializedName("final_classification") String finalClassification,
    @SerializedName("observation_confidence") double observationConfidence,
    String explanation,
    List<String> limitations,
    @SerializedName("evidence_summary") SstiEvidenceSummary evidenceSummary,
    @SerializedName("ssti_family") String sstiFamily) {}

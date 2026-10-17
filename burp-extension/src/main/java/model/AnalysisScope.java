package model;

import com.google.gson.annotations.SerializedName;

public record AnalysisScope(
    @SerializedName("eligible_candidates") int eligibleCandidates,
    @SerializedName("analyzed_candidates") int analyzedCandidates,
    @SerializedName("omitted_candidates") int omittedCandidates,
    boolean truncated,
    String reason) {}

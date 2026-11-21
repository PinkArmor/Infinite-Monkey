package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationActiveRunResult(
    @SerializedName("final_classification") String finalClassification,
    @SerializedName("bug_type") String bugType,
    String severity,
    String cwe,
    @SerializedName("cvss_score") double cvssScore,
    @SerializedName("cvss_vector") String cvssVector,
    String explanation,
    List<AuthorizationMutation> mutations,
    List<AuthorizationEvidence> evidence,
    @SerializedName("tested_variant_ids") List<String> testedVariantIds,
    @SerializedName("winning_variant_id") String winningVariantId,
    @SerializedName("scenario_ids") List<String> scenarioIds) {}

package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationActiveRunResult(
    @SerializedName("final_classification") String finalClassification,
    @SerializedName("bug_type") String bugType,
    String severity,
    String cwe,
    @SerializedName("cvss_score") double cvssScore,
    @SerializedName("cvss_vector") String cvssVector,
    String explanation,
    List<AuthenticationActiveMutation> mutations,
    List<AuthenticationActiveEvidence> evidence,
    @SerializedName("tested_variant_ids") List<String> testedVariantIds,
    @SerializedName("winning_variant_id") String winningVariantId,
    @SerializedName("untested_variant_ids") List<String> untestedVariantIds,
    @SerializedName("replanned_variant_ids") List<String> replannedVariantIds) {
  public AuthenticationActiveRunResult(
      String finalClassification,
      String bugType,
      String severity,
      String cwe,
      double cvssScore,
      String cvssVector,
      String explanation,
      List<AuthenticationActiveMutation> mutations,
      List<AuthenticationActiveEvidence> evidence) {
    this(
        finalClassification,
        bugType,
        severity,
        cwe,
        cvssScore,
        cvssVector,
        explanation,
        mutations,
        evidence,
        List.of(),
        null,
        List.of(),
        List.of());
  }
}

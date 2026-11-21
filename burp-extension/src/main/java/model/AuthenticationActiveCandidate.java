package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationActiveCandidate(
    @SerializedName("candidate_id") String candidateId,
    @SerializedName("bug_type") String bugType,
    String label,
    String reason,
    List<AuthenticationActiveMutation> mutations,
    List<AuthenticationVariant> variants,
    @SerializedName("body_preview") String bodyPreview,
    @SerializedName("expected_signal") String expectedSignal,
    @SerializedName("source_logic_ids") List<String> sourceLogicIds,
    String hypothesis) {
  public AuthenticationActiveCandidate(
      String candidateId,
      String bugType,
      String label,
      String reason,
      List<AuthenticationActiveMutation> mutations,
      String bodyPreview,
      String expectedSignal) {
    this(
        candidateId,
        bugType,
        label,
        reason,
        mutations,
        List.of(),
        bodyPreview,
        expectedSignal,
        List.of(),
        "");
  }

  public String displayLabel() {
    return bugType + " | " + label;
  }
}

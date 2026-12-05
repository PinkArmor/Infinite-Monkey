package model;

import com.google.gson.annotations.SerializedName;

/** One XML value location enumerated for the bounded XXE plan. */
public record XxeActiveCandidate(
    @SerializedName("candidate_id") String candidateId,
    String location,
    String path,
    String element,
    String priority,
    @SerializedName("masked_value_preview") String maskedValuePreview,
    boolean testable,
    String reason) {
  public String label() {
    return path + " [" + priority + "]" + (testable ? "" : " [not testable]");
  }

  @Override
  public String toString() {
    return label();
  }
}

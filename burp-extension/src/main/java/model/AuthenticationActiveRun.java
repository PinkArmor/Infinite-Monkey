package model;

import com.google.gson.annotations.SerializedName;

public record AuthenticationActiveRun(
    String status,
    @SerializedName("run_id") String runId,
    @SerializedName("plan_id") String planId,
    String state,
    @SerializedName("selected_candidate") AuthenticationActiveCandidate selectedCandidate,
    AuthenticationActiveRunResult result,
    String error) {
  public boolean terminal() {
    return "COMPLETED".equals(state) || "FAILED".equals(state);
  }
}

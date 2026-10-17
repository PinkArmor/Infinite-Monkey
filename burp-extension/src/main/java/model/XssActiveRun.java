package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record XssActiveRun(
    String status,
    @SerializedName("run_id") String runId,
    @SerializedName("plan_id") String planId,
    String state,
    String stage,
    @SerializedName("request_budget_used") int requestBudgetUsed,
    @SerializedName("request_budget_total") int requestBudgetTotal,
    @SerializedName("model_decisions_used") int modelDecisionsUsed,
    @SerializedName("model_decisions_total") int modelDecisionsTotal,
    @SerializedName("selected_candidate") XssActiveCandidate selectedCandidate,
    List<XssProbeStep> steps,
    List<XssActiveEvidence> evidence,
    @SerializedName("evidence_summary") XssEvidenceSummary evidenceSummary,
    @SerializedName("decision_trace") List<XssDecisionTraceEntry> decisionTrace,
    XssActiveRunResult result,
    String error) {
  public boolean terminal() {
    return state != null
        && java.util.Set.of("COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT").contains(state);
  }
}

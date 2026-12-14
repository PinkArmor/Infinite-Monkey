package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;
import java.util.Set;

/** Snapshot of a preliminary test run as the backend reports it. */
public record PreliminaryRun(
    String status,
    @SerializedName("run_id") String runId,
    String state,
    @SerializedName("request_budget_total") int requestBudgetTotal,
    @SerializedName("request_budget_used") int requestBudgetUsed,
    PreliminaryBaseline baseline,
    List<ProbeExchange> exchanges,
    List<BehaviorObservation> observations,
    List<TestRecommendation> recommendations,
    List<String> limitations,
    String error) {
  public boolean terminal() {
    return state != null
        && Set.of("COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT").contains(state);
  }
}

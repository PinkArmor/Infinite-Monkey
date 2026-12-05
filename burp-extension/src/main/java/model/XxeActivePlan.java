package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record XxeActivePlan(
    @SerializedName("plan_id") String planId,
    @SerializedName("expires_in_seconds") int expiresInSeconds,
    List<XxeActiveCandidate> candidates,
    @SerializedName("recommended_candidate_id") String recommendedCandidateId,
    @SerializedName("planner_source") String plannerSource,
    @SerializedName("planner_reason") String plannerReason,
    @SerializedName("request_budget_total") int requestBudgetTotal,
    String preview) {}

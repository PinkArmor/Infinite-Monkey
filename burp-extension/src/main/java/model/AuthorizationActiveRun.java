package model;

import com.google.gson.annotations.SerializedName;

public record AuthorizationActiveRun(
    String status,
    @SerializedName("run_id") String runId,
    @SerializedName("plan_id") String planId,
    String state,
    String error,
    @SerializedName("selected_candidate") AuthorizationActiveCandidate selectedCandidate,
    AuthorizationActiveRunResult result) {}

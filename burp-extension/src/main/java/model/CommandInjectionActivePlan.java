package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record CommandInjectionActivePlan(
    String status,
    @SerializedName("plan_id") String planId,
    @SerializedName("expires_in_seconds") int expiresInSeconds,
    List<CommandInjectionCandidate> candidates,
    @SerializedName("recommended_probe_ids") List<String> recommendedProbeIds,
    @SerializedName("planner_source") String plannerSource,
    @SerializedName("planner_reason") String plannerReason,
    @SerializedName("request_budget_total") int requestBudgetTotal,
    @SerializedName("timing_check_supported") boolean timingCheckSupported,
    @SerializedName("timing_probe_id") String timingProbeId,
    @SerializedName("timing_control_id") String timingControlId,
    @SerializedName("timing_pairs") int timingPairs,
    @SerializedName("timing_delay_seconds") double timingDelaySeconds,
    String preview) {}

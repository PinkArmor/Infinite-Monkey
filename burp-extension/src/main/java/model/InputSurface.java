package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** Inputs of one request and the probe groups available for them; mapping sends no request. */
public record InputSurface(
    String status,
    List<PreliminaryInput> inputs,
    List<ProbeProfile> profiles,
    @SerializedName("request_budget_default") int requestBudgetDefault,
    @SerializedName("request_budget_min") int requestBudgetMin,
    @SerializedName("request_budget_max") int requestBudgetMax,
    List<String> limitations) {}

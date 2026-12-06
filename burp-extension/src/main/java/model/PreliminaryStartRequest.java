package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** What the user confirmed for one preliminary test run. */
public record PreliminaryStartRequest(
    HttpTransaction transaction,
    @SerializedName("input_ids") List<String> inputIds,
    List<String> profiles,
    @SerializedName("custom_payloads") List<String> customPayloads,
    @SerializedName("custom_mode") String customMode,
    @SerializedName("request_budget") int requestBudget,
    @SerializedName("user_confirmed") boolean userConfirmed) {}

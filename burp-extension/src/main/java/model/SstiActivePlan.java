package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record SstiActivePlan(
    String status,
    @SerializedName("plan_id") String planId,
    @SerializedName("expires_in_seconds") int expiresInSeconds,
    List<SstiActiveCandidate> candidates,
    @SerializedName("payload_catalog") List<SstiPayloadOption> payloadCatalog,
    @SerializedName("allowed_actions") List<String> allowedActions,
    String preview) {}

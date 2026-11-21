package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationActivePlan(
    String status,
    @SerializedName("plan_id") String planId,
    @SerializedName("expires_in_seconds") int expiresInSeconds,
    List<AuthorizationActiveCandidate> candidates,
    @SerializedName("selected_candidate_id") String selectedCandidateId,
    @SerializedName("selected_variant_ids") List<String> selectedVariantIds,
    @SerializedName("used_logic_ids") List<String> usedLogicIds,
    String hypothesis,
    @SerializedName("decision_reason") String decisionReason,
    @SerializedName("retrieved_sources") List<AuthenticationSource> retrievedSources,
    String preview) {}

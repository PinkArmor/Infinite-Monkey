package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record BrowserVerificationResponse(
    String status,
    @SerializedName("verification_id") String verificationId,
    @SerializedName("source_active_run_id") String sourceActiveRunId,
    @SerializedName("source_plan_id") String sourcePlanId,
    @SerializedName("candidate_id") String candidateId,
    String state,
    String mode,
    @SerializedName("target_parameter") String targetParameter,
    @SerializedName("payload_attempts") List<BrowserPayloadAttempt> payloadAttempts,
    @SerializedName("baseline_signals") List<BrowserVerificationSignal> baselineSignals,
    @SerializedName("attack_signals") List<BrowserVerificationSignal> attackSignals,
    String verdict,
    double confidence,
    List<BrowserVerificationEvidence> evidence,
    List<String> limitations,
    String error,
    @SerializedName("created_at") String createdAt,
    @SerializedName("updated_at") String updatedAt) {
  public boolean terminal() {
    return state != null && java.util.Set.of("completed", "failed", "cancelled").contains(state);
  }
}

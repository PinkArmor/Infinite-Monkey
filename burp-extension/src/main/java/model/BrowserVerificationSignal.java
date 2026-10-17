package model;

import com.google.gson.annotations.SerializedName;

public record BrowserVerificationSignal(
    @SerializedName("signal_id") String signalId,
    @SerializedName("attempt_number") Integer attemptNumber,
    @SerializedName("payload_id") String payloadId,
    String phase,
    @SerializedName("signal_type") String signalType,
    String token,
    boolean observed,
    String source,
    String excerpt,
    String notes) {
  public BrowserVerificationSignal(
      String signalId,
      String phase,
      String signalType,
      String token,
      boolean observed,
      String source,
      String excerpt,
      String notes) {
    this(signalId, null, null, phase, signalType, token, observed, source, excerpt, notes);
  }
}

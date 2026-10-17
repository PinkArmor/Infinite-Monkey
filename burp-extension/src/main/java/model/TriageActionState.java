package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record TriageActionState(
    String state,
    @SerializedName("reason_code") String reasonCode,
    String reason,
    @SerializedName("requires_confirmation") boolean requiresConfirmation,
    @SerializedName("evidence_ids") List<String> evidenceIds) {
  public boolean enabled() {
    return "enabled".equals(state);
  }
}

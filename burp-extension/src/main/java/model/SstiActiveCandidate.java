package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record SstiActiveCandidate(
    @SerializedName("candidate_id") String candidateId,
    String source,
    String name,
    int occurrence,
    String path,
    @SerializedName("masked_value_preview") String maskedValuePreview,
    @SerializedName("original_value_hash") String originalValueHash,
    @SerializedName("eligible_probe_families") List<String> eligibleProbeFamilies,
    @SerializedName("initial_observation") String initialObservation) {
  public String label() {
    return source + ":" + name + "#" + occurrence + " = " + maskedValuePreview;
  }
}

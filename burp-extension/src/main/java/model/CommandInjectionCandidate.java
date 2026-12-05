package model;

import com.google.gson.annotations.SerializedName;

public record CommandInjectionCandidate(
    @SerializedName("candidate_id") String candidateId,
    String source,
    String name,
    int occurrence,
    String path,
    @SerializedName("masked_value_preview") String maskedValuePreview,
    String priority) {
  public String label() {
    return source + " " + name + "#" + occurrence + " " + (path == null ? "" : path);
  }
}

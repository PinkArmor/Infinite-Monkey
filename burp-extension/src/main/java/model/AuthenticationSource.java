package model;

import com.google.gson.annotations.SerializedName;

public record AuthenticationSource(
    @SerializedName("logic_id") String logicId,
    String category,
    @SerializedName("source_url") String sourceUrl,
    double score,
    String mechanism) {
  public AuthenticationSource(String logicId, String category, String sourceUrl, double score) {
    this(logicId, category, sourceUrl, score, "");
  }
}

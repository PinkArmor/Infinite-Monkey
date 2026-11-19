package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record BugBoundaryResult(
    @SerializedName("review_hints") List<ReviewHint> reviewHints,
    List<BoundaryEvidence> evidence,
    Actions actions,
    @SerializedName("suggested_family") String suggestedFamily) {
  public record Actions(
      @SerializedName("run_xss_analysis") TriageActionState runXssAnalysis,
      @SerializedName("analyze_xss_anyway") TriageActionState analyzeXssAnyway) {}
}

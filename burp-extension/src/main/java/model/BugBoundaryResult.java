package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record BugBoundaryResult(
    @SerializedName("review_hints") List<ReviewHint> reviewHints,
    List<BoundaryEvidence> evidence,
    Actions actions) {
  public record Actions(
      @SerializedName("run_xss_analysis") TriageActionState runXssAnalysis,
      @SerializedName("analyze_xss_anyway") TriageActionState analyzeXssAnyway) {}
}

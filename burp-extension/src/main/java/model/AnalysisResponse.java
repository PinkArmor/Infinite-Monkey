package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AnalysisResponse(
    String status,
    List<Finding> findings,
    @SerializedName("analysis_scope") AnalysisScope analysisScope,
    List<TechnologyHint> technologies,
    ProbeSummary probe) {
  public AnalysisResponse(String status, List<Finding> findings) {
    this(status, findings, null, null, null);
  }

  public AnalysisResponse(String status, List<Finding> findings, AnalysisScope analysisScope) {
    this(status, findings, analysisScope, null, null);
  }

  public AnalysisResponse(
      String status,
      List<Finding> findings,
      AnalysisScope analysisScope,
      List<TechnologyHint> technologies) {
    this(status, findings, analysisScope, technologies, null);
  }
}

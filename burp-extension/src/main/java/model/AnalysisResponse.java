package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/**
 * Findings of one analysis. {@code knowledge} holds the notes the backend retrieved for the
 * reported weaknesses on the family, sequence and probe routes; it is null elsewhere.
 */
public record AnalysisResponse(
    String status,
    List<Finding> findings,
    @SerializedName("analysis_scope") AnalysisScope analysisScope,
    List<TechnologyHint> technologies,
    ProbeSummary probe,
    List<AuthenticationSource> knowledge,
    @SerializedName("knowledge_retriever") String knowledgeRetriever) {
  public AnalysisResponse(
      String status,
      List<Finding> findings,
      AnalysisScope analysisScope,
      List<TechnologyHint> technologies,
      ProbeSummary probe) {
    this(status, findings, analysisScope, technologies, probe, null, null);
  }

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

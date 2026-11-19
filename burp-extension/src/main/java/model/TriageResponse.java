package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record TriageResponse(
    String status,
    List<TechnologyHint> technologies,
    @SerializedName("family_catalog") List<FamilyCapability> familyCatalog,
    @SerializedName("bug_boundary") BugBoundaryResult bugBoundary,
    @SerializedName("backend_capabilities") BackendCapabilities backendCapabilities) {
  public record BackendCapabilities(
      @SerializedName("analyzer_mode") String analyzerMode,
      @SerializedName("xss_analysis_supported") boolean xssAnalysisSupported,
      @SerializedName("authentication_analysis_supported") boolean authenticationAnalysisSupported,
      @SerializedName("authorization_analysis_supported") boolean authorizationAnalysisSupported) {}
}

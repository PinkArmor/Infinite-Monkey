package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationActiveConfirm(
    String status,
    @SerializedName("run_id") String runId,
    boolean confirmed,
    String classification,
    @SerializedName("bug_type") String bugType,
    String severity,
    String cwe,
    @SerializedName("cvss_score") double cvssScore,
    @SerializedName("cvss_vector") String cvssVector,
    List<AuthenticationActiveMutation> mutations,
    List<AuthenticationActiveEvidence> evidence,
    @SerializedName("run_evidence") List<AuthenticationActiveEvidence> runEvidence,
    String explanation) {
  public AuthenticationActiveConfirm(
      String status,
      String runId,
      boolean confirmed,
      String classification,
      String bugType,
      String severity,
      String cwe,
      double cvssScore,
      String cvssVector,
      List<AuthenticationActiveMutation> mutations,
      List<AuthenticationActiveEvidence> evidence,
      String explanation) {
    this(
        status,
        runId,
        confirmed,
        classification,
        bugType,
        severity,
        cwe,
        cvssScore,
        cvssVector,
        mutations,
        evidence,
        List.of(),
        explanation);
  }
}

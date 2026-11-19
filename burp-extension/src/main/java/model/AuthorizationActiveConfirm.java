package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationActiveConfirm(
    String status,
    @SerializedName("run_id") String runId,
    boolean confirmed,
    String classification,
    @SerializedName("bug_type") String bugType,
    String severity,
    String cwe,
    @SerializedName("cvss_score") double cvssScore,
    @SerializedName("cvss_vector") String cvssVector,
    List<AuthorizationEvidence> evidence,
    @SerializedName("run_evidence") List<AuthorizationEvidence> runEvidence,
    String explanation) {}

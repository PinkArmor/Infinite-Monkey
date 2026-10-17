package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record XssDecisionTraceEntry(
    @SerializedName("decision_id") String decisionId,
    String source,
    String stage,
    @SerializedName("input_evidence_ids") List<String> inputEvidenceIds,
    @SerializedName("proposed_action") String proposedAction,
    @SerializedName("proposed_payload_id") String proposedPayloadId,
    @SerializedName("policy_result") String policyResult,
    @SerializedName("rejection_code") String rejectionCode,
    String reason,
    @SerializedName("model_output_summary") String modelOutputSummary,
    @SerializedName("created_at") String createdAt) {}

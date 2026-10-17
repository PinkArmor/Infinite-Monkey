package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record BrowserVerificationEvidence(
    @SerializedName("evidence_id") String evidenceId,
    @SerializedName("signal_ids") List<String> signalIds,
    String summary,
    String details) {}

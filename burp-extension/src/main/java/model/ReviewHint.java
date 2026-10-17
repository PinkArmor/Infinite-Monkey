package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record ReviewHint(
    @SerializedName("rule_id") String ruleId,
    String domain,
    String family,
    String confidence,
    @SerializedName("support_status") String supportStatus,
    String reason,
    @SerializedName("evidence_ids") List<String> evidenceIds) {}

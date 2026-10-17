package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** Bounded backend fingerprint summary, without captured header or body values. */
public record TechnologyHint(
    String technology,
    String category,
    String confidence,
    String version,
    @SerializedName("version_state") String versionState,
    String source,
    @SerializedName("evidence_rule_ids") List<String> evidenceRuleIds,
    @SerializedName("version_evidence_rule_ids") List<String> versionEvidenceRuleIds) {}

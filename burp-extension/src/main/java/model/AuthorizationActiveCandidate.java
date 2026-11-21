package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthorizationActiveCandidate(
    @SerializedName("candidate_id") String candidateId,
    @SerializedName("bug_type") String bugType,
    String label,
    String reason,
    String hypothesis,
    @SerializedName("source_logic_ids") List<String> sourceLogicIds,
    List<AuthorizationVariant> variants) {}

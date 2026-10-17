package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record XssBypassRound(
    @SerializedName("round_number") int roundNumber,
    String goal,
    @SerializedName("raw_qwen_output_preview") String rawQwenOutputPreview,
    @SerializedName("raw_qwen_output_hash") String rawQwenOutputHash,
    @SerializedName("parser_status") String parserStatus,
    @SerializedName("schema_error") String schemaError,
    @SerializedName("proposed_payload_count") int proposedPayloadCount,
    @SerializedName("accepted_payload_count") int acceptedPayloadCount,
    @SerializedName("executed_payload_count") int executedPayloadCount,
    @SerializedName("attempt_numbers") List<Integer> attemptNumbers) {}

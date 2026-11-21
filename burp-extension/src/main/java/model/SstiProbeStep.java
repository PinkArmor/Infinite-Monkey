package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record SstiProbeStep(
    @SerializedName("request_number") int requestNumber,
    String action,
    @SerializedName("payload_id") String payloadId,
    @SerializedName("payload_family") String payloadFamily,
    String state,
    String observation,
    @SerializedName("evidence_ids") List<String> evidenceIds,
    String limitation) {}

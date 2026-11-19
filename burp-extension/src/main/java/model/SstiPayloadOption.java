package model;

import com.google.gson.annotations.SerializedName;

public record SstiPayloadOption(
    @SerializedName("payload_id") String payloadId, String family, String purpose) {}

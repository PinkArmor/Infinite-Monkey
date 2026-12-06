package model;

import com.google.gson.annotations.SerializedName;

/** One request the tool sent during a preliminary or specialised probe run, and its outcome. */
public record ProbeExchange(
    int number,
    @SerializedName("input_id") String inputId,
    @SerializedName("profile_id") String profileId,
    @SerializedName("probe_id") String probeId,
    String payload,
    @SerializedName("sent_value") String sentValue,
    @SerializedName("request_line") String requestLine,
    @SerializedName("status_code") Integer statusCode,
    Integer length,
    @SerializedName("response_time_ms") Integer responseTimeMs,
    String observation) {}

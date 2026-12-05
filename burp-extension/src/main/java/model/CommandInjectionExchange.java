package model;

import com.google.gson.annotations.SerializedName;

public record CommandInjectionExchange(
    @SerializedName("request_number") int requestNumber,
    String kind,
    @SerializedName("probe_id") String probeId,
    @SerializedName("mutated_input_value") String mutatedInputValue,
    String method,
    String url,
    @SerializedName("request_body") String requestBody,
    @SerializedName("response_status_code") Integer responseStatusCode,
    @SerializedName("elapsed_ms") Integer elapsedMs,
    @SerializedName("response_body_excerpt") String responseBodyExcerpt,
    @SerializedName("marker_observed") boolean markerObserved,
    @SerializedName("marker_is_new_vs_baseline") boolean markerIsNewVsBaseline,
    @SerializedName("error_code") String errorCode) {}

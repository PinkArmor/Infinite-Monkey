package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;
import java.util.Map;

public record HttpResponseData(
    @SerializedName("status_code") int statusCode,
    Map<String, String> headers,
    String body,
    @SerializedName("header_entries") List<HeaderEntry> headerEntries,
    @SerializedName("response_time_ms") Long responseTimeMs,
    @SerializedName("time_to_first_byte_ms") Long timeToFirstByteMs,
    @SerializedName("request_sent_at") String requestSentAt,
    @SerializedName("response_time_source") String responseTimeSource) {
  public HttpResponseData(int statusCode, Map<String, String> headers, String body) {
    this(statusCode, headers, body, null);
  }

  public HttpResponseData(
      int statusCode, Map<String, String> headers, String body, List<HeaderEntry> headerEntries) {
    this(statusCode, headers, body, headerEntries, null, null, null, null);
  }
}

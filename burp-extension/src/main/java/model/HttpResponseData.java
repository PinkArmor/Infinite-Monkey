package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;
import java.util.Map;

public record HttpResponseData(
    @SerializedName("status_code") int statusCode,
    Map<String, String> headers,
    String body,
    @SerializedName("header_entries") List<HeaderEntry> headerEntries) {
  public HttpResponseData(int statusCode, Map<String, String> headers, String body) {
    this(statusCode, headers, body, null);
  }
}

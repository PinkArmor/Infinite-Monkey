package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;
import java.util.Map;

public record HttpRequestData(
    String method,
    String url,
    Map<String, String> headers,
    String body,
    Map<String, String> parameters,
    @SerializedName("header_entries") List<HeaderEntry> headerEntries) {
  public HttpRequestData(
      String method,
      String url,
      Map<String, String> headers,
      String body,
      Map<String, String> parameters) {
    this(method, url, headers, body, parameters, null);
  }
}

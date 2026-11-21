package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

public record AuthenticationActiveEvidence(
    String description,
    @SerializedName("original_request") Request originalRequest,
    @SerializedName("original_response") Response originalResponse,
    Request request,
    Response response,
    List<AuthenticationActiveChange> changes,
    @SerializedName("observed_signals") List<String> observedSignals) {
  public record Request(
      String method,
      String url,
      @SerializedName("content_type") String contentType,
      String body,
      @SerializedName("relevant_headers") List<String> relevantHeaders) {}

  public record Response(
      @SerializedName("status_code") int statusCode,
      @SerializedName("content_type") String contentType,
      String body,
      @SerializedName("relevant_headers") List<String> relevantHeaders) {}
}

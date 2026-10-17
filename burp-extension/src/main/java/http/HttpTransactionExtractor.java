package http;

import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import model.HeaderEntry;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;

/** Maps Montoya objects to the slice's shared DTO without performing I/O. */
public final class HttpTransactionExtractor {
  private final int maxBodyBytes;

  public HttpTransactionExtractor(int maxBodyBytes) {
    this.maxBodyBytes = maxBodyBytes;
  }

  public Optional<HttpTransaction> extract(HttpRequest request, HttpResponse response) {
    if (response == null) return Optional.empty();
    return extractForTriage(request, response, Optional.empty(), null);
  }

  public Optional<HttpTransaction> extract(HttpRequestResponse pair) {
    if (pair == null || pair.response() == null) return Optional.empty();
    return extractForTriage(pair);
  }

  public Optional<HttpTransaction> extractForTriage(HttpRequestResponse pair) {
    if (pair == null) return Optional.empty();
    return extractForTriage(pair, Optional.empty());
  }

  public Optional<HttpTransaction> extractForTriage(
      HttpRequestResponse pair, Optional<TimingData> fallbackTimingData) {
    if (pair == null) return Optional.empty();
    Optional<TimingData> capturedTimingData = timingData(pair);
    Optional<TimingData> selectedTimingData =
        capturedTimingData.isPresent() ? capturedTimingData : fallbackTimingData;
    String timingSource =
        capturedTimingData.isPresent()
            ? "captured_http_history"
            : selectedTimingData.isPresent() ? "replay_probe" : null;
    return extractForTriage(pair.request(), pair.response(), selectedTimingData, timingSource);
  }

  public Optional<HttpTransaction> extractForTriage(HttpRequest request, HttpResponse response) {
    return extractForTriage(request, response, Optional.empty(), null);
  }

  private Optional<HttpTransaction> extractForTriage(
      HttpRequest request,
      HttpResponse response,
      Optional<TimingData> timingData,
      String timingSource) {
    if (request == null) return Optional.empty();
    // Skip rather than silently truncate data under a contract with no truncation field.
    if (request.body().length() > maxBodyBytes
        || (response != null && response.body().length() > maxBodyBytes)) {
      return Optional.empty();
    }
    Map<String, String> parameters = new LinkedHashMap<>();
    request.parameters().forEach(p -> parameters.put(p.name(), p.value()));
    return Optional.of(
        new HttpTransaction(
            new HttpRequestData(
                request.method(),
                request.url(),
                headers(request.headers()),
                request.bodyToString(),
                parameters,
                entries(request.headers())),
            response == null
                ? null
                : new HttpResponseData(
                    response.statusCode(),
                    headers(response.headers()),
                    response.bodyToString(),
                    entries(response.headers()),
                    responseTimeMs(timingData),
                    timeToFirstByteMs(timingData),
                    requestSentAt(timingData),
                    timingSource)));
  }

  private List<HeaderEntry> entries(List<HttpHeader> headers) {
    return headers.stream().map(h -> new HeaderEntry(h.name(), h.value())).toList();
  }

  private Map<String, String> headers(List<HttpHeader> headers) {
    Map<String, String> result = new LinkedHashMap<>();
    headers.forEach(h -> result.put(h.name(), h.value()));
    return result;
  }

  private Long responseTimeMs(Optional<TimingData> timingData) {
    return timingData
        .map(TimingData::timeBetweenRequestSentAndEndOfResponse)
        .map(this::millis)
        .orElse(null);
  }

  private Long timeToFirstByteMs(Optional<TimingData> timingData) {
    return timingData
        .map(TimingData::timeBetweenRequestSentAndStartOfResponse)
        .map(this::millis)
        .orElse(null);
  }

  private Long millis(Duration duration) {
    return duration == null ? null : Math.max(0, duration.toMillis());
  }

  private String requestSentAt(Optional<TimingData> timingData) {
    return timingData.map(TimingData::timeRequestSent).map(Object::toString).orElse(null);
  }

  private Optional<TimingData> timingData(HttpRequestResponse pair) {
    Optional<TimingData> timingData = pair.timingData();
    return timingData == null ? Optional.empty() : timingData;
  }
}

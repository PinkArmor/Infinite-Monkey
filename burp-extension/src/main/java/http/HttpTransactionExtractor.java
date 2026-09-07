package http;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
    if (request == null || response == null) return Optional.empty();
    // Skip rather than silently truncate data under a contract with no truncation field.
    if (request.body().length() > maxBodyBytes || response.body().length() > maxBodyBytes) {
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
                parameters),
            new HttpResponseData(
                response.statusCode(), headers(response.headers()), response.bodyToString())));
  }

  private Map<String, String> headers(List<HttpHeader> headers) {
    Map<String, String> result = new LinkedHashMap<>();
    headers.forEach(h -> result.put(h.name(), h.value()));
    return result;
  }
}

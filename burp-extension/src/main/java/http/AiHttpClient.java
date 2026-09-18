package http;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import config.ExtensionConfig;
import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Set;
import model.AnalysisResponse;
import model.HttpTransaction;

/** Shared backend transport. Call only on a worker, never a Burp callback/UI thread. */
public final class AiHttpClient implements AutoCloseable {
  private final HttpClient client;
  private final URI endpoint;
  private final Duration timeout;
  private final Gson gson = new GsonBuilder().serializeNulls().create();

  public AiHttpClient(ExtensionConfig config) {
    endpoint = config.backendUrl();
    timeout = config.requestTimeout();
    client =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(timeout)
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(
                new ProxySelector() {
                  @Override
                  public java.util.List<java.net.Proxy> select(URI uri) {
                    return java.util.List.of(java.net.Proxy.NO_PROXY);
                  }

                  @Override
                  public void connectFailed(
                      URI uri, java.net.SocketAddress address, IOException error) {}
                })
            .build();
  }

  public AnalysisResponse analyze(HttpTransaction transaction)
      throws IOException, InterruptedException {
    return analyze(transaction, null);
  }

  public AnalysisResponse analyze(HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(endpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpRequest request =
        builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(transaction))).build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) {
      throw backendError(response.body());
    }
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      JsonArray findings = root.getAsJsonArray("findings");
      if (findings == null) throw new IllegalArgumentException();
      for (JsonElement element : findings) validateFinding(element.getAsJsonObject());
      return gson.fromJson(root, AnalysisResponse.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid analysis response");
    }
  }

  private static BackendAnalysisException backendError(String body) {
    String code = "UNKNOWN_BACKEND_ERROR";
    try {
      JsonObject root = JsonParser.parseString(body).getAsJsonObject();
      if ("error".equals(requiredString(root, "status"))) {
        code = requiredString(root.getAsJsonObject("error"), "code");
      }
    } catch (RuntimeException e) {
      // Backend text is untrusted and may contain traffic. Never display it.
    }
    if (!Set.of(
            "MODEL_UNAVAILABLE",
            "MODEL_TIMEOUT",
            "MODEL_TRANSPORT_ERROR",
            "MODEL_HTTP_ERROR",
            "MODEL_OUTPUT_LIMIT",
            "MODEL_RESPONSE_INVALID",
            "OUTPUT_JSON_INVALID",
            "OUTPUT_SIZE_LIMIT",
            "OUTPUT_SCHEMA_INVALID",
            "OUTPUT_GROUNDING_FAILED",
            "ANALYSIS_LIMIT_EXCEEDED",
            "INVALID_HTTP_TRANSACTION",
            "ANALYSIS_FAILED",
            "INTERNAL_ERROR")
        .contains(code)) {
      code = "UNKNOWN_BACKEND_ERROR";
    }
    return new BackendAnalysisException(code, safeErrorMessage(code));
  }

  private static String safeErrorMessage(String code) {
    return switch (code) {
      case "MODEL_UNAVAILABLE" -> "Local AI model is unavailable. Start Ollama and try again.";
      case "MODEL_TIMEOUT" -> "AI analysis timed out while waiting for the model.";
      case "MODEL_TRANSPORT_ERROR" -> "Connection to the local AI model failed.";
      case "MODEL_HTTP_ERROR" -> "The local AI model returned an HTTP error.";
      case "MODEL_OUTPUT_LIMIT" -> "The model stopped at its generation limit.";
      case "MODEL_RESPONSE_INVALID" -> "The local AI model returned an invalid response.";
      case "OUTPUT_JSON_INVALID" -> "The model returned invalid JSON.";
      case "OUTPUT_SIZE_LIMIT" -> "The model output exceeded the parser size limit.";
      case "OUTPUT_SCHEMA_INVALID" -> "The model response did not match the required format.";
      case "OUTPUT_GROUNDING_FAILED" ->
          "The model response could not be verified against the transaction.";
      case "ANALYSIS_LIMIT_EXCEEDED" -> "This transaction exceeds the analysis call limit.";
      case "INVALID_HTTP_TRANSACTION" -> "The selected HTTP transaction is invalid.";
      case "ANALYSIS_FAILED" -> "AI analysis could not complete.";
      case "INTERNAL_ERROR" -> "The backend encountered an unexpected error.";
      default -> "AI analysis failed due to an unexpected backend response.";
    };
  }

  private static void validateFinding(JsonObject finding) {
    requiredString(finding, "weakness");
    requiredString(finding, "explanation");
    requiredString(finding, "recommendation");
    if (!Set.of("info", "low", "medium", "high", "critical")
        .contains(requiredString(finding, "severity"))) {
      throw new IllegalArgumentException();
    }
    if (finding.has("cwe") && !finding.get("cwe").isJsonNull()) requiredString(finding, "cwe");
    JsonElement confidence = finding.get("confidence");
    if (confidence == null
        || !confidence.isJsonPrimitive()
        || !confidence.getAsJsonPrimitive().isNumber()) {
      throw new IllegalArgumentException();
    }
    double value = confidence.getAsDouble();
    if (!Double.isFinite(value) || value < 0 || value > 1) throw new IllegalArgumentException();
    JsonArray evidence = finding.getAsJsonArray("evidence");
    if (evidence == null) throw new IllegalArgumentException();
    for (JsonElement item : evidence) {
      requiredString(item.getAsJsonObject(), "location");
      requiredString(item.getAsJsonObject(), "description");
    }
  }

  private static String requiredString(JsonObject object, String name) {
    JsonElement value = object.get(name);
    if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
      throw new IllegalArgumentException();
    }
    return value.getAsString();
  }

  @Override
  public void close() {
    client.shutdownNow();
  }
}

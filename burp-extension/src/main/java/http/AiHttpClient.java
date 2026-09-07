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
    HttpRequest request =
        HttpRequest.newBuilder(endpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(transaction)))
            .build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) {
      // Do not include backend body/messages: they may contain captured traffic.
      throw new IOException("Backend returned HTTP " + response.statusCode());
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

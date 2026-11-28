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
import java.util.HashSet;
import java.util.Set;
import model.AnalysisResponse;
import model.AuthenticationActiveConfirm;
import model.AuthenticationActivePlan;
import model.AuthenticationActiveRun;
import model.AuthenticationAnalysisResult;
import model.AuthorizationActiveConfirm;
import model.AuthorizationActivePlan;
import model.AuthorizationActiveRun;
import model.AuthorizationAnalysisResult;
import model.BrowserVerificationResponse;
import model.HttpTransaction;
import model.SequenceAnalysisRequest;
import model.TriageResponse;
import model.XssActivePlan;
import model.XssActiveRun;
import model.XssBypassRun;

/** Shared backend transport. Call only on a worker, never a Burp callback/UI thread. */
public final class AiHttpClient implements AutoCloseable {
  private final HttpClient client;
  private final URI endpoint;
  private final URI triageEndpoint;
  private final URI activePlanEndpoint;
  private final URI activeRunsEndpoint;
  private final URI sstiAnalyzeEndpoint;
  private final URI authenticationAnalyzeEndpoint;
  private final URI authenticationActivePlanEndpoint;
  private final URI authenticationActiveRunsEndpoint;
  private final URI sstiPlanEndpoint;
  private final URI sstiRunsEndpoint;
  private final URI browserVerificationsEndpoint;
  private final URI bypassRunsEndpoint;
  private final URI authorizationAnalyzeEndpoint;
  private final URI authorizationActivePlanEndpoint;
  private final URI authorizationActiveRunsEndpoint;
  private final URI sequenceEndpoint;
  private final Duration timeout;
  private final Gson gson = new GsonBuilder().serializeNulls().create();

  public AiHttpClient(ExtensionConfig config) {
    endpoint = config.backendUrl();
    triageEndpoint = endpoint.resolve("triage");
    activePlanEndpoint = endpoint.resolve("xss/active/plan");
    activeRunsEndpoint = endpoint.resolve("xss/active/runs");
    sstiAnalyzeEndpoint = endpoint.resolve("ssti/analyze");
    authenticationAnalyzeEndpoint = endpoint.resolve("authentication/analyze");
    authenticationActivePlanEndpoint = endpoint.resolve("authentication/active/plan");
    authenticationActiveRunsEndpoint = endpoint.resolve("authentication/active/runs");
    sstiPlanEndpoint = endpoint.resolve("ssti/active/plan");
    sstiRunsEndpoint = endpoint.resolve("ssti/active/runs");
    browserVerificationsEndpoint = endpoint.resolve("xss/browser-verifications");
    authorizationAnalyzeEndpoint = endpoint.resolve("authorization/analyze");
    authorizationActivePlanEndpoint = endpoint.resolve("authorization/active/plan");
    authorizationActiveRunsEndpoint = endpoint.resolve("authorization/active/runs");
    bypassRunsEndpoint = endpoint.resolve("xss/bypass-runs");
    sequenceEndpoint = endpoint.resolve("sequence/analyze");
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
    return analyzeAt(endpoint, transaction, jobId);
  }

  public AnalysisResponse analyzeFamily(HttpTransaction transaction, String jobId, String family)
      throws IOException, InterruptedException {
    if (!Set.of(
            "sql_injection", "nosql_injection", "mfa", "password_reset", "vertical_access_control")
        .contains(family)) throw new IllegalArgumentException("Unknown analyzer family");
    return analyzeAt(endpoint.resolve("family/" + family + "/analyze"), transaction, jobId);
  }

  private AnalysisResponse analyzeAt(URI target, HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    return analyzePayloadAt(target, transaction, jobId);
  }

  public AnalysisResponse analyzeSequence(SequenceAnalysisRequest request, String jobId)
      throws IOException, InterruptedException {
    if (request == null
        || !Set.of("mfa", "vertical_access_control").contains(request.family())
        || request.items() == null
        || request.items().size() < 2
        || request.items().size() > 10) throw new IllegalArgumentException("Invalid sequence");
    return analyzePayloadAt(sequenceEndpoint, request, jobId);
  }

  private AnalysisResponse analyzePayloadAt(URI target, Object payload, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(target).timeout(timeout).header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpRequest request =
        builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(payload))).build();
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
      if (root.has("analysis_scope") && !root.get("analysis_scope").isJsonNull())
        validateScope(root.getAsJsonObject("analysis_scope"));
      if (root.has("technologies") && !root.get("technologies").isJsonNull())
        validateTechnologies(root.getAsJsonArray("technologies"));
      return gson.fromJson(root, AnalysisResponse.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid analysis response");
    }
  }

  public AnalysisResponse analyzeSsti(HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(sstiAnalyzeEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpRequest request =
        builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(transaction))).build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      JsonArray findings = root.getAsJsonArray("findings");
      if (findings == null) throw new IllegalArgumentException();
      for (JsonElement element : findings) validateFinding(element.getAsJsonObject());
      if (root.has("analysis_scope") && !root.get("analysis_scope").isJsonNull())
        validateScope(root.getAsJsonObject("analysis_scope"));
      return gson.fromJson(root, AnalysisResponse.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid analysis response");
    }
  }

  public AuthenticationAnalysisResult analyzeAuthentication(
      HttpTransaction transaction, String jobId) throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(authenticationAnalyzeEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpRequest request =
        builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(transaction))).build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"authentication".equals(requiredString(root, "category")))
        throw new IllegalArgumentException();
      boundedString(root, "observed", 4000);
      boundedString(root, "endpoint_function", 240);
      JsonArray hypotheses = root.getAsJsonArray("hypotheses");
      if (hypotheses == null || hypotheses.size() > 3) throw new IllegalArgumentException();
      for (JsonElement element : hypotheses) validateHypothesis(element.getAsJsonObject());
      JsonArray sources = root.getAsJsonArray("retrieved_sources");
      if (sources == null || sources.size() > 5) throw new IllegalArgumentException();
      for (JsonElement element : sources) validateSource(element.getAsJsonObject());
      JsonElement verified = root.get("needs_verification");
      if (verified == null
          || !verified.isJsonPrimitive()
          || !verified.getAsJsonPrimitive().isBoolean()
          || !verified.getAsBoolean()) throw new IllegalArgumentException();
      return gson.fromJson(root, AuthenticationAnalysisResult.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid analysis response");
    }
  }

  public AuthenticationActivePlan createAuthenticationActivePlan(
      HttpTransaction transaction, java.util.List<String> hypothesisTypes, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.add("transaction", gson.toJsonTree(transaction));
    body.add("hypothesis_types", gson.toJsonTree(hypothesisTypes));
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(authenticationActivePlanEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "plan_id", 64);
      JsonArray candidates = root.getAsJsonArray("candidates");
      if (candidates == null || candidates.isEmpty() || candidates.size() > 16)
        throw new IllegalArgumentException();
      boundedString(root, "selected_candidate_id", 128);
      boundedString(root, "decision_reason", 240);
      if (root.getAsJsonArray("retrieved_sources") == null) throw new IllegalArgumentException();
      return gson.fromJson(root, AuthenticationActivePlan.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authentication active plan");
    }
  }

  public AuthorizationAnalysisResult analyzeAuthorization(HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(authorizationAnalyzeEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpRequest request =
        builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(transaction))).build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"authorization".equals(requiredString(root, "category")))
        throw new IllegalArgumentException();
      boundedString(root, "observed", 4000);
      boundedString(root, "endpoint_function", 240);
      JsonArray hypotheses = root.getAsJsonArray("hypotheses");
      if (hypotheses == null || hypotheses.size() > 3) throw new IllegalArgumentException();
      for (JsonElement element : hypotheses) validateHypothesis(element.getAsJsonObject());
      JsonArray sources = root.getAsJsonArray("retrieved_sources");
      if (sources == null || sources.size() > 5) throw new IllegalArgumentException();
      for (JsonElement element : sources) validateSource(element.getAsJsonObject());
      JsonElement verified = root.get("needs_verification");
      if (verified == null || !verified.isJsonPrimitive() || !verified.getAsBoolean())
        throw new IllegalArgumentException();
      return gson.fromJson(root, AuthorizationAnalysisResult.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authorization analysis response");
    }
  }

  public AuthorizationActivePlan createAuthorizationActivePlan(
      HttpTransaction transaction, String victimReference, String victimMarker, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.add("transaction", gson.toJsonTree(transaction));
    body.addProperty("victim_object_reference", victimReference == null ? "" : victimReference);
    body.addProperty("victim_marker", victimMarker == null ? "" : victimMarker);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(authorizationActivePlanEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "plan_id", 64);
      JsonArray candidates = root.getAsJsonArray("candidates");
      if (candidates == null || candidates.isEmpty()) throw new IllegalArgumentException();
      return gson.fromJson(root, AuthorizationActivePlan.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authorization active plan");
    }
  }

  public AuthorizationActiveRun startAuthorizationActiveRun(
      String planId, String candidateId, String jobId) throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.addProperty("plan_id", planId);
    body.addProperty("candidate_id", candidateId);
    body.addProperty("user_confirmed", true);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(authorizationActiveRunsEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "run_id", 64);
      return gson.fromJson(root, AuthorizationActiveRun.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authorization active run");
    }
  }

  public AuthorizationActiveConfirm confirmAuthorizationActiveRun(String runId, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(
                URI.create(authorizationActiveRunsEndpoint.toString() + "/" + runId + "/confirm"))
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.noBody()).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      return gson.fromJson(root, AuthorizationActiveConfirm.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authorization confirmation");
    }
  }

  public AuthenticationActiveRun startAuthenticationActiveRun(
      String planId, String candidateId, String jobId) throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.addProperty("plan_id", planId);
    body.addProperty("candidate_id", candidateId);
    body.addProperty("user_confirmed", true);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(authenticationActiveRunsEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseAuthenticationActiveRun(response.body());
  }

  public AuthenticationActiveConfirm confirmAuthenticationActiveRun(String runId, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(
                URI.create(authenticationActiveRunsEndpoint.toString() + "/" + runId + "/confirm"))
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.noBody()).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "run_id", 64);
      boundedString(root, "classification", 64);
      boundedString(root, "bug_type", 64);
      return gson.fromJson(root, AuthenticationActiveConfirm.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authentication confirmation");
    }
  }

  private AuthenticationActiveRun parseAuthenticationActiveRun(String body) throws IOException {
    try {
      JsonObject root = JsonParser.parseString(body).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "run_id", 64);
      boundedString(root, "plan_id", 64);
      if (!Set.of("COMPLETED", "FAILED").contains(requiredString(root, "state")))
        throw new IllegalArgumentException();
      if (root.getAsJsonObject("selected_candidate") == null) throw new IllegalArgumentException();
      return gson.fromJson(root, AuthenticationActiveRun.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid authentication active run");
    }
  }

  public TriageResponse triage(HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(triageEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(transaction))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      validateTechnologies(root.getAsJsonArray("technologies"));
      JsonArray families = root.getAsJsonArray("family_catalog");
      if (families == null || families.size() > 32) throw new IllegalArgumentException();
      for (JsonElement item : families) {
        JsonObject family = item.getAsJsonObject();
        if (!Set.of("injection", "authentication", "authorization")
            .contains(requiredString(family, "domain"))) throw new IllegalArgumentException();
        boundedString(family, "family", 64);
        if (!Set.of("supported_now", "triage_only", "planned", "future")
            .contains(requiredString(family, "support_status")))
          throw new IllegalArgumentException();
      }
      JsonObject boundary = root.getAsJsonObject("bug_boundary");
      if (boundary == null) throw new IllegalArgumentException();
      JsonArray hints = boundary.getAsJsonArray("review_hints");
      JsonArray evidence = boundary.getAsJsonArray("evidence");
      if (hints == null || evidence == null || hints.size() > 32 || evidence.size() > 32)
        throw new IllegalArgumentException();
      Set<String> knownEvidence = new HashSet<>();
      for (JsonElement item : evidence) {
        JsonObject object = item.getAsJsonObject();
        boundedString(object, "id", 32);
        boundedString(object, "source", 64);
        boundedString(object, "description", 512);
        if (!knownEvidence.add(requiredString(object, "id"))) throw new IllegalArgumentException();
      }
      for (JsonElement item : hints) {
        JsonObject object = item.getAsJsonObject();
        boundedString(object, "rule_id", 128);
        if (!Set.of("injection", "authentication", "authorization")
            .contains(requiredString(object, "domain"))) throw new IllegalArgumentException();
        boundedString(object, "family", 64);
        if (!Set.of("low", "medium", "high").contains(requiredString(object, "confidence")))
          throw new IllegalArgumentException();
        if (!Set.of("supported_now", "triage_only", "planned", "future")
            .contains(requiredString(object, "support_status")))
          throw new IllegalArgumentException();
        boundedString(object, "reason", 512);
        validateEvidenceIds(object.getAsJsonArray("evidence_ids"), knownEvidence);
      }
      JsonObject actions = boundary.getAsJsonObject("actions");
      if (actions == null) throw new IllegalArgumentException();
      JsonObject run = actions.getAsJsonObject("run_xss_analysis");
      JsonObject override = actions.getAsJsonObject("analyze_xss_anyway");
      validateTriageAction(run, knownEvidence);
      validateTriageAction(override, knownEvidence);
      if (run.get("requires_confirmation").getAsBoolean()
          || !override.get("requires_confirmation").getAsBoolean()
          || ("enabled".equals(requiredString(run, "state"))
              && run.getAsJsonArray("evidence_ids").isEmpty()))
        throw new IllegalArgumentException();
      JsonObject capabilities = root.getAsJsonObject("backend_capabilities");
      if (capabilities == null
          || !Set.of("rule", "mock", "llm", "llm_context", "family", "unknown")
              .contains(requiredString(capabilities, "analyzer_mode")))
        throw new IllegalArgumentException();
      JsonElement supported = capabilities.get("xss_analysis_supported");
      if (supported == null
          || !supported.isJsonPrimitive()
          || !supported.getAsJsonPrimitive().isBoolean()) throw new IllegalArgumentException();
      return gson.fromJson(root, TriageResponse.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid triage response");
    }
  }

  public XssActivePlan createXssActivePlan(HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.add("transaction", gson.toJsonTree(transaction));
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(activePlanEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "plan_id", 64);
      JsonArray candidates = root.getAsJsonArray("candidates");
      JsonArray catalog = root.getAsJsonArray("payload_catalog");
      if (candidates == null || candidates.isEmpty() || candidates.size() > 64)
        throw new IllegalArgumentException();
      if (catalog == null || catalog.isEmpty() || catalog.size() > 16)
        throw new IllegalArgumentException();
      return gson.fromJson(root, XssActivePlan.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid active plan response");
    }
  }

  public XssActivePlan createSstiActivePlan(HttpTransaction transaction, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.add("transaction", gson.toJsonTree(transaction));
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(sstiPlanEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    try {
      JsonObject root = JsonParser.parseString(response.body()).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "plan_id", 64);
      JsonArray candidates = root.getAsJsonArray("candidates");
      JsonArray catalog = root.getAsJsonArray("payload_catalog");
      if (candidates == null || candidates.isEmpty() || candidates.size() > 64)
        throw new IllegalArgumentException();
      if (catalog == null || catalog.isEmpty() || catalog.size() > 16)
        throw new IllegalArgumentException();
      return gson.fromJson(root, XssActivePlan.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid active plan response");
    }
  }

  public XssActiveRun startSstiActiveRun(String planId, String candidateId, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.addProperty("plan_id", planId);
    body.addProperty("candidate_id", candidateId);
    body.addProperty("user_confirmed", true);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(sstiRunsEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseActiveRun(response.body());
  }

  public XssActiveRun startSstiBypass(String runId) throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(
                    URI.create(sstiRunsEndpoint.toString() + "/" + runId + "/bypass"))
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseActiveRun(response.body());
  }

  public XssActiveRun getSstiActiveRun(String runId) throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(URI.create(sstiRunsEndpoint.toString() + "/" + runId))
                .timeout(timeout)
                .GET()
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseActiveRun(response.body());
  }

  public void cancelSstiActiveRun(String runId) throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(
                    URI.create(sstiRunsEndpoint.toString() + "/" + runId + "/cancel"))
                .timeout(timeout)
                .POST(HttpRequest.BodyPublishers.noBody())
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
  }

  public XssActiveRun startXssActiveRun(String planId, String candidateId, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.addProperty("plan_id", planId);
    body.addProperty("candidate_id", candidateId);
    body.addProperty("user_confirmed", true);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(activeRunsEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseActiveRun(response.body());
  }

  public XssActiveRun getXssActiveRun(String runId) throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(URI.create(activeRunsEndpoint.toString() + "/" + runId))
                .timeout(timeout)
                .GET()
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseActiveRun(response.body());
  }

  public void cancelXssActiveRun(String runId) throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(
                    URI.create(activeRunsEndpoint.toString() + "/" + runId + "/cancel"))
                .timeout(timeout)
                .POST(HttpRequest.BodyPublishers.noBody())
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
  }

  public BrowserVerificationResponse confirmSsti(String runId, String jobId)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(URI.create(sstiRunsEndpoint.toString() + "/" + runId + "/confirm"))
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.noBody()).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseBrowserVerification(response.body());
  }

  public BrowserVerificationResponse startXssBrowserVerification(
      String activeRunId, String candidateId, String jobId)
      throws IOException, InterruptedException {
    return startXssBrowserVerification(activeRunId, candidateId, jobId, null);
  }

  public BrowserVerificationResponse startXssBrowserVerification(
      String activeRunId, String candidateId, String jobId, String bypassRunId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.addProperty("source_active_run_id", activeRunId);
    body.addProperty("candidate_id", candidateId);
    body.addProperty("user_confirmed", true);
    body.addProperty("mode", "headless");
    if (bypassRunId != null) body.addProperty("bypass_run_id", bypassRunId);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(browserVerificationsEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseBrowserVerification(response.body());
  }

  public BrowserVerificationResponse getXssBrowserVerification(String verificationId)
      throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(
                    URI.create(browserVerificationsEndpoint.toString() + "/" + verificationId))
                .timeout(timeout)
                .GET()
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseBrowserVerification(response.body());
  }

  public XssBypassRun startXssBypassRun(String activeRunId, String candidateId, String jobId)
      throws IOException, InterruptedException {
    JsonObject body = new JsonObject();
    body.addProperty("source_active_run_id", activeRunId);
    body.addProperty("candidate_id", candidateId);
    body.addProperty("user_confirmed", true);
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(bypassRunsEndpoint)
            .timeout(timeout)
            .header("Content-Type", "application/json");
    if (jobId != null) builder.header("X-Infinite-Monkey-Job-Id", jobId);
    HttpResponse<String> response =
        client.send(
            builder.POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseXssBypassRun(response.body());
  }

  public XssBypassRun getXssBypassRun(String bypassRunId) throws IOException, InterruptedException {
    HttpResponse<String> response =
        client.send(
            HttpRequest.newBuilder(URI.create(bypassRunsEndpoint.toString() + "/" + bypassRunId))
                .timeout(java.time.Duration.ofSeconds(20))
                .GET()
                .build(),
            HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 200) throw backendError(response.body());
    return parseXssBypassRun(response.body());
  }

  private XssActiveRun parseActiveRun(String body) throws IOException {
    try {
      JsonObject root = JsonParser.parseString(body).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "run_id", 64);
      boundedString(root, "plan_id", 64);
      if (!Set.of("QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT")
          .contains(requiredString(root, "state"))) throw new IllegalArgumentException();
      if (root.getAsJsonArray("steps") == null
          || root.getAsJsonArray("evidence") == null
          || root.getAsJsonArray("decision_trace") == null) throw new IllegalArgumentException();
      return gson.fromJson(root, XssActiveRun.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid active run response");
    }
  }

  private BrowserVerificationResponse parseBrowserVerification(String body) throws IOException {
    try {
      JsonObject root = JsonParser.parseString(body).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "verification_id", 64);
      boundedString(root, "source_active_run_id", 64);
      boundedString(root, "source_plan_id", 64);
      boundedString(root, "candidate_id", 128);
      if (!Set.of("queued", "running", "completed", "failed", "cancelled")
          .contains(requiredString(root, "state"))) throw new IllegalArgumentException();
      if (!"headless".equals(requiredString(root, "mode"))) throw new IllegalArgumentException();
      if (root.has("verdict") && !root.get("verdict").isJsonNull()) {
        if (!Set.of(
                "confirmed_xss",
                "confirmed_ssti",
                "not_confirmed",
                "inconclusive",
                "unsupported_browser_flow",
                "payload_rejected_by_policy",
                "browser_unavailable")
            .contains(requiredString(root, "verdict"))) throw new IllegalArgumentException();
      }
      if (root.getAsJsonArray("payload_attempts") == null
          || root.getAsJsonArray("baseline_signals") == null
          || root.getAsJsonArray("attack_signals") == null
          || root.getAsJsonArray("evidence") == null
          || root.getAsJsonArray("limitations") == null) throw new IllegalArgumentException();
      return gson.fromJson(root, BrowserVerificationResponse.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid browser verification response");
    }
  }

  private XssBypassRun parseXssBypassRun(String body) throws IOException {
    try {
      JsonObject root = JsonParser.parseString(body).getAsJsonObject();
      if (!"success".equals(requiredString(root, "status"))) throw new IllegalArgumentException();
      boundedString(root, "bypass_run_id", 64);
      boundedString(root, "source_active_run_id", 64);
      boundedString(root, "source_plan_id", 64);
      boundedString(root, "candidate_id", 128);
      if (!Set.of("queued", "running", "completed", "failed")
          .contains(requiredString(root, "state"))) throw new IllegalArgumentException();
      if (root.has("verdict") && !root.get("verdict").isJsonNull()) {
        if (!Set.of(
                "confirmed_xss",
                "ready_for_confirm",
                "not_confirmed_after_bypass_budget",
                "payload_rejected_by_policy",
                "inconclusive")
            .contains(requiredString(root, "verdict"))) throw new IllegalArgumentException();
      }
      if (!Set.of("qwen", "fallback", "none").contains(requiredString(root, "confirmed_by")))
        throw new IllegalArgumentException();
      JsonElement qwenSuccess = root.get("qwen_success");
      if (qwenSuccess == null
          || !qwenSuccess.isJsonPrimitive()
          || !qwenSuccess.getAsJsonPrimitive().isBoolean()) throw new IllegalArgumentException();
      if (root.getAsJsonArray("rounds") == null
          || root.getAsJsonArray("payload_attempts") == null
          || root.getAsJsonArray("baseline_signals") == null
          || root.getAsJsonArray("attack_signals") == null
          || root.getAsJsonArray("evidence") == null
          || root.getAsJsonArray("limitations") == null) throw new IllegalArgumentException();
      return gson.fromJson(root, XssBypassRun.class);
    } catch (RuntimeException e) {
      throw new IOException("Backend returned an invalid bypass run response");
    }
  }

  private static void validateTriageAction(JsonObject action, Set<String> knownEvidence) {
    if (action == null
        || !Set.of("enabled", "disabled", "hidden").contains(requiredString(action, "state")))
      throw new IllegalArgumentException();
    boundedString(action, "reason_code", 64);
    boundedString(action, "reason", 512);
    JsonElement confirm = action.get("requires_confirmation");
    if (confirm == null || !confirm.isJsonPrimitive() || !confirm.getAsJsonPrimitive().isBoolean())
      throw new IllegalArgumentException();
    validateEvidenceIds(action.getAsJsonArray("evidence_ids"), knownEvidence);
  }

  private static void validateEvidenceIds(JsonArray ids, Set<String> knownEvidence) {
    if (ids == null || ids.size() > 32) throw new IllegalArgumentException();
    for (JsonElement id : ids) {
      if (!id.isJsonPrimitive()
          || !id.getAsJsonPrimitive().isString()
          || id.getAsString().length() > 32) throw new IllegalArgumentException();
      if (!knownEvidence.contains(id.getAsString())) throw new IllegalArgumentException();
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
            "ACTIVE_ORIGIN_NOT_ALLOWED",
            "ACTIVE_UNSUPPORTED_CONTENT_TYPE",
            "ACTIVE_NO_MUTABLE_INPUT",
            "ACTIVE_CONFIRMATION_REQUIRED",
            "ACTIVE_PLAN_NOT_FOUND",
            "ACTIVE_PLAN_EXPIRED",
            "ACTIVE_CANDIDATE_NOT_FOUND",
            "ACTIVE_RUN_NOT_FOUND",
            "ACTIVE_INPUT_NOT_MUTABLE",
            "ACTIVE_INPUT_NOT_FOUND",
            "ACTIVE_HTTP_TIMEOUT",
            "ACTIVE_HTTP_ERROR",
            "ACTIVE_INTERNAL_ERROR",
            "REQUEST_BUDGET_EXHAUSTED",
            "MODEL_DECISION_FAILED",
            "MODEL_DECISION_TIMEOUT",
            "MODEL_OUTPUT_REJECTED",
            "POLICY_REJECTED_MODEL_PROPOSAL",
            "BROWSER_VERIFY_CONFIRMATION_REQUIRED",
            "BROWSER_VERIFY_NOT_FOUND",
            "ACTIVE03_CONFIRMATION_REQUIRED",
            "ACTIVE03_NOT_FOUND",
            "ACTIVE03_SOURCE_RUN_NOT_COMPLETED",
            "ACTIVE03_SOURCE_RUN_NOT_USABLE",
            "ACTIVE03_CANDIDATE_MISMATCH",
            "ACTIVE03_LOCAL_ONLY",
            "ACTIVE03_UNSUPPORTED_FLOW",
            "ACTIVE03_INPUT_NOT_FOUND",
            "ACTIVE_RUN_NOT_COMPLETED",
            "ACTIVE_RUN_NOT_VERIFIABLE",
            "CANDIDATE_NOT_IN_ACTIVE_RUN",
            "BROWSER_UNSUPPORTED_FLOW",
            "SSTI_NO_MUTABLE_INPUT",
            "SSTI_CONFIRMATION_REQUIRED",
            "SSTI_CANDIDATE_NOT_FOUND",
            "SSTI_PLAN_NOT_FOUND",
            "SSTI_PLAN_EXPIRED",
            "SSTI_RUN_NOT_FOUND",
            "SSTI_NOT_EVALUATED",
            "SSTI_ORIGIN_NOT_ALLOWED",
            "SSTI_INPUT_NOT_FOUND",
            "SSTI_REQUEST_BUDGET",
            "SSTI_BYPASS_NOT_AVAILABLE",
            "AUTH_ACTIVE_NO_CANDIDATE",
            "AUTH_ACTIVE_CONFIRMATION_REQUIRED",
            "AUTH_ACTIVE_PLAN_NOT_FOUND",
            "AUTH_ACTIVE_PLAN_EXPIRED",
            "AUTH_ACTIVE_CANDIDATE_NOT_FOUND",
            "AUTH_ACTIVE_RUN_NOT_FOUND",
            "AUTH_ACTIVE_NOT_READY",
            "AUTH_ACTIVE_LOCAL_ONLY",
            "INVALID_HTTP_TRANSACTION",
            "ANALYSIS_FAILED",
            "INTERNAL_ERROR",
            "AUTH_INDEX_NOT_READY",
            "AUTHORIZATION_TARGET_NOT_ALLOWED",
            "AUTHORIZATION_ACTIVE_NO_CANDIDATE",
            "AUTHORIZATION_INDEX_NOT_READY",
            "AUTHORIZATION_ACTIVE_MODEL_UNAVAILABLE",
            "AUTHORIZATION_ACTIVE_MODEL_OUTPUT",
            "AUTHORIZATION_ACTIVE_MODEL_OUTPUT_LIMIT",
            "AUTHORIZATION_ACTIVE_CITATION",
            "AUTHORIZATION_VARIANT_REJECTED",
            "AUTHORIZATION_PLAN_NOT_FOUND",
            "AUTHORIZATION_PLAN_EXPIRED",
            "AUTHORIZATION_CONFIRMATION_REQUIRED",
            "AUTHORIZATION_RUN_NOT_FOUND",
            "AUTHORIZATION_CANDIDATE_MISMATCH",
            "AUTHORIZATION_EXTERNAL_TEST_REQUIRES_CONTEXT")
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
      case "AUTH_INDEX_NOT_READY" ->
          "Authentication index is not ready. Rebuild it or restart the backend.";
      case "ANALYSIS_LIMIT_EXCEEDED" -> "This transaction exceeds the analysis call limit.";
      case "ACTIVE_ORIGIN_NOT_ALLOWED" ->
          "Active XSS testing supports HTTP/HTTPS targets without URL credentials.";
      case "ACTIVE_UNSUPPORTED_CONTENT_TYPE" ->
          "Active XSS currently supports HTML responses only.";
      case "ACTIVE_NO_MUTABLE_INPUT" -> "No query or form input is available for active testing.";
      case "ACTIVE_CONFIRMATION_REQUIRED" -> "Active testing requires confirmation.";
      case "ACTIVE_PLAN_NOT_FOUND", "ACTIVE_PLAN_EXPIRED" ->
          "The active test plan is no longer available. Create a new plan.";
      case "ACTIVE_CANDIDATE_NOT_FOUND" -> "The selected active input candidate was not found.";
      case "ACTIVE_RUN_NOT_FOUND" -> "The active run was not found.";
      case "ACTIVE_INPUT_NOT_MUTABLE", "ACTIVE_INPUT_NOT_FOUND" ->
          "The selected input cannot be mutated for this active test.";
      case "ACTIVE_HTTP_TIMEOUT" -> "The active probe timed out.";
      case "ACTIVE_HTTP_ERROR" -> "The active probe failed to reach the selected target.";
      case "REQUEST_BUDGET_EXHAUSTED" -> "The active request budget was exhausted.";
      case "MODEL_DECISION_FAILED", "MODEL_DECISION_TIMEOUT", "MODEL_OUTPUT_REJECTED" ->
          "The model decision step failed or was rejected.";
      case "POLICY_REJECTED_MODEL_PROPOSAL" -> "The active policy rejected the model proposal.";
      case "BROWSER_VERIFY_CONFIRMATION_REQUIRED" -> "Browser verification requires confirmation.";
      case "BROWSER_VERIFY_NOT_FOUND" -> "The browser verification job was not found.";
      case "ACTIVE03_CONFIRMATION_REQUIRED" -> "Bypass loop requires confirmation.";
      case "ACTIVE03_NOT_FOUND" -> "The bypass run was not found.";
      case "ACTIVE03_SOURCE_RUN_NOT_COMPLETED" ->
          "Active probing must complete before the bypass loop.";
      case "ACTIVE03_SOURCE_RUN_NOT_USABLE" ->
          "This active result is not eligible for the bypass loop.";
      case "ACTIVE03_CANDIDATE_MISMATCH" ->
          "The selected candidate does not belong to the active run.";
      case "ACTIVE03_LOCAL_ONLY" -> "The bypass loop is local-only. Use a localhost lab target.";
      case "ACTIVE03_UNSUPPORTED_FLOW" ->
          "Bypass supports a GET query, or a stored form whose probe reached the stored page.";
      case "ACTIVE03_INPUT_NOT_FOUND" -> "The selected input cannot be found for bypass testing.";
      case "ACTIVE_RUN_NOT_COMPLETED" ->
          "Active probing must complete before browser verification.";
      case "ACTIVE_RUN_NOT_VERIFIABLE" ->
          "This active result is not eligible for browser verification.";
      case "CANDIDATE_NOT_IN_ACTIVE_RUN" ->
          "The selected candidate does not belong to the active run.";
      case "BROWSER_UNSUPPORTED_FLOW" ->
          "Browser verification supports a GET query, or a stored form whose probe reached the stored page.";
      case "SSTI_NO_MUTABLE_INPUT" -> "No query or form input is available for SSTI planning.";
      case "SSTI_CONFIRMATION_REQUIRED" -> "SSTI active testing requires confirmation.";
      case "SSTI_CANDIDATE_NOT_FOUND", "SSTI_INPUT_NOT_FOUND" ->
          "The selected SSTI input was not found.";
      case "SSTI_PLAN_NOT_FOUND", "SSTI_PLAN_EXPIRED" -> "The SSTI plan is missing or expired.";
      case "SSTI_RUN_NOT_FOUND" -> "The SSTI run was not found.";
      case "SSTI_NOT_EVALUATED" -> "SSTI confirm needs a completed arithmetic evaluation.";
      case "SSTI_BYPASS_NOT_AVAILABLE" -> "SSTI bypass is not available for this run.";
      case "SSTI_ORIGIN_NOT_ALLOWED" -> "The SSTI target URL is not allowed.";
      case "SSTI_REQUEST_BUDGET" -> "The SSTI request budget was exhausted.";
      case "AUTH_ACTIVE_NO_CANDIDATE" ->
          "No Authentication Logic mutation is available for this request.";
      case "AUTH_ACTIVE_CONFIRMATION_REQUIRED" ->
          "Authentication active testing requires confirmation.";
      case "AUTH_ACTIVE_PLAN_NOT_FOUND", "AUTH_ACTIVE_PLAN_EXPIRED" ->
          "The Authentication active plan is missing or expired.";
      case "AUTH_ACTIVE_CANDIDATE_NOT_FOUND" -> "The Authentication mutation was not found.";
      case "AUTH_ACTIVE_RUN_NOT_FOUND" -> "The Authentication active run was not found.";
      case "AUTH_ACTIVE_NOT_READY" ->
          "Authentication active testing must complete before confirmation.";
      case "AUTH_ACTIVE_LOCAL_ONLY" ->
          "Authentication active testing supports loopback lab targets only.";
      case "INVALID_HTTP_TRANSACTION" -> "The selected HTTP transaction is invalid.";
      case "AUTHORIZATION_TARGET_NOT_ALLOWED" ->
          "Horizontal IDOR active testing allows the local lab or an Academy host.";
      case "AUTHORIZATION_ACTIVE_NO_CANDIDATE" ->
          "No object-reference mutation is available for this request.";
      case "AUTHORIZATION_INDEX_NOT_READY" -> "The authorization note index is not ready.";
      case "AUTHORIZATION_ACTIVE_MODEL_UNAVAILABLE",
          "AUTHORIZATION_ACTIVE_MODEL_OUTPUT",
          "AUTHORIZATION_ACTIVE_MODEL_OUTPUT_LIMIT" ->
          "The authorization planner model failed. Retry after the model responds.";
      case "AUTHORIZATION_ACTIVE_CITATION", "AUTHORIZATION_VARIANT_REJECTED" ->
          "The authorization planner selected a note or variant outside the plan.";
      case "AUTHORIZATION_PLAN_NOT_FOUND", "AUTHORIZATION_PLAN_EXPIRED" ->
          "The authorization active plan is missing or expired.";
      case "AUTHORIZATION_CONFIRMATION_REQUIRED" ->
          "Horizontal IDOR active testing requires confirmation.";
      case "AUTHORIZATION_RUN_NOT_FOUND" -> "The authorization active run was not found.";
      case "AUTHORIZATION_EXTERNAL_TEST_REQUIRES_CONTEXT" ->
          "This Academy page does not show another user's id. Open a page that contains it, then send that request.";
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

  private static void validateScope(JsonObject scope) {
    int eligible = requiredNonnegativeInt(scope, "eligible_candidates");
    int analyzed = requiredNonnegativeInt(scope, "analyzed_candidates");
    int omitted = requiredNonnegativeInt(scope, "omitted_candidates");
    JsonElement truncated = scope.get("truncated");
    if (truncated == null
        || !truncated.isJsonPrimitive()
        || !truncated.getAsJsonPrimitive().isBoolean()) throw new IllegalArgumentException();
    boolean partial = truncated.getAsBoolean();
    if (eligible != analyzed + omitted || partial != (omitted > 0))
      throw new IllegalArgumentException();
    JsonElement reason = scope.get("reason");
    if (partial) {
      if (!"MODEL_CALL_BUDGET".equals(requiredString(scope, "reason")))
        throw new IllegalArgumentException();
    } else if (reason != null && !reason.isJsonNull()) {
      throw new IllegalArgumentException();
    }
  }

  private static void validateTechnologies(JsonArray technologies) {
    if (technologies.size() > 32) throw new IllegalArgumentException();
    for (JsonElement element : technologies) {
      JsonObject item = element.getAsJsonObject();
      String source = requiredString(item, "source");
      if ("HTTP_METADATA".equals(source)) {
        boundedString(item, "technology", 160);
        boundedString(item, "category", 32);
        if (!"INFO".equals(requiredString(item, "confidence")))
          throw new IllegalArgumentException();
        if (!"NOT_APPLICABLE".equals(requiredString(item, "version_state")))
          throw new IllegalArgumentException();
        JsonElement version = item.get("version");
        if (version == null || !version.isJsonNull()) throw new IllegalArgumentException();
        validateRuleIds(item.getAsJsonArray("evidence_rule_ids"));
        validateRuleIds(item.getAsJsonArray("version_evidence_rule_ids"));
        continue;
      }
      boundedString(item, "technology", 64);
      boundedString(item, "category", 32);
      if (!Set.of("POSSIBLE", "PROBABLE", "HIGH").contains(requiredString(item, "confidence")))
        throw new IllegalArgumentException();
      if (!Set.of("OBSERVED", "UNKNOWN", "CONFLICT")
          .contains(requiredString(item, "version_state"))) throw new IllegalArgumentException();
      if (!Set.of("DIRECT", "DERIVED").contains(source)) throw new IllegalArgumentException();
      JsonElement version = item.get("version");
      if (version == null) throw new IllegalArgumentException();
      if (version.isJsonNull()) {
        if ("OBSERVED".equals(requiredString(item, "version_state")))
          throw new IllegalArgumentException();
      } else {
        boundedString(item, "version", 48);
        if (!"OBSERVED".equals(requiredString(item, "version_state")))
          throw new IllegalArgumentException();
      }
      validateRuleIds(item.getAsJsonArray("evidence_rule_ids"));
      validateRuleIds(item.getAsJsonArray("version_evidence_rule_ids"));
    }
  }

  private static void validateRuleIds(JsonArray ids) {
    if (ids == null || ids.size() > 4) throw new IllegalArgumentException();
    for (JsonElement id : ids) {
      if (!id.isJsonPrimitive()
          || !id.getAsJsonPrimitive().isString()
          || id.getAsString().length() > 128) throw new IllegalArgumentException();
    }
  }

  private static void validateHypothesis(JsonObject hypothesis) {
    boundedString(hypothesis, "type", 80);
    boundedString(hypothesis, "reason", 240);
    validateStringList(hypothesis.getAsJsonArray("evidence"), 8, 200);
    validateStringList(hypothesis.getAsJsonArray("missing_information"), 4, 200);
    validateStringList(hypothesis.getAsJsonArray("recommended_checks"), 3, 200);
  }

  private static void validateSource(JsonObject source) {
    boundedString(source, "logic_id", 64);
    boundedString(source, "category", 80);
    boundedString(source, "source_url", 300);
    JsonElement score = source.get("score");
    if (score == null || !score.isJsonPrimitive() || !score.getAsJsonPrimitive().isNumber())
      throw new IllegalArgumentException();
    if (!Double.isFinite(score.getAsDouble())) throw new IllegalArgumentException();
  }

  private static void validateStringList(JsonArray values, int maximum, int itemLimit) {
    if (values == null || values.size() > maximum) throw new IllegalArgumentException();
    for (JsonElement element : values) {
      if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString())
        throw new IllegalArgumentException();
      String text = element.getAsString();
      if (text.isBlank() || text.length() > itemLimit) throw new IllegalArgumentException();
    }
  }

  private static void boundedString(JsonObject object, String name, int limit) {
    String value = requiredString(object, name);
    if (value.isBlank() || value.length() > limit) throw new IllegalArgumentException();
  }

  private static int requiredNonnegativeInt(JsonObject object, String name) {
    JsonElement value = object.get(name);
    if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber())
      throw new IllegalArgumentException();
    double number = value.getAsDouble();
    if (!Double.isFinite(number)
        || number < 0
        || number > Integer.MAX_VALUE
        || number != (int) number) throw new IllegalArgumentException();
    return (int) number;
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

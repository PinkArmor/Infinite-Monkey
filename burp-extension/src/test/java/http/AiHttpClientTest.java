package http;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import config.ExtensionConfig;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;
import model.SequenceAnalysisRequest;
import model.SequenceItem;
import org.junit.jupiter.api.Test;

class AiHttpClientTest {
  static HttpTransaction transaction() {
    return new HttpTransaction(
        new HttpRequestData("GET", "http://lab.local/test?id=1", Map.of(), null, Map.of("id", "1")),
        new HttpResponseData(200, Map.of(), "<html>OK</html>"));
  }

  @Test
  void triageUsesSeparateEndpointAndAcceptsRequestOnly() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    java.util.concurrent.atomic.AtomicReference<String> captured =
        new java.util.concurrent.atomic.AtomicReference<>();
    server.createContext(
        "/api/v1/triage",
        exchange -> {
          captured.set(
              new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
          byte[] response =
              ("{\"status\":\"success\",\"technologies\":[],\"family_catalog\":[],\"bug_boundary\":{"
                      + "\"review_hints\":[],\"evidence\":[],\"actions\":{"
                      + "\"run_xss_analysis\":{\"state\":\"disabled\",\"reason_code\":\"no_response\","
                      + "\"reason\":\"Capture a response.\",\"requires_confirmation\":false,\"evidence_ids\":[]},"
                      + "\"analyze_xss_anyway\":{\"state\":\"disabled\",\"reason_code\":\"no_response\","
                      + "\"reason\":\"Capture a response.\",\"requires_confirmation\":true,\"evidence_ids\":[]}}},"
                      + "\"backend_capabilities\":{\"analyzer_mode\":\"rule\",\"xss_analysis_supported\":true}}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var requestOnly = new HttpTransaction(transaction().request(), null);
      var triage = client.triage(requestOnly, "4fc83d64-857a-496e-9dd6-a784735d24b3");
      assertEquals("rule", triage.backendCapabilities().analyzerMode());
      assertEquals("disabled", triage.bugBoundary().actions().runXssAnalysis().state());
      assertTrue(captured.get().contains("\"response\":null"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void cancelsXxeRunUsingTheJobId() throws Exception {
    String runId = "4fc83d64-857a-496e-9dd6-a784735d24b3";
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var capturedPath = new java.util.concurrent.atomic.AtomicReference<String>();
    server.createContext(
        "/api/v1/xxe/active/runs/" + runId + "/cancel",
        exchange -> {
          capturedPath.set(exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath());
          exchange.getRequestBody().readAllBytes();
          byte[] response =
              ("{\"run_id\":\"" + runId + "\",\"cancellation_requested\":true}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      client.cancelXxeActiveRun(runId);
      assertEquals("POST /api/v1/xxe/active/runs/" + runId + "/cancel", capturedPath.get());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void xxePlanAndRunRoundTripUsesExpectedPayloadsAndValidatesResult() throws Exception {
    String jobId = "4fc83d64-857a-496e-9dd6-a784735d24b3";
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/xxe/active/plan",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] response =
              ("{\"plan_id\":\"plan-xxe-1\",\"expires_in_seconds\":600,"
                      + "\"candidates\":[{\"candidate_id\":\"c1\",\"location\":\"XML_TEXT\","
                      + "\"path\":\"/message[1]/text[1]/text()\",\"element\":\"text\","
                      + "\"priority\":\"high\",\"masked_value_preview\":\"hello\","
                      + "\"testable\":true,\"reason\":null}],"
                      + "\"recommended_candidate_id\":\"c1\",\"planner_source\":\"rule\","
                      + "\"planner_reason\":\"Ranked text node.\",\"request_budget_total\":4,"
                      + "\"preview\":\"Four requests max.\"}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.createContext(
        "/api/v1/xxe/active/runs",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] response =
              ("{\"status\":\"success\",\"findings\":[{\"weakness\":\"XXE — confirmed external entity resolution\","
                      + "\"cwe\":\"CWE-611\",\"severity\":\"medium\",\"confidence\":0.95,"
                      + "\"evidence\":[{\"location\":\"HTTP exchange\",\"description\":\"callback_observed=True\"}],"
                      + "\"explanation\":\"Two callbacks observed.\",\"recommendation\":\"Disable external entities.\"}]}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var xmlTx =
          new HttpTransaction(
              new HttpRequestData(
                  "POST",
                  "http://127.0.0.1:9006/vulnerable/xml",
                  Map.of("Content-Type", "application/xml"),
                  "<message><text>hello</text></message>",
                  Map.of()),
              null);
      var plan = client.createXxeActivePlan(xmlTx, jobId);
      assertEquals("plan-xxe-1", plan.planId());
      assertEquals("c1", plan.recommendedCandidateId());
      var run = client.runXxeActivePlan(plan.planId(), "c1", jobId);
      assertEquals(1, run.findings().size());
      assertEquals("CWE-611", run.findings().get(0).cwe());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void commandInjectionPlanRunPollAndCancelRoundTrip() throws Exception {
    String jobId = "4fc83d64-857a-496e-9dd6-a784735d24b3";
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var cancelPath = new java.util.concurrent.atomic.AtomicReference<String>();
    server.createContext(
        "/api/v1/command-injection/active/plan",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] response =
              ("{\"status\":\"success\",\"plan_id\":\"plan-ci-1\",\"expires_in_seconds\":600,"
                      + "\"candidates\":[{\"candidate_id\":\"c1\",\"source\":\"QUERY\",\"name\":\"storeId\","
                      + "\"occurrence\":1,\"path\":null,\"masked_value_preview\":\"42\","
                      + "\"original_value_hash\":\"abc\",\"priority\":\"normal\"}],"
                      + "\"probe_catalog\":[{\"probe_id\":\"posix_semicolon_printf\",\"platform\":\"posix\",\"purpose\":\"printf\"}],"
                      + "\"recommended_probe_ids\":[\"posix_semicolon_printf\",\"posix_pipe_printf\"],"
                      + "\"planner_source\":\"qwen\",\"planner_reason\":\"Selected POSIX probes.\","
                      + "\"request_budget_total\":9,\"timing_check_supported\":true,"
                      + "\"timing_probe_id\":\"posix_sleep_1s\",\"timing_control_id\":\"posix_printf_control\","
                      + "\"timing_pairs\":3,\"timing_delay_seconds\":1.0,\"preview\":\"Bounded check.\"}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.createContext(
        "/api/v1/command-injection/active/runs",
        exchange -> {
          String reqPath = exchange.getRequestURI().getPath();
          if (reqPath.endsWith("/cancel")) {
            cancelPath.set(exchange.getRequestMethod() + " " + reqPath);
            exchange.getRequestBody().readAllBytes();
            byte[] response =
                "{\"status\":\"success\",\"run_id\":\"run-ci-1\",\"state\":\"CANCELLED\"}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
            return;
          }
          exchange.getRequestBody().readAllBytes();
          boolean polling = "GET".equals(exchange.getRequestMethod());
          String state = polling ? "COMPLETED" : "QUEUED";
          String resultJson =
              polling
                  ? "{\"verdict\":\"confirmed_output\",\"confidence\":0.9,"
                      + "\"explanation\":\"Confirmed.\",\"evidence_summary\":\"2/2 markers.\","
                      + "\"limitations\":[]}"
                  : "null";
          byte[] response =
              ("{\"status\":\"success\",\"run_id\":\"run-ci-1\",\"plan_id\":\"plan-ci-1\","
                      + "\"state\":\""
                      + state
                      + "\",\"stage\":\""
                      + state
                      + "\",\"request_budget_used\":3,\"request_budget_total\":9,"
                      + "\"selected_candidate\":{\"candidate_id\":\"c1\",\"source\":\"QUERY\",\"name\":\"storeId\","
                      + "\"occurrence\":1,\"path\":null,\"masked_value_preview\":\"42\","
                      + "\"original_value_hash\":\"abc\",\"priority\":\"normal\"},"
                      + "\"exchanges\":[],\"decision_trace\":[],\"result\":"
                      + resultJson
                      + ",\"error\":null}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var plan = client.createCommandInjectionActivePlan(transaction(), "Linux", jobId);
      assertEquals("plan-ci-1", plan.planId());
      assertEquals("qwen", plan.plannerSource());
      var queued = client.startCommandInjectionActiveRun(plan.planId(), "c1", jobId);
      assertEquals("QUEUED", queued.state());
      var completed = client.getCommandInjectionActiveRun(queued.runId());
      assertEquals("COMPLETED", completed.state());
      assertEquals("confirmed_output", completed.result().verdict());
      client.cancelCommandInjectionActiveRun(queued.runId());
      assertEquals(
          "POST /api/v1/command-injection/active/runs/run-ci-1/cancel", cancelPath.get());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void serializesSnakeCaseAndAcceptsEmptyFindings() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    java.util.concurrent.atomic.AtomicReference<String> captured =
        new java.util.concurrent.atomic.AtomicReference<>();
    server.createContext(
        "/api/v1/analyze",
        exchange -> {
          captured.set(
              new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
          byte[] response =
              "{\"status\":\"success\",\"findings\":[]}".getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      assertTrue(client.analyze(transaction()).findings().isEmpty());
      assertTrue(captured.get().contains("\"status_code\":200"));
      assertTrue(captured.get().contains("\"body\":null"));
      assertFalse(captured.get().contains("statusCode"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void familyAnalysisUsesTheSelectedFamilyEndpoint() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var capturedPath = new java.util.concurrent.atomic.AtomicReference<String>();
    server.createContext(
        "/api/v1/family/mfa/analyze",
        exchange -> {
          capturedPath.set(exchange.getRequestURI().getPath());
          exchange.getRequestBody().readAllBytes();
          byte[] response =
              ("{\"status\":\"success\",\"findings\":[],\"knowledge\":[{\"logic_id\":"
                      + "\"mfa/code-in-url#mechanism\",\"category\":\"Verification code sent in"
                      + " a URL: Mechanism\",\"source_url\":\"https://cwe.mitre.org/data/"
                      + "definitions/598.html\",\"score\":4.25,\"mechanism\":\"A code submitted"
                      + " with GET becomes part of the URL.\"}],\"knowledge_retriever\":\"bm25\"}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var analysis = client.analyzeFamily(transaction(), "job", "mfa");
      assertTrue(analysis.findings().isEmpty());
      assertEquals("bm25", analysis.knowledgeRetriever());
      assertEquals("mfa/code-in-url#mechanism", analysis.knowledge().get(0).logicId());
      assertEquals(4.25, analysis.knowledge().get(0).score());
      assertTrue(analysis.knowledge().get(0).mechanism().startsWith("A code submitted"));
      assertEquals("/api/v1/family/mfa/analyze", capturedPath.get());
      assertThrows(
          IllegalArgumentException.class,
          () -> client.analyzeFamily(transaction(), "job", "unknown"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void sequenceAnalysisUsesDedicatedEndpointAndSerializesLabels() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var capturedPath = new java.util.concurrent.atomic.AtomicReference<String>();
    var capturedBody = new java.util.concurrent.atomic.AtomicReference<String>();
    server.createContext(
        "/api/v1/sequence/analyze",
        exchange -> {
          capturedPath.set(exchange.getRequestURI().getPath());
          capturedBody.set(
              new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
          byte[] response =
              "{\"status\":\"success\",\"findings\":[]}".getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var items =
          java.util.List.of(
              new SequenceItem(transaction(), "low", null),
              new SequenceItem(transaction(), "high", null));
      assertTrue(
          client
              .analyzeSequence(new SequenceAnalysisRequest("vertical_access_control", items), "job")
              .findings()
              .isEmpty());
      assertEquals("/api/v1/sequence/analyze", capturedPath.get());
      assertTrue(capturedBody.get().contains("\"family\":\"vertical_access_control\""));
      assertTrue(capturedBody.get().contains("\"role\":\"low\""));
      assertThrows(
          IllegalArgumentException.class,
          () ->
              client.analyzeSequence(
                  new SequenceAnalysisRequest("mfa", java.util.List.of()), "job"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void acceptsExplicitPartialAnalysisScopeAndRejectsInvalidCounts() throws Exception {
    String valid =
        "{\"status\":\"success\",\"findings\":[],\"analysis_scope\":{"
            + "\"eligible_candidates\":7,\"analyzed_candidates\":3,"
            + "\"omitted_candidates\":4,\"truncated\":true,"
            + "\"reason\":\"MODEL_CALL_BUDGET\"}}";
    HttpServer server = serve(200, valid, 0);
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var scope = client.analyze(transaction()).analysisScope();
      assertNotNull(scope);
      assertEquals(7, scope.eligibleCandidates());
      assertEquals(4, scope.omittedCandidates());
    } finally {
      server.stop(0);
    }
    HttpServer invalid =
        serve(200, valid.replace("\"omitted_candidates\":4", "\"omitted_candidates\":3"), 0);
    try (AiHttpClient client = new AiHttpClient(config(invalid, Duration.ofSeconds(2)))) {
      assertThrows(IOException.class, () -> client.analyze(transaction()));
    } finally {
      invalid.stop(0);
    }
  }

  @Test
  void acceptsTechnologyVersionsAndRejectsInconsistentMetadata() throws Exception {
    String valid =
        "{\"status\":\"success\",\"findings\":[],\"technologies\":[{"
            + "\"technology\":\"nginx\",\"category\":\"WEB_SERVER\",\"confidence\":\"HIGH\","
            + "\"version\":\"1.24.0\",\"version_state\":\"OBSERVED\",\"source\":\"DIRECT\","
            + "\"evidence_rule_ids\":[\"nginx.server\"],"
            + "\"version_evidence_rule_ids\":[\"nginx.server\"]}]}";
    HttpServer server = serve(200, valid, 0);
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var technologies = client.analyze(transaction()).technologies();
      assertEquals(1, technologies.size());
      assertEquals("nginx", technologies.getFirst().technology());
      assertEquals("1.24.0", technologies.getFirst().version());
      assertEquals("OBSERVED", technologies.getFirst().versionState());
    } finally {
      server.stop(0);
    }
    HttpServer invalid =
        serve(
            200,
            valid.replace("\"version_state\":\"OBSERVED\"", "\"version_state\":\"UNKNOWN\""),
            0);
    try (AiHttpClient client = new AiHttpClient(config(invalid, Duration.ofSeconds(2)))) {
      assertThrows(IOException.class, () -> client.analyze(transaction()));
    } finally {
      invalid.stop(0);
    }
  }

  @Test
  void acceptsHttpMetadataFallbackTechnologies() throws Exception {
    String valid =
        "{\"status\":\"success\",\"findings\":[],\"technologies\":[{"
            + "\"technology\":\"Captured response time: 231 ms\","
            + "\"category\":\"HTTP_RESPONSE_METADATA\",\"confidence\":\"INFO\","
            + "\"version\":null,\"version_state\":\"NOT_APPLICABLE\","
            + "\"source\":\"HTTP_METADATA\","
            + "\"evidence_rule_ids\":[\"http.response.time.captured\"],"
            + "\"version_evidence_rule_ids\":[]}]}";
    HttpServer server = serve(200, valid, 0);
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var technologies = client.analyze(transaction()).technologies();
      assertEquals("Captured response time: 231 ms", technologies.getFirst().technology());
      assertEquals("HTTP_METADATA", technologies.getFirst().source());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void activeEndpointsUseDedicatedPathsAndParseRunLifecycle() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var paths = new java.util.ArrayList<String>();
    server.createContext(
        "/api/v1/xss/active/plan",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          exchange.getRequestBody().readAllBytes();
          byte[] response =
              ("{\"status\":\"success\",\"plan_id\":\"p1\",\"expires_in_seconds\":600,"
                      + "\"candidates\":[{\"candidate_id\":\"c1\",\"source\":\"query\","
                      + "\"name\":\"q\",\"occurrence\":1,\"path\":null,"
                      + "\"masked_value_preview\":\"seed\",\"original_value_hash\":\"abc\","
                      + "\"eligible_probe_families\":[\"marker_probe\"],"
                      + "\"initial_observation\":\"ok\"}],"
                      + "\"payload_catalog\":[{\"payload_id\":\"marker_probe\","
                      + "\"family\":\"marker_probe\",\"purpose\":\"test\"}],"
                      + "\"allowed_actions\":[\"STOP\"],\"preview\":\"ok\"}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.createContext(
        "/api/v1/xss/active/runs",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          exchange.getRequestBody().readAllBytes();
          byte[] response = activeRunJson("RUNNING").getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.createContext(
        "/api/v1/xss/active/runs/r1",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          byte[] response = activeRunJson("COMPLETED").getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.createContext(
        "/api/v1/xss/active/runs/r1/cancel",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          byte[] response =
              "{\"status\":\"success\",\"run_id\":\"r1\",\"state\":\"CANCELLED\"}"
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var plan = client.createXssActivePlan(transaction(), "job");
      assertEquals("p1", plan.planId());
      var run = client.startXssActiveRun("p1", "c1", "job");
      assertEquals("RUNNING", run.state());
      assertFalse(run.terminal());
      assertTrue(client.getXssActiveRun("r1").terminal());
      client.cancelXssActiveRun("r1");
      assertEquals(
          java.util.List.of(
              "/api/v1/xss/active/plan",
              "/api/v1/xss/active/runs",
              "/api/v1/xss/active/runs/r1",
              "/api/v1/xss/active/runs/r1/cancel"),
          paths);
    } finally {
      server.stop(0);
    }
  }

  @Test
  void browserVerificationEndpointsUseDedicatedPathsAndParseLifecycle() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    var paths = new java.util.ArrayList<String>();
    java.util.concurrent.atomic.AtomicReference<String> captured =
        new java.util.concurrent.atomic.AtomicReference<>();
    server.createContext(
        "/api/v1/xss/browser-verifications",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          captured.set(
              new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
          byte[] response =
              browserVerificationJson("running", null).getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.createContext(
        "/api/v1/xss/browser-verifications/v1",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          byte[] response =
              browserVerificationJson("completed", "confirmed_xss")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, response.length);
          exchange.getResponseBody().write(response);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var created = client.startXssBrowserVerification("run-1", "cand-1", "job");
      assertEquals("v1", created.verificationId());
      assertFalse(created.terminal());
      assertTrue(captured.get().contains("\"source_active_run_id\":\"run-1\""));
      assertTrue(captured.get().contains("\"candidate_id\":\"cand-1\""));
      var completed = client.getXssBrowserVerification("v1");
      assertTrue(completed.terminal());
      assertEquals("confirmed_xss", completed.verdict());
      assertEquals(1, completed.payloadAttempts().size());
      assertEquals(
          java.util.List.of(
              "/api/v1/xss/browser-verifications", "/api/v1/xss/browser-verifications/v1"),
          paths);
    } finally {
      server.stop(0);
    }
  }

  @Test
  void rejectsMalformedAndIncompleteResponses() throws Exception {
    for (String body :
        new String[] {
          "not JSON",
          "{}",
          "{\"status\":\"success\"}",
          "{\"status\":\"success\",\"findings\":[{}]}",
          "{\"status\":\"error\",\"findings\":[]}"
        }) {
      HttpServer server = serve(200, body, 0);
      try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
        assertThrows(IOException.class, () -> client.analyze(transaction()));
      } finally {
        server.stop(0);
      }
    }
  }

  @Test
  void rejectsHttpErrors() throws Exception {
    HttpServer server = serve(500, "{\"status\":\"error\"}", 0);
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      assertEquals(
          "UNKNOWN_BACKEND_ERROR",
          assertThrows(BackendAnalysisException.class, () -> client.analyze(transaction())).code());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void sendsJobIdAndUsesOnlyKnownBackendCodeForSafeMessage() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    java.util.concurrent.atomic.AtomicReference<String> header =
        new java.util.concurrent.atomic.AtomicReference<>();
    server.createContext(
        "/api/v1/analyze",
        exchange -> {
          header.set(exchange.getRequestHeaders().getFirst("X-Infinite-Monkey-Job-Id"));
          exchange.getRequestBody().readAllBytes();
          byte[] bytes =
              "{\"status\":\"error\",\"error\":{\"code\":\"MODEL_TIMEOUT\",\"message\":\"SECRET TOKEN\"}}"
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(500, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      BackendAnalysisException error =
          assertThrows(
              BackendAnalysisException.class,
              () -> client.analyze(transaction(), "4fc83d64-857a-496e-9dd6-a784735d24b3"));
      assertEquals("MODEL_TIMEOUT", error.code());
      assertEquals("AI analysis timed out while waiting for the model.", error.userMessage());
      assertFalse(error.userMessage().contains("SECRET"));
      assertEquals("4fc83d64-857a-496e-9dd6-a784735d24b3", header.get());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void unknownBackendCodeAndMessageNeverReachUi() throws Exception {
    HttpServer server =
        serve(
            500,
            "{\"status\":\"error\",\"error\":{\"code\":\"SECRET\\nVALUE\",\"message\":\"PRIVATE COOKIE\"}}",
            0);
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      BackendAnalysisException error =
          assertThrows(BackendAnalysisException.class, () -> client.analyze(transaction()));
      assertEquals("UNKNOWN_BACKEND_ERROR", error.code());
      assertEquals(
          "AI analysis failed due to an unexpected backend response.", error.userMessage());
      assertFalse(error.getMessage().contains("SECRET"));
      assertFalse(error.userMessage().contains("PRIVATE"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void requestHasFiniteTimeout() throws Exception {
    HttpServer server = serve(200, "{}", 500);
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofMillis(100)))) {
      assertThrows(java.net.http.HttpTimeoutException.class, () -> client.analyze(transaction()));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void handlesUnavailableBackend() throws Exception {
    HttpServer server = serve(200, "{}", 0);
    ExtensionConfig config = config(server, Duration.ofMillis(500));
    server.stop(0);
    try (AiHttpClient client = new AiHttpClient(config)) {
      assertThrows(IOException.class, () -> client.analyze(transaction()));
    }
  }

  @Test
  void bypassReadyForConfirmVerdictIsAccepted() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/xss/bypass-runs/bypass-1",
        exchange -> {
          byte[] bytes =
              """
              {"status":"success","bypass_run_id":"bypass-1","source_active_run_id":"run-1","source_plan_id":"plan-1","candidate_id":"cand-1","state":"completed","target_parameter":"search","rounds":[],"payload_attempts":[{"attempt_number":1,"payload_id":"lab_sheet_attribute_angle","payload_source":"lab_sheet","target_parameter":"search","expected_signal":"dialog_marker","payload_template_preview":"\\"onmouseover=\\"alert(1)","payload_hash":null,"encoded_payload_preview":null,"policy_status":"accepted","reject_reason":null,"skipped_reason":null,"executed":true}],"baseline_signals":[],"attack_signals":[],"verdict":"ready_for_confirm","confidence":1.0,"confirmed_by":"fallback","qwen_success":false,"stopped_reason":null,"evidence":[],"limitations":[],"error":null,"created_at":"2026-10-17T00:00:00Z","updated_at":"2026-10-17T00:00:00Z"}
              """
                  .strip()
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var run = client.getXssBypassRun("bypass-1");
      assertEquals("ready_for_confirm", run.verdict());
      assertEquals("completed", run.state());
      assertTrue(run.payloadAttempts().get(0).executed());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void authenticationAnalyzeParsesHypothesesAndRejectsABadShape() throws Exception {
    String valid =
        "{\"category\":\"authentication\",\"observed\":\"POST /php/login.\","
            + "\"endpoint_function\":\"Shop login.\",\"hypotheses\":[{\"type\":\"missing_field_loose_comparison\","
            + "\"reason\":\"The password field is absent.\",\"evidence\":[\"The password field is absent.\"],"
            + "\"missing_information\":[],\"recommended_checks\":[\"Send the password.\"]}],"
            + "\"retrieved_sources\":[{\"logic_id\":\"LOGIC-COMPARE-001\",\"category\":\"missing_field_loose_comparison\","
            + "\"source_url\":\"https://www.php.net/manual/en/types.comparisons.php\",\"score\":0.5}],"
            + "\"needs_verification\":true}";
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    java.util.concurrent.atomic.AtomicReference<String> path =
        new java.util.concurrent.atomic.AtomicReference<>();
    server.createContext(
        "/api/v1/authentication/analyze",
        exchange -> {
          path.set(exchange.getRequestURI().getPath());
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = valid.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var result = client.analyzeAuthentication(transaction(), "job-1");
      assertEquals("/api/v1/authentication/analyze", path.get());
      assertEquals("authentication", result.category());
      assertTrue(result.needsVerification());
      assertEquals("LOGIC-COMPARE-001", result.sources().get(0).logicId());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void authenticationAnalyzeRejectsMissingVerificationAndOversizedLists() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    java.util.concurrent.atomic.AtomicReference<String> body =
        new java.util.concurrent.atomic.AtomicReference<>(
            "{\"category\":\"authentication\",\"observed\":\"POST /php/login.\","
                + "\"endpoint_function\":\"Shop login.\",\"hypotheses\":[],"
                + "\"retrieved_sources\":[],\"needs_verification\":false}");
    server.createContext(
        "/api/v1/authentication/analyze",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      assertThrows(IOException.class, () -> client.analyzeAuthentication(transaction(), "job-1"));
      body.set(fourHypotheses());
      assertThrows(IOException.class, () -> client.analyzeAuthentication(transaction(), "job-1"));
      body.set(sixSources());
      assertThrows(IOException.class, () -> client.analyzeAuthentication(transaction(), "job-1"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void authenticationIndexErrorUsesASafeMessage() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/authentication/analyze",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes =
              "{\"status\":\"error\",\"error\":{\"code\":\"AUTH_INDEX_NOT_READY\",\"message\":\"SECRET\"}}"
                  .getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(503, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      BackendAnalysisException error =
          assertThrows(
              BackendAnalysisException.class,
              () -> client.analyzeAuthentication(transaction(), "job-1"));
      assertEquals("AUTH_INDEX_NOT_READY", error.code());
      assertEquals(
          "Authentication index is not ready. Rebuild it or restart the backend.",
          error.userMessage());
      assertFalse(error.userMessage().contains("SECRET"));
    } finally {
      server.stop(0);
    }
  }

  private static String fourHypotheses() {
    String one =
        "{\"type\":\"missing_field_loose_comparison\",\"reason\":\"Missing.\","
            + "\"evidence\":[\"POST /php/login.\"],\"missing_information\":[],\"recommended_checks\":[]}";
    return "{\"category\":\"authentication\",\"observed\":\"POST /php/login.\","
        + "\"endpoint_function\":\"Shop login.\",\"hypotheses\":["
        + one
        + ","
        + one
        + ","
        + one
        + ","
        + one
        + "],\"retrieved_sources\":[],\"needs_verification\":true}";
  }

  private static String sixSources() {
    String one =
        "{\"logic_id\":\"LOGIC-COMPARE-001\",\"category\":\"missing_field_loose_comparison\","
            + "\"source_url\":\"https://example.test\",\"score\":0.1}";
    return "{\"category\":\"authentication\",\"observed\":\"POST /php/login.\","
        + "\"endpoint_function\":\"Shop login.\",\"hypotheses\":[],\"retrieved_sources\":["
        + String.join(",", java.util.Collections.nCopies(6, one))
        + "],\"needs_verification\":true}";
  }

  private static ExtensionConfig config(HttpServer server, Duration timeout) {
    return new ExtensionConfig(
        URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/api/v1/analyze"),
        timeout,
        100000);
  }

  private static String activeRunJson(String state) {
    return "{\"status\":\"success\",\"run_id\":\"r1\",\"plan_id\":\"p1\",\"state\":\""
        + state
        + "\",\"stage\":\"COMPLETED\",\"request_budget_used\":1,\"request_budget_total\":5,"
        + "\"model_decisions_used\":0,\"model_decisions_total\":2,"
        + "\"selected_candidate\":{\"candidate_id\":\"c1\",\"source\":\"query\","
        + "\"name\":\"q\",\"occurrence\":1,\"path\":null,\"masked_value_preview\":\"seed\","
        + "\"original_value_hash\":\"abc\",\"eligible_probe_families\":[\"marker_probe\"],"
        + "\"initial_observation\":\"ok\"},\"steps\":[],\"evidence\":[],"
        + "\"evidence_summary\":{\"reflection_status\":\"not_observed\","
        + "\"transformation_status\":\"unknown\",\"structural_status\":\"structure_absent\","
        + "\"differential_status\":\"not_tested\",\"verification_status\":\"not_run\"},"
        + "\"decision_trace\":[],\"result\":null,\"error\":null}";
  }

  private static String browserVerificationJson(String state, String verdict) {
    String verdictValue = verdict == null ? "null" : "\"" + verdict + "\"";
    return "{\"status\":\"success\",\"verification_id\":\"v1\","
        + "\"source_active_run_id\":\"run-1\",\"source_plan_id\":\"plan-1\","
        + "\"candidate_id\":\"cand-1\",\"state\":\""
        + state
        + "\",\"mode\":\"headless\",\"target_parameter\":\"q\","
        + "\"payload_attempts\":[{\"attempt_number\":1,\"payload_id\":\"p1\","
        + "\"payload_source\":\"qwen\",\"target_parameter\":\"q\","
        + "\"expected_signal\":\"console_marker\","
        + "\"payload_template_preview\":\"console.log('__TOKEN__')\","
        + "\"payload_hash\":\"abc\",\"encoded_payload_preview\":\"console.log('im')\","
        + "\"policy_status\":\"accepted\",\"reject_reason\":null,\"executed\":true}],"
        + "\"baseline_signals\":[],\"attack_signals\":[],\"verdict\":"
        + verdictValue
        + ",\"confidence\":1.0,\"evidence\":[],\"limitations\":[],\"error\":null,"
        + "\"created_at\":\"2026-10-02T00:00:00Z\","
        + "\"updated_at\":\"2026-10-02T00:00:00Z\"}";
  }

  @Test
  void jwtOauthEndpointsParseAnalyzePlanRunAndConfirm() throws Exception {
    String analyzeJson =
        "{\"category\":\"jwt_oauth\",\"observed\":\"GET /vulnerable/jwt/alg-none/admin.\","
            + "\"endpoint_function\":\"Admin endpoint protected by Bearer JWT.\","
            + "\"hypotheses\":[{\"type\":\"jwt_alg_none\",\"reason\":\"Unsigned alg=none may be accepted.\","
            + "\"evidence\":[\"GET /vulnerable/jwt/alg-none/admin.\"],"
            + "\"missing_information\":[],\"recommended_checks\":[\"Test alg=none.\"]}],"
            + "\"retrieved_sources\":[{\"logic_id\":\"LOGIC-JWT-001\",\"category\":\"jwt_alg_none\","
            + "\"source_url\":\"https://portswigger.net/web-security/jwt\",\"score\":0.85}],"
            + "\"needs_verification\":true}";
    String planJson =
        "{\"status\":\"success\",\"plan_id\":\"jwt-plan-1\",\"expires_in_seconds\":600,"
            + "\"candidates\":[{\"candidate_id\":\"jwt_alg_none-1\",\"bug_type\":\"jwt_alg_none\","
            + "\"label\":\"JWT alg=none\",\"reason\":\"alg=HS256 observed\",\"hypothesis\":\"Unsigned accepted\","
            + "\"mutations\":[{\"operation\":\"set\",\"fields\":[\"header.alg\"],\"value_preview\":\"none\",\"description\":\"Set alg=none\"}],"
            + "\"request_preview\":\"Bearer none\",\"expected_signal\":\"200 OK\"}],"
            + "\"selected_candidate_id\":\"jwt_alg_none-1\",\"decision_reason\":\"JWT observed.\","
            + "\"retrieved_sources\":[{\"logic_id\":\"LOGIC-JWT-001\",\"category\":\"jwt_alg_none\","
            + "\"source_url\":\"https://portswigger.net/web-security/jwt\",\"score\":0.85}],"
            + "\"preview\":\"preview\"}";
    String runJson =
        "{\"status\":\"success\",\"run_id\":\"jwt-run-1\",\"plan_id\":\"jwt-plan-1\",\"state\":\"COMPLETED\","
            + "\"selected_candidate\":{\"candidate_id\":\"jwt_alg_none-1\",\"bug_type\":\"jwt_alg_none\","
            + "\"label\":\"JWT alg=none\",\"reason\":\"alg=HS256 observed\",\"hypothesis\":\"Unsigned accepted\","
            + "\"mutations\":[],\"request_preview\":\"Bearer none\",\"expected_signal\":\"200 OK\"},"
            + "\"result\":{\"final_classification\":\"confirmed_bypass\",\"bug_type\":\"jwt_alg_none\","
            + "\"severity\":\"high\",\"cwe\":\"CWE-347\",\"cvss_score\":8.1,"
            + "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N\","
            + "\"explanation\":\"Accepted alg=none\",\"mutations\":[],\"evidence\":[]},\"error\":null}";
    String confirmJson =
        "{\"status\":\"success\",\"run_id\":\"jwt-run-1\",\"confirmed\":true,"
            + "\"classification\":\"confirmed_bypass\",\"bug_type\":\"jwt_alg_none\","
            + "\"severity\":\"high\",\"cwe\":\"CWE-347\",\"cvss_score\":8.1,"
            + "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N\","
            + "\"mutations\":[],\"evidence\":[],\"explanation\":\"Replay confirmed.\"}";

    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/jwt-oauth/analyze",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = analyzeJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.createContext(
        "/api/v1/jwt-oauth/active/plan",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = planJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.createContext(
        "/api/v1/jwt-oauth/active/runs/jwt-run-1/confirm",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = confirmJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.createContext(
        "/api/v1/jwt-oauth/active/runs",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = runJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var analysis = client.analyzeJwtOauth(transaction(), "job-jwt");
      assertEquals("jwt_oauth", analysis.category());
      assertEquals("LOGIC-JWT-001", analysis.sources().get(0).logicId());

      var plan =
          client.createJwtOauthActivePlan(
              transaction(), java.util.List.of("jwt_alg_none"), "job-jwt");
      assertEquals("jwt-plan-1", plan.planId());

      var run = client.startJwtOauthActiveRun("jwt-plan-1", "jwt_alg_none-1", "job-jwt");
      assertEquals("confirmed_bypass", run.result().finalClassification());

      var confirm = client.confirmJwtOauthActiveRun("jwt-run-1", "job-jwt");
      assertTrue(confirm.confirmed());
      assertEquals("jwt_alg_none", confirm.bugType());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void contextAccessEndpointsParseAnalyzePlanRunAndConfirm() throws Exception {
    String analyzeJson =
        "{\"category\":\"context_access_control\",\"observed\":\"POST /vulnerable/context/checkout/confirm.\","
            + "\"endpoint_function\":\"Checkout step confirmation handler.\","
            + "\"hypotheses\":[{\"type\":\"context_workflow_step_skip\",\"reason\":\"Direct step=3 skip accepted.\","
            + "\"evidence\":[\"POST /vulnerable/context/checkout/confirm.\"],"
            + "\"missing_information\":[],\"recommended_checks\":[\"Send step=3.\"]}],"
            + "\"retrieved_sources\":[{\"logic_id\":\"LOGIC-CTX-001\",\"category\":\"context_workflow_step_skip\","
            + "\"source_url\":\"https://portswigger.net/web-security/access-control#multi-step-processes\",\"score\":0.91}],"
            + "\"needs_verification\":true}";
    String planJson =
        "{\"status\":\"success\",\"plan_id\":\"ctx-plan-1\",\"expires_in_seconds\":600,"
            + "\"candidates\":[{\"candidate_id\":\"context_workflow_step_skip-1\",\"bug_type\":\"context_workflow_step_skip\","
            + "\"label\":\"Multi-step workflow skip\",\"reason\":\"Workflow path observed\",\"hypothesis\":\"Step skip accepted\","
            + "\"mutations\":[{\"operation\":\"set\",\"fields\":[\"step\"],\"value_preview\":\"3\",\"description\":\"Set step=3\"}],"
            + "\"request_preview\":\"step=3\",\"expected_signal\":\"200 OK\"}],"
            + "\"selected_candidate_id\":\"context_workflow_step_skip-1\",\"decision_reason\":\"Workflow stage observed.\","
            + "\"retrieved_sources\":[{\"logic_id\":\"LOGIC-CTX-001\",\"category\":\"context_workflow_step_skip\","
            + "\"source_url\":\"https://portswigger.net/web-security/access-control#multi-step-processes\",\"score\":0.91}],"
            + "\"preview\":\"preview\"}";
    String runJson =
        "{\"status\":\"success\",\"run_id\":\"ctx-run-1\",\"plan_id\":\"ctx-plan-1\",\"state\":\"COMPLETED\","
            + "\"selected_candidate\":{\"candidate_id\":\"context_workflow_step_skip-1\",\"bug_type\":\"context_workflow_step_skip\","
            + "\"label\":\"Multi-step workflow skip\",\"reason\":\"Workflow path observed\",\"hypothesis\":\"Step skip accepted\","
            + "\"mutations\":[],\"request_preview\":\"step=3\",\"expected_signal\":\"200 OK\"},"
            + "\"result\":{\"final_classification\":\"confirmed_bypass\",\"bug_type\":\"context_workflow_step_skip\","
            + "\"severity\":\"high\",\"cwe\":\"CWE-841\",\"cvss_score\":7.5,"
            + "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N\","
            + "\"explanation\":\"Accepted step=3\",\"mutations\":[],\"evidence\":[]},\"error\":null}";
    String confirmJson =
        "{\"status\":\"success\",\"run_id\":\"ctx-run-1\",\"confirmed\":true,"
            + "\"classification\":\"confirmed_bypass\",\"bug_type\":\"context_workflow_step_skip\","
            + "\"severity\":\"high\",\"cwe\":\"CWE-841\",\"cvss_score\":7.5,"
            + "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N\","
            + "\"mutations\":[],\"evidence\":[],\"explanation\":\"Replay confirmed.\"}";

    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/context-access/analyze",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = analyzeJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.createContext(
        "/api/v1/context-access/active/plan",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = planJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.createContext(
        "/api/v1/context-access/active/runs/ctx-run-1/confirm",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = confirmJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.createContext(
        "/api/v1/context-access/active/runs",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          byte[] bytes = runJson.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
    try (AiHttpClient client = new AiHttpClient(config(server, Duration.ofSeconds(2)))) {
      var analysis = client.analyzeContextAccess(transaction(), "job-ctx");
      assertEquals("context_access_control", analysis.category());
      assertEquals("LOGIC-CTX-001", analysis.sources().get(0).logicId());

      var plan =
          client.createContextAccessActivePlan(
              transaction(), java.util.List.of("context_workflow_step_skip"), "job-ctx");
      assertEquals("ctx-plan-1", plan.planId());

      var run =
          client.startContextAccessActiveRun(
              "ctx-plan-1", "context_workflow_step_skip-1", "job-ctx");
      assertEquals("confirmed_bypass", run.result().finalClassification());

      var confirm = client.confirmContextAccessActiveRun("ctx-run-1", "job-ctx");
      assertTrue(confirm.confirmed());
      assertEquals("context_workflow_step_skip", confirm.bugType());
    } finally {
      server.stop(0);
    }
  }

  private static HttpServer serve(int status, String body, int delayMillis) throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/analyze",
        exchange -> {
          try {
            if (delayMillis > 0) Thread.sleep(delayMillis);
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          } finally {
            exchange.close();
          }
        });
    server.start();
    return server;
  }
}

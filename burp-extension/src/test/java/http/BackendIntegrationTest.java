package http;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.Gson;
import config.ExtensionConfig;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;
import model.SequenceAnalysisRequest;
import model.SequenceItem;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** Opt-in: exercises the real Python server using the same fixture as Python tests. */
@EnabledIfSystemProperty(named = "backend.integration", matches = "true")
class BackendIntegrationTest {
  @Test
  void labelledMfaSequenceRunsThroughJavaAndFastApi() throws Exception {
    var passwordStep =
        new HttpTransaction(
            new HttpRequestData(
                "POST", "https://lab.test/login", Map.of(), "username=user", Map.of()),
            new HttpResponseData(
                302,
                Map.of("Set-Cookie", "session=preauth123; HttpOnly", "Location", "/login2"),
                ""));
    var protectedStep =
        new HttpTransaction(
            new HttpRequestData(
                "GET",
                "https://lab.test/my-account",
                Map.of("Cookie", "session=preauth123"),
                null,
                Map.of()),
            new HttpResponseData(200, Map.of(), "<h1>My account</h1><a>Log out</a>"));
    var request =
        new SequenceAnalysisRequest(
            "mfa",
            List.of(
                new SequenceItem(passwordStep, null, 1), new SequenceItem(protectedStep, null, 2)));
    var config =
        new ExtensionConfig(
            URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze")),
            Duration.ofSeconds(5),
            100000);
    try (var client = new AiHttpClient(config)) {
      var response = client.analyzeSequence(request, null);
      assertEquals("success", response.status());
      assertEquals(1, response.findings().size());
      assertEquals(
          "Session issued before second factor (verify enforcement)",
          response.findings().getFirst().weakness());
    }
  }

  @Test
  void selectedFamilyRunsThroughJavaAndFastApi() throws Exception {
    String json =
        Files.readString(Path.of("../backend/tests/fixtures/cases/sql_injection/SQLI-V001.json"));
    var root = com.google.gson.JsonParser.parseString(json).getAsJsonObject();
    HttpTransaction transaction =
        new Gson().fromJson(root.getAsJsonObject("transaction"), HttpTransaction.class);
    var config =
        new ExtensionConfig(
            URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze")),
            Duration.ofSeconds(5),
            100000);
    try (var client = new AiHttpClient(config)) {
      var response = client.analyzeFamily(transaction, null, "sql_injection");
      assertEquals("success", response.status());
      assertEquals(1, response.findings().size());
      assertEquals(
          "SQL Injection (error-based indicator)", response.findings().getFirst().weakness());
    }
  }

  @Test
  void javaTriageReadsBackendBoundaryBeforeAnyAnalysis() throws Exception {
    String json = Files.readString(Path.of("../backend/tests/fixtures/correlation_attribute.json"));
    HttpTransaction transaction = new Gson().fromJson(json, HttpTransaction.class);
    var config =
        new ExtensionConfig(
            URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze")),
            Duration.ofSeconds(5),
            100000);
    try (var client = new AiHttpClient(config)) {
      var result = client.triage(transaction, null);
      assertEquals("success", result.status());
      assertTrue(result.bugBoundary().actions().runXssAnalysis().enabled());
      assertTrue(
          result.bugBoundary().reviewHints().stream().anyMatch(h -> "xss".equals(h.family())));
    }
  }

  @Test
  void injectionFeaturesSurviveRealBackendAndJavaFindingParsing() throws Exception {
    Assumptions.assumeTrue("rule".equals(System.getProperty("backend.mode", "rule")));
    String json = Files.readString(Path.of("../backend/tests/fixtures/injection_transaction.json"));
    HttpTransaction transaction = new Gson().fromJson(json, HttpTransaction.class);
    var config =
        new ExtensionConfig(
            URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze")),
            Duration.ofSeconds(5),
            100000);
    try (var client = new AiHttpClient(config)) {
      var response = client.analyze(transaction);
      assertEquals("success", response.status());
      assertEquals(3, response.findings().size());
      for (var finding : response.findings()) {
        assertEquals("Reflected input (unverified)", finding.weakness());
        assertEquals("info", finding.severity());
        assertNull(finding.cwe());
        assertTrue(finding.evidence().getFirst().description().contains("context=HTML_ATTRIBUTE"));
      }
      assertTrue(
          response
              .findings()
              .get(2)
              .evidence()
              .getFirst()
              .description()
              .contains("cookie:'q' occurrence=2"));
    }
  }

  @Test
  void javaToFastApiToMockFinding() throws Exception {
    Assumptions.assumeTrue(
        Set.of("rule", "mock").contains(System.getProperty("backend.mode", "rule")));
    String json = Files.readString(Path.of("../backend/tests/fixtures/transaction.json"));
    HttpTransaction transaction = new Gson().fromJson(json, HttpTransaction.class);
    URI endpoint =
        URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze"));
    var config = new ExtensionConfig(endpoint, Duration.ofSeconds(5), 100000);
    try (var client = new AiHttpClient(config)) {
      var response = client.analyze(transaction);
      assertEquals("success", response.status());
      if ("mock".equals(System.getProperty("backend.mode", "rule"))) {
        assertEquals(1, response.findings().size());
        assertEquals("Vertical Slice Test Finding", response.findings().getFirst().weakness());
      } else {
        assertEquals(2, response.findings().size());
        assertEquals("Missing Content-Security-Policy", response.findings().getFirst().weakness());
        assertEquals("low", response.findings().getFirst().severity());
      }
    }
  }

  @Test
  void contextModeExposesScopeThroughJavaTransport() throws Exception {
    Assumptions.assumeTrue("llm_context".equals(System.getProperty("backend.mode", "rule")));
    String json = Files.readString(Path.of("../backend/tests/fixtures/correlation_attribute.json"));
    HttpTransaction transaction = new Gson().fromJson(json, HttpTransaction.class);
    URI endpoint =
        URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze"));
    var config = new ExtensionConfig(endpoint, Duration.ofSeconds(180), 100000);
    try (var client = new AiHttpClient(config)) {
      var response = client.analyze(transaction);
      assertEquals("success", response.status());
      assertNotNull(response.analysisScope());
      assertEquals(1, response.analysisScope().eligibleCandidates());
      assertEquals(1, response.analysisScope().analyzedCandidates());
      assertFalse(response.analysisScope().truncated());
      assertEquals(1, response.findings().size());
    }
  }

  /**
   * The behavior-driven workflow against the real backend and the SQLite lab: a clean product
   * request is mapped, surveyed and probed. Needs `labs.sql_injection` on 127.0.0.1:9009.
   */
  @Test
  void cleanRequestIsMappedSurveyedAndProbedThroughJavaAndFastApi() throws Exception {
    String lab = System.getProperty("sqli.lab.url", "http://127.0.0.1:9009");
    var probeClient = java.net.http.HttpClient.newHttpClient();
    String url = lab + "/vulnerable/product?productId=1";
    java.net.http.HttpResponse<String> baseline;
    try {
      baseline =
          probeClient.send(
              java.net.http.HttpRequest.newBuilder(URI.create(url)).GET().build(),
              java.net.http.HttpResponse.BodyHandlers.ofString());
    } catch (java.io.IOException e) {
      Assumptions.abort("SQLite lab is not running on " + lab);
      return;
    }
    var transaction =
        new HttpTransaction(
            new HttpRequestData("GET", url, Map.of("Host", "127.0.0.1:9009"), null, Map.of()),
            new HttpResponseData(
                baseline.statusCode(), Map.of("Content-Type", "text/html"), baseline.body()));
    var config =
        new ExtensionConfig(
            URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze")),
            Duration.ofSeconds(60),
            100000);
    try (var client = new AiHttpClient(config)) {
      // The captured request is clean: the passive analyzer has nothing to report.
      assertTrue(client.analyzeFamily(transaction, null, "sql_injection").findings().isEmpty());

      var surface = client.inputSurface(transaction, null);
      var input =
          surface.inputs().stream()
              .filter(item -> item.name().equals("productId"))
              .findFirst()
              .orElseThrow();
      assertEquals("query", input.location());
      assertEquals("integer", input.dataType());
      assertTrue(input.testable());
      assertTrue(input.suggested());
      assertFalse(surface.profiles().isEmpty());

      var profiles =
          surface.profiles().stream()
              .filter(model.ProbeProfile::enabledByDefault)
              .map(model.ProbeProfile::profileId)
              .toList();
      var run =
          client.startPreliminaryRun(
              new model.PreliminaryStartRequest(
                  transaction, List.of(input.inputId()), profiles, List.of(), "append", 12, true),
              null);
      for (int tries = 0; tries < 200 && !run.terminal(); tries++) {
        Thread.sleep(150);
        run = client.getPreliminaryRun(run.runId());
      }
      assertEquals("COMPLETED", run.state(), String.valueOf(run.error()));
      assertTrue(run.requestBudgetUsed() <= 12);
      assertEquals(run.requestBudgetUsed(), run.exchanges().size());
      assertTrue(
          run.observations().stream()
              .anyMatch(
                  item ->
                      item.kind().equals("error_signature")
                          && item.possibleFamilies().contains("sql_injection")),
          "a quote on the vulnerable route must be observed as a database error");
      var sql =
          run.recommendations().stream()
              .filter(item -> item.family().equals("sql_injection"))
              .findFirst()
              .orElseThrow();
      assertEquals("recommended", sql.priority());
      assertEquals(13, run.recommendations().size());

      var probed = client.probeFamily(transaction, null, "sql_injection", List.of(input.inputId()));
      assertNotNull(probed.probe());
      assertTrue(probed.probe().requestsUsed() <= probed.probe().requestBudget());
      assertTrue(
          probed.findings().stream()
              .anyMatch(
                  finding ->
                      finding.evidence().stream()
                          .anyMatch(item -> item.location().equals("probe.confirmation"))),
          "the numeric route must be confirmed by a control check");

      // Same flow on the parameterised route: probes run, nothing is reported.
      String patchedUrl = lab + "/patched/product?productId=1";
      var patchedBaseline =
          probeClient.send(
              java.net.http.HttpRequest.newBuilder(URI.create(patchedUrl)).GET().build(),
              java.net.http.HttpResponse.BodyHandlers.ofString());
      var patched =
          new HttpTransaction(
              new HttpRequestData(
                  "GET", patchedUrl, Map.of("Host", "127.0.0.1:9009"), null, Map.of()),
              new HttpResponseData(
                  patchedBaseline.statusCode(),
                  Map.of("Content-Type", "text/html"),
                  patchedBaseline.body()));
      var clean = client.probeFamily(patched, null, "sql_injection", null);
      assertTrue(clean.findings().isEmpty(), "the patched route must give no finding");
      assertTrue(clean.probe().requestsUsed() > 1, "the probes were actually sent");
    }
  }

  /**
   * A blind tracking cookie on the SQLite lab: with no input selected the backend probes the
   * cookie, confirms a one-line difference by repeating it, and returns the notes of that
   * technique. Needs `labs.sql_injection` on 127.0.0.1:9009.
   */
  @Test
  void blindCookieIsConfirmedAndComesBackWithKnowledgeNotes() throws Exception {
    String lab = System.getProperty("sqli.lab.url", "http://127.0.0.1:9009");
    String cookie = "TrackingId=k3Yx9QmTt1pZ; session=s1";
    var http = java.net.http.HttpClient.newHttpClient();
    java.net.http.HttpResponse<String> baseline;
    try {
      baseline =
          http.send(
              java.net.http.HttpRequest.newBuilder(URI.create(lab + "/vulnerable/track"))
                  .header("Cookie", cookie)
                  .GET()
                  .build(),
              java.net.http.HttpResponse.BodyHandlers.ofString());
    } catch (java.io.IOException e) {
      Assumptions.abort("SQLite lab is not running on " + lab);
      return;
    }
    assertTrue(baseline.body().contains("Welcome back!"));
    var transaction =
        new HttpTransaction(
            new HttpRequestData(
                "GET",
                lab + "/vulnerable/track",
                Map.of("Host", "127.0.0.1:9009", "Cookie", cookie),
                null,
                Map.of()),
            new HttpResponseData(
                baseline.statusCode(), Map.of("Content-Type", "text/html"), baseline.body()));
    var config =
        new ExtensionConfig(
            URI.create(System.getProperty("backend.url", "http://127.0.0.1:8000/api/v1/analyze")),
            Duration.ofSeconds(60),
            100000);
    try (var client = new AiHttpClient(config)) {
      var probed = client.probeFamily(transaction, null, "sql_injection", null);
      assertEquals(1, probed.findings().size());
      var finding = probed.findings().getFirst();
      assertEquals("SQL Injection (boolean-based differential)", finding.weakness());
      assertTrue(
          finding.evidence().stream()
              .anyMatch(item -> item.location().equals("cookie.TrackingId")));
      assertTrue(
          finding.evidence().stream()
              .anyMatch(item -> item.location().equals("probe.confirmation")));
      assertEquals(
          List.of("cookie:TrackingId:1"),
          probed.probe().inputs().stream().map(model.ProbeSummary.ProbedInput::inputId).toList(),
          "the session cookie is left alone");
      assertNotNull(probed.knowledgeRetriever());
      assertEquals(5, probed.knowledge().size());
      assertTrue(probed.knowledge().getFirst().logicId().startsWith("sql_injection/boolean-blind#"));
      assertTrue(probed.knowledge().getFirst().sourceUrl().startsWith("https://"));

      // The passive family route returns notes as well, for what its rules report.
      String json =
          Files.readString(Path.of("../backend/tests/fixtures/cases/sql_injection/SQLI-V001.json"));
      var root = com.google.gson.JsonParser.parseString(json).getAsJsonObject();
      var captured = new Gson().fromJson(root.getAsJsonObject("transaction"), HttpTransaction.class);
      var analysed = client.analyzeFamily(captured, null, "sql_injection");
      assertTrue(analysed.knowledge().getFirst().logicId().startsWith("sql_injection/error-based#"));
    }
  }
}

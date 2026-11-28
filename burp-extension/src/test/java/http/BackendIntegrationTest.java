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
}

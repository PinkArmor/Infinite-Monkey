package http;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.Gson;
import config.ExtensionConfig;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import model.HttpTransaction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** Opt-in: exercises the real Python server using the same fixture as Python tests. */
@EnabledIfSystemProperty(named = "backend.integration", matches = "true")
class BackendIntegrationTest {
  @Test
  void javaToFastApiToMockFinding() throws Exception {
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
}

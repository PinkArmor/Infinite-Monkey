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
import org.junit.jupiter.api.Test;

class AiHttpClientTest {
  static HttpTransaction transaction() {
    return new HttpTransaction(
        new HttpRequestData("GET", "http://lab.local/test?id=1", Map.of(), null, Map.of("id", "1")),
        new HttpResponseData(200, Map.of(), "<html>OK</html>"));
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
      assertTrue(
          assertThrows(IOException.class, () -> client.analyze(transaction()))
              .getMessage()
              .contains("500"));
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

  private static ExtensionConfig config(HttpServer server, Duration timeout) {
    return new ExtensionConfig(
        URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/api/v1/analyze"),
        timeout,
        100000);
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

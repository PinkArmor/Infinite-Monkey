package config;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

public record ExtensionConfig(URI backendUrl, Duration requestTimeout, int maxBodyBytes) {
  public ExtensionConfig {
    if (backendUrl.getHost() == null
        || !Set.of("http", "https").contains(backendUrl.getScheme())
        || backendUrl.getUserInfo() != null
        || backendUrl.getFragment() != null) {
      throw new IllegalArgumentException(
          "AI_BACKEND_URL must be an HTTP(S) URL without credentials or fragment");
    }
    if (requestTimeout.isZero() || requestTimeout.isNegative() || maxBodyBytes < 1) {
      throw new IllegalArgumentException("Timeout and body size must be positive");
    }
  }

  public static ExtensionConfig fromEnvironment() {
    Map<String, String> env = System.getenv();
    return new ExtensionConfig(
        URI.create(env.getOrDefault("AI_BACKEND_URL", "http://127.0.0.1:8000/api/v1/analyze")),
        Duration.ofSeconds(Long.parseLong(env.getOrDefault("AI_REQUEST_TIMEOUT_SECONDS", "150"))),
        Integer.parseInt(env.getOrDefault("AI_MAX_BODY_BYTES", "100000")));
  }
}

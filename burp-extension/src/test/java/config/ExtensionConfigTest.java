package config;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class ExtensionConfigTest {
  @Test
  void validatesBackendSettings() {
    assertDoesNotThrow(
        () ->
            new ExtensionConfig(
                URI.create("http://127.0.0.1:8000/api/v1/analyze"), Duration.ofSeconds(2), 100000));
    assertThrows(
        IllegalArgumentException.class,
        () -> new ExtensionConfig(URI.create("file:///tmp/x"), Duration.ofSeconds(2), 100000));
    assertThrows(
        IllegalArgumentException.class,
        () -> new ExtensionConfig(URI.create("http://localhost"), Duration.ZERO, 100000));
  }
}

package http;

import java.io.IOException;

/** A backend error translated from its stable code; never contains a raw backend message. */
public final class BackendAnalysisException extends IOException {
  private final String code;
  private final String userMessage;

  public BackendAnalysisException(String code, String userMessage) {
    super(code);
    this.code = code;
    this.userMessage = userMessage;
  }

  public String code() {
    return code;
  }

  public String userMessage() {
    return userMessage;
  }
}

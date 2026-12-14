package ui;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.event.HierarchyEvent;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;

/**
 * Shows one captured HTTP message. Inside Burp it uses Burp's own read-only message editor; without
 * one, or when the editor rejects the text, it falls back to syntax-colored plain text. The message
 * is untrusted and is never rendered as HTML.
 */
final class HttpMessageView extends JPanel {
  private static final String TEXT = "text";
  private static final String NATIVE = "native";

  private final boolean response;
  private final String emptyMessage;
  private final ThemedTextPane text = new ThemedTextPane();
  private final CardLayout cards = new CardLayout();
  private HttpRequestEditor requestEditor;
  private HttpResponseEditor responseEditor;
  private String shown;
  private String pending;

  HttpMessageView(boolean response, String emptyMessage) {
    this.response = response;
    this.emptyMessage = emptyMessage;
    setLayout(cards);
    add(new JScrollPane(text), TEXT);
    addHierarchyListener(
        event -> {
          if ((event.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing())
            flush();
        });
    showNotice(emptyMessage);
  }

  /** Adds Burp's message editor when the host provides one. */
  void attachBurpEditor(UserInterface ui) {
    try {
      Component component;
      if (response) {
        responseEditor = ui.createHttpResponseEditor(EditorOptions.READ_ONLY);
        component = responseEditor == null ? null : responseEditor.uiComponent();
      } else {
        requestEditor = ui.createHttpRequestEditor(EditorOptions.READ_ONLY);
        component = requestEditor == null ? null : requestEditor.uiComponent();
      }
      if (!(component instanceof JComponent editor)) {
        dropBurpEditor();
        return;
      }
      editor.putClientProperty(UiFonts.HOST_OWNED, Boolean.TRUE);
      add(component, NATIVE);
    } catch (RuntimeException | LinkageError e) {
      dropBurpEditor();
    }
  }

  private void dropBurpEditor() {
    requestEditor = null;
    responseEditor = null;
  }

  private boolean hasBurpEditor() {
    return response ? responseEditor != null : requestEditor != null;
  }

  /**
   * Shows the message; an unchanged message keeps the current scroll position and selection. While
   * the view is hidden the message is only remembered and reaches the editor when the view shows.
   */
  void showMessage(String raw) {
    if (raw == null || raw.isBlank()) {
      showNotice(emptyMessage);
      return;
    }
    if (raw.equals(shown)) return;
    shown = raw;
    if (hasBurpEditor() && !isShowing()) {
      pending = raw;
      return;
    }
    render(raw);
  }

  /** Hands a remembered message to the editor; a no-op when nothing is waiting. */
  void flush() {
    if (pending == null) return;
    String raw = pending;
    pending = null;
    render(raw);
  }

  private void render(String raw) {
    pending = null;
    // A sequence job stores several messages in one text block, which is not one HTTP message.
    if (hasBurpEditor() && !raw.startsWith("--- Item ")) {
      try {
        if (response) responseEditor.setResponse(HttpResponse.httpResponse(raw));
        else requestEditor.setRequest(HttpRequest.httpRequest(raw));
        cards.show(this, NATIVE);
        return;
      } catch (RuntimeException | LinkageError e) {
        // Fall through to the text view for this and later messages.
        dropBurpEditor();
      }
    }
    ColoredText.showHttp(text, raw, response);
    cards.show(this, TEXT);
  }

  void showNotice(String message) {
    shown = null;
    pending = null;
    ColoredText.show(text, message);
    cards.show(this, TEXT);
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    text.applyAppearance(palette, fonts);
  }
}

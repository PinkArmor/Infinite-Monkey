package ui;

import java.awt.Color;
import java.awt.Insets;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

/** Colors result and evidence lines without interpreting the text as HTML. */
final class ColoredText {
  private static final Color INK = UiPalette.TEXT;
  private static final Color HEADER = UiPalette.ACCENT;
  private static final Color CONFIRMED = UiPalette.SUCCESS;
  private static final Color OPEN = UiPalette.WARNING;
  private static final Color PROBLEM = UiPalette.DANGER;
  private static final Color EVIDENCE = new Color(127, 196, 201);
  private static final Color RAG_USED = UiPalette.RAG;
  private static final Color PAPER = UiPalette.SURFACE;

  private ColoredText() {}

  static void show(JTextPane pane, String text) {
    paint(pane, text, false, false);
  }

  static void showHttp(JTextPane pane, String text, boolean response) {
    paint(pane, text, true, response);
  }

  private static void paint(JTextPane pane, String text, boolean http, boolean response) {
    pane.setContentType("text/plain");
    pane.setBackground(PAPER);
    pane.setForeground(INK);
    pane.setMargin(new Insets(10, 12, 10, 12));
    StyledDocument document = pane.getStyledDocument();
    try {
      document.remove(0, document.getLength());
      String body = text == null ? "" : text;
      if (body.isEmpty()) return;
      String[] lines = body.split("\n", -1);
      boolean headers = http;
      for (int index = 0; index < lines.length; index++) {
        String line = lines[index];
        if (http && headers && line.isBlank() && index > 0) {
          headers = false;
          document.insertString(document.getLength(), "\n", style(line));
          continue;
        }
        if (http && index == 0) {
          document.insertString(document.getLength(), line + "\n", httpStatus(line, response));
        } else if (http && headers && line.contains(":")) {
          int split = line.indexOf(':');
          document.insertString(document.getLength(), line.substring(0, split), headerName());
          document.insertString(document.getLength(), line.substring(split) + "\n", style(line));
        } else {
          document.insertString(document.getLength(), line + "\n", style(line));
        }
      }
    } catch (BadLocationException ignored) {
      pane.setText(text == null ? "" : text);
    }
    pane.setCaretPosition(0);
  }

  private static SimpleAttributeSet headerName() {
    SimpleAttributeSet attributes = new SimpleAttributeSet();
    StyleConstants.setFontFamily(attributes, "Consolas");
    StyleConstants.setFontSize(attributes, 12);
    StyleConstants.setForeground(attributes, EVIDENCE);
    StyleConstants.setBold(attributes, true);
    return attributes;
  }

  private static SimpleAttributeSet httpStatus(String line, boolean response) {
    SimpleAttributeSet attributes = new SimpleAttributeSet();
    StyleConstants.setFontFamily(attributes, "Consolas");
    StyleConstants.setFontSize(attributes, 13);
    StyleConstants.setBold(attributes, true);
    Color color = HEADER;
    if (response) {
      if (line.contains(" 2")) color = CONFIRMED;
      else if (line.contains(" 3")) color = OPEN;
      else if (line.contains(" 4") || line.contains(" 5")) color = PROBLEM;
    }
    StyleConstants.setForeground(attributes, color);
    return attributes;
  }

  private static SimpleAttributeSet style(String line) {
    String trimmed = line.trim();
    SimpleAttributeSet attributes = new SimpleAttributeSet();
    StyleConstants.setFontFamily(attributes, "Consolas");
    StyleConstants.setFontSize(attributes, header(trimmed) ? 13 : 12);
    Color color = INK;
    boolean bold = false;
    if (trimmed.startsWith("Sink:")) {
      color = PROBLEM;
      bold = true;
    } else if (trimmed.startsWith("Severity:")) {
      String lower = trimmed.toLowerCase();
      color =
          lower.contains("high") || lower.contains("critical")
              ? PROBLEM
              : lower.contains("medium") || lower.contains("low") ? OPEN : EVIDENCE;
      bold = true;
    } else if (trimmed.startsWith("Context:") || trimmed.startsWith("Source:")) {
      color = trimmed.startsWith("Source:") ? HEADER : EVIDENCE;
      bold = true;
    } else if (trimmed.startsWith("<script")
        || trimmed.contains("document.write")
        || trimmed.equals("response.body")) {
      color = EVIDENCE;
      bold = trimmed.startsWith("<script") || trimmed.contains("document.write");
    } else if (trimmed.startsWith("The LLM could not")) {
      color = OPEN;
      bold = true;
    } else if (header(trimmed) || label(trimmed)) {
      color = HEADER;
      bold = true;
    } else if (confirmed(trimmed)) {
      color = CONFIRMED;
      bold = true;
    } else if (problem(trimmed)) {
      color = PROBLEM;
      bold = true;
    } else if (open(trimmed)) {
      color = OPEN;
      bold = true;
    } else if (ragUsed(trimmed)) {
      color = RAG_USED;
      bold = true;
    } else if (evidence(trimmed)) {
      color = EVIDENCE;
    }
    StyleConstants.setForeground(attributes, color);
    StyleConstants.setBold(attributes, bold);
    return attributes;
  }

  private static boolean header(String line) {
    return line.endsWith(":")
        && (line.startsWith("Final Result")
            || line.startsWith("Evidence")
            || line.startsWith("Probe Steps")
            || line.startsWith("Decision Trace")
            || line.startsWith("Browser")
            || line.startsWith("Confirm Execution")
            || line.startsWith("Payload")
            || line.startsWith("Bypass")
            || line.startsWith("Weakness")
            || line.startsWith("Explanation")
            || line.startsWith("Recommendation")
            || line.startsWith("Severity")
            || line.startsWith("Mechanism")
            || line.startsWith("Needs verification")
            || line.startsWith("Missing information")
            || line.startsWith("Recommended checks")
            || line.startsWith("Endpoint function")
            || line.startsWith("Observed")
            || line.startsWith("Retrieved sources")
            || line.startsWith("RAG retrieved")
            || line.startsWith("LLM used RAG")
            || line.startsWith("Evidence summary")
            || line.startsWith("Root cause")
            || line.startsWith("Reproduction")
            || line.startsWith("Bypass mutations")
            || line.startsWith("Active result")
            || line.startsWith("Scenario coverage")
            || line.startsWith("Winning variant evidence")
            || line.startsWith("Confirmation replay evidence")
            || line.startsWith("LLM selected")
            || line.startsWith("LLM reason")
            || line.startsWith("Original request")
            || line.startsWith("Original response")
            || line.startsWith("Mutated request")
            || line.startsWith("Mutated response")
            || line.startsWith("Response")
            || line.startsWith("Result")
            || line.startsWith("Bug")
            || line.equals("Changes:")
            || line.startsWith("Recommendations")
            || line.startsWith("CWE and CVSS rationale")
            || line.equals("Candidates:")
            || line.equals("Script source and sink:")
            || line.equals("DOM script sink:")
            || line.equals("HTTP request/response metadata")
            || line.startsWith("Observed HTTP metadata"));
  }

  private static boolean label(String line) {
    return line.startsWith("Method:")
        || line.startsWith("URL:")
        || line.startsWith("Weakness:")
        || line.startsWith("Assessment confidence")
        || line.startsWith("CWE:")
        || line.startsWith("Occurrence:")
        || line.startsWith("Path:")
        || line.startsWith("Character:")
        || line.startsWith("Length:")
        || line.startsWith("- Request ")
        || line.startsWith("- Response ")
        || line.startsWith("- HTTP ")
        || line.startsWith("- User-Agent:")
        || line.startsWith("- Replay ")
        || line.startsWith("- Request sent");
  }

  private static boolean confirmed(String line) {
    return line.contains("confirmed_xss")
        || line.contains("confirmed_ssti")
        || line.contains("dialog_marker: true")
        || line.contains("execution_signal_observed")
        || line.contains("template_evaluation_observed")
        || line.contains("confirmed_bypass")
        || line.startsWith("- confirmed:")
        || line.contains("Confirmed: true")
        || line.contains("verified=true")
        || line.contains("This is an XSS bug")
        || line.contains("This is an SSTI bug");
  }

  private static boolean open(String line) {
    return line.contains("possible_xss_needs_browser_verify")
        || line.contains("harmless_encoded_reflection")
        || line.contains("reflected_but_needs_bypass_attempt")
        || line.contains("no_active_reflection_signal")
        || line.contains("active_reflection_evidence")
        || line.contains("Needs verification: true")
        || line.contains("not_confirmed")
        || line.contains("This is not a confirmed")
        || line.startsWith("- skipped")
        || line.startsWith("- not selected")
        || line.startsWith("Note:");
  }

  private static boolean problem(String line) {
    return line.startsWith("Error:")
        || line.startsWith("Failed:")
        || line.startsWith("- failed:")
        || line.contains("Browser Verification Error");
  }

  private static boolean evidence(String line) {
    return line.startsWith("- reflection:")
        || line.startsWith("- transformation:")
        || line.startsWith("- structural:")
        || line.startsWith("- differential:")
        || line.startsWith("- fresh_token_verification:")
        || line.startsWith("- retrieved:")
        || line.startsWith("- verdict:")
        || line.startsWith("- reason:")
        || line.startsWith("  - payload_preview:")
        || line.startsWith("- target parameter:")
        || line.startsWith("- remove")
        || line.startsWith("- set")
        || line.startsWith("- replace_body")
        || line.startsWith("- set_collection")
        || line.startsWith("- HTTP ")
        || line.startsWith("Signals:")
        || line.startsWith("Body:")
        || line.startsWith("Content-Type:")
        || line.startsWith("Request fields:")
        || line.startsWith("Response fields:")
        || line.startsWith("Expected:")
        || line.startsWith("Reason:")
        || line.startsWith("Before:")
        || line.startsWith("After:")
        || line.startsWith("Meaning:")
        || line.startsWith("OWASP:")
        || line.startsWith("WSTG:")
        || line.startsWith("CVSS")
        || line.startsWith("Vector:")
        || line.startsWith("CWE:");
  }

  private static boolean ragUsed(String line) {
    return line.startsWith("- used:");
  }
}

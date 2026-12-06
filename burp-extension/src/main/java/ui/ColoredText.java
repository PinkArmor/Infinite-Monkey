package ui;

import java.awt.Color;
import java.awt.Font;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultStyledDocument;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;

/** Colors result and evidence lines without interpreting the text as HTML. */
final class ColoredText {
  private ColoredText() {}

  /** What a pane shows; equal keys mean the pane does not need to be rendered again. */
  private record Content(String text, boolean http, boolean response) {}

  static void show(ThemedTextPane pane, String text) {
    String body = text == null ? "" : text;
    pane.showIfChanged(
        new Content(body, false, false), palette -> paint(pane, body, false, false, palette));
  }

  static void showHttp(ThemedTextPane pane, String text, boolean response) {
    String body = text == null ? "" : text;
    pane.showIfChanged(
        new Content(body, true, response), palette -> paint(pane, body, true, response, palette));
  }

  /**
   * Builds the styled text in a document that is not attached to the pane and installs it in one
   * step, so the pane lays the text out once instead of once per line. Consecutive lines with the
   * same style are inserted together.
   */
  private static void paint(
      ThemedTextPane pane, String text, boolean http, boolean response, UiPalette palette) {
    if (!"text/plain".equals(pane.getContentType())) pane.setContentType("text/plain");
    var document = new DefaultStyledDocument();
    Font font = pane.editorFont();
    var run = new StringBuilder();
    AttributeSet runStyle = null;
    try {
      String body = text == null ? "" : text;
      if (!body.isEmpty()) {
        String[] lines = body.split("\n", -1);
        boolean headers = http;
        for (int index = 0; index < lines.length; index++) {
          String line = lines[index];
          String piece = line + "\n";
          AttributeSet style;
          if (http && headers && line.isBlank() && index > 0) {
            headers = false;
            piece = "\n";
            style = style(line, palette, font);
          } else if (http && index == 0) {
            style = httpStatus(line, response, palette, font);
          } else if (http && headers && line.contains(":")) {
            int split = line.indexOf(':');
            runStyle =
                append(
                    document, run, runStyle, line.substring(0, split), headerName(palette, font));
            piece = line.substring(split) + "\n";
            style = style(line, palette, font);
          } else {
            style = style(line, palette, font);
          }
          runStyle = append(document, run, runStyle, piece, style);
        }
        if (run.length() > 0) document.insertString(document.getLength(), run.toString(), runStyle);
      }
      pane.setStyledDocument(document);
    } catch (BadLocationException ignored) {
      pane.setText(text == null ? "" : text);
    }
  }

  /** Adds text to the pending run, flushing the run first when the style changes. */
  private static AttributeSet append(
      DefaultStyledDocument document,
      StringBuilder run,
      AttributeSet runStyle,
      String text,
      AttributeSet style)
      throws BadLocationException {
    if (runStyle != null && !runStyle.isEqual(style)) {
      document.insertString(document.getLength(), run.toString(), runStyle);
      run.setLength(0);
    }
    run.append(text);
    return style;
  }

  private static SimpleAttributeSet headerName(UiPalette palette, Font font) {
    SimpleAttributeSet attributes = textStyle(font, 0);
    StyleConstants.setForeground(attributes, palette.evidence());
    StyleConstants.setBold(attributes, true);
    return attributes;
  }

  private static SimpleAttributeSet httpStatus(
      String line, boolean response, UiPalette palette, Font font) {
    SimpleAttributeSet attributes = textStyle(font, 1);
    StyleConstants.setBold(attributes, true);
    Color color = palette.accent();
    if (response) {
      if (line.contains(" 2")) color = palette.success();
      else if (line.contains(" 3")) color = palette.warning();
      else if (line.contains(" 4") || line.contains(" 5")) color = palette.danger();
    }
    StyleConstants.setForeground(attributes, color);
    return attributes;
  }

  private static SimpleAttributeSet style(String line, UiPalette palette, Font font) {
    String trimmed = line.trim();
    SimpleAttributeSet attributes = textStyle(font, header(trimmed) ? 1 : 0);
    Color color = palette.text();
    boolean bold = false;
    if (trimmed.startsWith("Sink:")) {
      color = palette.danger();
      bold = true;
    } else if (trimmed.startsWith("Severity:")) {
      String lower = trimmed.toLowerCase();
      color =
          lower.contains("high") || lower.contains("critical")
              ? palette.danger()
              : lower.contains("medium") || lower.contains("low")
                  ? palette.warning()
                  : palette.evidence();
      bold = true;
    } else if (trimmed.startsWith("Context:") || trimmed.startsWith("Source:")) {
      color = trimmed.startsWith("Source:") ? palette.accent() : palette.evidence();
      bold = true;
    } else if (trimmed.startsWith("<script")
        || trimmed.contains("document.write")
        || trimmed.equals("response.body")) {
      color = palette.evidence();
      bold = trimmed.startsWith("<script") || trimmed.contains("document.write");
    } else if (trimmed.startsWith("The LLM could not")) {
      color = palette.warning();
      bold = true;
    } else if (header(trimmed) || label(trimmed)) {
      color = palette.accent();
      bold = true;
    } else if (confirmed(trimmed)) {
      color = palette.success();
      bold = true;
    } else if (problem(trimmed)) {
      color = palette.danger();
      bold = true;
    } else if (open(trimmed)) {
      color = palette.warning();
      bold = true;
    } else if (ragUsed(trimmed)) {
      color = palette.rag();
      bold = true;
    } else if (evidence(trimmed)) {
      color = palette.evidence();
    }
    StyleConstants.setForeground(attributes, color);
    StyleConstants.setBold(attributes, bold);
    return attributes;
  }

  private static SimpleAttributeSet textStyle(Font font, int sizeOffset) {
    var attributes = new SimpleAttributeSet();
    StyleConstants.setFontFamily(attributes, font.getFamily());
    StyleConstants.setFontSize(attributes, font.getSize() + sizeOffset);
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

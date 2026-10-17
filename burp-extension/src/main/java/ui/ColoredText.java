package ui;

import java.awt.Color;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

/** Colors result and evidence lines without interpreting the text as HTML. */
final class ColoredText {
  private static final Color INK = new Color(32, 36, 42);
  private static final Color HEADER = new Color(18, 78, 148);
  private static final Color CONFIRMED = new Color(16, 122, 57);
  private static final Color OPEN = new Color(146, 86, 8);
  private static final Color PROBLEM = new Color(168, 42, 42);
  private static final Color EVIDENCE = new Color(0, 112, 122);
  private static final Color PAPER = new Color(252, 250, 246);

  private ColoredText() {}

  static void show(JTextPane pane, String text) {
    pane.setBackground(PAPER);
    StyledDocument document = pane.getStyledDocument();
    try {
      document.remove(0, document.getLength());
      String body = text == null ? "" : text;
      if (body.isEmpty()) return;
      for (String line : body.split("\n", -1)) {
        document.insertString(document.getLength(), line + "\n", style(line));
      }
    } catch (BadLocationException ignored) {
      pane.setText(text == null ? "" : text);
    }
    pane.setCaretPosition(0);
  }

  private static SimpleAttributeSet style(String line) {
    String trimmed = line.trim();
    SimpleAttributeSet attributes = new SimpleAttributeSet();
    StyleConstants.setFontFamily(attributes, "Consolas");
    StyleConstants.setFontSize(attributes, header(trimmed) ? 13 : 12);
    Color color = INK;
    boolean bold = false;
    if (header(trimmed)) {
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
            || line.startsWith("Payload")
            || line.startsWith("Bypass")
            || line.startsWith("Weakness")
            || line.startsWith("Explanation")
            || line.startsWith("Recommendation")
            || line.startsWith("Severity")
            || line.equals("Candidates:"));
  }

  private static boolean confirmed(String line) {
    return line.contains("confirmed_xss")
        || line.contains("dialog_marker: true")
        || line.contains("execution_signal_observed")
        || line.contains("This is an XSS bug");
  }

  private static boolean open(String line) {
    return line.contains("possible_xss_needs_browser_verify")
        || line.contains("harmless_encoded_reflection")
        || line.contains("reflected_but_needs_bypass_attempt")
        || line.contains("no_active_reflection_signal")
        || line.contains("active_reflection_evidence")
        || line.contains("This is not a confirmed");
  }

  private static boolean problem(String line) {
    return line.startsWith("Error:")
        || line.startsWith("Failed:")
        || line.contains("Browser Verification Error");
  }

  private static boolean evidence(String line) {
    return line.startsWith("- reflection:")
        || line.startsWith("- transformation:")
        || line.startsWith("- structural:")
        || line.startsWith("- differential:")
        || line.startsWith("- fresh_token_verification:")
        || line.startsWith("- verdict:")
        || line.startsWith("- reason:")
        || line.startsWith("  - payload_preview:")
        || line.startsWith("- target parameter:");
  }
}

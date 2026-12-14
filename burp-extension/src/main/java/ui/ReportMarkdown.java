package ui;

import java.util.List;

/**
 * Markdown rendering of a {@link ReportDocument}. Captured text is untrusted: inline text is
 * escaped so it cannot become markup, and code fences are longer than any backtick run inside.
 */
final class ReportMarkdown {
  private ReportMarkdown() {}

  static String render(ReportDocument document) {
    StringBuilder out = new StringBuilder();
    for (ReportDocument.Block block : document.blocks()) {
      switch (block) {
        case ReportDocument.Title b -> out.append("# ").append(inline(b.text())).append("\n\n");
        case ReportDocument.Meta b -> out.append(inline(b.text())).append("\n\n");
        case ReportDocument.Badges b ->
            out.append("**Severity:** ")
                .append(inline(b.severity()))
                .append(" · **Status:** ")
                .append(inline(b.status()))
                .append("\n\n");
        case ReportDocument.Heading b ->
            out.append("#".repeat(Math.max(2, Math.min(6, b.level()))))
                .append(' ')
                .append(inline(b.text()))
                .append("\n\n");
        case ReportDocument.Paragraph b -> out.append(paragraphs(b.text())).append("\n\n");
        case ReportDocument.Note b -> out.append("> ").append(inline(b.text())).append("\n\n");
        case ReportDocument.KeyValues b -> {
          out.append("| Field | Value |\n|---|---|\n");
          for (String[] row : b.rows())
            out.append("| ").append(cell(row[0])).append(" | ").append(cell(row[1])).append(" |\n");
          out.append('\n');
        }
        case ReportDocument.Steps b -> {
          int number = 1;
          for (String item : b.items())
            out.append(number++).append(". ").append(inline(oneLine(item))).append('\n');
          out.append('\n');
        }
        case ReportDocument.Bullets b -> {
          for (String item : b.items()) out.append("- ").append(inline(oneLine(item))).append('\n');
          out.append('\n');
        }
        case ReportDocument.Links b -> {
          for (var item : b.items()) {
            out.append("- ");
            if (safeUrl(item.url()))
              out.append('[')
                  .append(inline(item.label()))
                  .append("](")
                  .append(item.url())
                  .append(')');
            else out.append(inline(item.label()));
            out.append('\n');
          }
          out.append('\n');
        }
        case ReportDocument.Code b -> {
          out.append("**").append(inline(b.label())).append("**");
          if (b.caption() != null && !b.caption().isBlank())
            out.append(" (").append(inline(b.caption())).append(')');
          String text = b.text() == null ? "" : b.text().replace("\r", "");
          String fence = fence(text);
          out.append("\n\n").append(fence).append("text\n").append(text);
          if (!text.endsWith("\n")) out.append('\n');
          out.append(fence).append("\n\n");
        }
      }
    }
    return out.toString().stripTrailing() + "\n";
  }

  /** A fence longer than the longest backtick run in the text, so the text cannot close it. */
  private static String fence(String text) {
    int longest = 0;
    int run = 0;
    for (int index = 0; index < text.length(); index++) {
      run = text.charAt(index) == '`' ? run + 1 : 0;
      longest = Math.max(longest, run);
    }
    return "`".repeat(Math.max(3, longest + 1));
  }

  private static boolean safeUrl(String url) {
    return url != null
        && (url.startsWith("https://") || url.startsWith("http://"))
        && !url.contains(" ")
        && !url.contains(")")
        && !url.contains("\n");
  }

  private static String paragraphs(String text) {
    if (text == null) return "";
    StringBuilder out = new StringBuilder();
    for (String line : List.of(text.replace("\r", "").split("\n"))) {
      if (out.length() > 0) out.append("  \n");
      out.append(inline(line));
    }
    return out.toString();
  }

  private static String oneLine(String text) {
    return text == null ? "" : text.replace("\r", "").replace('\n', ' ');
  }

  private static String cell(String text) {
    return inline(oneLine(text)).replace("|", "\\|");
  }

  /** Escapes the characters that would start markup or raw HTML in running text. */
  static String inline(String text) {
    if (text == null) return "";
    StringBuilder out = new StringBuilder(text.length() + 16);
    boolean lineStart = true;
    for (int index = 0; index < text.length(); index++) {
      char c = text.charAt(index);
      switch (c) {
        case '\\', '`', '*', '<', '>' -> out.append('\\').append(c);
        case ']' -> {
          // A closing bracket only forms a link when "(", "[" or ":" follows it.
          char next = index + 1 < text.length() ? text.charAt(index + 1) : ' ';
          if (next == '(' || next == '[' || next == ':') out.append('\\');
          out.append(c);
        }
        case '#' -> {
          if (lineStart) out.append('\\');
          out.append(c);
        }
        case '\r' -> {}
        default -> out.append(c);
      }
      lineStart = c == '\n' || (lineStart && c == ' ');
    }
    return out.toString();
  }
}

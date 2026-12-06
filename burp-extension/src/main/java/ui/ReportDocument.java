package ui;

import java.util.ArrayList;
import java.util.List;

/**
 * Renderer-neutral report content: an ordered list of plain-text blocks. Markdown and PDF are both
 * produced from the same document, so the two exports cannot drift apart.
 */
final class ReportDocument {
  sealed interface Block
      permits Title,
          Meta,
          Badges,
          Heading,
          Paragraph,
          Note,
          KeyValues,
          Steps,
          Bullets,
          Links,
          Code {}

  record Title(String text) implements Block {}

  /** Small line under the title: report id, mode. */
  record Meta(String text) implements Block {}

  record Badges(String severity, String status) implements Block {}

  record Heading(int level, String text) implements Block {}

  record Paragraph(String text) implements Block {}

  /** Secondary remark, such as "general guidance" or a redaction notice. */
  record Note(String text) implements Block {}

  record KeyValues(List<String[]> rows) implements Block {}

  record Steps(List<String> items) implements Block {}

  record Bullets(List<String> items) implements Block {}

  record Links(List<ReportModel.Reference> items) implements Block {}

  /** Monospace block. The caption says whether it is a full capture, an excerpt or a record. */
  record Code(String label, String caption, String text) implements Block {}

  private final String reportId;
  private final String footer;
  private final List<Block> blocks = new ArrayList<>();

  ReportDocument(String reportId, String footer) {
    this.reportId = reportId == null ? "" : reportId;
    this.footer = footer == null ? "" : footer;
  }

  String reportId() {
    return reportId;
  }

  /** Short text repeated in the PDF footer, such as the report mode. */
  String footer() {
    return footer;
  }

  List<Block> blocks() {
    return blocks;
  }

  ReportDocument add(Block block) {
    if (block != null) blocks.add(block);
    return this;
  }

  /** Headings in order, for comparing what the two renderers were given. */
  List<String> headings() {
    List<String> out = new ArrayList<>();
    for (Block block : blocks) if (block instanceof Heading heading) out.add(heading.text());
    return out;
  }

  /** Every piece of text in the document, for scanning (fonts, tests). */
  List<String> texts() {
    List<String> out = new ArrayList<>();
    out.add(reportId);
    out.add(footer);
    for (Block block : blocks) {
      switch (block) {
        case Title b -> out.add(b.text());
        case Meta b -> out.add(b.text());
        case Badges b -> {
          out.add(b.severity());
          out.add(b.status());
        }
        case Heading b -> out.add(b.text());
        case Paragraph b -> out.add(b.text());
        case Note b -> out.add(b.text());
        case KeyValues b -> {
          for (String[] row : b.rows()) {
            out.add(row[0]);
            out.add(row[1]);
          }
        }
        case Steps b -> out.addAll(b.items());
        case Bullets b -> out.addAll(b.items());
        case Links b -> {
          for (var item : b.items()) {
            out.add(item.label());
            out.add(item.url());
          }
        }
        case Code b -> {
          out.add(b.label());
          out.add(b.caption());
          out.add(b.text());
        }
      }
    }
    out.removeIf(text -> text == null);
    return out;
  }

  /**
   * Reads the Markdown that the older per-family reports produce (headings, lists, two-column
   * tables, fenced code) into blocks. Inline emphasis and code markers are dropped because block
   * text is plain.
   */
  static void appendMarkdown(ReportDocument target, String markdown, int headingShift) {
    if (markdown == null) return;
    String[] lines = markdown.replace("\r", "").split("\n", -1);
    List<String> paragraph = new ArrayList<>();
    List<String> bullets = new ArrayList<>();
    List<String> steps = new ArrayList<>();
    List<String[]> rows = new ArrayList<>();
    String pendingLabel = null;
    for (int index = 0; index < lines.length; index++) {
      String line = lines[index];
      String trimmed = line.strip();
      if (trimmed.startsWith("```")) {
        flush(target, paragraph, bullets, steps, rows);
        String fence = trimmed.replaceAll("^(`+).*$", "$1");
        StringBuilder code = new StringBuilder();
        index++;
        while (index < lines.length && !lines[index].strip().equals(fence)) {
          if (code.length() > 0) code.append('\n');
          code.append(lines[index]);
          index++;
        }
        target.add(
            new Code(
                pendingLabel == null ? "Log excerpt" : pendingLabel,
                "as recorded in the execution log",
                code.toString()));
        pendingLabel = null;
        continue;
      }
      if (trimmed.isEmpty()) {
        if (!paragraph.isEmpty() && paragraph.size() == 1 && paragraph.get(0).endsWith(":")) {
          pendingLabel = paragraph.get(0).substring(0, paragraph.get(0).length() - 1);
          paragraph.clear();
        }
        flush(target, paragraph, bullets, steps, rows);
        continue;
      }
      if (trimmed.startsWith("#")) {
        flush(target, paragraph, bullets, steps, rows);
        int level = 0;
        while (level < trimmed.length() && trimmed.charAt(level) == '#') level++;
        target.add(
            new Heading(
                Math.min(4, Math.max(2, level + headingShift)),
                plain(trimmed.substring(level).strip())));
        pendingLabel = null;
        continue;
      }
      if (trimmed.startsWith("|")) {
        flushExcept(target, paragraph, bullets, steps);
        if (trimmed.replaceAll("[|\\-:\\s]", "").isEmpty()) continue;
        String[] cells = trimmed.replaceAll("^\\||\\|$", "").split("(?<!\\\\)\\|", -1);
        if (cells.length == 2) rows.add(new String[] {plain(cells[0]), plain(cells[1])});
        else {
          StringBuilder joined = new StringBuilder();
          for (String cell : cells) {
            if (joined.length() > 0) joined.append(" | ");
            joined.append(plain(cell));
          }
          rows.add(new String[] {"", joined.toString()});
        }
        continue;
      }
      if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
        if (!paragraph.isEmpty() || !steps.isEmpty() || !rows.isEmpty())
          flush(target, paragraph, bullets, steps, rows);
        boolean nested = line.startsWith("  ");
        bullets.add((nested ? "– " : "") + plain(trimmed.substring(2)));
        continue;
      }
      if (trimmed.matches("^\\d+\\.\\s*.*")) {
        if (!paragraph.isEmpty() || !bullets.isEmpty() || !rows.isEmpty())
          flush(target, paragraph, bullets, steps, rows);
        String item = plain(trimmed.replaceFirst("^\\d+\\.\\s*", ""));
        if (!item.isEmpty()) steps.add(item);
        else if (index + 1 < lines.length && !lines[index + 1].isBlank())
          steps.add(plain(lines[++index].strip()));
        continue;
      }
      if (!bullets.isEmpty() && line.startsWith("  ") && steps.isEmpty() && rows.isEmpty()) {
        // An indented line under a list item continues that item.
        int last = bullets.size() - 1;
        bullets.set(last, bullets.get(last) + "; " + plain(trimmed));
        continue;
      }
      if (!bullets.isEmpty() || !steps.isEmpty() || !rows.isEmpty())
        flush(target, paragraph, bullets, steps, rows);
      paragraph.add(plain(trimmed));
    }
    flush(target, paragraph, bullets, steps, rows);
  }

  private static void flushExcept(
      ReportDocument target, List<String> paragraph, List<String> bullets, List<String> steps) {
    flush(target, paragraph, bullets, steps, new ArrayList<>());
  }

  private static void flush(
      ReportDocument target,
      List<String> paragraph,
      List<String> bullets,
      List<String> steps,
      List<String[]> rows) {
    if (!paragraph.isEmpty()) target.add(new Paragraph(String.join(" ", paragraph)));
    if (!bullets.isEmpty()) target.add(new Bullets(new ArrayList<>(bullets)));
    if (!steps.isEmpty()) target.add(new Steps(new ArrayList<>(steps)));
    if (!rows.isEmpty()) {
      List<String[]> body = new ArrayList<>(rows);
      if (body.size() > 1 && "Field".equalsIgnoreCase(body.get(0)[0])) body.remove(0);
      target.add(new KeyValues(body));
    }
    paragraph.clear();
    bullets.clear();
    steps.clear();
    rows.clear();
  }

  /** Removes inline Markdown markers and link syntax, keeping the visible text. */
  private static String plain(String value) {
    String text = value.strip();
    text = text.replaceAll("\\[([^\\]]+)\\]\\((https?://[^)\\s]+)\\)", "$1 ($2)");
    text = text.replaceAll("\\*\\*([^*]+)\\*\\*", "$1");
    text = text.replaceAll("`+([^`]*)`+", "$1");
    return text.replace("\\|", "|").strip();
  }
}

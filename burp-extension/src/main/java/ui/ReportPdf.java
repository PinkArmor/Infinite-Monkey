package ui;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.Deflater;
import ui.ReportPdfFonts.Face;
import ui.ReportPdfFonts.FontSet;
import ui.ReportPdfFonts.PdfFont;

/**
 * A4 PDF rendering of a {@link ReportDocument}, written directly as PDF objects. Text is wrapped to
 * the page, long evidence lines are broken rather than clipped, and blocks flow across pages.
 */
final class ReportPdf {
  private ReportPdf() {}

  static final double PAGE_WIDTH = 595.28;
  static final double PAGE_HEIGHT = 841.89;
  private static final double LEFT = 50;
  private static final double RIGHT = 50;
  private static final double TOP = 62;
  private static final double BOTTOM = 56;
  private static final double WIDTH = PAGE_WIDTH - LEFT - RIGHT;

  private static final double[] INK = rgb(0x1f2933);
  private static final double[] MUTED = rgb(0x5f6b7a);
  private static final double[] RULE = rgb(0xd5d9e0);
  private static final double[] CODE_FILL = rgb(0xf5f6f8);
  private static final double[] WHITE = rgb(0xffffff);

  static byte[] render(ReportDocument source) {
    FontSet fonts = ReportPdfFonts.forText(source.texts());
    Canvas canvas = new Canvas(fonts);
    for (ReportDocument.Block block : source.blocks()) draw(canvas, block);
    if (fonts.replacedCharacters)
      draw(
          canvas,
          new ReportDocument.Note(
              "Some characters have no glyph in the fonts available on this machine and are shown"
                  + " as ?. The Markdown export keeps the original characters."));
    canvas.finish(source.reportId(), source.footer());
    return new Writer(fonts, canvas.pages, title(source)).bytes();
  }

  private static String title(ReportDocument source) {
    for (ReportDocument.Block block : source.blocks())
      if (block instanceof ReportDocument.Title title) return title.text();
    return "Infinite Monkey report";
  }

  private static double[] rgb(int hex) {
    return new double[] {
      ((hex >> 16) & 0xff) / 255.0, ((hex >> 8) & 0xff) / 255.0, (hex & 0xff) / 255.0
    };
  }

  private static double[] severityColor(String label) {
    return switch (ReportPdfFonts.key(label)) {
      case "critical" -> rgb(0x8f1d3f);
      case "high" -> rgb(0xb3261e);
      case "medium" -> rgb(0x9a6700);
      case "low" -> rgb(0x1f6fb2);
      default -> rgb(0x5f6b7a);
    };
  }

  private static double[] statusColor(String label) {
    return switch (ReportPdfFonts.key(label)) {
      case "confirmed" -> rgb(0x1e7a46);
      case "potential", "needs" -> rgb(0x9a6700);
      case "failed" -> rgb(0xb3261e);
      default -> rgb(0x5f6b7a);
    };
  }

  private static void draw(Canvas canvas, ReportDocument.Block block) {
    switch (block) {
      case ReportDocument.Title b -> {
        canvas.paragraph(Face.BOLD, 16, 20, b.text(), INK, 0, WIDTH);
        canvas.space(2);
      }
      case ReportDocument.Meta b -> {
        canvas.paragraph(Face.REGULAR, 8.5, 11, b.text(), MUTED, 0, WIDTH);
        canvas.space(6);
      }
      case ReportDocument.Badges b -> canvas.badges(b.severity(), b.status());
      case ReportDocument.Heading b -> canvas.heading(b);
      case ReportDocument.Paragraph b -> {
        canvas.paragraph(Face.REGULAR, 10, 13.5, b.text(), INK, 0, WIDTH);
        canvas.space(5);
      }
      case ReportDocument.Note b -> {
        canvas.paragraph(Face.REGULAR, 8.5, 11.5, b.text(), MUTED, 0, WIDTH);
        canvas.space(5);
      }
      case ReportDocument.KeyValues b -> canvas.keyValues(b.rows());
      case ReportDocument.Steps b -> {
        int number = 1;
        for (String item : b.items()) canvas.listItem(number++ + ".", 18, item);
        canvas.space(3);
      }
      case ReportDocument.Bullets b -> {
        for (String item : b.items()) canvas.listItem("•", 12, item);
        canvas.space(3);
      }
      case ReportDocument.Links b -> {
        for (var item : b.items())
          canvas.listItem(
              "•",
              12,
              item.url() == null || item.url().isBlank()
                  ? item.label()
                  : item.label() + " — " + item.url());
        canvas.space(3);
      }
      case ReportDocument.Code b -> canvas.code(b.label(), b.caption(), b.text());
    }
  }

  /** Lays text out on pages and records the drawing operators of each page. */
  private static final class Canvas {
    private final FontSet fonts;
    final List<StringBuilder> pages = new ArrayList<>();
    private StringBuilder page;
    private ReportDocument.Heading lastHeading;
    private StringBuilder headingPage;
    private int headingStart;
    private int headingEnd;
    double y;

    Canvas(FontSet fonts) {
      this.fonts = fonts;
      newPage();
    }

    void newPage() {
      // A heading that would be left alone at the foot of a page moves with what follows it.
      ReportDocument.Heading carried = null;
      if (lastHeading != null && headingPage == page && page.length() == headingEnd) {
        page.setLength(headingStart);
        carried = lastHeading;
      }
      lastHeading = null;
      page = new StringBuilder();
      pages.add(page);
      y = PAGE_HEIGHT - TOP;
      if (carried != null) heading(carried);
    }

    void heading(ReportDocument.Heading block) {
      double size = block.level() <= 2 ? 12 : block.level() == 3 ? 10.5 : 9.5;
      if (y < PAGE_HEIGHT - TOP) space(block.level() <= 2 ? 10 : 6);
      ensure(size + 40);
      int start = page.length();
      paragraph(Face.BOLD, size, size + 3, block.text(), INK, 0, WIDTH);
      if (block.level() <= 2) {
        rule(y - 1, RULE);
        space(5);
      } else space(2);
      lastHeading = block;
      headingPage = page;
      headingStart = start;
      headingEnd = page.length();
    }

    void ensure(double height) {
      if (y - height < BOTTOM && y < PAGE_HEIGHT - TOP) newPage();
    }

    void space(double amount) {
      y -= amount;
    }

    double width(Face face, double size, String text) {
      long units = 0;
      for (int at = 0; at < text.length(); ) {
        int codePoint = text.codePointAt(at);
        at += Character.charCount(codePoint);
        units += fonts.width(face, codePoint);
      }
      return units * size / 1000.0;
    }

    /** Breaks at spaces; a word wider than the line is broken between characters. */
    List<String> wrap(Face face, double size, String text, double max) {
      List<String> lines = new ArrayList<>();
      for (String raw : ReportPdfFonts.clean(text).split("\n", -1)) {
        StringBuilder line = new StringBuilder();
        double used = 0;
        double space = width(face, size, " ");
        for (String word : raw.split(" ", -1)) {
          double wordWidth = width(face, size, word);
          if (line.length() > 0 && used + space + wordWidth > max) {
            lines.add(line.toString());
            line.setLength(0);
            used = 0;
          }
          if (wordWidth > max) {
            for (String piece : hardWrap(face, size, word, max)) {
              if (line.length() > 0) {
                lines.add(line.toString());
                line.setLength(0);
              }
              line.append(piece);
              used = width(face, size, piece);
            }
            continue;
          }
          if (line.length() > 0) {
            line.append(' ');
            used += space;
          }
          line.append(word);
          used += wordWidth;
        }
        lines.add(line.toString());
      }
      return lines;
    }

    /** Breaks a line between characters so that nothing extends past the given width. */
    List<String> hardWrap(Face face, double size, String line, double max) {
      List<String> out = new ArrayList<>();
      StringBuilder piece = new StringBuilder();
      double used = 0;
      for (int at = 0; at < line.length(); ) {
        int codePoint = line.codePointAt(at);
        at += Character.charCount(codePoint);
        double advance = fonts.width(face, codePoint) * size / 1000.0;
        if (used + advance > max && piece.length() > 0) {
          out.add(piece.toString());
          piece.setLength(0);
          used = 0;
        }
        piece.appendCodePoint(codePoint);
        used += advance;
      }
      out.add(piece.toString());
      return out;
    }

    void text(Face face, double size, double x, double baseline, String text, double[] color) {
      if (text.isEmpty()) return;
      page.append(
          String.format(
              Locale.ROOT,
              "BT %.3f %.3f %.3f rg %.2f %.2f Td ",
              color[0],
              color[1],
              color[2],
              x,
              baseline));
      PdfFont current = null;
      StringBuilder operand = new StringBuilder();
      for (int at = 0; at < text.length(); ) {
        int codePoint = text.codePointAt(at);
        at += Character.charCount(codePoint);
        PdfFont font = fonts.fontFor(face, codePoint);
        if (font != current) {
          flush(current, operand);
          page.append('/')
              .append(font.resource)
              .append(String.format(Locale.ROOT, " %.2f Tf ", size));
          current = font;
        }
        font.encode(codePoint, operand);
      }
      flush(current, operand);
      page.append("ET\n");
    }

    private void flush(PdfFont font, StringBuilder operand) {
      if (font == null || operand.length() == 0) return;
      if (font.hexOperand()) page.append('<').append(operand).append("> Tj ");
      else page.append('(').append(operand).append(") Tj ");
      operand.setLength(0);
    }

    void fill(double x, double bottom, double width, double height, double[] color) {
      page.append(
          String.format(
              Locale.ROOT,
              "%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f\n",
              color[0],
              color[1],
              color[2],
              x,
              bottom,
              width,
              height));
    }

    void stroke(double x, double bottom, double width, double height, double[] color) {
      page.append(
          String.format(
              Locale.ROOT,
              "%.3f %.3f %.3f RG 0.6 w %.2f %.2f %.2f %.2f re S\n",
              color[0],
              color[1],
              color[2],
              x,
              bottom,
              width,
              height));
    }

    void rule(double at, double[] color) {
      page.append(
          String.format(
              Locale.ROOT,
              "%.3f %.3f %.3f RG 0.6 w %.2f %.2f m %.2f %.2f l S\n",
              color[0],
              color[1],
              color[2],
              LEFT,
              at,
              LEFT + WIDTH,
              at));
    }

    void paragraph(
        Face face,
        double size,
        double leading,
        String text,
        double[] color,
        double indent,
        double max) {
      for (String line : wrap(face, size, text, max)) {
        ensure(leading);
        text(face, size, LEFT + indent, y - size * 0.82, line, color);
        y -= leading;
      }
    }

    void listItem(String marker, double indent, String text) {
      List<String> lines = wrap(Face.REGULAR, 10, text, WIDTH - indent);
      boolean first = true;
      for (String line : lines) {
        ensure(13.5);
        if (first) text(Face.REGULAR, 10, LEFT, y - 8.2, marker, INK);
        text(Face.REGULAR, 10, LEFT + indent, y - 8.2, line, INK);
        y -= 13.5;
        first = false;
      }
      y -= 1.5;
    }

    void badges(String severity, String status) {
      ensure(24);
      double x = LEFT;
      String left = ReportPdfFonts.clean(severity == null ? "" : severity).toUpperCase(Locale.ROOT);
      if (!left.isEmpty()) {
        double w = width(Face.BOLD, 9, left) + 16;
        fill(x, y - 17, w, 17, severityColor(severity));
        text(Face.BOLD, 9, x + 8, y - 12, left, WHITE);
        x += w + 8;
      }
      String right = ReportPdfFonts.clean(status == null ? "" : status);
      if (!right.isEmpty()) {
        double[] color = statusColor(status);
        double w = width(Face.BOLD, 9, right) + 16;
        stroke(x, y - 17, w, 17, color);
        text(Face.BOLD, 9, x + 8, y - 12, right, color);
      }
      y -= 26;
    }

    void keyValues(List<String[]> rows) {
      double keyWidth = 128;
      double leading = 12.5;
      ensure(leading + 8);
      rule(y, RULE);
      for (String[] row : rows) {
        List<String> key = wrap(Face.BOLD, 9, row[0] == null ? "" : row[0], keyWidth - 8);
        List<String> value =
            wrap(Face.REGULAR, 9.5, row[1] == null ? "" : row[1], WIDTH - keyWidth - 4);
        int count = Math.max(key.size(), value.size());
        ensure(Math.min(count, 3) * leading + 8);
        y -= 4;
        for (int line = 0; line < count; line++) {
          ensure(leading);
          if (line < key.size()) text(Face.BOLD, 9, LEFT + 2, y - 8.6, key.get(line), MUTED);
          if (line < value.size())
            text(Face.REGULAR, 9.5, LEFT + keyWidth, y - 8.6, value.get(line), INK);
          y -= leading;
        }
        y -= 3;
        rule(y, RULE);
      }
      y -= 8;
    }

    void code(String label, String caption, String text) {
      double size = 8;
      double leading = 10.4;
      double pad = 6;
      List<String> lines = new ArrayList<>();
      String body = ReportPdfFonts.clean(text == null ? "" : text);
      while (body.endsWith("\n")) body = body.substring(0, body.length() - 1);
      for (String raw : body.split("\n", -1))
        lines.addAll(hardWrap(Face.MONO, size, raw, WIDTH - 2 * pad));
      // A short block moves to the next page whole; a long one is split, never clipped.
      int room = (int) Math.floor((y - 13 - BOTTOM - 2 * pad) / leading);
      if (lines.size() > room && lines.size() <= 14) ensure(PAGE_HEIGHT);
      else ensure(14 + 2 * pad + 4 * leading);
      String heading = ReportPdfFonts.clean(label == null ? "" : label);
      text(Face.BOLD, 9, LEFT, y - 8, heading, INK);
      if (caption != null && !caption.isBlank()) {
        double offset = width(Face.BOLD, 9, heading) + 6;
        String note = "(" + ReportPdfFonts.clean(caption) + ")";
        if (offset + width(Face.REGULAR, 8, note) <= WIDTH)
          text(Face.REGULAR, 8, LEFT + offset, y - 8, note, MUTED);
        else {
          y -= 11;
          text(Face.REGULAR, 8, LEFT, y - 8, note, MUTED);
        }
      }
      y -= 13;
      int at = 0;
      while (at < lines.size()) {
        int fit = (int) Math.floor((y - BOTTOM - 2 * pad) / leading);
        if (fit < 1) {
          newPage();
          continue;
        }
        int count = Math.min(fit, lines.size() - at);
        double height = count * leading + 2 * pad;
        fill(LEFT, y - height, WIDTH, height, CODE_FILL);
        stroke(LEFT, y - height, WIDTH, height, RULE);
        double baseline = y - pad - size * 0.85;
        for (int line = 0; line < count; line++)
          text(Face.MONO, size, LEFT + pad, baseline - line * leading, lines.get(at + line), INK);
        at += count;
        y -= height;
        if (at < lines.size()) newPage();
      }
      y -= 9;
    }

    /** Header and footer on every page, written once the page count is known. */
    void finish(String reportId, String footer) {
      int total = pages.size();
      for (int index = 0; index < total; index++) {
        page = pages.get(index);
        text(Face.BOLD, 9, LEFT, PAGE_HEIGHT - 36, "Infinite Monkey", INK);
        String id = ReportPdfFonts.clean(reportId == null ? "" : reportId);
        text(
            Face.REGULAR,
            8,
            LEFT + WIDTH - width(Face.REGULAR, 8, id),
            PAGE_HEIGHT - 36,
            id,
            MUTED);
        rule(PAGE_HEIGHT - 44, RULE);
        rule(42, RULE);
        String left =
            ReportPdfFonts.clean(
                (footer == null || footer.isBlank() ? "" : footer + " · ")
                    + "Generated by Infinite Monkey · Review before submission");
        text(Face.REGULAR, 7.5, LEFT, 30, left, MUTED);
        String number = "Page " + (index + 1) + " of " + total;
        text(Face.REGULAR, 7.5, LEFT + WIDTH - width(Face.REGULAR, 7.5, number), 30, number, MUTED);
      }
    }
  }

  /** Serializes pages and fonts as PDF objects. */
  private static final class Writer {
    private final List<byte[]> objects = new ArrayList<>();
    private final FontSet fonts;
    private final List<StringBuilder> pages;
    private final String title;

    Writer(FontSet fonts, List<StringBuilder> pages, String title) {
      this.fonts = fonts;
      this.pages = pages;
      this.title = title;
    }

    private int reserve() {
      objects.add(null);
      return objects.size();
    }

    private void set(int number, String body) {
      objects.set(number - 1, body.getBytes(StandardCharsets.ISO_8859_1));
    }

    private void set(int number, String dictionary, byte[] stream) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] head =
          (dictionary + " /Length " + stream.length + " >>\nstream\n")
              .getBytes(StandardCharsets.ISO_8859_1);
      out.write(head, 0, head.length);
      out.write(stream, 0, stream.length);
      byte[] tail = "\nendstream".getBytes(StandardCharsets.ISO_8859_1);
      out.write(tail, 0, tail.length);
      objects.set(number - 1, out.toByteArray());
    }

    byte[] bytes() {
      int catalog = reserve();
      int tree = reserve();
      int info = reserve();
      StringBuilder resources = new StringBuilder("<< /Font <<");
      List<int[]> fontObjects = new ArrayList<>();
      for (PdfFont font : fonts.resources()) {
        int number = reserve();
        fontObjects.add(new int[] {number});
        resources.append(" /").append(font.resource).append(' ').append(number).append(" 0 R");
      }
      resources.append(" >> >>");
      StringBuilder kids = new StringBuilder();
      for (StringBuilder content : pages) {
        int pageObject = reserve();
        int contentObject = reserve();
        kids.append(pageObject).append(" 0 R ");
        set(
            pageObject,
            "<< /Type /Page /Parent "
                + tree
                + " 0 R /MediaBox [0 0 "
                + String.format(Locale.ROOT, "%.2f %.2f", PAGE_WIDTH, PAGE_HEIGHT)
                + "] /Resources "
                + resources
                + " /Contents "
                + contentObject
                + " 0 R >>");
        set(
            contentObject,
            "<< /Filter /FlateDecode",
            deflate(content.toString().getBytes(StandardCharsets.ISO_8859_1)));
      }
      set(catalog, "<< /Type /Catalog /Pages " + tree + " 0 R >>");
      set(tree, "<< /Type /Pages /Count " + pages.size() + " /Kids [ " + kids + "] >>");
      set(
          info,
          "<< /Title <FEFF"
              + utf16Hex(ReportPdfFonts.clean(title))
              + "> /Producer (Infinite Monkey) /Creator (Infinite Monkey) >>");
      for (int index = 0; index < fonts.resources().size(); index++) {
        PdfFont font = fonts.resources().get(index);
        int number = fontObjects.get(index)[0];
        if (font instanceof ReportPdfFonts.Standard standard)
          set(
              number,
              "<< /Type /Font /Subtype /Type1 /BaseFont /"
                  + standard.baseFont
                  + " /Encoding /WinAnsiEncoding >>");
        else writeEmbedded(number, (ReportPdfFonts.Embedded) font, index);
      }
      return assemble(catalog, info);
    }

    private void writeEmbedded(int number, ReportPdfFonts.Embedded font, int index) {
      String tag = "";
      for (int value = index + 1, letters = 0; letters < 6; letters++, value /= 26)
        tag = (char) ('A' + value % 26) + tag;
      String name = tag + "+" + (font.name.isEmpty() ? "Font" : font.name);
      if (font.used.isEmpty()) font.used.put(0, (int) '?');
      int descendant = reserve();
      int descriptor = reserve();
      int file = reserve();
      int unicode = reserve();
      byte[] subset = font.ttf().subset(font.used.keySet());
      set(file, "<< /Filter /FlateDecode /Length1 " + subset.length, deflate(subset));
      var ttf = font.ttf();
      set(
          descriptor,
          "<< /Type /FontDescriptor /FontName /"
              + name
              + " /Flags 4 /FontBBox ["
              + ttf.scale(ttf.xMin)
              + " "
              + ttf.scale(ttf.yMin)
              + " "
              + ttf.scale(ttf.xMax)
              + " "
              + ttf.scale(ttf.yMax)
              + "] /ItalicAngle 0 /Ascent "
              + ttf.scale(ttf.ascent)
              + " /Descent "
              + ttf.scale(ttf.descent)
              + " /CapHeight "
              + ttf.scale(ttf.ascent)
              + " /StemV 80 /FontFile2 "
              + file
              + " 0 R >>");
      StringBuilder widths = new StringBuilder("[");
      for (int gid : font.used.keySet())
        widths.append(' ').append(gid).append(" [").append(ttf.advance(gid)).append(']');
      widths.append(" ]");
      set(
          descendant,
          "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /"
              + name
              + " /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >>"
              + " /FontDescriptor "
              + descriptor
              + " 0 R /DW 1000 /W "
              + widths
              + " /CIDToGIDMap /Identity >>");
      StringBuilder map = new StringBuilder();
      map.append("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n");
      map.append("/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n");
      map.append("/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n");
      map.append("1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n");
      List<Integer> gids = new ArrayList<>(font.used.keySet());
      for (int start = 0; start < gids.size(); start += 100) {
        int end = Math.min(gids.size(), start + 100);
        map.append(end - start).append(" beginbfchar\n");
        for (int at = start; at < end; at++) {
          int gid = gids.get(at);
          map.append(String.format("<%04X> <", gid));
          map.append(utf16Hex(new String(Character.toChars(font.used.get(gid)))));
          map.append(">\n");
        }
        map.append("endbfchar\n");
      }
      map.append("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
      set(
          unicode,
          "<< /Filter /FlateDecode",
          deflate(map.toString().getBytes(StandardCharsets.ISO_8859_1)));
      set(
          number,
          "<< /Type /Font /Subtype /Type0 /BaseFont /"
              + name
              + " /Encoding /Identity-H /DescendantFonts ["
              + descendant
              + " 0 R] /ToUnicode "
              + unicode
              + " 0 R >>");
    }

    private byte[] assemble(int catalog, int info) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      write(out, "%PDF-1.7\n%âãÏÓ\n");
      int[] offsets = new int[objects.size()];
      for (int index = 0; index < objects.size(); index++) {
        offsets[index] = out.size();
        write(out, (index + 1) + " 0 obj\n");
        byte[] body = objects.get(index);
        out.write(body, 0, body.length);
        write(out, "\nendobj\n");
      }
      int xref = out.size();
      write(out, "xref\n0 " + (objects.size() + 1) + "\n0000000000 65535 f \n");
      for (int offset : offsets) write(out, String.format(Locale.ROOT, "%010d 00000 n \n", offset));
      write(
          out,
          "trailer\n<< /Size "
              + (objects.size() + 1)
              + " /Root "
              + catalog
              + " 0 R /Info "
              + info
              + " 0 R >>\nstartxref\n"
              + xref
              + "\n%%EOF\n");
      return out.toByteArray();
    }

    private static void write(ByteArrayOutputStream out, String text) {
      byte[] bytes = text.getBytes(StandardCharsets.ISO_8859_1);
      out.write(bytes, 0, bytes.length);
    }

    private static byte[] deflate(byte[] data) {
      Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION);
      deflater.setInput(data);
      deflater.finish();
      ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, data.length / 2));
      byte[] buffer = new byte[8192];
      while (!deflater.finished()) out.write(buffer, 0, deflater.deflate(buffer));
      deflater.end();
      return out.toByteArray();
    }

    private static String utf16Hex(String text) {
      StringBuilder out = new StringBuilder();
      for (byte value : text.getBytes(StandardCharsets.UTF_16BE))
        out.append(String.format("%02X", value & 0xff));
      return out.toString();
    }
  }
}

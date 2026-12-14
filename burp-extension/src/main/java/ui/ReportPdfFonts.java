package ui;

import java.awt.Font;
import java.awt.font.FontRenderContext;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.Charset;
import java.nio.charset.CharsetEncoder;
import java.nio.file.Files;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Fonts for the PDF export. Text that fits Windows-1252 uses the standard PDF fonts, which need no
 * font file. When a report contains other characters, a TrueType font found on the machine is
 * embedded as a subset, with further fonts as fallback for scripts the first one lacks.
 */
final class ReportPdfFonts {
  private ReportPdfFonts() {}

  enum Face {
    REGULAR,
    BOLD,
    MONO
  }

  /** One font resource of the PDF. */
  abstract static class PdfFont {
    String resource;

    abstract boolean supports(int codePoint);

    /** Advance in 1/1000 of the font size. */
    abstract int width(int codePoint);

    /** Appends the code for one character to a string operand under construction. */
    abstract void encode(int codePoint, StringBuilder operand);

    abstract boolean hexOperand();
  }

  static final class Standard extends PdfFont {
    final String baseFont;
    private final int[] ascii;
    private final int fallbackWidth;
    private final CharsetEncoder encoder = Charset.forName("windows-1252").newEncoder();

    Standard(String baseFont, int[] ascii, int fallbackWidth) {
      this.baseFont = baseFont;
      this.ascii = ascii;
      this.fallbackWidth = fallbackWidth;
    }

    @Override
    boolean supports(int codePoint) {
      return encodable(codePoint, encoder);
    }

    @Override
    int width(int codePoint) {
      if (ascii == null) return fallbackWidth;
      if (codePoint >= 32 && codePoint <= 126) return ascii[codePoint - 32];
      // An accented Latin letter is as wide as its base letter in these fonts.
      String base =
          Normalizer.normalize(new String(Character.toChars(codePoint)), Normalizer.Form.NFD);
      int first = base.codePointAt(0);
      if (first >= 32 && first <= 126) return ascii[first - 32];
      return fallbackWidth;
    }

    @Override
    void encode(int codePoint, StringBuilder operand) {
      int value = '?';
      if (supports(codePoint)) {
        try {
          var bytes = encoder.encode(java.nio.CharBuffer.wrap(Character.toChars(codePoint)));
          value = bytes.get(0) & 0xff;
        } catch (java.nio.charset.CharacterCodingException e) {
          value = '?';
        }
      }
      if (value == '\\' || value == '(' || value == ')') operand.append('\\').append((char) value);
      else if (value < 32 || value > 126) operand.append(String.format("\\%03o", value));
      else operand.append((char) value);
    }

    @Override
    boolean hexOperand() {
      return false;
    }
  }

  static boolean encodable(int codePoint, CharsetEncoder encoder) {
    if (codePoint < 32 || codePoint > 0xffff) return false;
    if (codePoint == 0x7f || (codePoint >= 0x80 && codePoint <= 0x9f)) return false;
    return encoder.canEncode((char) codePoint);
  }

  /** A TrueType font embedded as a glyph-id addressed (Identity-H) subset. */
  static final class Embedded extends PdfFont {
    final String name;
    private final File file;
    private final Font awt;
    private final int missing;
    private final Map<Integer, int[]> glyphs = new HashMap<>();
    final TreeMap<Integer, Integer> used = new TreeMap<>();
    private Ttf ttf;
    private boolean unusable;
    private static final FontRenderContext CONTEXT = new FontRenderContext(null, true, true);

    Embedded(File file, Font awt) {
      this.file = file;
      this.awt = awt;
      this.missing = awt.getMissingGlyphCode();
      String ps = awt.getPSName() == null ? "Font" : awt.getPSName();
      this.name = ps.replaceAll("[^A-Za-z0-9-]", "");
    }

    /** The font file is read only once a character actually needs this font. */
    Ttf ttf() {
      if (ttf == null && !unusable) {
        try {
          ttf = Ttf.parse(Files.readAllBytes(file.toPath()));
        } catch (java.io.IOException | RuntimeException e) {
          ttf = null;
        }
        unusable = ttf == null;
      }
      return ttf;
    }

    private int[] glyph(int codePoint) {
      int[] known = glyphs.get(codePoint);
      if (known != null) return known;
      int[] glyph = new int[] {-1, 0};
      if (!unusable && awt.canDisplay(codePoint) && ttf() != null) {
        int code =
            awt.createGlyphVector(CONTEXT, new String(Character.toChars(codePoint)))
                .getGlyphCode(0);
        if (code != missing && code >= 0 && code < ttf.numGlyphs)
          glyph = new int[] {code, ttf.advance(code)};
      }
      glyphs.put(codePoint, glyph);
      return glyph;
    }

    @Override
    boolean supports(int codePoint) {
      return glyph(codePoint)[0] >= 0;
    }

    @Override
    int width(int codePoint) {
      int[] glyph = glyph(codePoint);
      return glyph[0] >= 0 ? glyph[1] : glyph('?')[1];
    }

    @Override
    void encode(int codePoint, StringBuilder operand) {
      int[] glyph = glyph(codePoint);
      int shown = codePoint;
      if (glyph[0] < 0) {
        glyph = glyph('?');
        shown = '?';
      }
      int gid = Math.max(0, glyph[0]);
      used.putIfAbsent(gid, shown);
      operand.append(String.format("%04X", gid));
    }

    @Override
    boolean hexOperand() {
      return true;
    }
  }

  /** The fonts chosen for one document. */
  static final class FontSet {
    private final Map<Face, List<PdfFont>> chains = new LinkedHashMap<>();
    private final List<PdfFont> resources = new ArrayList<>();
    private final List<File> fallbackFiles;
    private final List<Embedded> fallbacks = new ArrayList<>();
    private int fallbacksLoaded;
    boolean replacedCharacters;

    private FontSet(List<File> fallbackFiles) {
      this.fallbackFiles = fallbackFiles;
    }

    private void register(Face face, PdfFont font) {
      font.resource = "F" + (resources.size() + 1);
      resources.add(font);
      chains.computeIfAbsent(face, ignored -> new ArrayList<>()).add(font);
    }

    List<PdfFont> resources() {
      return resources;
    }

    /** The font that draws this character in this face; the first font of the face if none can. */
    PdfFont fontFor(Face face, int codePoint) {
      List<PdfFont> chain = chains.get(face);
      for (PdfFont font : chain) if (font.supports(codePoint)) return font;
      if (chain.get(0) instanceof Embedded) {
        for (Embedded fallback : fallbacks) if (fallback.supports(codePoint)) return fallback;
        while (fallbacksLoaded < fallbackFiles.size()) {
          Embedded next = load(fallbackFiles.get(fallbacksLoaded++));
          if (next == null) continue;
          next.resource = "F" + (resources.size() + 1);
          resources.add(next);
          fallbacks.add(next);
          if (next.supports(codePoint)) return next;
        }
      }
      replacedCharacters = true;
      return chain.get(0);
    }

    int width(Face face, int codePoint) {
      return fontFor(face, codePoint).width(codePoint);
    }
  }

  /** Opens one font file; null when Java cannot read it as a TrueType font. */
  private static Embedded load(File file) {
    try {
      return new Embedded(file, Font.createFont(Font.TRUETYPE_FONT, file).deriveFont(1000f));
    } catch (Exception | LinkageError e) {
      return null;
    }
  }

  /** Chooses fonts for a document from the characters it contains. */
  static FontSet forText(Iterable<String> texts) {
    CharsetEncoder encoder = Charset.forName("windows-1252").newEncoder();
    boolean unicode = false;
    scan:
    for (String text : texts) {
      if (text == null) continue;
      for (int at = 0; at < text.length(); ) {
        int codePoint = text.codePointAt(at);
        at += Character.charCount(codePoint);
        if (codePoint == '\n' || codePoint == '\r' || codePoint == '\t') continue;
        if (codePoint >= 32 && !encodable(codePoint, encoder)) {
          unicode = true;
          break scan;
        }
      }
    }
    FontSet set = new FontSet(unicode ? locateAll(FALLBACK_FILES) : List.of());
    Embedded regular = unicode ? first(REGULAR_FILES) : null;
    Embedded bold = unicode ? first(BOLD_FILES) : null;
    Embedded mono = unicode ? first(MONO_FILES) : null;
    set.register(
        Face.REGULAR, regular != null ? regular : new Standard("Helvetica", HELVETICA, 556));
    set.register(
        Face.BOLD, bold != null ? bold : new Standard("Helvetica-Bold", HELVETICA_BOLD, 611));
    set.register(Face.MONO, mono != null ? mono : new Standard("Courier", null, 600));
    return set;
  }

  private static Embedded first(List<String> names) {
    for (File file : locateAll(names)) {
      Embedded font = load(file);
      if (font != null && font.ttf() != null) return font;
    }
    return null;
  }

  private static final List<String> REGULAR_FILES =
      List.of("arial.ttf", "segoeui.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf");
  private static final List<String> BOLD_FILES =
      List.of(
          "arialbd.ttf",
          "segoeuib.ttf",
          "DejaVuSans-Bold.ttf",
          "LiberationSans-Bold.ttf",
          "Arial Bold.ttf");
  private static final List<String> MONO_FILES =
      List.of(
          "consola.ttf",
          "cour.ttf",
          "DejaVuSansMono.ttf",
          "LiberationMono-Regular.ttf",
          "Courier New.ttf");
  private static final List<String> FALLBACK_FILES =
      List.of(
          "msyh.ttc",
          "msgothic.ttc",
          "malgun.ttf",
          "simsun.ttc",
          "seguisym.ttf",
          "DroidSansFallbackFull.ttf",
          "wqy-zenhei.ttc",
          "Arial Unicode.ttf",
          "ARIALUNI.TTF");

  /** Directories searched for font files; the system property lets tests and users add more. */
  private static List<File> fontDirectories() {
    List<File> out = new ArrayList<>();
    String extra = System.getProperty("infiniteMonkey.fontDirs");
    if (extra != null)
      for (String path : extra.split(File.pathSeparator))
        if (!path.isBlank()) out.add(new File(path));
    String windows = System.getenv("WINDIR");
    if (windows != null) out.add(new File(windows, "Fonts"));
    for (String path :
        List.of(
            "C:\\Windows\\Fonts",
            "/mnt/c/Windows/Fonts",
            "/System/Library/Fonts/Supplemental",
            "/Library/Fonts",
            "/usr/share/fonts/truetype/dejavu",
            "/usr/share/fonts/truetype/liberation",
            "/usr/share/fonts/truetype/liberation2",
            "/usr/share/fonts/truetype/droid",
            "/usr/share/fonts/truetype/wqy",
            "/usr/share/fonts/dejavu",
            "/usr/share/fonts/TTF")) out.add(new File(path));
    return out;
  }

  private static Map<String, File> fontFiles;

  /** Font files by lower-case name, listed once: font folders can be slow to read. */
  private static synchronized Map<String, File> fontFiles() {
    if (fontFiles == null) {
      Map<String, File> found = new HashMap<>();
      for (File directory : fontDirectories()) {
        File[] files = directory.listFiles();
        if (files == null) continue;
        for (File file : files)
          if (file.isFile()) found.putIfAbsent(file.getName().toLowerCase(Locale.ROOT), file);
      }
      fontFiles = found;
    }
    return fontFiles;
  }

  private static List<File> locateAll(List<String> names) {
    List<File> out = new ArrayList<>();
    Map<String, File> files = fontFiles();
    for (String name : names) {
      File match = files.get(name.toLowerCase(Locale.ROOT));
      if (match != null) out.add(match);
    }
    return out;
  }

  /** Text as the PDF draws it: composed characters, no tabs or control characters. */
  static String clean(String text) {
    if (text == null) return "";
    String normalized = Normalizer.normalize(text, Normalizer.Form.NFC);
    StringBuilder out = new StringBuilder(normalized.length());
    for (int at = 0; at < normalized.length(); at++) {
      char c = normalized.charAt(at);
      if (c == '\t') out.append("    ");
      else if (c == '\r') continue;
      else if (c == '\n') out.append(c);
      else if (c < 32 || c == 0x7f || (c >= 0x80 && c <= 0x9f)) out.append(' ');
      else out.append(c);
    }
    return out.toString();
  }

  // Advance widths of the standard fonts for characters 32..126 (Adobe font metrics).
  private static final int[] HELVETICA = {
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584
  };
  private static final int[] HELVETICA_BOLD = {
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584
  };

  /** Just enough of a TrueType file to measure glyphs and write a subset. */
  static final class Ttf {
    private final byte[] data;
    private final Map<String, int[]> tables = new HashMap<>();
    int unitsPerEm;
    int numGlyphs;
    private int numberOfHMetrics;
    private int locaFormat;
    int xMin;
    int yMin;
    int xMax;
    int yMax;
    int ascent;
    int descent;

    private Ttf(byte[] data) {
      this.data = data;
    }

    /** Returns null for fonts without TrueType outlines, which this writer cannot embed. */
    static Ttf parse(byte[] data) {
      if (data.length < 12) return null;
      Ttf font = new Ttf(data);
      int base = 0;
      if (data[0] == 't' && data[1] == 't' && data[2] == 'c' && data[3] == 'f') base = font.u32(12);
      int count = font.u16(base + 4);
      for (int index = 0; index < count; index++) {
        int record = base + 12 + index * 16;
        String tag = new String(data, record, 4, java.nio.charset.StandardCharsets.ISO_8859_1);
        font.tables.put(tag, new int[] {font.u32(record + 8), font.u32(record + 12)});
      }
      for (String required : List.of("head", "hhea", "maxp", "loca", "glyf", "hmtx"))
        if (!font.tables.containsKey(required)) return null;
      int head = font.tables.get("head")[0];
      font.unitsPerEm = font.u16(head + 18);
      font.xMin = font.s16(head + 36);
      font.yMin = font.s16(head + 38);
      font.xMax = font.s16(head + 40);
      font.yMax = font.s16(head + 42);
      font.locaFormat = font.s16(head + 50);
      int hhea = font.tables.get("hhea")[0];
      font.ascent = font.s16(hhea + 4);
      font.descent = font.s16(hhea + 6);
      font.numberOfHMetrics = font.u16(hhea + 34);
      font.numGlyphs = font.u16(font.tables.get("maxp")[0] + 4);
      if (font.unitsPerEm <= 0 || font.numberOfHMetrics <= 0) return null;
      return font;
    }

    private int u16(int at) {
      return ((data[at] & 0xff) << 8) | (data[at + 1] & 0xff);
    }

    private int s16(int at) {
      return (short) u16(at);
    }

    private int u32(int at) {
      return ((data[at] & 0xff) << 24)
          | ((data[at + 1] & 0xff) << 16)
          | ((data[at + 2] & 0xff) << 8)
          | (data[at + 3] & 0xff);
    }

    int scale(int units) {
      return Math.round(units * 1000f / unitsPerEm);
    }

    /** Advance width of a glyph in 1/1000 em. */
    int advance(int gid) {
      int hmtx = tables.get("hmtx")[0];
      int index = Math.min(gid, numberOfHMetrics - 1);
      return scale(u16(hmtx + index * 4));
    }

    private int glyphOffset(int gid) {
      int loca = tables.get("loca")[0];
      return locaFormat == 0 ? u16(loca + gid * 2) * 2 : u32(loca + gid * 4);
    }

    /**
     * A font file with the same glyph numbering that keeps outlines only for the given glyphs and
     * the components they are built from.
     */
    byte[] subset(Iterable<Integer> glyphIds) {
      int glyf = tables.get("glyf")[0];
      TreeSet<Integer> keep = new TreeSet<>();
      keep.add(0);
      List<Integer> queue = new ArrayList<>();
      for (int gid : glyphIds) queue.add(gid);
      while (!queue.isEmpty()) {
        int gid = queue.remove(queue.size() - 1);
        if (gid < 0 || gid >= numGlyphs || !keep.add(gid)) continue;
        int start = glyf + glyphOffset(gid);
        int end = glyf + glyphOffset(gid + 1);
        if (end - start < 10 || s16(start) >= 0) continue;
        int at = start + 10;
        while (at + 4 <= end) {
          int flags = u16(at);
          queue.add(u16(at + 2));
          at += 4 + ((flags & 0x0001) != 0 ? 4 : 2);
          if ((flags & 0x0008) != 0) at += 2;
          else if ((flags & 0x0040) != 0) at += 4;
          else if ((flags & 0x0080) != 0) at += 8;
          if ((flags & 0x0020) == 0) break;
        }
      }
      ByteArrayOutputStream glyphData = new ByteArrayOutputStream();
      byte[] loca = new byte[(numGlyphs + 1) * 4];
      for (int gid = 0; gid <= numGlyphs; gid++) {
        int offset = glyphData.size();
        loca[gid * 4] = (byte) (offset >>> 24);
        loca[gid * 4 + 1] = (byte) (offset >>> 16);
        loca[gid * 4 + 2] = (byte) (offset >>> 8);
        loca[gid * 4 + 3] = (byte) offset;
        if (gid == numGlyphs || !keep.contains(gid)) continue;
        int start = glyf + glyphOffset(gid);
        int length = glyphOffset(gid + 1) - glyphOffset(gid);
        if (length <= 0) continue;
        glyphData.write(data, start, length);
        while (glyphData.size() % 4 != 0) glyphData.write(0);
      }
      Map<String, byte[]> out = new TreeMap<>();
      byte[] head = copy("head");
      head[8] = head[9] = head[10] = head[11] = 0; // checkSumAdjustment, set below
      head[50] = 0;
      head[51] = 1; // long loca offsets
      out.put("head", head);
      out.put("hhea", copy("hhea"));
      out.put("maxp", copy("maxp"));
      out.put("hmtx", copy("hmtx"));
      out.put("loca", loca);
      out.put("glyf", glyphData.toByteArray());
      for (String optional : List.of("cvt ", "fpgm", "prep"))
        if (tables.containsKey(optional)) out.put(optional, copy(optional));
      return write(out);
    }

    private byte[] copy(String tag) {
      int[] table = tables.get(tag);
      byte[] out = new byte[table[1]];
      System.arraycopy(data, table[0], out, 0, table[1]);
      return out;
    }

    private static byte[] write(Map<String, byte[]> tables) {
      int count = tables.size();
      int offset = 12 + count * 16;
      ByteArrayOutputStream body = new ByteArrayOutputStream();
      byte[] directory = new byte[offset];
      int power = Integer.highestOneBit(count);
      put32(directory, 0, 0x00010000);
      put16(directory, 4, count);
      put16(directory, 6, power * 16);
      put16(directory, 8, Integer.numberOfTrailingZeros(power));
      put16(directory, 10, count * 16 - power * 16);
      int record = 12;
      int headOffset = -1;
      for (var entry : tables.entrySet()) {
        byte[] table = entry.getValue();
        byte[] tag = entry.getKey().getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        System.arraycopy(tag, 0, directory, record, 4);
        put32(directory, record + 4, checksum(table));
        put32(directory, record + 8, offset + body.size());
        put32(directory, record + 12, table.length);
        if (entry.getKey().equals("head")) headOffset = offset + body.size();
        body.write(table, 0, table.length);
        while (body.size() % 4 != 0) body.write(0);
        record += 16;
      }
      byte[] file = new byte[offset + body.size()];
      System.arraycopy(directory, 0, file, 0, offset);
      System.arraycopy(body.toByteArray(), 0, file, offset, body.size());
      if (headOffset >= 0) put32(file, headOffset + 8, 0xB1B0AFBA - checksum(file));
      return file;
    }

    private static int checksum(byte[] bytes) {
      int sum = 0;
      for (int at = 0; at < bytes.length; at += 4) {
        int word = 0;
        for (int index = 0; index < 4; index++)
          word = (word << 8) | (at + index < bytes.length ? bytes[at + index] & 0xff : 0);
        sum += word;
      }
      return sum;
    }

    private static void put16(byte[] target, int at, int value) {
      target[at] = (byte) (value >>> 8);
      target[at + 1] = (byte) value;
    }

    private static void put32(byte[] target, int at, int value) {
      target[at] = (byte) (value >>> 24);
      target[at + 1] = (byte) (value >>> 16);
      target[at + 2] = (byte) (value >>> 8);
      target[at + 3] = (byte) value;
    }
  }

  /** Lower-cased first word of a label, used to pick badge colors. */
  static String key(String label) {
    if (label == null) return "";
    String lower = label.strip().toLowerCase(Locale.ROOT);
    int space = lower.indexOf(' ');
    return space < 0 ? lower : lower.substring(0, space);
  }
}

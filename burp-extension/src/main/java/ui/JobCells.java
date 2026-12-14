package ui;

import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.SwingConstants;
import javax.swing.table.DefaultTableCellRenderer;

/** Table cell renderers shared by the job and finding tables. Cell text is never HTML. */
final class JobCells {
  private JobCells() {}

  private static final javax.swing.border.Border PADDING =
      BorderFactory.createEmptyBorder(0, 6, 0, 6);

  /** Left-aligned, regular-weight column titles, as in Burp's own tables. */
  static void styleHeader(JTable table, Font display) {
    var header = table.getTableHeader();
    header.setFont(display);
    if (header.getDefaultRenderer() instanceof JLabel label)
      label.setHorizontalAlignment(SwingConstants.LEADING);
  }

  /** Filled circle used next to a status or severity label. */
  static final class Dot implements Icon {
    private Color color = Color.GRAY;

    void setColor(Color color) {
      this.color = color;
    }

    @Override
    public void paintIcon(Component component, Graphics graphics, int x, int y) {
      Graphics2D canvas = (Graphics2D) graphics.create();
      canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
      canvas.setColor(color);
      canvas.fillOval(x, y + 1, 8, 8);
      canvas.dispose();
    }

    @Override
    public int getIconWidth() {
      return 8;
    }

    @Override
    public int getIconHeight() {
      return 10;
    }
  }

  /**
   * Tooltip text for captured data. Swing renders a tooltip that starts with an HTML tag as HTML,
   * so such text gets a leading space and stays literal.
   */
  static String tip(String text) {
    if (text == null || text.isBlank()) return null;
    return text.regionMatches(true, 0, "<html", 0, 5) ? " " + text : text;
  }

  /**
   * Plain text with padding. The table shows the full value as a tooltip when a cell clips it; that
   * is worked out on hover, not on every paint.
   */
  static class Text extends DefaultTableCellRenderer {
    private final String empty;

    Text() {
      this("");
    }

    Text(String empty) {
      this.empty = empty;
      putClientProperty("html.disable", true);
    }

    protected String textFor(Object value) {
      return value == null ? empty : value.toString();
    }

    @Override
    public Component getTableCellRendererComponent(
        JTable table, Object value, boolean selected, boolean focus, int row, int column) {
      super.getTableCellRendererComponent(table, textFor(value), selected, false, row, column);
      setBorder(PADDING);
      setIcon(null);
      return this;
    }
  }

  static class Number extends Text {
    Number(String empty) {
      super(empty);
      setHorizontalAlignment(SwingConstants.RIGHT);
    }
  }

  static final class Duration extends Text {
    Duration() {
      setHorizontalAlignment(SwingConstants.RIGHT);
    }

    @Override
    protected String textFor(Object value) {
      return value instanceof Long millis ? JobSummary.duration(millis) : "";
    }
  }

  /** Label with a colored dot; the color comes from the row, the text from the cell. */
  abstract static class Toned extends Text {
    private final Dot dot = new Dot();
    private UiPalette palette = UiPalette.LIGHT;

    Toned(String empty) {
      super(empty);
    }

    void applyPalette(UiPalette palette) {
      this.palette = palette;
    }

    /** Null means no dot. */
    protected abstract Color ink(UiPalette palette, JTable table, Object value, int row);

    @Override
    public Component getTableCellRendererComponent(
        JTable table, Object value, boolean selected, boolean focus, int row, int column) {
      super.getTableCellRendererComponent(table, value, selected, focus, row, column);
      Color ink = ink(palette, table, value, row);
      if (ink == null) {
        setIcon(null);
      } else {
        dot.setColor(ink);
        setIcon(dot);
        setIconTextGap(6);
      }
      return this;
    }
  }
}

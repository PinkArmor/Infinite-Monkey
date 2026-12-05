package ui;

import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.JTable;
import javax.swing.table.TableModel;

/** Draws a useful empty state without inserting fake rows into the job model. */
final class EmptyStateTable extends JTable {
  private UiPalette palette = UiPalette.LIGHT;

  EmptyStateTable(TableModel model) {
    super(model);
  }

  void applyPalette(UiPalette palette) {
    this.palette = palette;
    setBackground(palette.surface());
    setForeground(palette.text());
    setSelectionBackground(palette.selection());
    setSelectionForeground(palette.text());
    getTableHeader().setBackground(palette.alternateSurface());
    getTableHeader().setForeground(palette.muted());
  }

  @Override
  protected void paintComponent(Graphics graphics) {
    super.paintComponent(graphics);
    if (getRowCount() > 0) return;
    Graphics2D canvas = (Graphics2D) graphics.create();
    canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
    Font body = getFont();
    Font badge = body.deriveFont(Font.BOLD, body.getSize2D() - 1f);
    Font title = body.deriveFont(Font.BOLD, body.getSize2D() + 3f);
    var badgeMetrics = canvas.getFontMetrics(badge);
    var titleMetrics = canvas.getFontMetrics(title);
    var bodyMetrics = canvas.getFontMetrics(body);
    String guidance = "Right-click a Proxy or Repeater request and choose Send to Infinite Monkey.";
    int badgeWidth = badgeMetrics.stringWidth("PREVIEW READY") + 23;
    int badgeHeight = badgeMetrics.getHeight() + 7;
    int cardWidth =
        Math.min(getWidth() - 31, Math.max(389, bodyMetrics.stringWidth(guidance) + 47));
    int titleTop = 21 + badgeHeight + 9;
    int bodyTop = titleTop + titleMetrics.getHeight() + 3;
    int cardHeight = bodyTop + bodyMetrics.getHeight() + 17;
    int left = (getWidth() - cardWidth) / 2;
    int top = Math.max(19, (getHeight() - cardHeight) / 2);
    canvas.setColor(palette.alternateSurface());
    canvas.fillRoundRect(left, top, cardWidth, cardHeight, 17, 17);
    canvas.setColor(palette.border());
    canvas.drawRoundRect(left, top, cardWidth, cardHeight, 17, 17);
    canvas.setColor(palette.selection());
    canvas.fillRoundRect(left + 21, top + 21, badgeWidth, badgeHeight, 11, 11);
    canvas.setColor(palette.accent());
    canvas.setFont(badge);
    canvas.drawString("PREVIEW READY", left + 33, top + 25 + badgeMetrics.getAscent());
    canvas.setColor(palette.text());
    canvas.setFont(title);
    canvas.drawString("No captured jobs yet", left + 21, top + titleTop + titleMetrics.getAscent());
    canvas.setColor(palette.muted());
    canvas.setFont(body);
    canvas.drawString(guidance, left + 21, top + bodyTop + bodyMetrics.getAscent());
    canvas.dispose();
  }
}

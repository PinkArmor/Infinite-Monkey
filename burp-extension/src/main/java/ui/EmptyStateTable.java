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
    Font title = body.deriveFont(Font.BOLD, body.getSize2D() + 4f);
    var badgeMetrics = canvas.getFontMetrics(badge);
    var titleMetrics = canvas.getFontMetrics(title);
    var bodyMetrics = canvas.getFontMetrics(body);
    String guidance = "Right-click a request in Burp and choose Send to Infinite Monkey.";
    int badgeWidth = badgeMetrics.stringWidth("PREVIEW READY") + 24;
    int badgeHeight = badgeMetrics.getHeight() + 8;
    int cardWidth =
        Math.min(getWidth() - 32, Math.max(390, bodyMetrics.stringWidth(guidance) + 48));
    int titleTop = 22 + badgeHeight + 10;
    int bodyTop = titleTop + titleMetrics.getHeight() + 4;
    int cardHeight = bodyTop + bodyMetrics.getHeight() + 18;
    int left = (getWidth() - cardWidth) / 2;
    int top = Math.max(20, (getHeight() - cardHeight) / 2);
    canvas.setColor(palette.alternateSurface());
    canvas.fillRoundRect(left, top, cardWidth, cardHeight, 18, 18);
    canvas.setColor(palette.border());
    canvas.drawRoundRect(left, top, cardWidth, cardHeight, 18, 18);
    canvas.setColor(palette.selection());
    canvas.fillRoundRect(left + 22, top + 22, badgeWidth, badgeHeight, 12, 12);
    canvas.setColor(palette.accent());
    canvas.setFont(badge);
    canvas.drawString("PREVIEW READY", left + 34, top + 26 + badgeMetrics.getAscent());
    canvas.setColor(palette.text());
    canvas.setFont(title);
    canvas.drawString("No captured jobs yet", left + 22, top + titleTop + titleMetrics.getAscent());
    canvas.setColor(palette.muted());
    canvas.setFont(body);
    canvas.drawString(guidance, left + 22, top + bodyTop + bodyMetrics.getAscent());
    canvas.dispose();
  }
}

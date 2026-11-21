package ui;

import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.JTable;
import javax.swing.table.TableModel;

/** Draws a useful empty state without inserting fake rows into the job model. */
final class EmptyStateTable extends JTable {
  EmptyStateTable(TableModel model) {
    super(model);
    setBackground(UiPalette.SURFACE);
    setForeground(UiPalette.TEXT);
  }

  @Override
  protected void paintComponent(Graphics graphics) {
    super.paintComponent(graphics);
    if (getRowCount() > 0) return;
    Graphics2D canvas = (Graphics2D) graphics.create();
    canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
    int cardWidth = Math.min(620, Math.max(360, getWidth() - 80));
    int cardHeight = 104;
    int left = Math.max(20, (getWidth() - cardWidth) / 2);
    int top = Math.max(28, (getHeight() - cardHeight) / 2);
    canvas.setColor(UiPalette.SURFACE_ALT);
    canvas.fillRoundRect(left, top, cardWidth, cardHeight, 18, 18);
    canvas.setColor(UiPalette.BORDER);
    canvas.drawRoundRect(left, top, cardWidth, cardHeight, 18, 18);
    canvas.setColor(UiPalette.ACCENT_SOFT);
    canvas.fillRoundRect(left + 18, top + 18, 92, 24, 12, 12);
    canvas.setColor(UiPalette.ACCENT);
    canvas.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 10));
    canvas.drawString("PREVIEW READY", left + 29, top + 34);
    canvas.setColor(UiPalette.TEXT);
    canvas.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 16));
    canvas.drawString("No captured jobs yet", left + 18, top + 66);
    canvas.setColor(UiPalette.MUTED);
    canvas.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
    canvas.drawString(
        "Right-click a request in Burp and choose Send to Infinite Monkey.", left + 18, top + 86);
    canvas.dispose();
  }
}

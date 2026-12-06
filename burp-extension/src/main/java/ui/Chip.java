package ui;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.JLabel;
import javax.swing.SwingConstants;

/** Small text badge; the label carries the meaning and the tint only reinforces it. */
final class Chip extends JLabel {
  private Color ink = Color.GRAY;
  private Color fill = Color.WHITE;

  Chip() {
    setHorizontalAlignment(SwingConstants.CENTER);
    putClientProperty("html.disable", true);
    setVisible(false);
  }

  void showText(String text, Color ink, UiPalette palette) {
    Color nextFill = palette.tint(ink);
    if (java.util.Objects.equals(text, getText()) && ink.equals(this.ink) && nextFill.equals(fill))
      return;
    this.ink = ink;
    this.fill = nextFill;
    setText(text);
    setForeground(ink);
    setVisible(text != null && !text.isBlank());
    revalidate();
    repaint();
  }

  @Override
  public void setFont(Font font) {
    super.setFont(font == null ? null : font.deriveFont(Font.BOLD, font.getSize2D() - 1f));
  }

  @Override
  public Dimension getPreferredSize() {
    Dimension size = super.getPreferredSize();
    return new Dimension(size.width + 14, size.height + 4);
  }

  @Override
  public Dimension getMaximumSize() {
    return getPreferredSize();
  }

  @Override
  protected void paintComponent(Graphics graphics) {
    Graphics2D canvas = (Graphics2D) graphics.create();
    canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
    canvas.setColor(fill);
    canvas.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
    canvas.setColor(new Color(ink.getRed(), ink.getGreen(), ink.getBlue(), 110));
    canvas.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
    canvas.dispose();
    super.paintComponent(graphics);
  }
}

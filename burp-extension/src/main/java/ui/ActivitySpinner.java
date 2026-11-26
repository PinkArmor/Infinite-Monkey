package ui;

import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.JComponent;
import javax.swing.Timer;

/** Long bar whose block travels to the end and back while a flow is running. */
final class ActivitySpinner extends JComponent {
  private static final int BLOCK = 72;
  private static final int HEIGHT = 18;
  private final Timer timer;
  private int offset;
  private int direction = 1;
  private boolean spinning;
  private UiPalette palette = UiPalette.LIGHT;

  ActivitySpinner() {
    setPreferredSize(new Dimension(380, HEIGHT));
    setMinimumSize(new Dimension(160, HEIGHT));
    timer =
        new Timer(
            16,
            ignored -> {
              int limit = Math.max(0, getWidth() - BLOCK - 4);
              offset += direction * 6;
              if (offset >= limit) {
                offset = limit;
                direction = -1;
              } else if (offset <= 2) {
                offset = 2;
                direction = 1;
              }
              repaint();
            });
  }

  @Override
  public Dimension getMaximumSize() {
    return new Dimension(Integer.MAX_VALUE, HEIGHT);
  }

  void setSpinning(boolean spinning) {
    if (this.spinning == spinning) return;
    this.spinning = spinning;
    if (spinning) timer.start();
    else {
      timer.stop();
      repaint();
    }
  }

  void applyPalette(UiPalette palette) {
    this.palette = palette;
    repaint();
  }

  boolean isSpinning() {
    return spinning;
  }

  @Override
  protected void paintComponent(Graphics graphics) {
    super.paintComponent(graphics);
    Graphics2D canvas = (Graphics2D) graphics.create();
    canvas.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
    int width = Math.max(0, getWidth() - 1);
    int height = Math.max(8, getHeight() - 1);
    canvas.setColor(palette.border());
    canvas.fillRoundRect(0, 0, width, height, height, height);
    if (spinning) {
      int block = Math.min(BLOCK, Math.max(24, width / 4));
      canvas.setColor(palette.accent());
      canvas.fillRoundRect(offset, 2, block, Math.max(4, height - 4), height, height);
    }
    canvas.dispose();
  }
}

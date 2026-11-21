package ui;

import java.awt.Color;

/** Shared muted palette for Burp's dark theme. */
final class UiPalette {
  static final Color APP_BG = new Color(22, 26, 32);
  static final Color SURFACE = new Color(32, 37, 45);
  static final Color SURFACE_ALT = new Color(39, 45, 54);
  static final Color SURFACE_RAISED = new Color(45, 52, 64);
  static final Color BORDER = new Color(57, 65, 77);
  static final Color TEXT = new Color(215, 221, 231);
  static final Color MUTED = new Color(152, 162, 179);
  static final Color ACCENT = new Color(143, 182, 217);
  static final Color ACCENT_SOFT = new Color(45, 64, 82);
  static final Color SUCCESS = new Color(143, 191, 159);
  static final Color WARNING = new Color(209, 178, 122);
  static final Color DANGER = new Color(220, 153, 153);
  static final Color RAG = new Color(182, 164, 207);
  static final Color PREVIEW = new Color(198, 173, 122);

  private UiPalette() {}

  static String hex(Color color) {
    return String.format("#%02x%02x%02x", color.getRed(), color.getGreen(), color.getBlue());
  }
}

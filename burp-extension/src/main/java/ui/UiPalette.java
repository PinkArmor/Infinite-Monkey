package ui;

import burp.api.montoya.ui.Theme;
import java.awt.Color;

/** Colors for the parts of the workspace painted by the extension. */
record UiPalette(
    Color background,
    Color surface,
    Color alternateSurface,
    Color raisedSurface,
    Color border,
    Color text,
    Color muted,
    Color accent,
    Color selection,
    Color success,
    Color warning,
    Color danger,
    Color rag,
    Color preview,
    Color evidence) {
  static final UiPalette LIGHT =
      new UiPalette(
          new Color(0xf8f8f8),
          new Color(0xffffff),
          new Color(0xf2f4f7),
          new Color(0xe9edf2),
          new Color(0xc6cdd7),
          new Color(0x242b36),
          new Color(0x526072),
          new Color(0x245b88),
          new Color(0xe2edf8),
          new Color(0x236044),
          new Color(0x715219),
          new Color(0xa12f37),
          new Color(0x5f4b86),
          new Color(0x6e5016),
          new Color(0x24696e));

  static final UiPalette DARK =
      new UiPalette(
          new Color(0x161a20),
          new Color(0x20252d),
          new Color(0x272d36),
          new Color(0x2d3440),
          new Color(0x39414d),
          new Color(0xd7dde7),
          new Color(0x98a2b3),
          new Color(0x8fb6d9),
          new Color(0x2d4052),
          new Color(0x8fbf9f),
          new Color(0xd1b27a),
          new Color(0xdc9999),
          new Color(0xb6a4cf),
          new Color(0xc6ad7a),
          new Color(0x7fc4c9));

  static UiPalette fromTheme(Theme theme) {
    return theme == Theme.DARK ? DARK : LIGHT;
  }

  Color tint(Color ink) {
    return new Color(
        (7 * surface.getRed() + ink.getRed()) / 8,
        (7 * surface.getGreen() + ink.getGreen()) / 8,
        (7 * surface.getBlue() + ink.getBlue()) / 8);
  }

  static String hex(Color color) {
    return String.format("#%06x", color.getRGB() & 0xffffff);
  }
}

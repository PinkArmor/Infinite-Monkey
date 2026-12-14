package ui;

import burp.api.montoya.ui.Theme;
import java.awt.Color;
import javax.swing.UIManager;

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
    Color selectionText,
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
          new Color(0x242b36),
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
          new Color(0xd7dde7),
          new Color(0x8fbf9f),
          new Color(0xd1b27a),
          new Color(0xdc9999),
          new Color(0xb6a4cf),
          new Color(0xc6ad7a),
          new Color(0x7fc4c9));

  static UiPalette fromTheme(Theme theme) {
    return theme == Theme.DARK ? DARK : LIGHT;
  }

  /**
   * Neutral colors come from the host look and feel so the tab matches Burp's own tables and
   * panels; semantic colors stay fixed per theme. A JDK look and feel keeps the fixed palette.
   */
  static UiPalette fromLookAndFeel(Theme theme) {
    UiPalette base = fromTheme(theme);
    if (!hostLookAndFeel()) return base;
    boolean dark = theme == Theme.DARK;
    Color surface = pick("Table.background", base.surface(), dark, true);
    Color background = pick("Panel.background", base.background(), dark, true);
    Color selection = pick("Table.selectionBackground", base.selection(), dark, true);
    Color selectionText = UIManager.getColor("Table.selectionForeground");
    boolean hostSelection = selection != base.selection() && selectionText != null;
    return new UiPalette(
        background,
        surface,
        mix(surface, background, 1, 1),
        base.raisedSurface(),
        pick("Component.borderColor", base.border(), dark, true),
        pick("Label.foreground", base.text(), dark, false),
        pick("Label.disabledForeground", base.muted(), dark, false),
        base.accent(),
        hostSelection ? selection : base.selection(),
        hostSelection ? selectionText : base.selectionText(),
        base.success(),
        base.warning(),
        base.danger(),
        base.rag(),
        base.preview(),
        base.evidence());
  }

  private static boolean hostLookAndFeel() {
    var laf = UIManager.getLookAndFeel();
    if (laf == null) return false;
    String name = laf.getClass().getName();
    return !name.startsWith("javax.swing.plaf.")
        && !name.startsWith("com.sun.java.swing.plaf.")
        && !name.startsWith("com.apple.laf.");
  }

  /** Rejects a host color that sits on the wrong side of the theme, such as a stale default. */
  private static Color pick(String key, Color fallback, boolean dark, boolean backgroundRole) {
    Color color = UIManager.getColor(key);
    if (color == null) return fallback;
    double luminance =
        (0.2126 * color.getRed() + 0.7152 * color.getGreen() + 0.0722 * color.getBlue()) / 255.0;
    boolean expectDark = dark == backgroundRole;
    if (expectDark ? luminance > 0.5 : luminance < 0.5) return fallback;
    return new Color(color.getRGB());
  }

  private static Color mix(Color a, Color b, int weightA, int weightB) {
    int total = weightA + weightB;
    return new Color(
        (weightA * a.getRed() + weightB * b.getRed()) / total,
        (weightA * a.getGreen() + weightB * b.getGreen()) / total,
        (weightA * a.getBlue() + weightB * b.getBlue()) / total);
  }

  Color tint(Color ink) {
    return new Color(
        (7 * surface.getRed() + ink.getRed()) / 8,
        (7 * surface.getGreen() + ink.getGreen()) / 8,
        (7 * surface.getBlue() + ink.getBlue()) / 8);
  }

  /** A stronger tint than {@link #tint}, for a whole row that must stand out. */
  Color emphasis(Color ink) {
    return mix(surface, ink, 3, 1);
  }

  static String hex(Color color) {
    return String.format("#%06x", color.getRGB() & 0xffffff);
  }
}

package ui;

import burp.api.montoya.ui.UserInterface;
import java.awt.Component;
import java.awt.Container;
import java.awt.Font;

/** Extension font sizes relative to Burp's display and HTTP editor preferences. */
record UiFonts(Font display, Font editor) {
  static final UiFonts DEFAULT =
      new UiFonts(new Font(Font.DIALOG, Font.PLAIN, 14), new Font(Font.MONOSPACED, Font.PLAIN, 14));

  static UiFonts fromBurp(UserInterface ui) {
    return new UiFonts(
        enlarged(ui.currentDisplayFont(), DEFAULT.display()),
        enlarged(ui.currentEditorFont(), DEFAULT.editor()));
  }

  private static Font enlarged(Font base, Font fallback) {
    return base == null ? fallback : base.deriveFont(base.getSize2D() + 2f);
  }

  static void applyDisplayFont(Component component, Font display) {
    if (component instanceof ThemedTextPane) return;
    Font current = component.getFont();
    component.setFont(current == null ? display : display.deriveFont(current.getStyle()));
    if (component instanceof Container container) {
      for (Component child : container.getComponents()) applyDisplayFont(child, display);
    }
  }
}

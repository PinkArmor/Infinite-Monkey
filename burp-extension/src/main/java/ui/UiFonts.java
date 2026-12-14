package ui;

import burp.api.montoya.ui.UserInterface;
import java.awt.Component;
import java.awt.Container;
import java.awt.Font;
import javax.swing.JComponent;

/** Burp's display and HTTP editor fonts, used at the size the user configured. */
record UiFonts(Font display, Font editor) {
  static final UiFonts DEFAULT =
      new UiFonts(new Font(Font.DIALOG, Font.PLAIN, 13), new Font(Font.MONOSPACED, Font.PLAIN, 13));

  static UiFonts fromBurp(UserInterface ui) {
    Font display = ui.currentDisplayFont();
    Font editor = ui.currentEditorFont();
    return new UiFonts(
        display == null ? DEFAULT.display() : display, editor == null ? DEFAULT.editor() : editor);
  }

  /** Client property marking a component Burp created; its fonts stay under Burp's control. */
  static final String HOST_OWNED = "infiniteMonkey.hostOwned";

  static void applyDisplayFont(Component component, Font display) {
    if (component instanceof ThemedTextPane) return;
    if (component instanceof JComponent owned
        && Boolean.TRUE.equals(owned.getClientProperty(HOST_OWNED))) return;
    Font current = component.getFont();
    component.setFont(current == null ? display : display.deriveFont(current.getStyle()));
    if (component instanceof Container container) {
      for (Component child : container.getComponents()) applyDisplayFont(child, display);
    }
  }
}

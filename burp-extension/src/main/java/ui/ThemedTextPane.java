package ui;

import java.awt.Font;
import java.awt.Insets;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.swing.JEditorPane;
import javax.swing.JTextPane;
import javax.swing.JViewport;

/** Restyles the current document while keeping its selection and scroll. */
final class ThemedTextPane extends JTextPane {
  private UiPalette palette = UiPalette.LIGHT;
  private UiFonts fonts = UiFonts.DEFAULT;
  private Consumer<UiPalette> render = ignored -> {};

  ThemedTextPane() {
    setEditable(false);
    setMargin(new Insets(11, 13, 11, 13));
    putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, true);
    applyAppearance(palette, fonts);
  }

  @Override
  public boolean getScrollableTracksViewportWidth() {
    return true;
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    setBackground(palette.surface());
    setForeground(palette.text());
    setSelectionColor(palette.selection());
    setSelectedTextColor(palette.text());
    boolean changed = this.palette != palette || !this.fonts.equals(fonts);
    this.palette = palette;
    this.fonts = fonts;
    if (!changed) {
      applyTextFont();
      return;
    }
    var caret = getCaret();
    int start = caret.getMark();
    int end = caret.getDot();
    var viewport = getParent() instanceof JViewport parent ? parent : null;
    var position = viewport == null ? null : viewport.getViewPosition();
    render.accept(palette);
    applyTextFont();
    int length = getDocument().getLength();
    getCaret().setDot(Math.min(start, length));
    getCaret().moveDot(Math.min(end, length));
    if (viewport != null) viewport.setViewPosition(position);
  }

  void show(Consumer<UiPalette> render) {
    this.render = render;
    render.accept(palette);
    applyTextFont();
    setCaretPosition(0);
  }

  Font editorFont() {
    return fonts.editor();
  }

  private void applyTextFont() {
    setFont("text/html".equals(getContentType()) ? fonts.display() : fonts.editor());
  }

  void showHtml(Function<UiPalette, String> html) {
    show(
        palette -> {
          setContentType("text/html");
          setText(html.apply(palette));
        });
  }
}

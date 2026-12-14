package ui;

import java.awt.Font;
import java.awt.Insets;
import java.awt.event.HierarchyEvent;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.swing.JEditorPane;
import javax.swing.JTextPane;
import javax.swing.JViewport;
import javax.swing.text.StyledDocument;

/**
 * Read-only text view that follows the palette and renders lazily. Content given while the pane is
 * not showing (another detail tab is in front, or the suite tab is closed) is only remembered; the
 * document is built when the pane becomes visible or when its text is read. That keeps a selection
 * change or a polling update from building and laying out text nobody is looking at.
 */
final class ThemedTextPane extends JTextPane {
  private UiPalette palette = UiPalette.LIGHT;
  private UiFonts fonts = UiFonts.DEFAULT;
  private Consumer<UiPalette> render = ignored -> {};
  private Object contentKey;
  private boolean stale;
  private boolean html;

  ThemedTextPane() {
    setEditable(false);
    setMargin(new Insets(11, 13, 11, 13));
    putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, true);
    applyAppearance(palette, fonts);
    addHierarchyListener(
        event -> {
          if ((event.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing())
            flush();
        });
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
    boolean changed = !this.palette.equals(palette) || !this.fonts.equals(fonts);
    this.palette = palette;
    this.fonts = fonts;
    // Pending content is rendered with the new palette when it is finally shown.
    if (!changed || stale) {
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

  /**
   * Shows content unless the key equals the one already shown or pending, so a refresh with the
   * same content keeps the scroll position and selection and costs nothing. Returns whether the
   * content was replaced.
   */
  boolean showIfChanged(Object key, Consumer<UiPalette> render) {
    if (key.equals(contentKey)) return false;
    show(render);
    contentKey = key;
    return true;
  }

  void show(Consumer<UiPalette> render) {
    showAs(false, render);
  }

  private void showAs(boolean html, Consumer<UiPalette> render) {
    contentKey = null;
    this.html = html;
    this.render = render;
    if (isShowing()) {
      renderNow();
    } else {
      stale = true;
      applyTextFont();
    }
  }

  private void renderNow() {
    stale = false;
    render.accept(palette);
    applyTextFont();
    setCaretPosition(0);
  }

  /** Builds pending content now; a no-op when the pane is up to date. */
  void flush() {
    if (stale) renderNow();
  }

  @Override
  public String getText() {
    flush();
    return super.getText();
  }

  @Override
  public StyledDocument getStyledDocument() {
    flush();
    return super.getStyledDocument();
  }

  @Override
  public void select(int selectionStart, int selectionEnd) {
    flush();
    super.select(selectionStart, selectionEnd);
  }

  @Override
  public String getSelectedText() {
    flush();
    return super.getSelectedText();
  }

  Font editorFont() {
    return fonts.editor();
  }

  private void applyTextFont() {
    setFont(html ? fonts.display() : fonts.editor());
  }

  /** HTML counterpart of {@link #showIfChanged}; parsing HTML is the costly part it avoids. */
  boolean showHtmlIfChanged(Object key, Function<UiPalette, String> html) {
    if (key.equals(contentKey)) return false;
    showHtml(html);
    contentKey = key;
    return true;
  }

  void showHtml(Function<UiPalette, String> html) {
    showAs(
        true,
        palette -> {
          setContentType("text/html");
          setText(html.apply(palette));
        });
  }
}

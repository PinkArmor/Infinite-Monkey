package ui;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;

/**
 * Label and value pairs in aligned columns. Values are selectable and never parsed as HTML. The
 * components are created once and reused: showing other facts only changes their text, and the grid
 * is laid out again only when the number or the span of the facts changes.
 */
final class FactGrid extends JPanel {
  /** A null ink uses the normal text color; wide facts take a whole row. */
  record Fact(String label, String value, Color ink, boolean wide) {
    static Fact of(String label, String value) {
      return new Fact(label, value, null, false);
    }

    static Fact toned(String label, String value, Color ink) {
      return new Fact(label, value, ink, false);
    }

    static Fact wide(String label, String value) {
      return new Fact(label, value, null, true);
    }
  }

  private static final class Value extends JTextField {
    private Value() {
      setEditable(false);
      setBorder(null);
      setOpaque(false);
    }

    private void showText(String text) {
      if (text.equals(getText())) return;
      setText(text);
      setCaretPosition(0);
      setToolTipText(JobCells.tip(text));
    }

    @Override
    public Dimension getPreferredSize() {
      Dimension size = super.getPreferredSize();
      return new Dimension(Math.min(size.width + 2, 520), size.height);
    }

    @Override
    public Dimension getMinimumSize() {
      return new Dimension(40, super.getMinimumSize().height);
    }
  }

  private final int columns;
  private final List<Fact> facts = new ArrayList<>();
  private final List<JLabel> labels = new ArrayList<>();
  private final List<Value> values = new ArrayList<>();
  private List<Boolean> placedSpans = List.of();
  private UiPalette palette = UiPalette.LIGHT;
  private UiFonts fonts = UiFonts.DEFAULT;

  FactGrid(int columns) {
    super(new GridBagLayout());
    this.columns = Math.max(1, columns);
    setOpaque(false);
  }

  /** Shows the facts with a value; an unchanged list does nothing. */
  void show(List<Fact> next) {
    List<Fact> kept = new ArrayList<>();
    for (Fact fact : next)
      if (fact != null && fact.value() != null && !fact.value().isBlank()) kept.add(fact);
    if (kept.equals(facts)) return;
    facts.clear();
    facts.addAll(kept);
    render();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    if (palette.equals(this.palette) && fonts.equals(this.fonts)) return;
    this.palette = palette;
    this.fonts = fonts;
    render();
  }

  /** One "Label: value" line per fact, for copying and for tests. */
  String text() {
    StringBuilder out = new StringBuilder();
    for (Fact fact : facts) out.append(fact.label()).append(": ").append(fact.value()).append("\n");
    return out.toString();
  }

  private void render() {
    Font display = fonts.display();
    Font bold = display.deriveFont(Font.BOLD);
    while (labels.size() < facts.size()) {
      var label = new JLabel();
      label.putClientProperty("html.disable", true);
      labels.add(label);
      values.add(new Value());
    }
    List<Boolean> spans = new ArrayList<>();
    for (int index = 0; index < facts.size(); index++) {
      Fact fact = facts.get(index);
      JLabel label = labels.get(index);
      Value value = values.get(index);
      if (!fact.label().equals(label.getText())) label.setText(fact.label());
      label.setFont(display);
      label.setForeground(palette.muted());
      value.showText(fact.value());
      value.setFont(fact.ink() == null ? display : bold);
      value.setForeground(fact.ink() == null ? palette.text() : fact.ink());
      value.setSelectionColor(palette.selection());
      value.setSelectedTextColor(palette.selectionText());
      spans.add(fact.wide());
    }
    if (!spans.equals(placedSpans)) place(spans);
    revalidate();
    repaint();
  }

  /**
   * Arranges the first pairs on the grid and hides the rest. Components stay in the panel for its
   * whole life and only get new constraints: removing and re-adding text fields is far more
   * expensive than anything else this class does.
   */
  private void place(List<Boolean> spans) {
    var layout = (GridBagLayout) getLayout();
    int column = 0;
    int row = 0;
    for (int index = 0; index < labels.size(); index++) {
      JLabel label = labels.get(index);
      Value value = values.get(index);
      boolean used = index < spans.size();
      label.setVisible(used);
      value.setVisible(used);
      if (!used) continue;
      boolean wide = spans.get(index);
      if (wide && column > 0) {
        column = 0;
        row++;
      }
      var labelAt = new GridBagConstraints();
      labelAt.gridy = row;
      labelAt.gridx = column * 2;
      labelAt.anchor = GridBagConstraints.WEST;
      labelAt.insets = new Insets(2, column == 0 ? 0 : 18, 2, 8);
      var valueAt = new GridBagConstraints();
      valueAt.gridy = row;
      valueAt.gridx = column * 2 + 1;
      valueAt.weightx = 1;
      valueAt.fill = GridBagConstraints.HORIZONTAL;
      valueAt.anchor = GridBagConstraints.WEST;
      valueAt.insets = new Insets(2, 0, 2, 0);
      if (wide) valueAt.gridwidth = GridBagConstraints.REMAINDER;
      if (label.getParent() == this) {
        layout.setConstraints(label, labelAt);
        layout.setConstraints(value, valueAt);
      } else {
        add(label, labelAt);
        add(value, valueAt);
      }
      column++;
      if (wide || column >= columns) {
        column = 0;
        row++;
      }
    }
    placedSpans = List.copyOf(spans);
  }
}

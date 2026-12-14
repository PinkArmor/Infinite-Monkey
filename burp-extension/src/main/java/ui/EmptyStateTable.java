package ui;

import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.MouseEvent;
import java.util.function.IntFunction;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableModel;

/** Draws a useful empty state without inserting fake rows into the model. */
final class EmptyStateTable extends JTable {
  private UiPalette palette = UiPalette.LIGHT;
  private String emptyTitle = "";
  private String emptyHint = "";
  private IntFunction<Color> rowEmphasis = row -> null;

  EmptyStateTable(TableModel model) {
    super(model);
  }

  void setEmptyState(String title, String hint) {
    emptyTitle = title == null ? "" : title;
    emptyHint = hint == null ? "" : hint;
    if (getRowCount() == 0) repaint();
  }

  String emptyTitle() {
    return emptyTitle;
  }

  /**
   * Gives a model row an emphasis color, or null for none. An emphasized row is drawn bold on a
   * tint of that color; the selection colors still win on the selected row.
   */
  void setRowEmphasis(IntFunction<Color> rowEmphasis) {
    this.rowEmphasis = rowEmphasis;
  }

  @Override
  public Component prepareRenderer(TableCellRenderer renderer, int row, int column) {
    Component cell = super.prepareRenderer(renderer, row, column);
    Color ink = rowEmphasis.apply(convertRowIndexToModel(row));
    if (ink != null) cell.setFont(cell.getFont().deriveFont(Font.BOLD));
    // The default renderer remembers the last unselected background it was given, so a plain row
    // sets its own background too instead of inheriting the tint of an emphasized one.
    if (!isRowSelected(row))
      cell.setBackground(ink == null ? getBackground() : palette.emphasis(ink));
    return cell;
  }

  /** Full cell text when the cell is too narrow for it; computed only while hovering. */
  @Override
  public String getToolTipText(MouseEvent event) {
    int row = rowAtPoint(event.getPoint());
    int column = columnAtPoint(event.getPoint());
    if (row < 0 || column < 0) return null;
    Component cell = prepareRenderer(getCellRenderer(row, column), row, column);
    if (!(cell instanceof JLabel label) || label.getText() == null) return null;
    boolean clipped = cell.getPreferredSize().width > getCellRect(row, column, false).width;
    return clipped ? JobCells.tip(label.getText()) : null;
  }

  void applyPalette(UiPalette palette) {
    this.palette = palette;
    setBackground(palette.surface());
    setForeground(palette.text());
    setSelectionBackground(palette.selection());
    setSelectionForeground(palette.selectionText());
    setGridColor(palette.border());
    getTableHeader().setBackground(palette.alternateSurface());
    getTableHeader().setForeground(palette.text());
  }

  @Override
  protected void paintComponent(Graphics graphics) {
    super.paintComponent(graphics);
    if (getRowCount() > 0 || emptyTitle.isEmpty()) return;
    Graphics2D canvas = (Graphics2D) graphics.create();
    canvas.setRenderingHint(
        RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
    Font body = getFont();
    Font title = body.deriveFont(Font.BOLD);
    var titleMetrics = canvas.getFontMetrics(title);
    var bodyMetrics = canvas.getFontMetrics(body);
    int block = titleMetrics.getHeight() + (emptyHint.isEmpty() ? 0 : bodyMetrics.getHeight() + 4);
    int top = Math.max(12, (getHeight() - block) / 2);
    canvas.setFont(title);
    canvas.setColor(palette.text());
    canvas.drawString(
        emptyTitle,
        Math.max(8, (getWidth() - titleMetrics.stringWidth(emptyTitle)) / 2),
        top + titleMetrics.getAscent());
    if (!emptyHint.isEmpty()) {
      canvas.setFont(body);
      canvas.setColor(palette.muted());
      canvas.drawString(
          emptyHint,
          Math.max(8, (getWidth() - bodyMetrics.stringWidth(emptyHint)) / 2),
          top + titleMetrics.getHeight() + 4 + bodyMetrics.getAscent());
    }
    canvas.dispose();
  }
}

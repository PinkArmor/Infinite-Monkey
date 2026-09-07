package ui;

import java.util.ArrayList;
import java.util.List;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import model.Finding;

/** EDT-owned rows. Retains finding context, not the full captured HTTP bodies. */
public final class FindingTableModel extends AbstractTableModel {
  private static final String[] COLUMNS = {"Method", "URL", "Weakness", "Severity"};
  private static final int MAX_ROWS = 1000;
  private final List<Row> rows = new ArrayList<>();

  public record Row(String method, String url, Finding finding) {}

  public void addFindings(String method, String url, List<Finding> findings) {
    requireEdt();
    if (findings.isEmpty()) return;
    for (Finding finding : findings) rows.add(new Row(method, url, finding));
    if (rows.size() > MAX_ROWS) rows.subList(0, rows.size() - MAX_ROWS).clear();
    fireTableDataChanged();
  }

  public Row rowAt(int row) {
    return rows.get(row);
  }

  @Override
  public int getRowCount() {
    return rows.size();
  }

  @Override
  public int getColumnCount() {
    return COLUMNS.length;
  }

  @Override
  public String getColumnName(int column) {
    return COLUMNS[column];
  }

  @Override
  public Object getValueAt(int rowIndex, int columnIndex) {
    Row row = rows.get(rowIndex);
    return switch (columnIndex) {
      case 0 -> row.method();
      case 1 -> row.url();
      case 2 -> row.finding().weakness();
      case 3 -> row.finding().severity();
      default -> throw new IndexOutOfBoundsException(columnIndex);
    };
  }

  static void requireEdt() {
    if (!SwingUtilities.isEventDispatchThread())
      throw new IllegalStateException("UI must be updated on EDT");
  }
}

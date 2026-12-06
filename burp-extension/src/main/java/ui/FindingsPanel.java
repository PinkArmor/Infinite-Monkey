package ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;

/** Findings of the selected transaction: a sortable list on the left, one finding on the right. */
final class FindingsPanel extends JPanel {
  private static final String[] COLUMNS = {"Severity", "Finding", "CWE", "Status"};

  private final class Model extends AbstractTableModel {
    private List<FindingPresenter.Row> rows = List.of();

    private void show(List<FindingPresenter.Row> next) {
      rows = new ArrayList<>(next);
      fireTableDataChanged();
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
    public Class<?> getColumnClass(int column) {
      return column == 0 ? JobSummary.Severity.class : String.class;
    }

    @Override
    public Object getValueAt(int row, int column) {
      var item = rows.get(row);
      return switch (column) {
        case 0 -> item.severity();
        case 1 -> item.title();
        case 2 -> item.cwe();
        case 3 -> item.status() == JobSummary.Verification.NONE ? "" : item.status().label();
        default -> throw new IndexOutOfBoundsException(column);
      };
    }
  }

  private final Model model = new Model();
  private final EmptyStateTable table = new EmptyStateTable(model);
  private final FindingDetailPanel detail = new FindingDetailPanel();
  private final JobCells.Toned severityCell =
      new JobCells.Toned("—") {
        @Override
        protected Color ink(UiPalette palette, JTable table, Object value, int row) {
          return value instanceof JobSummary.Severity severity
              ? Tones.severity(palette, severity)
              : null;
        }
      };
  private final JobCells.Toned statusCell =
      new JobCells.Toned("") {
        @Override
        protected Color ink(UiPalette palette, JTable table, Object value, int row) {
          int modelRow = table.convertRowIndexToModel(row);
          var status = model.rows.get(modelRow).status();
          return status == JobSummary.Verification.NONE
              ? null
              : Tones.verification(palette, status);
        }
      };
  private AnalysisJob job;
  private String familyKey;
  private DetailKey shownKey;

  FindingsPanel() {
    super(new BorderLayout());
    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    table.setAutoCreateRowSorter(true);
    table.setFillsViewportHeight(true);
    table.setShowGrid(false);
    table.setIntercellSpacing(new Dimension(0, 0));
    table.setDefaultRenderer(Object.class, new JobCells.Text());
    table.setDefaultRenderer(String.class, new JobCells.Text());
    table.setDefaultRenderer(JobSummary.Severity.class, severityCell);
    table.getColumnModel().getColumn(3).setCellRenderer(statusCell);
    // The finding title absorbs width changes; the short columns keep their labels readable.
    int[] widths = {88, 260, 78, 150};
    int[] minimums = {84, 80, 74, 132};
    for (int column = 0; column < widths.length; column++) {
      table.getColumnModel().getColumn(column).setPreferredWidth(widths[column]);
      table.getColumnModel().getColumn(column).setMinWidth(minimums[column]);
    }
    table
        .getSelectionModel()
        .addListSelectionListener(
            event -> {
              if (!event.getValueIsAdjusting()) showSelected();
            });
    var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(table), detail);
    split.setResizeWeight(0.3);
    split.setDividerLocation(430);
    split.setContinuousLayout(true);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);
    showJob(null, null);
  }

  /**
   * Shows the job's findings. A refresh of the same job with the same rows leaves the table alone,
   * so the selection, sort order and scroll position stay; the detail is rebuilt only when what it
   * is built from changed.
   */
  void showJob(AnalysisJob next, String familyKey) {
    FindingTableModel.requireEdt();
    boolean sameJob = job != null && next != null && job.id().equals(next.id());
    int keep = sameJob ? table.getSelectedRow() : -1;
    job = next;
    this.familyKey = familyKey;
    var rows = FindingPresenter.rows(next);
    table.setEmptyState(
        next == null
            ? "No transaction selected"
            : next.result() == null
                    && next.authenticationResult() == null
                    && next.authorizationResult() == null
                ? "No analysis result yet"
                : "No findings",
        "");
    boolean sameRows = sameJob && rows.equals(model.rows);
    if (!sameRows) {
      shownKey = null;
      model.show(rows);
    }
    if (rows.isEmpty()) {
      detail.showMessage(FindingPresenter.message(next));
      return;
    }
    if (sameRows && table.getSelectedRow() >= 0) {
      showSelected();
      return;
    }
    int select = keep >= 0 && keep < rows.size() ? keep : 0;
    table.setRowSelectionInterval(select, select);
  }

  /** What one finding's detail is built from; unchanged inputs skip the evidence formatting. */
  private record DetailKey(
      String jobId,
      Object result,
      Object authentication,
      Object authorization,
      String requestText,
      String responseText,
      JobSummary.Verification verification,
      int index,
      String familyKey) {}

  private void showSelected() {
    int view = table.getSelectedRow();
    if (job == null || view < 0) return;
    int index = table.convertRowIndexToModel(view);
    var key =
        new DetailKey(
            job.id(),
            job.result(),
            job.authenticationResult(),
            job.authorizationResult(),
            job.requestText(),
            job.responseText(),
            JobSummary.verification(job),
            index,
            familyKey);
    if (key.equals(shownKey)) return;
    shownKey = key;
    detail.showDetail(FindingPresenter.detail(job, index, familyKey));
  }

  int findingRowCount() {
    return model.getRowCount();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    Font display = fonts.display();
    table.applyPalette(palette);
    JobCells.styleHeader(table, display);
    table.setRowHeight(getFontMetrics(display).getHeight() + 8);
    severityCell.applyPalette(palette);
    statusCell.applyPalette(palette);
    detail.applyAppearance(palette, fonts);
  }
}

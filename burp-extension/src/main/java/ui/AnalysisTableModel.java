package ui;

import java.util.ArrayList;
import java.util.List;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;

public final class AnalysisTableModel extends AbstractTableModel {
  private final List<AnalysisJob> jobs = new ArrayList<>();
  private static final String[] COLUMNS = {"Method", "URL", "Status", "Findings"};

  public void add(AnalysisJob job) {
    FindingTableModel.requireEdt();
    if (jobs.size() >= 1000) {
      for (int i = 0; i < jobs.size(); i++) {
        var status = jobs.get(i).status();
        if (status == model.AnalysisStatus.COMPLETED || status == model.AnalysisStatus.FAILED) {
          jobs.remove(i);
          fireTableRowsDeleted(i, i);
          break;
        }
      }
    }
    jobs.add(job);
    fireTableRowsInserted(jobs.size() - 1, jobs.size() - 1);
  }

  public void update(AnalysisJob job) {
    FindingTableModel.requireEdt();
    for (int i = 0; i < jobs.size(); i++)
      if (jobs.get(i).id().equals(job.id())) {
        jobs.set(i, job);
        fireTableRowsUpdated(i, i);
        return;
      }
  }

  public AnalysisJob rowAt(int row) {
    return jobs.get(row);
  }

  @Override
  public int getRowCount() {
    return jobs.size();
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
  public Object getValueAt(int row, int column) {
    var job = jobs.get(row);
    return switch (column) {
      case 0 -> job.method();
      case 1 -> job.url();
      case 2 ->
          switch (job.status()) {
            case QUEUED -> "Queued";
            case ANALYZING -> "Analyzing";
            case COMPLETED -> "Completed";
            case FAILED -> "Failed";
          };
      case 3 -> job.result() == null ? "-" : Integer.toString(job.result().findings().size());
      default -> throw new IndexOutOfBoundsException(column);
    };
  }
}

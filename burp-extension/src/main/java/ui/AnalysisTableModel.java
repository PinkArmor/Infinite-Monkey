package ui;

import java.util.ArrayList;
import java.util.List;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;

public final class AnalysisTableModel extends AbstractTableModel {
  private final List<AnalysisJob> jobs = new ArrayList<>();
  private static final String[] COLUMNS = {"Method", "URL", "Status", "Findings"};

  public String add(AnalysisJob job) {
    FindingTableModel.requireEdt();
    String evicted = null;
    if (jobs.size() >= 1000) {
      for (int i = 0; i < jobs.size(); i++) {
        var status = jobs.get(i).status();
        if (status == model.AnalysisStatus.COMPLETED
            || status == model.AnalysisStatus.FAILED
            || status == model.AnalysisStatus.TRIAGE_FAILED
            || status == model.AnalysisStatus.XSS_FAILED
            || status == model.AnalysisStatus.ACTIVE_COMPLETED
            || status == model.AnalysisStatus.ACTIVE_FAILED
            || status == model.AnalysisStatus.ACTIVE_CANCELLED
            || status == model.AnalysisStatus.BROWSER_VERIFY_COMPLETED
            || status == model.AnalysisStatus.BROWSER_VERIFY_FAILED
            || status == model.AnalysisStatus.BYPASS_COMPLETED
            || status == model.AnalysisStatus.BYPASS_FAILED
            || status == model.AnalysisStatus.WAITING_CONFIRMATION) {
          evicted = jobs.get(i).id();
          jobs.remove(i);
          fireTableRowsDeleted(i, i);
          break;
        }
      }
    }
    jobs.add(job);
    fireTableRowsInserted(jobs.size() - 1, jobs.size() - 1);
    return evicted;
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

  public void clear() {
    FindingTableModel.requireEdt();
    if (jobs.isEmpty()) return;
    jobs.clear();
    fireTableDataChanged();
  }

  public boolean remove(String id) {
    FindingTableModel.requireEdt();
    for (int i = 0; i < jobs.size(); i++) {
      if (jobs.get(i).id().equals(id)) {
        jobs.remove(i);
        fireTableRowsDeleted(i, i);
        return true;
      }
    }
    return false;
  }

  public List<String> ids() {
    FindingTableModel.requireEdt();
    return jobs.stream().map(AnalysisJob::id).toList();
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
            case TRIAGE_RUNNING -> "Triage Running";
            case WAITING_CONFIRMATION -> "Waiting Confirmation";
            case TRIAGE_FAILED -> "Triage Failed";
            case XSS_ANALYZING -> "XSS Analyzing";
            case XSS_FAILED -> "XSS Failed";
            case ACTIVE_PLANNING -> "Active Planning";
            case ACTIVE_READY -> "Active Ready";
            case ACTIVE_RUNNING -> "Active Running";
            case ACTIVE_COMPLETED -> "Active Completed";
            case ACTIVE_FAILED -> "Active Failed";
            case ACTIVE_CANCELLED -> "Active Cancelled";
            case BROWSER_VERIFY_RUNNING -> "Browser Verify Running";
            case BROWSER_VERIFY_COMPLETED -> "Browser Verify Completed";
            case BROWSER_VERIFY_FAILED -> "Browser Verify Failed";
            case BYPASS_RUNNING -> "Bypass Running";
            case BYPASS_COMPLETED -> "Bypass Completed";
            case BYPASS_FAILED -> "Bypass Failed";
          };
      case 3 -> job.result() == null ? "-" : Integer.toString(job.result().findings().size());
      default -> throw new IndexOutOfBoundsException(column);
    };
  }
}

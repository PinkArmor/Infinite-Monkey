package ui;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;

public final class AnalysisTableModel extends AbstractTableModel {
  static final int ID = 0;
  static final int METHOD = 1;
  static final int HOST = 2;
  static final int ENDPOINT = 3;
  static final int FAMILY = 4;
  static final int STATUS = 5;
  static final int FINDINGS = 6;
  static final int SEVERITY = 7;
  static final int DURATION = 8;

  private static final String[] COLUMNS = {
    "#", "Method", "Host", "Endpoint", "Family", "Status", "Findings", "Severity", "Duration"
  };

  /** A job plus what only the tab knows about it: display order, picked family and timing. */
  private static final class Entry {
    private final int number;
    private AnalysisJob job;
    private String chosenFamily;
    private long busySince;
    private Long lastDurationMillis;

    private Entry(int number, AnalysisJob job) {
      this.number = number;
      this.job = job;
    }
  }

  private final List<Entry> entries = new ArrayList<>();
  private final Map<String, Entry> byId = new HashMap<>();
  private final int[] kindCounts = new int[JobSummary.StatusKind.values().length];
  private int findingsTotal;
  private int nextNumber = 1;

  /** Keeps the per-state and finding counters in step with one job entering or leaving. */
  private void count(AnalysisJob job, int sign) {
    kindCounts[JobSummary.statusKind(job.status()).ordinal()] += sign;
    Integer findings = JobSummary.findingCount(job);
    if (findings != null) findingsTotal += sign * findings;
  }

  private void forget(int row) {
    Entry entry = entries.remove(row);
    byId.remove(entry.job.id());
    count(entry.job, -1);
    fireTableRowsDeleted(row, row);
  }

  public String add(AnalysisJob job) {
    FindingTableModel.requireEdt();
    String evicted = null;
    if (entries.size() >= 1000) {
      for (int i = 0; i < entries.size(); i++) {
        var status = entries.get(i).job.status();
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
            || status == model.AnalysisStatus.AUTHENTICATION_COMPLETED
            || status == model.AnalysisStatus.AUTHENTICATION_FAILED
            || status == model.AnalysisStatus.AUTHENTICATION_ACTIVE_COMPLETED
            || status == model.AnalysisStatus.AUTHENTICATION_ACTIVE_FAILED
            || status == model.AnalysisStatus.AUTHENTICATION_CONFIRMED
            || status == model.AnalysisStatus.WAITING_CONFIRMATION) {
          evicted = entries.get(i).job.id();
          forget(i);
          break;
        }
      }
    }
    var entry = new Entry(nextNumber++, job);
    if (JobSummary.busy(job.status())) entry.busySince = System.nanoTime();
    entries.add(entry);
    byId.put(job.id(), entry);
    count(job, 1);
    fireTableRowsInserted(entries.size() - 1, entries.size() - 1);
    return evicted;
  }

  /**
   * Replaces the snapshot of a known job and repaints its row. Returns false, and fires nothing,
   * when the job is unknown or the snapshot equals the one already held, as it does for a poll that
   * brought no news.
   */
  public boolean update(AnalysisJob job) {
    FindingTableModel.requireEdt();
    Entry entry = byId.get(job.id());
    if (entry == null || entry.job.equals(job)) return false;
    boolean wasBusy = JobSummary.busy(entry.job.status());
    boolean isBusy = JobSummary.busy(job.status());
    if (!wasBusy && isBusy) entry.busySince = System.nanoTime();
    if (wasBusy && !isBusy)
      entry.lastDurationMillis = (System.nanoTime() - entry.busySince) / 1_000_000;
    count(entry.job, -1);
    entry.job = job;
    count(job, 1);
    int row = entries.indexOf(entry);
    fireTableRowsUpdated(row, row);
    return true;
  }

  public void clear() {
    FindingTableModel.requireEdt();
    if (entries.isEmpty()) return;
    entries.clear();
    byId.clear();
    java.util.Arrays.fill(kindCounts, 0);
    findingsTotal = 0;
    fireTableDataChanged();
  }

  public boolean remove(String id) {
    FindingTableModel.requireEdt();
    Entry entry = byId.get(id);
    if (entry == null) return false;
    forget(entries.indexOf(entry));
    return true;
  }

  public List<String> ids() {
    FindingTableModel.requireEdt();
    return entries.stream().map(entry -> entry.job.id()).toList();
  }

  public AnalysisJob rowAt(int row) {
    return entries.get(row).job;
  }

  /** Records the family the user picked, for families the job itself does not name. */
  void setChosenFamily(String id, String family) {
    FindingTableModel.requireEdt();
    Entry entry = byId.get(id);
    if (entry == null || java.util.Objects.equals(entry.chosenFamily, family)) return;
    entry.chosenFamily = family;
    int row = entries.indexOf(entry);
    fireTableRowsUpdated(row, row);
  }

  String familyKeyAt(int row) {
    var entry = entries.get(row);
    return JobSummary.familyKey(entry.job, entry.chosenFamily);
  }

  String familyKey(AnalysisJob job) {
    Entry entry = byId.get(job.id());
    return JobSummary.familyKey(job, entry == null ? null : entry.chosenFamily);
  }

  /** Wall time of the last backend operation as seen by the tab; null while none finished. */
  Long lastDurationMillis(AnalysisJob job) {
    Entry entry = byId.get(job.id());
    return entry == null ? null : entry.lastDurationMillis;
  }

  /** Current snapshot of a job, or null when it is not in the table. */
  AnalysisJob jobById(String id) {
    Entry entry = byId.get(id);
    return entry == null ? null : entry.job;
  }

  int countByKind(JobSummary.StatusKind kind) {
    return kindCounts[kind.ordinal()];
  }

  int totalFindings() {
    return findingsTotal;
  }

  @Override
  public int getRowCount() {
    return entries.size();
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
    return switch (column) {
      case ID, FINDINGS -> Integer.class;
      case SEVERITY -> JobSummary.Severity.class;
      case DURATION -> Long.class;
      default -> String.class;
    };
  }

  @Override
  public Object getValueAt(int row, int column) {
    var entry = entries.get(row);
    var job = entry.job;
    return switch (column) {
      case ID -> entry.number;
      case METHOD -> job.method();
      case HOST -> JobSummary.host(job.url());
      case ENDPOINT -> JobSummary.endpoint(job.url());
      case FAMILY -> {
        String family = JobSummary.familyKey(job, entry.chosenFamily);
        yield family == null ? "" : JobSummary.familyLabel(family);
      }
      case STATUS ->
          JobSummary.verification(job) == JobSummary.Verification.CONFIRMED
              ? "Confirmed · " + JobSummary.statusLabel(job.status())
              : JobSummary.statusLabel(job.status());
      case FINDINGS -> JobSummary.findingCount(job);
      case SEVERITY -> JobSummary.topSeverity(job);
      case DURATION -> entry.lastDurationMillis;
      default -> throw new IndexOutOfBoundsException(column);
    };
  }
}

package ui;

import java.awt.BorderLayout;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.*;
import model.AnalysisJob;

public final class InfiniteMonkeyTab extends JPanel {
  private final AnalysisTableModel jobs = new AnalysisTableModel();
  private final JTable table = new JTable(jobs);
  private final DefaultListModel<String> findingNames = new DefaultListModel<>();
  private final JList<String> findings = new JList<>(findingNames);
  private final FindingDetailPanel details = new FindingDetailPanel();
  private final JLabel status =
      new JLabel("Select HTTP History rows, then Send to Infinite Monkey.");
  private final AtomicBoolean closed = new AtomicBoolean();
  private AnalysisJob selected;

  public InfiniteMonkeyTab() {
    super(new BorderLayout(8, 8));
    FindingTableModel.requireEdt();
    setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
    add(new JLabel("Infinite Monkey v0.0"), BorderLayout.NORTH);
    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    table.setAutoCreateRowSorter(true);
    table.setFillsViewportHeight(true);
    var renderer = new javax.swing.table.DefaultTableCellRenderer();
    renderer.putClientProperty("html.disable", true);
    table.setDefaultRenderer(Object.class, renderer);
    var listRenderer = new DefaultListCellRenderer();
    listRenderer.putClientProperty("html.disable", true);
    findings.setCellRenderer(listRenderer);
    table.getColumnModel().getColumn(1).setPreferredWidth(450);
    table
        .getSelectionModel()
        .addListSelectionListener(
            e -> {
              if (!e.getValueIsAdjusting()) refreshSelection();
            });
    findings.addListSelectionListener(
        e -> {
          if (!e.getValueIsAdjusting() && selected != null && selected.result() != null) {
            int index = findings.getSelectedIndex();
            if (index >= 0 && index < selected.result().findings().size())
              details.showFinding(
                  new FindingTableModel.Row(
                      selected.method(), selected.url(), selected.result().findings().get(index)));
          }
        });
    var resultPanel =
        new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(findings), details);
    resultPanel.setResizeWeight(0.25);
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), resultPanel);
    split.setResizeWeight(0.5);
    add(split, BorderLayout.CENTER);
    add(status, BorderLayout.SOUTH);
  }

  public void addJob(AnalysisJob job) {
    onEdt(() -> jobs.add(job));
  }

  public void updateJob(AnalysisJob job) {
    onEdt(
        () -> {
          jobs.update(job);
          if (selected != null && selected.id().equals(job.id())) refreshSelection();
        });
  }

  private void refreshSelection() {
    int view = table.getSelectedRow();
    selected = view < 0 ? null : jobs.rowAt(table.convertRowIndexToModel(view));
    findingNames.clear();
    if (selected == null) {
      details.showMessage("Select an analysis job.");
      return;
    }
    if (selected.errorMessage() != null) {
      details.showMessage("Failed: " + selected.errorMessage());
      return;
    }
    if (selected.result() == null) {
      details.showMessage("Status: " + selected.status());
      return;
    }
    for (var finding : selected.result().findings())
      findingNames.addElement(finding.severity() + " | " + finding.weakness());
    if (findingNames.isEmpty())
      details.showMessage(
          "Completed. No findings from the checks performed; this is not a guarantee of safety.");
    else findings.setSelectedIndex(0);
  }

  public void showStatus(String message) {
    onEdt(() -> status.setText(message));
  }

  public void close() {
    closed.set(true);
  }

  private void onEdt(Runnable action) {
    if (closed.get()) return;
    Runnable guarded =
        () -> {
          if (!closed.get()) action.run();
        };
    if (SwingUtilities.isEventDispatchThread()) guarded.run();
    else SwingUtilities.invokeLater(guarded);
  }
}

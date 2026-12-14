package ui;

import burp.api.montoya.ui.UserInterface;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.HierarchyEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import javax.swing.*;
import javax.swing.table.TableRowSorter;
import model.AnalysisJob;
import model.PreliminarySelection;

/**
 * The suite tab: a toolbar, the transaction table and a tabbed detail area for the selected
 * transaction. It renders job snapshots and forwards user actions; analysis, verification and
 * network traffic stay in the service and the backend.
 */
public final class InfiniteMonkeyTab extends JPanel {
  private static final String IDLE_STATUS =
      "Select HTTP History rows, then Send to Infinite Monkey.";

  private final AnalysisTableModel jobs = new AnalysisTableModel();
  private final EmptyStateTable table = new EmptyStateTable(jobs);
  private final TableRowSorter<AnalysisTableModel> sorter = new TableRowSorter<>(jobs);
  private final WorkbenchToolbar toolbar = new WorkbenchToolbar();
  private final OverviewPanel overview = new OverviewPanel();
  private final HttpMessageView requestView =
      new HttpMessageView(false, "No request text was captured for this transaction.");
  private final HttpMessageView responseView =
      new HttpMessageView(true, "No response was captured for this request.");
  private final TechnologyPanel technologyPanel = new TechnologyPanel();
  private final PreliminaryPanel preliminaryPanel = new PreliminaryPanel();
  private final BehaviorPanel behaviorPanel = new BehaviorPanel();
  private final BugBoundaryPanel boundaryPanel = new BugBoundaryPanel();
  private final FindingsPanel findingsPanel = new FindingsPanel();
  private final KnowledgePanel knowledgePanel = new KnowledgePanel();
  private final ActiveTestPanel activePanel = new ActiveTestPanel();
  private final ReportPanel reportPanel = new ReportPanel();
  private final JTabbedPane detailTabs = new JTabbedPane();
  private final StatusBar statusBar = new StatusBar(IDLE_STATUS);
  private final JMenuItem deleteSelectedItem = new JMenuItem("Delete selected");
  private final JMenuItem runTestItem = new JMenuItem("Run Security Test...");
  private final JMenuItem copyUrlItem = new JMenuItem("Copy URL");
  private final JobCells.Toned statusCell =
      new JobCells.Toned("") {
        @Override
        protected Color ink(UiPalette palette, JTable table, Object value, int row) {
          var job = jobs.rowAt(table.convertRowIndexToModel(row));
          return Tones.status(palette, JobSummary.statusKind(job.status()));
        }
      };
  private final JobCells.Toned severityCell =
      new JobCells.Toned("") {
        @Override
        protected Color ink(UiPalette palette, JTable table, Object value, int row) {
          return value instanceof JobSummary.Severity severity
              ? Tones.severity(palette, severity)
              : null;
        }
      };
  private final BooleanSupplier confirmHistoryDeletion;
  private final AtomicBoolean closed = new AtomicBoolean();
  private final Map<String, AnalysisJob> pendingUpdates = new ConcurrentHashMap<>();
  private volatile Consumer<List<String>> jobDeletionListener = ignored -> {};
  private volatile BiConsumer<String, JobAction> jobActionListener = (id, action) -> {};
  private volatile BiConsumer<String, String> activeRunListener = (id, candidateId) -> {};
  private volatile BooleanSupplier confirmOverride;
  private volatile Function<AnalysisJob, List<JobAction>> securityTestChooser =
      job -> SecurityTestDialog.choose(this, job);
  private volatile UnaryOperator<String> jobDuplicator = id -> null;
  private volatile BiConsumer<String, PreliminarySelection> preliminaryListener =
      (id, selection) -> {};
  private AnalysisJob selected;
  private Timer themeTimer;
  private UiPalette palette = UiPalette.LIGHT;
  private UiFonts fonts = UiFonts.DEFAULT;
  private WorkbenchToolbar.Backend backendState = WorkbenchToolbar.Backend.NOT_CONTACTED;
  private String backendMode;
  private String backendUrl;
  private Duration requestTimeout;
  private int maxBodyBytes;

  public InfiniteMonkeyTab() {
    this(null);
  }

  InfiniteMonkeyTab(BooleanSupplier confirmHistoryDeletion) {
    super(new BorderLayout(0, 0));
    FindingTableModel.requireEdt();
    this.confirmHistoryDeletion = confirmHistoryDeletion;
    add(toolbar, BorderLayout.NORTH);
    toolbar.runTestButton().addActionListener(ignored -> runSecurityTest());
    toolbar
        .cancelButton()
        .addActionListener(
            ignored -> {
              if (preliminaryPanel.cancelEnabled()) preliminaryPanel.cancel();
              else activePanel.cancel();
            });
    toolbar.clearButton().addActionListener(ignored -> deleteSelectedJob());
    toolbar.clearHistoryButton().addActionListener(ignored -> clearHistory());
    toolbar.settingsButton().addActionListener(ignored -> showSettings());
    toolbar.setFilterListener(this::applyFilters);

    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    // A confirmed vulnerability stands out from rows that are only suspected.
    table.setRowEmphasis(row -> isConfirmed(jobs.rowAt(row)) ? palette.danger() : null);
    table.setRowSorter(sorter);
    table.setFillsViewportHeight(true);
    table.setShowGrid(false);
    table.setIntercellSpacing(new Dimension(0, 0));
    table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
    var rowMenu = new JPopupMenu();
    runTestItem.addActionListener(ignored -> runSecurityTest());
    copyUrlItem.addActionListener(ignored -> copySelectedUrl());
    deleteSelectedItem.addActionListener(ignored -> deleteSelectedJob());
    rowMenu.add(runTestItem);
    rowMenu.add(copyUrlItem);
    rowMenu.addSeparator();
    rowMenu.add(deleteSelectedItem);
    table.setComponentPopupMenu(rowMenu);
    // Delete removes the selected transaction; Enter opens the test chooser when one can start.
    bindKey(
        table, KeyStroke.getKeyStroke(KeyEvent.VK_DELETE, 0), "delete", this::deleteSelectedJob);
    bindKey(table, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "runTest", this::runSecurityTest);
    table.addMouseListener(
        new MouseAdapter() {
          @Override
          public void mousePressed(MouseEvent event) {
            selectPopupRow(event);
          }

          @Override
          public void mouseReleased(MouseEvent event) {
            selectPopupRow(event);
          }
        });
    table.setDefaultRenderer(Object.class, new JobCells.Text());
    table.setDefaultRenderer(String.class, new JobCells.Text());
    var columns = table.getColumnModel();
    columns.getColumn(AnalysisTableModel.ID).setCellRenderer(new JobCells.Number(""));
    columns.getColumn(AnalysisTableModel.FINDINGS).setCellRenderer(new JobCells.Number(""));
    columns.getColumn(AnalysisTableModel.STATUS).setCellRenderer(statusCell);
    columns.getColumn(AnalysisTableModel.SEVERITY).setCellRenderer(severityCell);
    columns.getColumn(AnalysisTableModel.DURATION).setCellRenderer(new JobCells.Duration());
    int[] widths = {46, 70, 170, 420, 200, 210, 70, 90, 80};
    for (int column = 0; column < widths.length; column++)
      columns.getColumn(column).setPreferredWidth(widths[column]);
    columns.getColumn(AnalysisTableModel.ID).setMaxWidth(70);
    table
        .getSelectionModel()
        .addListSelectionListener(
            e -> {
              if (!e.getValueIsAdjusting()) refreshSelection();
            });

    detailTabs.addTab("Overview", overview);
    detailTabs.addTab("Request", requestView);
    detailTabs.addTab("Response", responseView);
    detailTabs.addTab("Technology", technologyPanel);
    detailTabs.addTab("Preliminary Test", preliminaryPanel);
    detailTabs.addTab("Behavioral Analysis", behaviorPanel);
    detailTabs.addTab("Security Test Planner", boundaryPanel);
    detailTabs.addTab("Analysis", findingsPanel);
    detailTabs.addTab("Knowledge / RAG", knowledgePanel);
    detailTabs.addTab("Active Test", activePanel);
    detailTabs.addTab("Report", reportPanel);
    boundaryPanel.setActionListener(this::performJobAction);
    activePanel.setActionListener(this::performJobAction);
    activePanel.setRunListener((id, candidateId) -> activeRunListener.accept(id, candidateId));
    activePanel.setStateListener(this::refreshCancelButton);
    preliminaryPanel.setRunListener((id, selection) -> preliminaryListener.accept(id, selection));
    preliminaryPanel.setCancelListener(
        () -> {
          if (selected != null)
            jobActionListener.accept(selected.id(), JobAction.CANCEL_PRELIMINARY);
        });
    behaviorPanel.setChooseListener(this::runSecurityTest);
    reportPanel.setStatusListener(statusBar::setMessage);
    var tableScroll = new JScrollPane(table);
    tableScroll.setMinimumSize(new Dimension(200, 80));
    detailTabs.setMinimumSize(new Dimension(200, 160));
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailTabs);
    split.setResizeWeight(0.32);
    // An explicit divider keeps layout from measuring every detail tab's preferred size each time.
    split.setDividerLocation(260);
    split.setContinuousLayout(true);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);
    add(statusBar, BorderLayout.SOUTH);
    applyAppearance(palette, fonts);
    toolbar.showBackend(backendState, backendMode, backendUrl);
    showEmptyWorkspace();
    refreshTableState();
  }

  /** Montoya exposes the current theme, so check it while the suite tab is showing. */
  public void followBurpTheme(UserInterface ui) {
    FindingTableModel.requireEdt();
    ui.applyThemeToComponent(this);
    requestView.attachBurpEditor(ui);
    responseView.attachBurpEditor(ui);
    applyAppearance(UiPalette.fromLookAndFeel(ui.currentTheme()), UiFonts.fromBurp(ui));
    Runnable refreshTheme =
        () -> {
          UiPalette current = UiPalette.fromLookAndFeel(ui.currentTheme());
          UiFonts currentFonts = UiFonts.fromBurp(ui);
          if (!current.equals(palette) || !currentFonts.equals(fonts)) {
            ui.applyThemeToComponent(this);
            applyAppearance(current, currentFonts);
          }
        };
    themeTimer =
        new Timer(
            400,
            event -> {
              if (!closed.get() && isShowing()) refreshTheme.run();
            });
    addHierarchyListener(
        event -> {
          if ((event.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) == 0) return;
          if (isShowing() && !closed.get()) {
            refreshTheme.run();
            themeTimer.start();
          } else {
            themeTimer.stop();
          }
        });
    if (isShowing()) themeTimer.start();
  }

  private void applyAppearance(UiPalette palette, UiFonts fonts) {
    FindingTableModel.requireEdt();
    this.palette = palette;
    this.fonts = fonts;
    Font display = fonts.display();
    UiFonts.applyDisplayFont(this, display);
    JobCells.styleHeader(table, display);
    table.setRowHeight(getFontMetrics(display).getHeight() + 8);
    setBackground(palette.background());
    table.applyPalette(palette);
    statusCell.applyPalette(palette);
    severityCell.applyPalette(palette);
    toolbar.applyAppearance(palette, fonts);
    statusBar.applyAppearance(palette);
    overview.applyAppearance(palette, fonts);
    requestView.applyAppearance(palette, fonts);
    responseView.applyAppearance(palette, fonts);
    technologyPanel.applyAppearance(palette, fonts);
    preliminaryPanel.applyAppearance(palette, fonts);
    behaviorPanel.applyAppearance(palette, fonts);
    boundaryPanel.applyAppearance(palette, fonts);
    findingsPanel.applyAppearance(palette, fonts);
    knowledgePanel.applyAppearance(palette, fonts);
    activePanel.applyAppearance(palette, fonts);
    reportPanel.applyAppearance(palette, fonts);
    revalidate();
    repaint();
  }

  public void addJob(AnalysisJob job) {
    onEdt(
        () -> {
          String evicted = jobs.add(job);
          if (evicted != null) jobDeletionListener.accept(List.of(evicted));
          noteBackend(job);
          refreshTableState();
          selectIfNothingSelected(job);
        });
  }

  /** A new transaction is selected only when no row is, so it never takes over a selection. */
  private void selectIfNothingSelected(AnalysisJob job) {
    if (table.getSelectedRow() >= 0) return;
    for (int view = table.getRowCount() - 1; view >= 0; view--) {
      if (jobs.rowAt(table.convertRowIndexToModel(view)).id().equals(job.id())) {
        table.setRowSelectionInterval(view, view);
        table.scrollRectToVisible(table.getCellRect(view, 0, true));
        return;
      }
    }
  }

  /** True once a verification step has confirmed a vulnerability for this job. */
  public static boolean isConfirmed(AnalysisJob job) {
    return JobSummary.verification(job) == JobSummary.Verification.CONFIRMED;
  }

  public void setJobDeletionListener(Consumer<List<String>> listener) {
    jobDeletionListener = listener;
  }

  public void setJobActionListener(BiConsumer<String, JobAction> listener) {
    jobActionListener = listener;
  }

  public void setActiveRunListener(BiConsumer<String, String> listener) {
    activeRunListener = listener;
  }

  public String victimObjectReference() {
    return "";
  }

  public String victimMarker() {
    return "";
  }

  public void setOverrideConfirmation(BooleanSupplier confirmation) {
    confirmOverride = confirmation;
    activePanel.setConfirmOverride(confirmation);
  }

  /** Receives the job id and the selection once the user confirmed a preliminary test run. */
  public void setPreliminaryListener(BiConsumer<String, PreliminarySelection> listener) {
    preliminaryListener = listener;
  }

  /** Replaces the preliminary-test confirmation dialog; used by tests. */
  void setPreliminaryConfirmation(java.util.function.Predicate<String> confirmation) {
    preliminaryPanel.setConfirmation(confirmation);
  }

  private void refreshCancelButton() {
    toolbar
        .cancelButton()
        .setEnabled(
            selected != null
                && (activePanel.cancelEnabled() || preliminaryPanel.cancelEnabled()));
  }

  void setSecurityTestChooser(Function<AnalysisJob, JobAction> chooser) {
    setSecurityTestsChooser(
        job -> {
          JobAction action = chooser.apply(job);
          return action == null ? List.of() : List.of(action);
        });
  }

  void setSecurityTestsChooser(Function<AnalysisJob, List<JobAction>> chooser) {
    securityTestChooser = chooser;
  }

  /**
   * Supplies a copy of a waiting job as a new row and returns its id, or null when no copy can be
   * made. Running several tests on one request gives each test after the first its own copy.
   */
  public void setJobDuplicator(UnaryOperator<String> duplicator) {
    jobDuplicator = duplicator;
  }

  /** Connection values the extension loaded, shown read-only in Settings. */
  public void setConnectionInfo(String backendUrl, Duration requestTimeout, int maxBodyBytes) {
    onEdt(
        () -> {
          this.backendUrl = backendUrl;
          this.requestTimeout = requestTimeout;
          this.maxBodyBytes = maxBodyBytes;
          toolbar.showBackend(backendState, backendMode, backendUrl);
        });
  }

  private void runSecurityTest() {
    FindingTableModel.requireEdt();
    AnalysisJob job = selected;
    if (job == null || !SecurityTestDialog.isSecurityTestRunnable(job)) return;
    List<JobAction> chosen = securityTestChooser.apply(job);
    if (chosen == null || chosen.isEmpty()) return;
    if (selected == null || !selected.id().equals(job.id())) return;
    var actions = new ArrayList<JobAction>();
    for (JobAction action : chosen) if (confirmJobAction(action)) actions.add(action);
    if (actions.isEmpty()) return;
    // A job runs one test, so every further test gets its own copy of the waiting job. The copies
    // are taken before the first test starts and moves this job out of its waiting state.
    var targets = new ArrayList<String>();
    targets.add(job.id());
    while (targets.size() < actions.size()) {
      String copy = jobDuplicator.apply(job.id());
      if (copy == null) break;
      targets.add(copy);
    }
    for (int index = 0; index < targets.size(); index++)
      startJobAction(targets.get(index), actions.get(index));
    if (targets.size() < actions.size())
      statusBar.setMessage(
          "Started " + targets.size() + " of " + actions.size() + " selected tests.");
    else if (actions.size() > 1)
      statusBar.setMessage(
          "Started " + actions.size() + " tests for this request, one row each.");
  }

  private void performJobAction(JobAction action) {
    FindingTableModel.requireEdt();
    if (selected == null || !confirmJobAction(action)) return;
    startJobAction(selected.id(), action);
  }

  /** Asks for the confirmation an action needs; true when none is needed or it was given. */
  private boolean confirmJobAction(JobAction action) {
    // The override question covers a test nothing pointed to; a preliminary test that
    // recommends XSS has already given the reason to run it.
    if (action == JobAction.ANALYZE_XSS_ANYWAY
        && !"recommended".equals(SecurityTestDialog.recommendedPriorities(selected).get("xss"))) {
      boolean confirmed;
      if (confirmOverride != null) confirmed = confirmOverride.getAsBoolean();
      else
        confirmed =
            JOptionPane.showConfirmDialog(
                    this,
                    selected.status() == model.AnalysisStatus.TRIAGE_FAILED
                        ? "Security Test Planner triage failed or is unavailable. Run XSS analysis"
                            + " manually anyway?"
                        : "Triage did not strongly suggest XSS. Run XSS analysis manually anyway?",
                    "Confirm manual XSS analysis",
                    JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.WARNING_MESSAGE)
                == JOptionPane.OK_OPTION;
      if (!confirmed) return false;
    }
    if (action == JobAction.PROBE_SQL_INJECTION || action == JobAction.PROBE_NOSQL_INJECTION) {
      if (confirmOverride != null) return confirmOverride.getAsBoolean();
      String test =
          action == JobAction.PROBE_SQL_INJECTION ? "SQL Injection" : "NoSQL Injection";
      return JOptionPane.showConfirmDialog(
              this,
              "Send the specialised "
                  + test
                  + " probes to this target?\n\nTarget: "
                  + selected.method()
                  + " "
                  + selected.url()
                  + "\nRequests: up to "
                  + SecurityTestDialog.PROBE_BUDGET
                  + "\n\nThe probes change one input at a time: quotes, a true/false condition"
                  + " pair"
                  + (action == JobAction.PROBE_SQL_INJECTION
                      ? " and, when nothing else reacts, a 3-second sleep with a zero-delay"
                          + " control."
                      : " and an operator pair ($ne against $eq).")
                  + " They read nothing and write nothing by themselves, but a replayed request"
                  + " can still change data on the target. Continue only for labs or targets you"
                  + " are allowed to test.",
              "Confirm " + test + " probes",
              JOptionPane.OK_CANCEL_OPTION,
              JOptionPane.WARNING_MESSAGE)
          == JOptionPane.OK_OPTION;
    }
    return action != JobAction.RUN_BYPASS_LOOP || activePanel.confirmActivePayload(selected);
  }

  private void startJobAction(String id, JobAction action) {
    String family = familyFor(action);
    if (family != null) jobs.setChosenFamily(id, family);
    jobActionListener.accept(id, action);
  }

  /** Family started by a chooser action, for jobs that do not name their family themselves. */
  private static String familyFor(JobAction action) {
    return switch (action) {
      case RUN_XSS, ANALYZE_XSS_ANYWAY, RETRY_XSS -> "xss";
      case RUN_SSTI -> "ssti";
      case RUN_SQL_INJECTION, PROBE_SQL_INJECTION -> "sql_injection";
      case RUN_NOSQL_INJECTION, PROBE_NOSQL_INJECTION -> "nosql_injection";
      case RUN_MFA -> "mfa";
      case RUN_PASSWORD_RESET -> "password_reset";
      case RUN_VERTICAL_ACCESS_CONTROL -> "vertical_access_control";
      default -> null;
    };
  }

  /**
   * Applies a new snapshot. Calls from a worker thread are queued, and a burst for the same job
   * collapses to its newest snapshot, so frequent polling does not flood the event thread.
   */
  public void updateJob(AnalysisJob job) {
    if (closed.get()) return;
    if (SwingUtilities.isEventDispatchThread()) {
      // A snapshot produced on the EDT is newer than anything still queued for the same job.
      pendingUpdates.remove(job.id());
      applyUpdate(job);
      return;
    }
    pendingUpdates.put(job.id(), job);
    SwingUtilities.invokeLater(
        () -> {
          AnalysisJob latest = pendingUpdates.remove(job.id());
          if (latest != null && !closed.get()) applyUpdate(latest);
        });
  }

  private void applyUpdate(AnalysisJob job) {
    AnalysisJob before = jobs.jobById(job.id());
    noteBackend(job);
    // A poll that brought no change touches neither the table nor the detail tabs.
    if (!jobs.update(job)) return;
    refreshTableState();
    if (selected == null || !selected.id().equals(job.id())) return;
    refreshSelection();
    if (before != null && selected != null) followProgress(before, selected);
  }

  /**
   * When the selected transaction finishes a step while one of the two launch tabs is showing,
   * moves to the tab that holds the next step: Active Test once a plan is ready, Analysis once
   * findings arrive. Any other tab is left alone.
   */
  private void followProgress(AnalysisJob before, AnalysisJob now) {
    String showing = detailTabs.getTitleAt(detailTabs.getSelectedIndex());
    // A finished preliminary test leads to what it observed, when the user is watching it run.
    if ("Preliminary Test".equals(showing)
        && before.status() == model.AnalysisStatus.PRELIMINARY_RUNNING
        && now.status() != model.AnalysisStatus.PRELIMINARY_RUNNING
        && now.preliminary() != null
        && now.preliminary().run() != null
        && now.preliminary().error() == null
        && List.of("COMPLETED", "STOPPED_BY_LIMIT").contains(now.preliminary().run().state())) {
      detailTabs.setSelectedIndex(detailTabs.indexOfTab("Behavioral Analysis"));
      return;
    }
    if (!"Overview".equals(showing) && !"Security Test Planner".equals(showing)) return;
    if (!JobSummary.busy(before.status()) || JobSummary.busy(now.status())) return;
    // Triage just finished: the next step is choosing inputs, so show where that happens.
    if (before.status() != model.AnalysisStatus.PRELIMINARY_RUNNING
        && now.status() == model.AnalysisStatus.WAITING_CONFIRMATION
        && now.preliminary() != null
        && now.preliminary().surface() != null
        && now.preliminary().run() == null
        && now.preliminary().surface().inputs() != null
        && now.preliminary().surface().inputs().stream().anyMatch(input -> input.testable())) {
      detailTabs.setSelectedIndex(detailTabs.indexOfTab("Preliminary Test"));
      return;
    }
    String target = null;
    switch (now.status()) {
      case ACTIVE_READY, AUTHENTICATION_ACTIVE_READY, AUTHORIZATION_ACTIVE_READY ->
          target = "Active Test";
      case ACTIVE_COMPLETED,
          ACTIVE_FAILED,
          ACTIVE_CANCELLED,
          AUTHENTICATION_ACTIVE_COMPLETED,
          AUTHORIZATION_ACTIVE_COMPLETED ->
          target = "Active Test";
      default -> {
        Integer count = JobSummary.findingCount(now);
        if (count != null && count > 0 && JobSummary.findingCount(before) == null)
          target = "Analysis";
      }
    }
    if (target != null) detailTabs.setSelectedIndex(detailTabs.indexOfTab(target));
  }

  /**
   * Remembers what the last finished exchange said about the backend. A local failure such as an
   * oversized body says nothing about it, so only the transport error message counts as a failure.
   */
  private void noteBackend(AnalysisJob job) {
    var kind = JobSummary.statusKind(job.status());
    if (kind == JobSummary.StatusKind.BUSY) return;
    String error = JobSummary.firstError(job);
    if (kind == JobSummary.StatusKind.FAILED) {
      if (error != null && error.contains("Backend unavailable"))
        backendState = WorkbenchToolbar.Backend.LAST_REQUEST_FAILED;
    } else if (job.triage() != null) {
      backendState = WorkbenchToolbar.Backend.CONNECTED;
      backendMode = JobSummary.backendMode(job);
    }
    toolbar.showBackend(backendState, backendMode, backendUrl);
  }

  private void refreshSelection() {
    int view = table.getSelectedRow();
    selected = view < 0 ? null : jobs.rowAt(table.convertRowIndexToModel(view));
    if (selected == null) {
      showEmptyWorkspace();
      return;
    }
    String family = jobs.familyKey(selected);
    boolean canChoose = BugBoundaryPanel.canChooseTest(selected);
    toolbar.clearButton().setEnabled(true);
    deleteSelectedItem.setEnabled(true);
    copyUrlItem.setEnabled(true);
    toolbar.runTestButton().setEnabled(canChoose);
    runTestItem.setEnabled(canChoose);
    overview.showJob(selected, family, jobs.lastDurationMillis(selected));
    requestView.showMessage(selected.requestText());
    responseView.showMessage(selected.responseText());
    technologyPanel.showTechnologies(
        selected.triage() != null
            ? selected.triage().technologies()
            : selected.result() == null ? null : selected.result().technologies());
    preliminaryPanel.showJob(selected);
    behaviorPanel.showJob(selected);
    boundaryPanel.showJob(selected);
    findingsPanel.showJob(selected, family);
    knowledgePanel.showJob(selected);
    activePanel.setChosenFamily(family);
    activePanel.showJob(selected);
    reportPanel.showJob(selected, family);
    refreshCancelButton();
    statusBar.setMessage(statusLine(selected, family));
  }

  private static String statusLine(AnalysisJob job, String family) {
    if (job.errorMessage() != null)
      return "Selected transaction: " + JobSummary.statusLabel(job.status());
    boolean authorizationOnly =
        job.authorizationResult() != null
            && job.authenticationResult() == null
            && job.result() == null;
    boolean authenticationOnly = job.authenticationResult() != null && job.result() == null;
    if (authorizationOnly || authenticationOnly) {
      var hypotheses =
          authorizationOnly
              ? job.authorizationResult().hypotheses()
              : job.authenticationResult().hypotheses();
      int count = hypotheses == null ? 0 : hypotheses.size();
      return (authorizationOnly ? "Horizontal IDOR review: " : "Authentication analysis: ")
          + count
          + (count == 1 ? " hypothesis. " : " hypotheses. ")
          + (count == 0 ? "Nothing to verify." : hypothesisState(job));
    }
    var scope = job.result() == null ? null : job.result().analysisScope();
    if (scope == null) return "Selected transaction: " + JobSummary.statusLabel(job.status());
    return (family == null ? "XSS" : JobSummary.familyLabel(family))
        + " analysis: "
        + scope.analyzedCandidates()
        + " / "
        + scope.eligibleCandidates()
        + " candidates analyzed"
        + (scope.truncated()
            ? "; " + scope.omittedCandidates() + " omitted due to model-call budget."
            : ".");
  }

  /** A hypothesis needs verification until the job carries a confirmation result. */
  private static String hypothesisState(AnalysisJob job) {
    var verification = JobSummary.verification(job);
    return switch (verification) {
      case CONFIRMED, NOT_CONFIRMED -> verification.label() + ".";
      default -> "Needs verification.";
    };
  }

  /** Rows that pass the toolbar's text, family and status filters. */
  private void applyFilters() {
    FindingTableModel.requireEdt();
    if (!toolbar.filtering()) {
      sorter.setRowFilter(null);
    } else {
      String query = toolbar.query();
      String family = toolbar.familyFilter();
      var kind = toolbar.statusFilter();
      sorter.setRowFilter(
          new RowFilter<AnalysisTableModel, Integer>() {
            @Override
            public boolean include(Entry<? extends AnalysisTableModel, ? extends Integer> entry) {
              var model = entry.getModel();
              int row = entry.getIdentifier();
              var job = model.rowAt(row);
              if (kind != null && JobSummary.statusKind(job.status()) != kind) return false;
              if (family != null && !family.equals(JobSummary.familyLabel(model.familyKeyAt(row))))
                return false;
              if (query.isEmpty()) return true;
              return contains(job.method(), query)
                  || contains(job.url(), query)
                  || contains(JobSummary.statusLabel(job.status()), query)
                  || contains(JobSummary.familyLabel(model.familyKeyAt(row)), query);
            }
          });
    }
    refreshTableState();
  }

  private static boolean contains(String value, String query) {
    return value != null && value.toLowerCase(Locale.ROOT).contains(query);
  }

  /** Empty-state text, history button and counters, after rows or filters changed. */
  private void refreshTableState() {
    toolbar.clearHistoryButton().setEnabled(jobs.getRowCount() > 0);
    if (jobs.getRowCount() == 0)
      table.setEmptyState(
          "No transactions yet",
          "Right-click a request in Proxy or Repeater and choose Send to Infinite Monkey.");
    else
      table.setEmptyState(
          "No transactions match the current filters",
          "Clear the filter text or set both filters back to All.");
    statusBar.showCounters(
        jobs.getRowCount(),
        jobs.countByKind(JobSummary.StatusKind.BUSY),
        jobs.countByKind(JobSummary.StatusKind.NEEDS_ACTION),
        jobs.totalFindings());
  }

  private void showSettings() {
    JOptionPane.showMessageDialog(
        this, settingsPanel(), "Infinite Monkey settings", JOptionPane.PLAIN_MESSAGE);
  }

  /** Read-only connection values; the extension reads them from the environment when it loads. */
  JPanel settingsPanel() {
    var grid = new FactGrid(1);
    grid.applyAppearance(palette, fonts);
    grid.show(
        List.of(
            FactGrid.Fact.of("Backend URL", backendUrl == null ? "Not reported" : backendUrl),
            FactGrid.Fact.of(
                "Request timeout",
                requestTimeout == null ? "Not reported" : requestTimeout.toSeconds() + " seconds"),
            FactGrid.Fact.of(
                "Maximum body size",
                maxBodyBytes <= 0 ? "Not reported" : maxBodyBytes + " bytes per message"),
            FactGrid.Fact.of(
                "Backend analyzer mode",
                backendMode == null ? "Not reported until the first triage" : backendMode)));
    var note =
        new JLabel(
            "Set AI_BACKEND_URL, AI_REQUEST_TIMEOUT_SECONDS and AI_MAX_BODY_BYTES in Burp's"
                + " environment, then reload the extension.");
    note.putClientProperty("html.disable", true);
    note.setFont(fonts.display());
    note.setBorder(BorderFactory.createEmptyBorder(10, 0, 0, 0));
    var panel = new JPanel(new BorderLayout());
    panel.add(grid, BorderLayout.CENTER);
    panel.add(note, BorderLayout.SOUTH);
    return panel;
  }

  private static void bindKey(JComponent component, KeyStroke key, String name, Runnable action) {
    component.getInputMap(JComponent.WHEN_FOCUSED).put(key, name);
    component
        .getActionMap()
        .put(
            name,
            new AbstractAction() {
              @Override
              public void actionPerformed(java.awt.event.ActionEvent event) {
                action.run();
              }
            });
  }

  private void copySelectedUrl() {
    if (selected == null || selected.url() == null) return;
    try {
      Toolkit.getDefaultToolkit()
          .getSystemClipboard()
          .setContents(new StringSelection(selected.url()), null);
      statusBar.setMessage("URL copied.");
    } catch (RuntimeException e) {
      statusBar.setMessage("The clipboard is not available.");
    }
  }

  private void selectPopupRow(MouseEvent event) {
    if (!SwingUtilities.isRightMouseButton(event)) return;
    int row = table.rowAtPoint(event.getPoint());
    if (row < 0) table.clearSelection();
    else table.setRowSelectionInterval(row, row);
  }

  private void deleteSelectedJob() {
    FindingTableModel.requireEdt();
    if (selected == null) return;
    String id = selected.id();
    table.clearSelection();
    jobs.remove(id);
    preliminaryPanel.forget(List.of(id));
    jobDeletionListener.accept(List.of(id));
    refreshTableState();
    statusBar.setMessage("Selected job deleted.");
  }

  /** Neutral empty states; the tab never shows sample data in place of a real transaction. */
  private void showEmptyWorkspace() {
    selected = null;
    toolbar.clearButton().setEnabled(false);
    toolbar.runTestButton().setEnabled(false);
    runTestItem.setEnabled(false);
    copyUrlItem.setEnabled(false);
    deleteSelectedItem.setEnabled(false);
    overview.showJob(null, null, null);
    requestView.showNotice("Select a transaction to view its request.");
    responseView.showNotice("Select a transaction to view its response.");
    technologyPanel.showNotice("Select a transaction to view its technology signals.");
    preliminaryPanel.showJob(null);
    behaviorPanel.showJob(null);
    boundaryPanel.showJob(null);
    findingsPanel.showJob(null, null);
    knowledgePanel.showJob(null);
    activePanel.showJob(null);
    reportPanel.showJob(null, null);
    refreshCancelButton();
    statusBar.setMessage(
        jobs.getRowCount() == 0 ? IDLE_STATUS : "Select a transaction to see its details.");
  }

  private void clearHistory() {
    FindingTableModel.requireEdt();
    if (jobs.getRowCount() == 0) return;
    boolean confirmed;
    if (confirmHistoryDeletion != null) confirmed = confirmHistoryDeletion.getAsBoolean();
    else {
      Object[] options = {"Cancel", "Delete"};
      confirmed =
          JOptionPane.showOptionDialog(
                  this,
                  "Delete all Infinite Monkey history?\nThis action cannot be undone.",
                  "Clear History",
                  JOptionPane.DEFAULT_OPTION,
                  JOptionPane.WARNING_MESSAGE,
                  null,
                  options,
                  options[0])
              == 1;
    }
    if (!confirmed) return;
    List<String> ids = jobs.ids();
    jobs.clear();
    jobDeletionListener.accept(ids);
    table.clearSelection();
    showEmptyWorkspace();
    refreshTableState();
    statusBar.setMessage("History cleared.");
  }

  public void showStatus(String message) {
    onEdt(
        () -> {
          if (jobs.getRowCount() > 0) statusBar.setMessage(message);
        });
  }

  public void close() {
    if (!closed.compareAndSet(false, true)) return;
    pendingUpdates.clear();
    Runnable stopTimers =
        () -> {
          if (themeTimer != null) themeTimer.stop();
          toolbar.close();
        };
    if (SwingUtilities.isEventDispatchThread()) stopTimers.run();
    else SwingUtilities.invokeLater(stopTimers);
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

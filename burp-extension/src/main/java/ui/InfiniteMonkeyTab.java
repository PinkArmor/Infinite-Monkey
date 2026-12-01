package ui;

import burp.api.montoya.ui.UserInterface;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.event.HierarchyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Files;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import model.AnalysisJob;
import model.AuthenticationActiveCandidate;
import model.AuthenticationActiveEvidence;
import model.AuthenticationActivePlan;
import model.AuthenticationActiveRunResult;
import model.AuthorizationActiveCandidate;
import model.AuthorizationActivePlan;
import model.AuthorizationActiveRunResult;
import model.AuthorizationEvidence;
import model.AuthorizationHttpEvidence;
import model.AuthorizationVariant;
import model.BrowserVerificationResponse;
import model.BrowserVerificationSignal;
import model.CommandInjectionCandidate;
import model.XssActiveCandidate;
import model.XssBypassRun;
import model.XxeActiveCandidate;

public final class InfiniteMonkeyTab extends JPanel {
  private final AnalysisTableModel jobs = new AnalysisTableModel();
  private final EmptyStateTable table = new EmptyStateTable(jobs);
  private final DefaultListModel<String> findingNames = new DefaultListModel<>();
  private final JList<String> findings = new JList<>(findingNames);
  private final FindingDetailPanel details = new FindingDetailPanel();
  private final ThemedTextPane requestViewer = new ThemedTextPane();
  private final ThemedTextPane responseViewer = new ThemedTextPane();
  private final ThemedTextPane technologyViewer = new ThemedTextPane();
  private final ThemedTextPane activeViewer = new ThemedTextPane();
  private final JComboBox<Object> activeCandidateChooser = new JComboBox<>();
  private final JPanel header = new JPanel(new BorderLayout());
  private final JLabel title = new JLabel("Infinite Monkey");
  private final JLabel subtitle =
      new JLabel("RAG-assisted authentication, authorization and injection review");
  private final JPanel footer = new JPanel(new BorderLayout(7, 0));
  private final ActivitySpinner flowSpinner = new ActivitySpinner();
  private final JLabel flowLabel = new JLabel("Idle");
  private final JButton createActivePlanButton = new JButton("Create Active Plan");
  private final JButton runActiveAgentButton = new JButton("Run Active Agent");
  private final JButton runBypassLoopButton = new JButton("Try Bypass Payloads");
  private final JButton verifyInBrowserButton = new JButton("Confirm Execution");
  private final JButton cancelActiveButton = new JButton("Cancel Active");
  private final BugBoundaryPanel boundaryPanel = new BugBoundaryPanel();
  private final JTabbedPane detailTabs = new JTabbedPane();
  private final JButton clearHistoryButton = new JButton("Clear History");
  private final JButton exportReportButton = new JButton("Export Report");
  private final JButton clearButton = new JButton("Clear");
  private final JMenuItem deleteSelectedItem = new JMenuItem("Delete selected");
  private final BooleanSupplier confirmHistoryDeletion;
  private final JLabel status =
      new JLabel("Select HTTP History rows, then Send to Infinite Monkey.");
  private final JLabel workspaceMode = new JLabel("MOCKUP PREVIEW");
  private final AtomicBoolean closed = new AtomicBoolean();
  private volatile Consumer<List<String>> jobDeletionListener = ignored -> {};
  private volatile BiConsumer<String, JobAction> jobActionListener = (id, action) -> {};
  private volatile BiConsumer<String, String> activeRunListener = (id, candidateId) -> {};
  private volatile BooleanSupplier confirmOverride;
  private volatile Predicate<AnalysisJob> securityTestChooser =
      job -> SecurityTestDialog.choose(this, job);
  private AnalysisJob selected;
  private MockStage mockStage = MockStage.PREVIEW;
  private boolean mockRunCompleted;
  private Timer mockFlowTimer;
  private Timer themeTimer;
  private UiPalette palette = UiPalette.LIGHT;
  private UiFonts fonts = UiFonts.DEFAULT;

  private enum MockStage {
    PREVIEW,
    PLANNING,
    PLAN_READY,
    RUNNING,
    RUN_COMPLETE,
    CONFIRMING,
    CONFIRMED,
    BYPASS_RUNNING,
    BYPASS_READY,
    CANCELLED;

    private boolean isActive() {
      return this == PLANNING || this == RUNNING || this == CONFIRMING || this == BYPASS_RUNNING;
    }
  }

  public InfiniteMonkeyTab() {
    this(null);
  }

  InfiniteMonkeyTab(BooleanSupplier confirmHistoryDeletion) {
    super(new BorderLayout(9, 9));
    FindingTableModel.requireEdt();
    this.confirmHistoryDeletion = confirmHistoryDeletion;
    setBorder(BorderFactory.createEmptyBorder(9, 9, 9, 9));
    header.setBorder(BorderFactory.createEmptyBorder(11, 15, 11, 15));
    var brand = new JPanel();
    brand.setOpaque(false);
    brand.setLayout(new BoxLayout(brand, BoxLayout.Y_AXIS));
    brand.add(title);
    brand.add(subtitle);
    header.add(brand, BorderLayout.WEST);
    var actions = new JPanel();
    actions.setOpaque(false);
    actions.add(workspaceMode);
    clearButton.setEnabled(false);
    clearButton.addActionListener(ignored -> deleteSelectedJob());
    clearHistoryButton.setEnabled(false);
    clearHistoryButton.addActionListener(ignored -> clearHistory());
    actions.add(clearButton);
    actions.add(clearHistoryButton);
    header.add(actions, BorderLayout.EAST);
    add(header, BorderLayout.NORTH);
    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    table.setAutoCreateRowSorter(true);
    table.setFillsViewportHeight(true);
    table.setShowGrid(false);
    table.setIntercellSpacing(new Dimension(0, 0));
    var rowMenu = new JPopupMenu();
    deleteSelectedItem.addActionListener(ignored -> deleteSelectedJob());
    rowMenu.add(deleteSelectedItem);
    table.setComponentPopupMenu(rowMenu);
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
          if (!e.getValueIsAdjusting() && selected != null) {
            int index = findings.getSelectedIndex();
            if (selected.authorizationResult() != null
                && selected.authenticationResult() == null
                && selected.result() == null) {
              showAuthorizationDetail(index);
            } else if (selected.authenticationResult() != null && selected.result() == null) {
              showAuthenticationDetail(index);
            } else if (selected.result() != null
                && index >= 0
                && index < selected.result().findings().size()) {
              details.showFinding(
                  new FindingTableModel.Row(
                      selected.method(), selected.url(), selected.result().findings().get(index)),
                  selected.requestText(),
                  selected.responseText());
            }
          }
        });
    var resultPanel =
        new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(findings), details);
    resultPanel.setResizeWeight(0.25);
    detailTabs.addTab("Request", new JScrollPane(requestViewer));
    detailTabs.addTab("Response", new JScrollPane(responseViewer));
    detailTabs.addTab("Technology", new JScrollPane(technologyViewer));
    detailTabs.addTab("Security Test Planner", boundaryPanel);
    detailTabs.addTab("Analysis", resultPanel);
    detailTabs.addTab("Active Test", activePanel());
    boundaryPanel.setActionListener(this::performJobAction);
    boundaryPanel.setChooseTestListener(this::runSecurityTest);
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), detailTabs);
    split.setResizeWeight(0.5);
    add(split, BorderLayout.CENTER);
    exportReportButton.setEnabled(false);
    exportReportButton.addActionListener(ignored -> exportReport());
    footer.setBorder(BorderFactory.createEmptyBorder(6, 11, 6, 11));
    footer.add(status, BorderLayout.CENTER);
    footer.add(exportReportButton, BorderLayout.EAST);
    add(footer, BorderLayout.SOUTH);
    applyAppearance(palette, fonts);
    showPreviewWorkspace();
  }

  /** Montoya exposes the current theme, so check it while the suite tab is showing. */
  public void followBurpTheme(UserInterface ui) {
    FindingTableModel.requireEdt();
    ui.applyThemeToComponent(this);
    applyAppearance(UiPalette.fromTheme(ui.currentTheme()), UiFonts.fromBurp(ui));
    Runnable refreshTheme =
        () -> {
          UiPalette current = UiPalette.fromTheme(ui.currentTheme());
          UiFonts currentFonts = UiFonts.fromBurp(ui);
          if (current != palette || !currentFonts.equals(fonts)) {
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
    title.setFont(display.deriveFont(Font.BOLD, display.getSize2D() + 5f));
    table.getTableHeader().setFont(display.deriveFont(Font.BOLD));
    int lineHeight = getFontMetrics(display).getHeight();
    table.setRowHeight(Math.max(30, lineHeight + 11));
    findings.setFixedCellHeight(Math.max(27, lineHeight + 7));
    activeCandidateChooser.setPreferredSize(new Dimension(379, Math.max(31, lineHeight + 11)));
    setBackground(palette.background());
    header.setBackground(palette.background());
    title.setForeground(palette.text());
    subtitle.setForeground(palette.muted());
    footer.setBackground(palette.alternateSurface());
    status.setForeground(palette.muted());
    flowLabel.setForeground(palette.muted());
    table.applyPalette(palette);
    findings.setBackground(palette.surface());
    findings.setForeground(palette.text());
    findings.setSelectionBackground(palette.selection());
    findings.setSelectionForeground(palette.text());
    details.applyAppearance(palette, fonts);
    boundaryPanel.applyAppearance(palette, fonts);
    for (var pane : List.of(requestViewer, responseViewer, technologyViewer, activeViewer)) {
      pane.applyAppearance(palette, fonts);
    }
    flowSpinner.applyPalette(palette);
    styleModeBadge(selected == null);
    revalidate();
    repaint();
  }

  public void addJob(AnalysisJob job) {
    onEdt(
        () -> {
          String evicted = jobs.add(job);
          if (evicted != null) jobDeletionListener.accept(List.of(evicted));
          clearHistoryButton.setEnabled(true);
        });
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
  }

  void setSecurityTestChooser(Predicate<AnalysisJob> chooser) {
    securityTestChooser = chooser;
  }

  private void styleModeBadge(boolean preview) {
    workspaceMode.setText(preview ? "MOCKUP PREVIEW" : "LIVE JOB");
    workspaceMode.setOpaque(true);
    workspaceMode.setBorder(BorderFactory.createEmptyBorder(5, 11, 5, 11));
    var display = fonts.display();
    workspaceMode.setFont(display.deriveFont(Font.BOLD, display.getSize2D() - 1f));
    if (preview) {
      workspaceMode.setBackground(palette.raisedSurface());
      workspaceMode.setForeground(palette.preview());
    } else {
      workspaceMode.setBackground(palette.selection());
      workspaceMode.setForeground(palette.success());
    }
  }

  private void startMockPlanning() {
    if (selected != null) return;
    stopMockFlowTimer();
    mockRunCompleted = false;
    mockStage = MockStage.PLANNING;
    renderMockActiveWorkspace();
    scheduleMockCompletion(
        1100,
        () -> {
          mockStage = MockStage.PLAN_READY;
          status.setText("Mockup plan ready. Run the bounded preview agent or try more variants.");
          renderMockActiveWorkspace();
        });
  }

  private void startMockRun() {
    if (selected != null) return;
    if (mockStage != MockStage.PLAN_READY && mockStage != MockStage.BYPASS_READY) return;
    stopMockFlowTimer();
    mockRunCompleted = false;
    mockStage = MockStage.RUNNING;
    renderMockActiveWorkspace();
    scheduleMockCompletion(
        1400,
        () -> {
          mockRunCompleted = true;
          mockStage = MockStage.RUN_COMPLETE;
          status.setText("Mockup run completed. Confirm Execution is now available.");
          renderMockActiveWorkspace();
        });
  }

  private void startMockConfirmation() {
    if (selected != null || !mockRunCompleted || mockStage == MockStage.CONFIRMED) return;
    stopMockFlowTimer();
    mockStage = MockStage.CONFIRMING;
    renderMockActiveWorkspace();
    scheduleMockCompletion(
        1000,
        () -> {
          mockStage = MockStage.CONFIRMED;
          status.setText("Mockup confirmation completed. No backend request was sent.");
          renderMockActiveWorkspace();
        });
  }

  private void startMockBypassPreview() {
    if (selected != null) return;
    if (mockStage != MockStage.PLAN_READY
        && mockStage != MockStage.RUN_COMPLETE
        && mockStage != MockStage.BYPASS_READY) return;
    stopMockFlowTimer();
    mockStage = MockStage.BYPASS_RUNNING;
    renderMockActiveWorkspace();
    scheduleMockCompletion(
        900,
        () -> {
          mockStage = MockStage.BYPASS_READY;
          status.setText("Mockup variant queue refreshed. No request was sent.");
          renderMockActiveWorkspace();
        });
  }

  private void cancelMockRun() {
    if (selected != null) return;
    if (!mockStage.isActive() && mockStage != MockStage.PLAN_READY) return;
    stopMockFlowTimer();
    mockStage = MockStage.CANCELLED;
    status.setText("Mockup run cancelled. No backend request was sent.");
    renderMockActiveWorkspace();
  }

  private void scheduleMockCompletion(int delayMs, Runnable completion) {
    mockFlowTimer =
        new Timer(
            delayMs,
            ignored -> {
              stopMockFlowTimer();
              completion.run();
            });
    mockFlowTimer.setRepeats(false);
    mockFlowTimer.start();
  }

  private void stopMockFlowTimer() {
    if (mockFlowTimer == null) return;
    mockFlowTimer.stop();
    mockFlowTimer = null;
  }

  private void renderMockActiveWorkspace() {
    if (selected != null) return;
    activeCandidateChooser.removeAllItems();
    activeCandidateChooser.addItem("PREVIEW · missing_field_loose_comparison-1");
    activeCandidateChooser.setSelectedIndex(0);
    switch (mockStage) {
      case PLANNING -> WorkspacePreview.show(activeViewer, WorkspacePreview::activePlanning);
      case PLAN_READY -> WorkspacePreview.show(activeViewer, WorkspacePreview::activePlanReady);
      case BYPASS_READY -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeBypassReady);
      case RUNNING -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeRunning);
      case RUN_COMPLETE -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeComplete);
      case CONFIRMING -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeConfirming);
      case CONFIRMED -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeConfirmed);
      case BYPASS_RUNNING -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeRunning);
      case CANCELLED -> WorkspacePreview.show(activeViewer, WorkspacePreview::activeCancelled);
      default -> WorkspacePreview.show(activeViewer, WorkspacePreview::active);
    }
    boolean busy = mockStage.isActive();
    createActivePlanButton.setEnabled(!busy);
    runActiveAgentButton.setEnabled(
        !busy && (mockStage == MockStage.PLAN_READY || mockStage == MockStage.BYPASS_READY));
    runBypassLoopButton.setVisible(true);
    runBypassLoopButton.setEnabled(
        !busy
            && (mockStage == MockStage.PLAN_READY
                || mockStage == MockStage.RUN_COMPLETE
                || mockStage == MockStage.BYPASS_READY));
    verifyInBrowserButton.setEnabled(!busy && mockRunCompleted && mockStage != MockStage.CONFIRMED);
    exportReportButton.setEnabled(!busy && mockRunCompleted);
    cancelActiveButton.setEnabled(busy || mockStage == MockStage.PLAN_READY);
    flowSpinner.setSpinning(busy);
    flowLabel.setText(
        switch (mockStage) {
          case PLANNING -> "Creating mock active plan";
          case RUNNING -> "Running mock active agent";
          case CONFIRMING -> "Confirming mock execution";
          case BYPASS_RUNNING -> "Preparing mock variants";
          case PLAN_READY, BYPASS_READY -> "Mock plan ready";
          case RUN_COMPLETE -> "Mock result ready for confirmation";
          case CONFIRMED -> "Mock confirmation complete";
          case CANCELLED -> "Mock run cancelled";
          default -> "MOCKUP PREVIEW";
        });
  }

  private void runSecurityTest() {
    FindingTableModel.requireEdt();
    AnalysisJob job = selected;
    if (job == null) {
      AnalysisJob preview = MockReportFactory.plannerSelectionJob();
      if (!SecurityTestDialog.isSecurityTestRunnable(preview)) return;
      if (!securityTestChooser.test(preview)) return;
      String choice = SecurityTestDialog.consumeChoice();
      String family =
          choice == null ? "Security Test preview" : SecurityTestDialog.familyLabel(choice);
      boundaryPanel.showMockSelection(family);
      status.setText("Mockup Security Test selection: " + family + ". No real job was created.");
      return;
    }
    if (!SecurityTestDialog.isSecurityTestRunnable(job)) return;
    if (!securityTestChooser.test(job)) return;
    if (selected == null || !selected.id().equals(job.id())) return;
    String choice = SecurityTestDialog.consumeChoice();
    if ("authorization_logic".equals(choice)) {
      performJobAction(JobAction.RUN_AUTHORIZATION_LOGIC);
      return;
    }
    if ("authentication_logic".equals(choice)) {
      performJobAction(JobAction.RUN_AUTHENTICATION_LOGIC);
      return;
    }
    if ("jwt_oauth".equals(choice)) {
      performJobAction(JobAction.RUN_JWT_OAUTH);
      return;
    }
    if ("context_access_control".equals(choice)) {
      performJobAction(JobAction.RUN_CONTEXT_ACCESS);
      return;
    }
    if ("ssti".equals(choice)) {
      performJobAction(JobAction.RUN_SSTI);
      return;
    }
    if ("os_command_injection".equals(choice)) {
      performJobAction(JobAction.CREATE_COMMAND_INJECTION_ACTIVE_PLAN);
      return;
    }
    if ("xxe".equals(choice)) {
      performJobAction(JobAction.SELECT_XXE);
      return;
    }
    performJobAction(
        SecurityTestDialog.isXssSuggested(job) ? JobAction.RUN_XSS : JobAction.ANALYZE_XSS_ANYWAY);
  }

  private void performJobAction(JobAction action) {
    FindingTableModel.requireEdt();
    if (selected == null) return;
    if (action == JobAction.ANALYZE_XSS_ANYWAY) {
      boolean confirmed;
      if (confirmOverride != null) confirmed = confirmOverride.getAsBoolean();
      else
        confirmed =
            JOptionPane.showConfirmDialog(
                    this,
                    selected.status() == model.AnalysisStatus.TRIAGE_FAILED
                        ? "Security Test Planner triage failed or is unavailable. Run XSS analysis manually anyway?"
                        : "Triage did not strongly suggest XSS. Run XSS analysis manually anyway?",
                    "Confirm manual XSS analysis",
                    JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.WARNING_MESSAGE)
                == JOptionPane.OK_OPTION;
      if (!confirmed) return;
    }
    if (action == JobAction.RUN_BYPASS_LOOP && !confirmActivePayload(selected)) return;
    jobActionListener.accept(selected.id(), action);
  }

  private boolean confirmActivePayload(AnalysisJob job) {
    if (confirmOverride != null) return confirmOverride.getAsBoolean();
    String host = job.url();
    try {
      var uri = java.net.URI.create(job.url());
      if (uri.getHost() != null) host = uri.getScheme() + "://" + uri.getHost();
    } catch (IllegalArgumentException ignored) {
    }
    boolean ssti = "ssti".equals(job.selectionSource());
    return JOptionPane.showConfirmDialog(
            this,
            "Try bypass payloads against this selected transaction?\n\n"
                + "Target: "
                + host
                + "\n\n"
                + (ssti
                    ? "Infinite Monkey will send the remaining SSTI arithmetic probes only to the selected "
                    : "Infinite Monkey will send bounded active XSS payloads only to the selected ")
                + "URL/parameter. Continue only for labs or targets you are allowed to test.",
            ssti ? "Confirm active SSTI bypass" : "Confirm active XSS bypass",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE)
        == JOptionPane.OK_OPTION;
  }

  private boolean confirmAuthenticationActiveRun(AnalysisJob job) {
    if (confirmOverride != null) return confirmOverride.getAsBoolean();
    var active = job.authenticationActive();
    if (active == null || active.plan() == null) return false;
    var candidate = activeCandidateChooser.getSelectedItem();
    String label =
        candidate instanceof AuthenticationActiveCandidate authCandidate
            ? authCandidate.displayLabel()
            : active.plan().selectedCandidateId();
    String variants =
        active.plan().selectedVariantIds() == null
            ? "not reported"
            : String.join(", ", active.plan().selectedVariantIds());
    return JOptionPane.showConfirmDialog(
            this,
            ("context_access_control".equals(job.selectionSource())
                    ? "Run the RAG-selected Context-Dependent Access Control scenarios?\n\n"
                    : "jwt_oauth".equals(job.selectionSource())
                        ? "Run the RAG-selected JWT & OAuth scenarios?\n\n"
                        : "Run the RAG-selected Authentication scenarios?\n\n")
                + "Target: "
                + job.url()
                + "\nScenario: "
                + label
                + "\nVariants: "
                + variants
                + "\nRequest budget: 10 total\n\n"
                + "The backend resets the loopback lab before each variant, stops on the "
                + "first confirmed bypass, and never sends an LLM-authored arbitrary body.",
            "context_access_control".equals(job.selectionSource())
                ? "Confirm Context-Dependent Access Control active run"
                : "jwt_oauth".equals(job.selectionSource())
                    ? "Confirm JWT & OAuth active run"
                    : "Confirm Authentication active run",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE)
        == JOptionPane.OK_OPTION;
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
    if (selected == null) {
      showPreviewWorkspace();
      return;
    }
    stopMockFlowTimer();
    styleModeBadge(false);
    boundaryPanel.showJob(selected);
    showActive(selected);
    clearButton.setEnabled(selected != null);
    deleteSelectedItem.setEnabled(selected != null);
    exportReportButton.setEnabled(
        selected != null
            && (selected.result() != null
                || (selected.authenticationActive() != null
                    && selected.authenticationActive().confirmation() != null)
                || (selected.authorizationActive() != null
                    && selected.authorizationActive().confirmation() != null)
                || (isCommandInjectionJob(selected)
                    && selected.commandInjectionActive() != null
                    && selected.commandInjectionActive().run() != null)));
    findingNames.clear();
    ColoredText.showHttp(requestViewer, selected.requestText(), false);
    ColoredText.showHttp(responseViewer, selected.responseText(), true);
    showTechnologies(
        selected.triage() != null
            ? selected.triage().technologies()
            : selected.result() == null ? null : selected.result().technologies());
    status.setText("Selected job: " + selected.status());
    if (selected.errorMessage() != null) {
      details.showMessage("Failed: " + selected.errorMessage());
      return;
    }
    if (selected.authorizationResult() != null
        && selected.authenticationResult() == null
        && selected.result() == null) {
      showAuthorizationAnalysis(selected);
      return;
    }
    if (selected.authenticationResult() != null && selected.result() == null) {
      showAuthenticationAnalysis(selected);
      return;
    }
    if (selected.result() == null) {
      if (selected.authorizationError() != null && selected.authenticationResult() == null) {
        details.showMessage("Failed: " + selected.authorizationError());
        return;
      }
      if (selected.authenticationError() != null)
        details.showMessage(selected.authenticationError());
      else details.showMessage("Status: " + selected.status());
      return;
    }
    var scope = selected.result().analysisScope();
    if (scope != null) {
      status.setText(
          ("ssti".equals(selected.selectionSource()) ? "SSTI analysis: " : "XSS analysis: ")
              + scope.analyzedCandidates()
              + " / "
              + scope.eligibleCandidates()
              + " candidates analyzed"
              + (scope.truncated()
                  ? "; " + scope.omittedCandidates() + " omitted due to model-call budget."
                  : "."));
    }
    for (var finding : selected.result().findings())
      findingNames.addElement(finding.severity() + " | " + finding.weakness());
    if (findingNames.isEmpty()) {
      if (scope != null && scope.eligibleCandidates() == 0)
        details.showMessage(
            "Completed. No eligible XSS candidates in the captured response; "
                + "the model was not called. This is not a guarantee of safety.");
      else
        details.showMessage(
            "Completed. No findings from the checks performed; this is not a guarantee of safety.");
    } else findings.setSelectedIndex(0);
  }

  private void showAuthorizationAnalysis(AnalysisJob job) {
    var review = job.authorizationResult();
    int count = review.hypotheses() == null ? 0 : review.hypotheses().size();
    status.setText(
        "Horizontal IDOR review: "
            + count
            + (count == 1 ? " hypothesis." : " hypotheses.")
            + " Needs verification.");
    if (count == 0) findingNames.addElement("info | No supported object boundary");
    else {
      for (var hypothesis : review.hypotheses())
        findingNames.addElement("medium | " + hypothesis.type());
    }
    findings.setSelectedIndex(0);
  }

  private void showAuthorizationDetail(int index) {
    if (selected == null || selected.authorizationResult() == null) return;
    var review = selected.authorizationResult();
    var hypotheses = review.hypotheses();
    StringBuilder detail = new StringBuilder();
    detail
        .append("Method: ")
        .append(selected.method())
        .append("\nURL: ")
        .append(selected.url())
        .append("\n");
    appendObjectParameters(detail, selected.url());
    detail
        .append("\nSeverity: medium\nCWE: CWE-639\nCVSS: 6.5 reference only, not a confirmed score")
        .append("\nNeeds verification: ")
        .append(review.needsVerification())
        .append("\n\n");
    if (hypotheses == null || hypotheses.isEmpty() || index < 0 || index >= hypotheses.size()) {
      detail.append("No horizontal object-boundary hypothesis was opened.\n");
    } else {
      var hypothesis = hypotheses.get(index);
      detail
          .append("Mechanism: ")
          .append(hypothesis.type())
          .append("\n\nReason:\n")
          .append(hypothesis.reason())
          .append("\n\nEvidence:\n");
      appendLines(detail, hypothesis.evidence(), "No evidence provided.");
      detail.append("\nThis passive review is not a confirmed IDOR.\n");
    }
    detail
        .append("\nEndpoint function: ")
        .append(review.endpointFunction())
        .append("\n\nObserved:\n");
    detail.append(review.observed()).append("\n\n");
    detail.append(
        "RAG: FAISS retrieved the notes below. Qwen read this HTTP transaction and those notes, then wrote the hypothesis. Qwen did not search the index. This is not a confirmed IDOR until Confirm Execution.\n\nRetrieved sources:\n");
    if (review.sources() == null || review.sources().isEmpty()) detail.append("None.\n");
    else {
      for (var source : review.sources()) {
        detail
            .append(source.logicId())
            .append(" | ")
            .append(source.category())
            .append(" | ")
            .append(source.score())
            .append("\n")
            .append(source.sourceUrl() == null ? "" : source.sourceUrl())
            .append("\n");
        if (source.mechanism() != null && !source.mechanism().isBlank())
          detail.append(source.mechanism()).append("\n");
        detail.append("\n");
      }
    }
    details.showMessage(detail.toString());
  }

  private static void appendObjectParameters(StringBuilder detail, String url) {
    if (url == null) return;
    int query = url.indexOf('?');
    if (query < 0 || query == url.length() - 1) return;
    String raw = url.substring(query + 1);
    int hash = raw.indexOf('#');
    if (hash >= 0) raw = raw.substring(0, hash);
    for (String pair : raw.split("&")) {
      if (pair.isBlank()) continue;
      int eq = pair.indexOf('=');
      String name = eq < 0 ? pair : pair.substring(0, eq);
      String value = eq < 0 ? "" : pair.substring(eq + 1);
      try {
        name = java.net.URLDecoder.decode(name, java.nio.charset.StandardCharsets.UTF_8);
        value = java.net.URLDecoder.decode(value, java.nio.charset.StandardCharsets.UTF_8);
      } catch (IllegalArgumentException ex) {
        // Keep the raw parameter when the query is not valid percent-encoding.
      }
      detail.append("Parameter: ").append(name).append("=").append(value).append("\n");
    }
  }

  private void showAuthenticationAnalysis(AnalysisJob job) {
    var review = job.authenticationResult();
    int count = review.hypotheses() == null ? 0 : review.hypotheses().size();
    status.setText(
        "Authentication analysis: "
            + count
            + (count == 1 ? " hypothesis." : " hypotheses.")
            + " Needs verification.");
    if (count == 0) findingNames.addElement("info | No supported mechanism");
    else {
      for (var hypothesis : review.hypotheses()) {
        findingNames.addElement(
            referenceFor(hypothesis.type()).level() + " | " + hypothesis.type());
      }
    }
    findings.setSelectedIndex(0);
  }

  private void showAuthenticationDetail(int index) {
    if (selected == null || selected.authenticationResult() == null) return;
    var hypotheses = selected.authenticationResult().hypotheses();
    if (hypotheses == null || hypotheses.isEmpty() || index < 0 || index >= hypotheses.size()) {
      showUnsupportedAuthentication(selected);
      return;
    }
    var hypothesis = hypotheses.get(index);
    var reference = referenceFor(hypothesis.type());
    StringBuilder detail = new StringBuilder();
    detail
        .append("Method: ")
        .append(selected.method())
        .append("\nURL: ")
        .append(selected.url())
        .append("\n\nMechanism: ")
        .append(hypothesis.type())
        .append("\nSeverity: ")
        .append(reference.level())
        .append("\nCWE: ")
        .append(reference.cwe())
        .append("\nCVSS: ")
        .append(reference.cvss())
        .append("\nNeeds verification: ")
        .append(selected.authenticationResult().needsVerification())
        .append("\n\nReason:\n")
        .append(hypothesis.reason())
        .append("\n\nEvidence:\n");
    appendLines(detail, hypothesis.evidence(), "No evidence provided.");
    detail.append("\nMissing information:\n");
    appendLines(detail, hypothesis.missingInformation(), "None.");
    detail.append("\nRecommended checks:\n");
    appendLines(detail, hypothesis.recommendedChecks(), "None.");
    detail.append("\n").append(authenticationContext(selected));
    details.showMessage(detail.toString());
  }

  private void showUnsupportedAuthentication(AnalysisJob job) {
    var review = job.authenticationResult();
    StringBuilder detail = new StringBuilder();
    detail
        .append("Method: ")
        .append(job.method())
        .append("\nURL: ")
        .append(job.url())
        .append("\n\nSeverity: info\nCWE: —\nCVSS: Not scored")
        .append("\nNeeds verification: ")
        .append(review.needsVerification())
        .append("\n\nNo supported authentication mechanism was identified.")
        .append("\nThis does not prove the endpoint is secure.")
        .append("\nThe retrieved notes stayed closed because this observation")
        .append(" did not show their required signal.")
        .append("\n\n")
        .append(authenticationContext(job));
    details.showMessage(detail.toString());
  }

  private static String authenticationContext(AnalysisJob job) {
    var review = job.authenticationResult();
    StringBuilder text = new StringBuilder();
    text.append("Endpoint function: ").append(review.endpointFunction()).append("\n\n");
    text.append(technologyAndCookies(job)).append("\n");
    text.append("Observed:\n").append(review.observed()).append("\n\nRetrieved sources:\n");
    if (review.sources() == null || review.sources().isEmpty()) text.append("None.\n");
    else {
      for (var source : review.sources()) {
        text.append(source.logicId())
            .append(" | ")
            .append(source.category())
            .append(" | ")
            .append(source.score())
            .append("\n")
            .append(source.sourceUrl())
            .append("\n");
      }
    }
    return text.toString();
  }

  private record AuthReference(String level, String cwe, String cvss) {}

  private static AuthReference referenceFor(String type) {
    String score = "Reference only, not a confirmed score. ";
    return switch (type == null ? "" : type) {
      case "missing_field_loose_comparison", "loose_equality_coercion" ->
          new AuthReference(
              "medium",
              "CWE-697 Incorrect Comparison",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "parser_content_type" ->
          new AuthReference(
              "medium",
              "CWE-436 Interpretation Conflict",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "scalar_type_coercion", "form_collection_truthiness" ->
          new AuthReference(
              "medium",
              "CWE-704 Incorrect Type Conversion or Cast",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "missing_boolean_zero_value", "nullable_default_fail_open" ->
          new AuthReference(
              "medium",
              "CWE-453 Insecure Default Variable Initialization",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "username_enumeration" ->
          new AuthReference(
              "low",
              "CWE-204 Observable Response Discrepancy",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
      case "authentication_workflow" ->
          new AuthReference(
              "medium",
              "CWE-287 Improper Authentication",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
      case "session_validation" ->
          new AuthReference(
              "medium",
              "CWE-384 Session Fixation",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N");
      case "session_invalidation" ->
          new AuthReference(
              "low",
              "CWE-613 Insufficient Session Expiration",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
      default -> new AuthReference("info", "—", "Not scored");
    };
  }

  private static String technologyAndCookies(AnalysisJob job) {
    StringBuilder text = new StringBuilder();
    text.append("Technology signals:\n");
    String url = job.url() == null ? "" : job.url().toLowerCase();
    boolean hinted = false;
    hinted |= appendTech(text, url, "/php", "PHP");
    hinted |= appendTech(text, url, "/node", "Node.js");
    hinted |= appendTech(text, url, "/java", "Java");
    hinted |= appendTech(text, url, "/go", "Go");
    hinted |= appendTech(text, url, "/dotnet", ".NET");
    hinted |= appendTech(text, url, "/ruby", "Ruby");
    String server = headerValue(job, false, "server");
    String powered = headerValue(job, false, "x-powered-by");
    if (!server.isBlank()) {
      text.append("- Server: ").append(server).append("\n");
      hinted = true;
    }
    if (!powered.isBlank()) {
      text.append("- X-Powered-By: ").append(powered).append("\n");
      hinted = true;
    }
    if (!hinted) {
      text.append("- No runtime prefix, Server, or X-Powered-By header was observed.\n");
    }
    text.append("\nCookies:\n");
    String requestCookie = headerValue(job, true, "cookie");
    String responseCookie = headerValue(job, false, "set-cookie");
    text.append("- Request: ")
        .append(requestCookie.isBlank() ? "none" : redactCookie(requestCookie))
        .append("\n");
    text.append("- Response: ")
        .append(responseCookie.isBlank() ? "none" : redactCookie(responseCookie))
        .append("\n");
    if (requestCookie.toLowerCase().contains("php")
        || responseCookie.toLowerCase().contains("php")) {
      text.append("- A cookie name contains \"php\", so the session handler may be PHP.\n");
    }
    return text.toString();
  }

  private static boolean appendTech(StringBuilder text, String url, String prefix, String name) {
    if (!url.contains(prefix + "/") && !url.endsWith(prefix)) return false;
    text.append("- Path prefix ")
        .append(prefix)
        .append(" suggests ")
        .append(name)
        .append(". This is a route hint, not a Server fingerprint.\n");
    return true;
  }

  private static String headerValue(AnalysisJob job, boolean request, String name) {
    if (job.transaction() == null) return "";
    var requestMessage = request ? job.transaction().request() : null;
    var responseMessage = request ? null : job.transaction().response();
    java.util.List<model.HeaderEntry> entries =
        request
            ? requestMessage == null ? null : requestMessage.headerEntries()
            : responseMessage == null ? null : responseMessage.headerEntries();
    java.util.Map<String, String> headers =
        request
            ? requestMessage == null ? null : requestMessage.headers()
            : responseMessage == null ? null : responseMessage.headers();
    StringBuilder found = new StringBuilder();
    if (entries != null) {
      for (var entry : entries) {
        if (entry.name() != null && entry.name().equalsIgnoreCase(name)) {
          if (!found.isEmpty()) found.append("; ");
          found.append(entry.value() == null ? "" : entry.value());
        }
      }
    }
    if (found.isEmpty() && headers != null) {
      for (var entry : headers.entrySet()) {
        if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(name)) {
          if (!found.isEmpty()) found.append("; ");
          found.append(entry.getValue() == null ? "" : entry.getValue());
        }
      }
    }
    return found.toString();
  }

  private static String redactCookie(String header) {
    StringBuilder out = new StringBuilder();
    for (String part : header.split(";")) {
      String piece = part.trim();
      if (piece.isEmpty()) continue;
      if (!out.isEmpty()) out.append("; ");
      int split = piece.indexOf('=');
      if (split <= 0) out.append(piece);
      else out.append(piece, 0, split + 1).append("[redacted]");
    }
    return out.toString();
  }

  private static void appendLines(
      StringBuilder detail, java.util.List<String> lines, String empty) {
    if (lines == null || lines.isEmpty()) {
      detail.append(empty).append("\n");
      return;
    }
    for (String line : lines) detail.append(line).append("\n");
  }

  private void showTechnologies(List<model.TechnologyHint> technologies) {
    if (technologies == null) {
      ColoredText.show(technologyViewer, "Technology fingerprints will appear after triage.");
      return;
    }
    if (technologies.isEmpty()) {
      ColoredText.show(
          technologyViewer, "No technology fingerprints observed in this captured transaction.");
      return;
    }
    var fingerprints =
        technologies.stream().filter(item -> !"HTTP_METADATA".equals(item.source())).toList();
    var metadata =
        technologies.stream().filter(item -> "HTTP_METADATA".equals(item.source())).toList();
    StringBuilder text = new StringBuilder();
    if (!fingerprints.isEmpty()) {
      text.append("Observed HTTP metadata; versions do not prove vulnerable software.\n\n");
    }
    for (var item : fingerprints) {
      text.append(item.technology())
          .append(" | ")
          .append(item.category())
          .append(" | version: ")
          .append(item.version() == null ? item.versionState().toLowerCase() : item.version())
          .append(" | fingerprint confidence: ")
          .append(item.confidence())
          .append(" | source: ")
          .append(item.source());
      if (item.versionEvidenceRuleIds() != null && !item.versionEvidenceRuleIds().isEmpty())
        text.append("\nVersion evidence: ")
            .append(String.join(", ", item.versionEvidenceRuleIds()));
      text.append("\n\n");
    }
    if (!metadata.isEmpty()) {
      if (text.length() > 0) text.append("\n");
      text.append("HTTP request/response metadata\n\n");
      for (var item : metadata) {
        if ("HTTP_SUMMARY_METADATA".equals(item.category())) {
          text.append(item.technology()).append("\n\n");
        } else {
          text.append("- ").append(item.technology()).append("\n");
        }
      }
    }
    ColoredText.show(technologyViewer, text.toString());
  }

  private JPanel activePanel() {
    activeCandidateChooser.setRenderer(
        new DefaultListCellRenderer() {
          @Override
          public java.awt.Component getListCellRendererComponent(
              JList<?> list, Object value, int index, boolean selected, boolean focus) {
            super.getListCellRendererComponent(list, value, index, selected, focus);
            if (value instanceof XssActiveCandidate candidate) setText(candidate.label());
            else if (value instanceof AuthenticationActiveCandidate candidate)
              setText(candidate.displayLabel());
            else if (value instanceof AuthorizationActiveCandidate candidate)
              setText(candidate.label());
            else if (value instanceof CommandInjectionCandidate candidate)
              setText(candidate.label());
            else if (value instanceof XxeActiveCandidate candidate) setText(candidate.label());
            return this;
          }
        });
    createActivePlanButton.addActionListener(
        ignored -> {
          if (selected == null) {
            startMockPlanning();
            return;
          }
          if ("xxe".equals(selected.selectionSource())) {
            performJobAction(JobAction.CREATE_XXE_ACTIVE_PLAN);
            return;
          }
          performJobAction(
              "os_command_injection".equals(selected.selectionSource())
                  ? JobAction.CREATE_COMMAND_INJECTION_ACTIVE_PLAN
                  : "authorization_logic".equals(selected.selectionSource())
                      ? JobAction.CREATE_AUTHORIZATION_ACTIVE_PLAN
                      : "authentication_logic".equals(selected.selectionSource())
                          ? JobAction.CREATE_AUTHENTICATION_ACTIVE_PLAN
                          : "jwt_oauth".equals(selected.selectionSource())
                              ? JobAction.CREATE_JWT_OAUTH_ACTIVE_PLAN
                              : "context_access_control".equals(selected.selectionSource())
                                  ? JobAction.CREATE_CONTEXT_ACCESS_ACTIVE_PLAN
                                  : isSstiJob(selected)
                                      ? JobAction.CREATE_SSTI_ACTIVE_PLAN
                                      : JobAction.CREATE_ACTIVE_PLAN);
        });
    runActiveAgentButton.addActionListener(
        ignored -> {
          FindingTableModel.requireEdt();
          if (selected == null) {
            startMockRun();
            return;
          }
          String candidateId = activeCandidateId(activeCandidateChooser.getSelectedItem());
          if (candidateId == null) return;
          if ("authorization_logic".equals(selected.selectionSource())
              && !confirmAuthorizationActiveRun(selected)) return;
          if ("os_command_injection".equals(selected.selectionSource())
              && !confirmCommandInjectionActiveRun(selected)) return;
          if (("authentication_logic".equals(selected.selectionSource())
                  || "jwt_oauth".equals(selected.selectionSource())
                  || "context_access_control".equals(selected.selectionSource()))
              && !confirmAuthenticationActiveRun(selected)) return;
          if ("xxe".equals(selected.selectionSource()) && !confirmXxeActiveTest(selected)) return;
          activeRunListener.accept(selected.id(), candidateId);
        });
    cancelActiveButton.addActionListener(
        ignored -> {
          if (selected == null) {
            cancelMockRun();
            return;
          }
          performJobAction(JobAction.CANCEL_ACTIVE);
        });
    verifyInBrowserButton.addActionListener(
        ignored -> {
          if (selected == null) {
            startMockConfirmation();
            return;
          }
          performJobAction(
              "authorization_logic".equals(selected.selectionSource())
                  ? JobAction.CONFIRM_AUTHORIZATION_ACTIVE
                  : "authentication_logic".equals(selected.selectionSource())
                      ? JobAction.CONFIRM_AUTHENTICATION_ACTIVE
                      : "jwt_oauth".equals(selected.selectionSource())
                          ? JobAction.CONFIRM_JWT_OAUTH_ACTIVE
                          : "context_access_control".equals(selected.selectionSource())
                              ? JobAction.CONFIRM_CONTEXT_ACCESS_ACTIVE
                              : JobAction.VERIFY_IN_BROWSER);
        });
    runBypassLoopButton.addActionListener(
        ignored -> {
          if (selected == null) {
            startMockBypassPreview();
            return;
          }
          performJobAction(JobAction.RUN_BYPASS_LOOP);
        });
    activeCandidateChooser.setMaximumRowCount(12);
    var buttons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT));
    buttons.add(createActivePlanButton);
    buttons.add(runActiveAgentButton);
    buttons.add(runBypassLoopButton);
    buttons.add(verifyInBrowserButton);
    buttons.add(cancelActiveButton);
    var candidateRow = new JPanel(new BorderLayout(7, 0));
    candidateRow.add(flowSpinner, BorderLayout.CENTER);
    candidateRow.add(flowLabel, BorderLayout.EAST);
    var actions = new JPanel();
    actions.setLayout(new javax.swing.BoxLayout(actions, javax.swing.BoxLayout.Y_AXIS));
    actions.add(buttons);
    actions.add(candidateRow);
    var panel = new JPanel(new BorderLayout(7, 7));
    panel.add(actions, BorderLayout.NORTH);
    panel.add(new JScrollPane(activeViewer), BorderLayout.CENTER);
    showActive(null);
    return panel;
  }

  private void showActive(AnalysisJob job) {
    FindingTableModel.requireEdt();
    showFlow(job);
    activeCandidateChooser.removeAllItems();
    boolean ssti = isSstiJob(job);
    boolean commandInjection = isCommandInjectionJob(job);
    boolean xxe = job != null && "xxe".equals(job.selectionSource());
    boolean authentication =
        job != null
            && ("authentication_logic".equals(job.selectionSource())
                || "jwt_oauth".equals(job.selectionSource())
                || "context_access_control".equals(job.selectionSource()));
    boolean authorization = job != null && "authorization_logic".equals(job.selectionSource());
    runBypassLoopButton.setVisible(!authentication && !authorization && !commandInjection && !xxe);
    boolean xxeNeedsPlan = xxe && (job.xxeActive() == null || job.xxeActive().plan() == null);
    boolean canCreate =
        job != null
            && job.transaction() != null
            && !isActiveBusy(job)
            && (job.result() != null
                || ssti
                || commandInjection
                || xxeNeedsPlan
                || job.authenticationResult() != null
                || job.authorizationResult() != null);
    createActivePlanButton.setEnabled(canCreate);
    runActiveAgentButton.setEnabled(false);
    runActiveAgentButton.setText(xxe ? "Run XXE Check" : "Run Active Agent");
    verifyInBrowserButton.setEnabled(false);
    runBypassLoopButton.setEnabled(false);
    cancelActiveButton.setEnabled(
        job != null && job.status() == model.AnalysisStatus.ACTIVE_RUNNING);
    if (job == null) {
      renderMockActiveWorkspace();
      return;
    }
    if (commandInjection) {
      showCommandInjectionActive(job);
      return;
    }
    if (xxe) {
      showXxeActive(job);
      return;
    }
    if (authorization) {
      showAuthorizationActive(job);
      return;
    }
    if (authentication) {
      showAuthenticationActive(job);
      return;
    }
    StringBuilder out = new StringBuilder();
    out.append(
        ssti
            ? "SSTI active testing sends bounded arithmetic probes to the selected target.\n\n"
            : "XSS active testing sends bounded safe probes to the selected target.\n\n");
    if (job.activeError() != null) out.append("Error: ").append(job.activeError()).append("\n\n");
    if (job.activePlan() == null) {
      out.append(
          ssti
              ? "Create an SSTI active plan for the selected transaction."
              : "Create an active plan after passive XSS analysis completes.");
      if (!ssti) appendDomScript(out, job);
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    out.append("Plan: ").append(job.activePlan().planId()).append("\n");
    out.append("The run uses the first candidate.\n");
    out.append("Candidates:\n");
    for (var candidate : job.activePlan().candidates()) {
      activeCandidateChooser.addItem(candidate);
      out.append("- ").append(candidate.label()).append("\n");
    }
    if (activeCandidateChooser.getItemCount() > 0) activeCandidateChooser.setSelectedIndex(0);
    runActiveAgentButton.setEnabled(
        activeCandidateChooser.getItemCount() > 0 && !isActiveBusy(job));
    verifyInBrowserButton.setEnabled(canVerifyInBrowser(job));
    runBypassLoopButton.setEnabled(canRunBypassLoop(job));
    if (job.activeRun() != null) {
      var run = job.activeRun();
      out.append("\nRun: ").append(run.runId()).append("\n");
      out.append("State: ").append(run.state()).append(" / ").append(run.stage()).append("\n");
      out.append("Request budget: ")
          .append(run.requestBudgetUsed())
          .append(" / ")
          .append(run.requestBudgetTotal())
          .append("\n");
      out.append("Model decisions: ")
          .append(run.modelDecisionsUsed())
          .append(" / ")
          .append(run.modelDecisionsTotal())
          .append("\n\nEvidence Summary:\n");
      if (run.evidenceSummary() != null) {
        if (ssti) {
          out.append("- reflection: ")
              .append(run.evidenceSummary().reflectionStatus())
              .append("\n");
        } else {
          out.append("- reflection: ")
              .append(run.evidenceSummary().reflectionStatus())
              .append("\n");
          out.append("- transformation: ")
              .append(run.evidenceSummary().transformationStatus())
              .append("\n");
          out.append("- structural: ")
              .append(run.evidenceSummary().structuralStatus())
              .append("\n");
          out.append("- differential: ")
              .append(run.evidenceSummary().differentialStatus())
              .append("\n");
          out.append("- fresh_token_verification: ")
              .append(run.evidenceSummary().verificationStatus())
              .append("\n");
        }
      }
      out.append("\nProbe Steps:\n");
      for (var step : run.steps())
        out.append("- #")
            .append(step.requestNumber())
            .append(" ")
            .append(step.action())
            .append(" ")
            .append(step.payloadId())
            .append(": ")
            .append(step.observation())
            .append("\n");
      out.append("\nDecision Trace:\n");
      for (var decision : run.decisionTrace())
        out.append("- ")
            .append(decision.source())
            .append(" ")
            .append(decision.stage())
            .append(" -> ")
            .append(decision.proposedAction())
            .append(" ")
            .append(decision.proposedPayloadId() == null ? "" : decision.proposedPayloadId())
            .append(" [")
            .append(decision.policyResult())
            .append(decision.rejectionCode() == null ? "" : ", " + decision.rejectionCode())
            .append("] ")
            .append(decision.reason())
            .append("\n");
      if (run.result() != null) {
        out.append("\nFinal Result:\n");
        out.append(run.result().finalClassification())
            .append(" confidence=")
            .append(run.result().observationConfidence())
            .append("\n")
            .append(run.result().explanation())
            .append("\n");
        if (run.result().limitations() != null && !run.result().limitations().isEmpty())
          out.append("Limitations: ")
              .append(String.join(", ", run.result().limitations()))
              .append("\n");
        if (ssti
            && job.browserVerification() == null
            && "template_evaluated".equals(run.result().finalClassification()))
          out.append(
              "\nPress Confirm Execution to compare the computed result with the baseline page.\n");
      }
    }
    appendBrowserVerification(out, job);
    if (!ssti) appendDomScript(out, job);
    if (!ssti) appendBypassLoop(out, job);
    appendConfirmedConclusion(out, job);
    ColoredText.show(activeViewer, out.toString());
  }

  private void showAuthorizationActive(AnalysisJob job) {
    var active = job.authorizationActive();
    StringBuilder out = new StringBuilder();
    out.append(
        "FAISS selects the notes. Run Active Agent asks Qwen which of those notes to fuzz, "
            + "then sends that request.\n"
            + "Confirm Execution replays the selected request, the one that read another "
            + "user's object, then asks Qwen whether that response is a horizontal IDOR.\n"
            + "Status 200 alone is not a bug.\n\n");
    if (active != null && active.error() != null)
      out.append("Error: ").append(active.error()).append("\n\n");
    if (job.authorizationResult() == null) {
      out.append("Complete Horizontal IDOR Review before creating an active plan.");
      ColoredText.show(activeViewer, out.toString());
      createActivePlanButton.setEnabled(false);
      return;
    }
    createActivePlanButton.setEnabled(job.transaction() != null && !isActiveBusy(job));
    if (active == null || active.plan() == null) {
      out.append("Create an active plan after the passive review.");
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    var plan = active.plan();
    out.append("Plan: ").append(plan.planId()).append("\n");
    out.append("Selected: ").append(plan.selectedCandidateId()).append("\n");
    out.append("Hypothesis: ").append(plan.hypothesis()).append("\n");
    out.append("LLM reason: ").append(plan.decisionReason()).append("\n\n");
    appendAuthorizationSources(out, plan);
    if (plan.candidates() != null) {
      out.append("Candidates:\n");
      for (var candidate : plan.candidates()) {
        activeCandidateChooser.addItem(candidate);
        out.append("- ")
            .append(candidate.bugType())
            .append(" | ")
            .append(candidate.label())
            .append("\n  Reason: ")
            .append(candidate.reason())
            .append("\n  Hypothesis: ")
            .append(candidate.hypothesis())
            .append("\n  Candidate notes: ")
            .append(
                candidate.sourceLogicIds() == null
                    ? "none"
                    : String.join(", ", candidate.sourceLogicIds()))
            .append("\n");
        if (candidate.variants() != null) {
          for (var variant : candidate.variants()) appendAuthorizationVariant(out, variant);
        }
      }
    }
    runActiveAgentButton.setEnabled(
        activeCandidateChooser.getItemCount() > 0 && !isActiveBusy(job));
    verifyInBrowserButton.setEnabled(canVerifyInBrowser(job));
    if (active.run() != null && active.run().result() != null) {
      var result = active.run().result();
      out.append("\nRun: ").append(active.run().runId()).append("\n");
      out.append("Classification: ").append(result.finalClassification()).append("\n");
      if ("confirmed_horizontal_idor".equals(result.finalClassification())
          && active.confirmation() == null)
        out.append(
            "The run read another user's object. Qwen still has to replay it "
                + "and judge the context before this is called a bug.\n");
      out.append("Severity: ").append(result.severity()).append("\n");
      out.append("CWE: ").append(result.cwe()).append("\n");
      out.append("CVSS reference: ")
          .append(result.cvssScore())
          .append(" ")
          .append(result.cvssVector())
          .append("\n");
      out.append(result.explanation()).append("\n");
      out.append("\nAttempts:\n");
      appendAuthorizationAttempts(out, result);
      out.append("\nSelected request:\n");
      appendAuthorizationSelected(out, result);
      if (result.winningVariantId() != null)
        out.append("Successful bypass note: ").append(winningNotes(result)).append("\n");
    }
    if (active.confirmation() != null) {
      var confirmation = active.confirmation();
      out.append("\nConfirmation: ").append(confirmation.confirmed()).append("\n");
      if (confirmation.confirmed()) {
        String notes =
            active.run() == null || active.run().result() == null
                ? ""
                : winningNotes(active.run().result());
        out.append("Qwen judged the replay as a horizontal IDOR bug.\n");
        if (!notes.isBlank() && !"none".equals(notes))
          out.append("Successful bypass used ").append(notes).append(".\n");
      } else out.append("Qwen did not judge the replay as a horizontal IDOR bug.\n");
      out.append(confirmation.explanation()).append("\n");
      appendAuthorizationEvidenceList(out, "Confirmation replay", confirmation.evidence());
    } else if (canVerifyInBrowser(job)) {
      out.append(
          "\nConfirm Execution is on. It replays the selected request, then Qwen judges "
              + "that response.\n");
    }
    ColoredText.show(activeViewer, out.toString());
  }

  private void showCommandInjectionActive(AnalysisJob job) {
    var active = job.commandInjectionActive();
    StringBuilder out =
        new StringBuilder(
            "Command Injection uses one fresh baseline and two independent benign output probes. "
                + "If output checks do not confirm the issue, it runs three interleaved 1-second timing/control pairs. "
                + "It does not run arbitrary commands.\n\n");
    if (active != null && active.error() != null)
      out.append("Error: ").append(active.error()).append("\n\n");
    if (active == null || active.plan() == null) {
      out.append(
          "Create an active plan from this captured request. Query, form, and JSON values are listed; input names only affect priority.");
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    var plan = active.plan();
    String preferredCandidateId =
        activeCandidateChooser.getSelectedItem() instanceof CommandInjectionCandidate selected
            ? selected.candidateId()
            : null;
    activeCandidateChooser.removeAllItems();
    int selectedCandidateIndex = 0;
    int candidateIndex = 0;
    out.append("Plan: ")
        .append(plan.planId())
        .append("\n")
        .append("Planner: ")
        .append(plan.plannerSource())
        .append(" — ")
        .append(plan.plannerReason())
        .append("\n")
        .append("Recommended probes: ")
        .append(
            plan.recommendedProbeIds() == null
                ? "(none)"
                : String.join(", ", plan.recommendedProbeIds()))
        .append("\nRequest budget: ")
        .append("up to ")
        .append(plan.requestBudgetTotal())
        .append(" requests (baseline + two output probes, then ")
        .append(plan.timingPairs() * 2)
        .append(" timing/control requests if needed)\n")
        .append("Timing check: ")
        .append(
            plan.timingCheckSupported()
                ? plan.timingProbeId()
                    + " against "
                    + plan.timingControlId()
                    + " with a "
                    + plan.timingDelaySeconds()
                    + " second delay"
                : "not available")
        .append("\n\nCandidates:\n");
    if (plan.candidates() != null) {
      for (CommandInjectionCandidate candidate : plan.candidates()) {
        activeCandidateChooser.addItem(candidate);
        if (candidate.candidateId().equals(preferredCandidateId))
          selectedCandidateIndex = candidateIndex;
        candidateIndex++;
        out.append("- ")
            .append(candidate.label())
            .append(" [")
            .append(candidate.priority())
            .append("] preview=")
            .append(
                candidate.maskedValuePreview() == null || candidate.maskedValuePreview().isEmpty()
                    ? "(empty)"
                    : candidate.maskedValuePreview())
            .append("\n");
      }
    }
    if (activeCandidateChooser.getItemCount() > 0)
      activeCandidateChooser.setSelectedIndex(selectedCandidateIndex);
    runActiveAgentButton.setEnabled(
        activeCandidateChooser.getItemCount() > 0 && !isActiveBusy(job));
    verifyInBrowserButton.setEnabled(false);
    runBypassLoopButton.setEnabled(false);
    var run = active.run();
    cancelActiveButton.setEnabled(run != null && Set.of("QUEUED", "RUNNING").contains(run.state()));
    if (run != null) {
      out.append("\nRun: ")
          .append(run.runId())
          .append("\n")
          .append("State: ")
          .append(run.state())
          .append(" / ")
          .append(run.stage())
          .append("\n")
          .append("Requests used: ")
          .append(run.requestBudgetUsed())
          .append(" / ")
          .append(run.requestBudgetTotal())
          .append("\n");
      if (run.error() != null) out.append("Error: ").append(run.error()).append("\n");
      if (run.result() != null) {
        out.append("\nVerdict: ")
            .append(run.result().verdict())
            .append(" (confidence ")
            .append(run.result().confidence())
            .append(")\n")
            .append(run.result().explanation())
            .append("\n")
            .append(run.result().evidenceSummary())
            .append("\n")
            .append("Limitations: ")
            .append(
                run.result().limitations() == null
                    ? "none"
                    : String.join("; ", run.result().limitations()))
            .append("\n");
      }
      out.append("\nDecision trace:\n");
      if (run.decisionTrace() != null) {
        for (var decision : run.decisionTrace()) {
          out.append("- ")
              .append(decision.source())
              .append(" ")
              .append(decision.stage())
              .append(": ")
              .append(decision.reason())
              .append("\n");
        }
      }
      out.append("\nRequest / response evidence:\n");
      if (run.exchanges() != null) {
        for (var exchange : run.exchanges()) {
          out.append("\n#")
              .append(exchange.requestNumber())
              .append(" ")
              .append(exchange.kind())
              .append(" ")
              .append(exchange.probeId() == null ? "" : exchange.probeId())
              .append("\n")
              .append(exchange.method())
              .append(" ")
              .append(exchange.url())
              .append("\n");
          if (exchange.mutatedInputValue() != null)
            out.append("Input value: ").append(exchange.mutatedInputValue()).append("\n");
          if (exchange.requestBody() != null)
            out.append("Request body: ").append(exchange.requestBody()).append("\n");
          out.append("Response status: ")
              .append(exchange.responseStatusCode())
              .append(" elapsed_ms=")
              .append(exchange.elapsedMs())
              .append(" marker=")
              .append(exchange.markerObserved())
              .append(" new-vs-baseline=")
              .append(exchange.markerIsNewVsBaseline())
              .append("\n")
              .append(shortBody(exchange.responseBodyExcerpt()))
              .append("\n");
          if (exchange.errorCode() != null)
            out.append("Request error: ").append(exchange.errorCode()).append("\n");
        }
      }
    }
    ColoredText.show(activeViewer, out.toString());
  }

  private void showXxeActive(AnalysisJob job) {
    StringBuilder out =
        new StringBuilder(
            "XXE planning enumerates XML text and attribute locations. A run tests one selected text location with a fresh baseline, one internal-entity control, and two independent loopback callbacks. Attribute values are listed but not probed because XML does not allow external entity references there.\n\n");
    var state = job.xxeActive();
    if (state != null && state.error() != null)
      out.append("Error: ").append(state.error()).append("\n\n");
    var plan = state == null ? null : state.plan();
    if (plan == null) {
      out.append(
          "Click Create Active Plan to enumerate XML input locations and review the four-request check.");
      createActivePlanButton.setEnabled(!isActiveBusy(job));
      runActiveAgentButton.setEnabled(false);
    } else if (job.result() == null
        || job.result().findings() == null
        || job.result().findings().isEmpty()) {
      String preferredId =
          activeCandidateChooser.getSelectedItem() instanceof XxeActiveCandidate selectedCandidate
              ? selectedCandidate.candidateId()
              : state.selectedCandidateId();
      activeCandidateChooser.removeAllItems();
      out.append("Plan: ")
          .append(plan.planId())
          .append("\n")
          .append("Planner: ")
          .append(plan.plannerSource())
          .append(" — ")
          .append(plan.plannerReason())
          .append("\n")
          .append("Request budget: ")
          .append(plan.requestBudgetTotal())
          .append(" (one baseline + one internal control + two external probes)\n")
          .append(plan.preview())
          .append("\n\nXML locations:\n");
      int selectedIndex = 0;
      int candidateIndex = 0;
      if (plan.candidates() != null) {
        for (XxeActiveCandidate candidate : plan.candidates()) {
          out.append("- ")
              .append(candidate.path())
              .append(" [")
              .append(candidate.priority())
              .append("] ")
              .append(candidate.maskedValuePreview());
          if (candidate.testable()) {
            activeCandidateChooser.addItem(candidate);
            if (candidate.candidateId().equals(preferredId)) selectedIndex = candidateIndex;
            candidateIndex++;
          } else {
            out.append(" — not tested: ").append(candidate.reason());
          }
          out.append("\n");
        }
      }
      if (activeCandidateChooser.getItemCount() > 0)
        activeCandidateChooser.setSelectedIndex(selectedIndex);
      runActiveAgentButton.setEnabled(
          activeCandidateChooser.getSelectedItem() instanceof XxeActiveCandidate
              && !isActiveBusy(job));
      createActivePlanButton.setEnabled(state.error() != null && !isActiveBusy(job));
    } else {
      var finding = job.result().findings().get(0);
      out.append("Result: ").append(finding.weakness()).append("\n");
      out.append("Severity: ").append(finding.severity()).append("\n");
      out.append("Confidence: ").append(finding.confidence()).append("\n");
      out.append("CWE: ").append(finding.cwe()).append("\n\n");
      out.append(finding.explanation()).append("\n\nEvidence:\n");
      if (finding.evidence() != null) {
        for (var evidence : finding.evidence())
          out.append("- ")
              .append(evidence.location())
              .append(": ")
              .append(evidence.description())
              .append("\n");
      }
      if (finding.recommendation() != null)
        out.append("\nRecommendation: ").append(finding.recommendation());
      createActivePlanButton.setEnabled(!isActiveBusy(job));
      runActiveAgentButton.setEnabled(false);
    }
    ColoredText.show(activeViewer, out.toString());
  }

  private boolean confirmCommandInjectionActiveRun(AnalysisJob job) {
    if (confirmOverride != null) return confirmOverride.getAsBoolean();
    Object selectedCandidate = activeCandidateChooser.getSelectedItem();
    String candidate =
        selectedCandidate instanceof CommandInjectionCandidate item
            ? item.label()
            : "selected input";
    String host = requestHost(job.url());
    return JOptionPane.showConfirmDialog(
            this,
            "Send a fresh baseline and two benign Command Injection probes? If output checks do not confirm the issue, run three interleaved timing/control pairs?\n\n"
                + "Target: "
                + host
                + "\nMethod: "
                + job.method()
                + "\nInput: "
                + candidate
                + "\nMaximum: 9 requests total; timing probes use a fixed 1-second delay and run only when output checks do not confirm the issue.\n\n"
                + "Continue only for a lab or target you are allowed to test.",
            "Confirm Command Injection active test",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE)
        == JOptionPane.OK_OPTION;
  }

  private boolean confirmXxeActiveTest(AnalysisJob job) {
    if (confirmOverride != null) return confirmOverride.getAsBoolean();
    Object selectedCandidate = activeCandidateChooser.getSelectedItem();
    String candidate =
        selectedCandidate instanceof XxeActiveCandidate item ? item.path() : "selected XML input";
    return JOptionPane.showConfirmDialog(
            this,
            "Send one fresh baseline, one internal-entity control, and two external-entity probes with unique loopback callbacks? The test does not read files or run commands.\n\n"
                + "Target: "
                + requestHost(job.url())
                + "\nMethod: "
                + job.method()
                + "\nXML input: "
                + candidate
                + "\nMaximum: 4 requests; active XXE checks are currently limited to HTTP(S) loopback labs.\n\n"
                + "Continue only for a lab or target you are allowed to test.",
            "Confirm XXE active test",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE)
        == JOptionPane.OK_OPTION;
  }

  private static void appendAuthorizationSources(StringBuilder out, AuthorizationActivePlan plan) {
    var retrieved = plan.retrievedSources();
    var used = plan.usedLogicIds() == null ? java.util.List.<String>of() : plan.usedLogicIds();
    out.append("FAISS selected these notes for Qwen:\n");
    if (retrieved == null || retrieved.isEmpty()) {
      out.append("- none\n");
    } else {
      for (var source : retrieved) {
        out.append("- ")
            .append(source.logicId())
            .append(" | ")
            .append(source.category())
            .append(" | score=")
            .append(source.score())
            .append("\n  Source: ")
            .append(source.sourceUrl() == null ? "" : source.sourceUrl())
            .append("\n  Mechanism: ")
            .append(authenticationExcerpt(source.mechanism(), 320))
            .append("\n");
      }
    }
    out.append("Qwen used these retrieved notes for the test:\n");
    boolean anyUsed = false;
    if (retrieved != null) {
      for (var source : retrieved) {
        if (!used.contains(source.logicId())) continue;
        anyUsed = true;
        out.append("- used: ")
            .append(source.logicId())
            .append(" | ")
            .append(source.category())
            .append("\n");
      }
    }
    if (!anyUsed) out.append("- Qwen did not use a retrieved note for this payload.\n");
    for (String logicId : used) {
      boolean inRetrieval =
          retrieved != null
              && retrieved.stream().anyMatch(source -> logicId.equals(source.logicId()));
      if (!inRetrieval)
        out.append("- not from FAISS: ")
            .append(logicId)
            .append(" was attached by the lab candidate, not chosen by Qwen.\n");
    }
  }

  private static void appendAuthorizationVariant(StringBuilder out, AuthorizationVariant variant) {
    out.append("  - payload: ")
        .append(variant.variantId())
        .append(" | ")
        .append(variant.label())
        .append("\n    ")
        .append(variant.method())
        .append(" ")
        .append(variant.url())
        .append("\n");
    if (variant.headers() != null && !variant.headers().isEmpty()) {
      variant
          .headers()
          .forEach(
              (name, value) ->
                  out.append("    Header: ").append(name).append(": ").append(value).append("\n"));
    }
    if (variant.body() != null && !variant.body().isBlank())
      out.append("    Body: ").append(variant.body()).append("\n");
    if (variant.mutations() != null) {
      for (var mutation : variant.mutations()) {
        out.append("    Change: ")
            .append(mutation.operation())
            .append(" ")
            .append(mutation.location())
            .append(" -> ")
            .append(mutation.valuePreview())
            .append("\n    ")
            .append(mutation.description())
            .append("\n");
      }
    }
  }

  private static void appendAuthorizationAttempts(
      StringBuilder out, AuthorizationActiveRunResult result) {
    var evidence = result.evidence();
    var tested = result.testedVariantIds();
    if (evidence == null || evidence.isEmpty()) {
      out.append("- none\n");
      return;
    }
    for (int index = 0; index < evidence.size(); index++) {
      var item = evidence.get(index);
      String variant =
          tested != null && index < tested.size() ? tested.get(index) : "attempt " + (index + 1);
      boolean selected = variant.equals(result.winningVariantId());
      out.append(index + 1).append(". ").append(variant).append("\n");
      appendSentRequest(out, "   ", item.request());
      out.append("   Status: ")
          .append(item.response() == null ? "none" : item.response().statusCode())
          .append("\n");
      out.append("   Owner: ").append(blank(item.owner(), "none")).append("\n");
      out.append("   Marker: ").append(blank(item.marker(), "none")).append("\n");
      out.append("   Selected: ").append(selected ? "yes" : "no").append("\n");
    }
  }

  private static void appendAuthorizationSelected(
      StringBuilder out, AuthorizationActiveRunResult result) {
    var item = selectedAuthorizationEvidence(result);
    if (item == null) {
      out.append("none\n");
      return;
    }
    out.append(blank(result.winningVariantId(), "none")).append("\n");
    appendSentRequest(out, "", item.request());
    out.append("Status: ")
        .append(item.response() == null ? "none" : item.response().statusCode())
        .append("\n");
    out.append("Owner: ").append(blank(item.owner(), "none")).append("\n");
    out.append("Marker: ").append(blank(item.marker(), "none")).append("\n");
    if (item.response() != null) out.append(shortBody(item.response().body())).append("\n");
  }

  private static AuthorizationEvidence selectedAuthorizationEvidence(
      AuthorizationActiveRunResult result) {
    if (result == null || result.evidence() == null || result.evidence().isEmpty()) return null;
    if (result.winningVariantId() == null) return null;
    var tested = result.testedVariantIds();
    if (tested != null) {
      int index = tested.indexOf(result.winningVariantId());
      if (index >= 0 && index < result.evidence().size()) return result.evidence().get(index);
    }
    return null;
  }

  private static String winningNotes(AuthorizationActiveRunResult result) {
    if (result.winningVariantId() == null || result.mutations() == null) return "none";
    java.util.LinkedHashSet<String> notes = new java.util.LinkedHashSet<>();
    for (var mutation : result.mutations()) {
      if (mutation == null || !result.winningVariantId().equals(mutation.variantId())) continue;
      if (mutation.logicIds() == null) continue;
      notes.addAll(mutation.logicIds());
    }
    return notes.isEmpty() ? "none" : String.join(", ", notes);
  }

  private static void appendAuthorizationEvidenceList(
      StringBuilder out, String title, java.util.List<AuthorizationEvidence> evidence) {
    out.append("\n").append(title).append(":\n");
    if (evidence == null || evidence.isEmpty()) {
      out.append("- none\n");
      return;
    }
    for (var item : evidence) {
      out.append(item.description()).append("\n");
      appendSentRequest(out, "", item.request());
      out.append("Status: ")
          .append(item.response() == null ? "none" : item.response().statusCode())
          .append("\n");
      out.append("Owner: ").append(blank(item.owner(), "none")).append("\n");
      out.append("Marker: ").append(blank(item.marker(), "none")).append("\n");
      if (item.response() != null) out.append(shortBody(item.response().body())).append("\n");
    }
  }

  private static void appendSentRequest(
      StringBuilder out, String indent, AuthorizationHttpEvidence request) {
    if (request == null) return;
    out.append(indent)
        .append(blank(request.method(), "GET"))
        .append(" ")
        .append(shownUrl(request.url()))
        .append("\n");
    if (request.relevantHeaders() != null) {
      for (String header : request.relevantHeaders()) {
        if (header == null || header.toLowerCase(java.util.Locale.ROOT).contains("[redacted]"))
          continue;
        out.append(indent).append("Header: ").append(header).append("\n");
      }
    }
    if (request.body() != null && !request.body().isBlank())
      out.append(indent).append("Body: ").append(request.body()).append("\n");
  }

  private static String blank(String value, String fallback) {
    return value == null || value.isBlank() ? fallback : value;
  }

  private static String shownUrl(String url) {
    if (url == null) return "";
    try {
      return java.net.URLDecoder.decode(url, java.nio.charset.StandardCharsets.UTF_8);
    } catch (IllegalArgumentException ex) {
      return url;
    }
  }

  private static String shortBody(String body) {
    if (body == null || body.isBlank()) return "(empty)";
    String clean = body.replace("\r", "").strip();
    String lower = clean.toLowerCase(java.util.Locale.ROOT);
    if (lower.startsWith("<!doctype") || lower.startsWith("<html"))
      return "HTML page, " + clean.length() + " characters";
    return clean.length() > 360 ? clean.substring(0, 360) + "..." : clean;
  }

  private boolean confirmAuthorizationActiveRun(AnalysisJob job) {
    if (confirmOverride != null) return confirmOverride.getAsBoolean();
    var active = job.authorizationActive();
    if (active == null || active.plan() == null) return false;
    var chosen = activeCandidateChooser.getSelectedItem();
    String method = job.method();
    String mutation = "allowlisted object-reference mutation";
    if (chosen instanceof AuthorizationActiveCandidate candidate
        && candidate.variants() != null
        && !candidate.variants().isEmpty()) {
      String selectedId =
          active.plan().selectedVariantIds() == null || active.plan().selectedVariantIds().isEmpty()
              ? candidate.variants().get(0).variantId()
              : active.plan().selectedVariantIds().get(0);
      AuthorizationVariant variant = candidate.variants().get(0);
      for (AuthorizationVariant item : candidate.variants()) {
        if (selectedId.equals(item.variantId())) variant = item;
      }
      method = variant.method();
      mutation = variant.url();
    }
    String reference = requestTarget(job.url());
    return JOptionPane.showConfirmDialog(
            this,
            "Send this horizontal IDOR mutation?\n\nHost: "
                + requestHost(job.url())
                + "\nMethod: "
                + method
                + "\nObject reference: "
                + reference
                + "\nMutation: "
                + mutation,
            "Confirm Horizontal IDOR active run",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE)
        == JOptionPane.OK_OPTION;
  }

  private void showAuthenticationActive(AnalysisJob job) {
    var active = job.authenticationActive();
    StringBuilder out = new StringBuilder();
    out.append(
        "Authentication Logic active testing runs a bounded set of RAG-derived scenarios "
            + "against the loopback target.\n"
            + "Review the scenarios before Run Active Agent; Confirm Execution replays the "
            + "winning scenario independently.\n\n");
    if (active != null && active.error() != null)
      out.append("Error: ").append(active.error()).append("\n\n");
    if (job.authenticationResult() == null) {
      out.append("Complete Authentication Logic Review before creating an active plan.");
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    createActivePlanButton.setEnabled(job.transaction() != null && !isActiveBusy(job));
    if (active == null || active.plan() == null) {
      out.append("Create an Authentication active plan for the selected transaction.");
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    out.append("Plan: ").append(active.plan().planId()).append("\n");
    out.append("LLM selected: ")
        .append(active.plan().selectedCandidateId())
        .append("\nLLM selected variants: ")
        .append(
            active.plan().selectedVariantIds() == null
                ? "not reported"
                : String.join(", ", active.plan().selectedVariantIds()))
        .append("\nLLM hypothesis: ")
        .append(active.plan().hypothesis())
        .append("\nLLM reason: ")
        .append(active.plan().decisionReason())
        .append("\n");
    if (active.plan().retrievedSources() != null && !active.plan().retrievedSources().isEmpty()) {
      out.append("RAG retrieved notes:\n");
      for (var source : active.plan().retrievedSources()) {
        out.append("- retrieved: ")
            .append(source.logicId())
            .append(" | ")
            .append(source.category())
            .append(" | score=")
            .append(source.score())
            .append("\n  Mechanism: ")
            .append(authenticationExcerpt(source.mechanism(), 320))
            .append("\n  Source: ")
            .append(source.sourceUrl())
            .append("\n");
      }
      out.append("LLM used RAG notes:\n");
      if (active.plan().usedLogicIds() == null || active.plan().usedLogicIds().isEmpty()) {
        out.append("- used: none reported\n");
      } else {
        for (String logicId : active.plan().usedLogicIds())
          out.append("- used: ").append(logicId).append("\n");
      }
    }
    out.append("Candidates:\n");
    for (var candidate : active.plan().candidates()) {
      activeCandidateChooser.addItem(candidate);
      out.append("- ")
          .append(candidate.bugType())
          .append(" | ")
          .append(candidate.label())
          .append("\n  Reason: ")
          .append(candidate.reason())
          .append("\n  Expected: ")
          .append(candidate.expectedSignal())
          .append("\n  Hypothesis: ")
          .append(candidate.hypothesis())
          .append("\n  RAG logic: ")
          .append(String.join(", ", candidate.sourceLogicIds()))
          .append("\n");
      for (var variant : candidate.variants()) {
        out.append("  - variant: ")
            .append(variant.variantId())
            .append(" | ")
            .append(variant.label())
            .append("\n    Content-Type: ")
            .append(variant.contentType())
            .append("\n    Body: ")
            .append(variant.bodyPreview().isEmpty() ? "(empty)" : variant.bodyPreview())
            .append("\n    Expected: ")
            .append(variant.expectedSignal())
            .append("\n");
      }
    }
    for (int index = 0; index < activeCandidateChooser.getItemCount(); index++) {
      Object item = activeCandidateChooser.getItemAt(index);
      if (item instanceof AuthenticationActiveCandidate authCandidate
          && authCandidate.candidateId().equals(active.plan().selectedCandidateId())) {
        activeCandidateChooser.setSelectedIndex(index);
        break;
      }
    }
    runActiveAgentButton.setEnabled(
        activeCandidateChooser.getItemCount() > 0 && !isActiveBusy(job));
    verifyInBrowserButton.setEnabled(canVerifyInBrowser(job));
    runBypassLoopButton.setEnabled(false);
    cancelActiveButton.setEnabled(false);
    if (active.run() != null) {
      var run = active.run();
      out.append("\nRun: ").append(run.runId()).append("\n");
      out.append("State: ").append(run.state()).append("\n");
      if (run.error() != null) out.append("Error: ").append(run.error()).append("\n");
      if (run.result() != null) {
        out.append("Result: ")
            .append(run.result().finalClassification())
            .append("\nSeverity: ")
            .append(run.result().severity())
            .append("\nCWE: ")
            .append(run.result().cwe())
            .append("\nCVSS: ")
            .append(run.result().cvssScore())
            .append(" ")
            .append(run.result().cvssVector())
            .append("\n")
            .append(run.result().explanation())
            .append("\n");
        appendAuthenticationCoverage(out, run.result(), run.selectedCandidate(), active.plan());
        var winningEvidence =
            run.result().winningVariantId() == null
                ? null
                : run.result().evidence().stream()
                    .filter(
                        item ->
                            item.description()
                                .contains("'" + run.result().winningVariantId() + "'"))
                    .findFirst()
                    .orElse(null);
        if (winningEvidence != null) {
          out.append("Winning variant evidence:\n");
          var evidence = winningEvidence;
          out.append("\nEvidence summary: ").append(evidence.description()).append("\n");
          appendAuthenticationHttpRequest(out, "Original request", evidence.originalRequest());
          appendAuthenticationHttpResponse(out, "Original response", evidence.originalResponse());
          appendAuthenticationHttpRequest(out, "Mutated request", evidence.request());
          appendAuthenticationHttpResponse(out, "Mutated response", evidence.response());
          out.append("Changes:\n");
          for (var change : evidence.changes()) {
            out.append("- ")
                .append(change.target())
                .append(" ")
                .append(change.operation())
                .append(" ")
                .append(change.location());
            if (change.before() != null) out.append("\n  Before: ").append(change.before());
            if (change.after() != null) out.append("\n  After: ").append(change.after());
            out.append("\n  Meaning: ").append(change.description());
            out.append("\n");
          }
          out.append("Signals: ")
              .append(String.join(", ", evidence.observedSignals()))
              .append("\n");
        }
      }
    }
    if (active.confirmation() != null) {
      var confirmation = active.confirmation();
      out.append("\nConfirmed: ").append(confirmation.confirmed()).append("\n");
      out.append("Bug: ").append(confirmation.bugType()).append("\n");
      out.append("Severity: ").append(confirmation.severity()).append("\n");
      out.append("CWE: ").append(confirmation.cwe()).append("\n");
      out.append("CVSS: ")
          .append(confirmation.cvssScore())
          .append(" ")
          .append(confirmation.cvssVector())
          .append("\n");
      out.append(confirmation.explanation()).append("\n");
      if (confirmation.evidence() != null && !confirmation.evidence().isEmpty()) {
        out.append("\nConfirmation replay evidence:\n");
        for (var evidence : confirmation.evidence()) {
          out.append("\nEvidence summary: ").append(evidence.description()).append("\n");
          appendAuthenticationHttpRequest(out, "Original request", evidence.originalRequest());
          appendAuthenticationHttpResponse(out, "Original response", evidence.originalResponse());
          appendAuthenticationHttpRequest(out, "Mutated request", evidence.request());
          appendAuthenticationHttpResponse(out, "Mutated response", evidence.response());
          for (var change : evidence.changes()) {
            out.append("- ")
                .append(change.target())
                .append(" ")
                .append(change.operation())
                .append(" ")
                .append(change.location())
                .append("\n");
          }
          out.append("Signals: ")
              .append(String.join(", ", evidence.observedSignals()))
              .append("\n");
        }
      }
    } else if (canVerifyInBrowser(job)) {
      out.append("\nPress Confirm Execution to confirm the active result.");
    }
    ColoredText.show(activeViewer, out.toString());
  }

  private static void appendAuthenticationCoverage(
      StringBuilder out,
      AuthenticationActiveRunResult result,
      AuthenticationActiveCandidate candidate,
      AuthenticationActivePlan plan) {
    out.append("Scenario coverage:\n");
    if (candidate == null || candidate.variants() == null) {
      out.append("- skipped: no scenario variants were reported\n");
      return;
    }
    for (var variant : candidate.variants()) {
      String status;
      if (variant.variantId().equals(result.winningVariantId())) {
        status = "confirmed";
      } else if (result.testedVariantIds() != null
          && result.testedVariantIds().contains(variant.variantId())) {
        status = "failed";
      } else if (plan == null
          || plan.selectedVariantIds() == null
          || !plan.selectedVariantIds().contains(variant.variantId())) {
        status = "not selected";
      } else if (result.winningVariantId() != null) {
        status = "skipped after success";
      } else {
        status = "skipped by budget";
      }
      out.append("- ")
          .append(status)
          .append(": ")
          .append(variant.variantId())
          .append(" | ")
          .append(variant.label())
          .append("\n");
    }
    out.append("RAG logic cited for this scenario: ")
        .append(
            candidate.sourceLogicIds() == null
                ? "none"
                : String.join(", ", candidate.sourceLogicIds()))
        .append("\n");
    if (result.replannedVariantIds() != null && !result.replannedVariantIds().isEmpty()) {
      out.append("Replanned after the first round: ")
          .append(String.join(", ", result.replannedVariantIds()))
          .append("\n");
    }
  }

  private static String authenticationExcerpt(String value, int limit) {
    if (value == null || value.isBlank()) return "not provided";
    String normalized = value.replaceAll("\\s+", " ").trim();
    return normalized.length() <= limit
        ? normalized
        : normalized.substring(0, limit).stripTrailing() + "...";
  }

  private static void appendAuthenticationHttpRequest(
      StringBuilder out, String label, AuthenticationActiveEvidence.Request request) {
    out.append("\n").append(label).append(":\n");
    out.append(request.method()).append(" ").append(requestTarget(request.url()));
    out.append(" HTTP/1.1\n");
    if (request.relevantHeaders() != null)
      for (String header : request.relevantHeaders()) out.append(header).append("\n");
    out.append("\n").append(request.body() == null ? "" : request.body()).append("\n");
  }

  private static void appendAuthenticationHttpResponse(
      StringBuilder out, String label, AuthenticationActiveEvidence.Response response) {
    out.append("\n").append(label).append(":\n");
    out.append("HTTP/1.1 ")
        .append(response.statusCode())
        .append(" ")
        .append(authenticationStatusText(response.statusCode()))
        .append("\n");
    if (response.relevantHeaders() != null)
      for (String header : response.relevantHeaders()) out.append(header).append("\n");
    out.append("\n").append(response.body() == null ? "" : response.body()).append("\n");
  }

  private static String authenticationStatusText(int statusCode) {
    return switch (statusCode) {
      case 200 -> "OK";
      case 201 -> "Created";
      case 202 -> "Accepted";
      case 204 -> "No Content";
      case 301 -> "Moved Permanently";
      case 302 -> "Found";
      case 304 -> "Not Modified";
      case 400 -> "Bad Request";
      case 401 -> "Unauthorized";
      case 403 -> "Forbidden";
      case 404 -> "Not Found";
      case 405 -> "Method Not Allowed";
      case 409 -> "Conflict";
      case 422 -> "Unprocessable Content";
      case 429 -> "Too Many Requests";
      case 500 -> "Internal Server Error";
      case 502 -> "Bad Gateway";
      case 503 -> "Service Unavailable";
      default -> "Status";
    };
  }

  private static String requestHost(String url) {
    try {
      var uri = java.net.URI.create(url);
      if (uri.getHost() == null) return url;
      return uri.getScheme()
          + "://"
          + uri.getHost()
          + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
    } catch (IllegalArgumentException ignored) {
      return url;
    }
  }

  private static String requestTarget(String url) {
    try {
      var uri = java.net.URI.create(url);
      String path = uri.getRawPath() == null ? "/" : uri.getRawPath();
      return uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
    } catch (IllegalArgumentException ignored) {
      return url;
    }
  }

  private void appendDomScript(StringBuilder out, AnalysisJob job) {
    String text = DomScriptText.from(job);
    if (text.isBlank()) return;
    out.append("\nDOM script sink:\n").append(text).append("\n");
  }

  private void showFlow(AnalysisJob job) {
    boolean busy = job != null && isActiveBusy(job);
    flowSpinner.setSpinning(busy);
    flowLabel.setText(busy ? flowText(job) : "Idle");
  }

  private static String flowText(AnalysisJob job) {
    return switch (job.status()) {
      case ACTIVE_PLANNING, AUTHENTICATION_ACTIVE_PLANNING, AUTHORIZATION_ACTIVE_PLANNING ->
          "Creating active plan";
      case ACTIVE_RUNNING, AUTHENTICATION_ACTIVE_RUNNING, AUTHORIZATION_ACTIVE_RUNNING ->
          "Running active test";
      case BYPASS_RUNNING -> "Trying bypass payloads";
      case BROWSER_VERIFY_RUNNING -> "Confirming execution";
      default -> "Working";
    };
  }

  private static boolean isSstiJob(AnalysisJob job) {
    if (job == null) return false;
    if ("ssti".equals(job.selectionSource())) return true;
    if (job.result() == null || job.result().findings() == null) return false;
    for (var finding : job.result().findings()) {
      if (finding.weakness() != null && finding.weakness().contains("Template Injection"))
        return true;
    }
    return false;
  }

  private static boolean isCommandInjectionJob(AnalysisJob job) {
    return job != null && "os_command_injection".equals(job.selectionSource());
  }

  private static String activeCandidateId(Object value) {
    if (value instanceof XssActiveCandidate candidate) return candidate.candidateId();
    if (value instanceof AuthenticationActiveCandidate candidate) return candidate.candidateId();
    if (value instanceof AuthorizationActiveCandidate candidate) return candidate.candidateId();
    if (value instanceof CommandInjectionCandidate candidate) return candidate.candidateId();
    if (value instanceof XxeActiveCandidate candidate) return candidate.candidateId();
    return null;
  }

  private boolean isActiveBusy(AnalysisJob job) {
    return job.status() == model.AnalysisStatus.ACTIVE_PLANNING
        || job.status() == model.AnalysisStatus.ACTIVE_RUNNING
        || job.status() == model.AnalysisStatus.BROWSER_VERIFY_RUNNING
        || job.status() == model.AnalysisStatus.BYPASS_RUNNING
        || job.status() == model.AnalysisStatus.AUTHENTICATION_ACTIVE_PLANNING
        || job.status() == model.AnalysisStatus.AUTHENTICATION_ACTIVE_RUNNING
        || job.status() == model.AnalysisStatus.AUTHORIZATION_ACTIVE_PLANNING
        || job.status() == model.AnalysisStatus.AUTHORIZATION_ACTIVE_RUNNING;
  }

  private boolean canVerifyInBrowser(AnalysisJob job) {
    if (job != null && "authorization_logic".equals(job.selectionSource())) {
      var active = job.authorizationActive();
      if (isActiveBusy(job)
          || active == null
          || active.plan() == null
          || active.confirmation() != null) return false;
      boolean hasPayload =
          active.plan().selectedVariantIds() != null
              && !active.plan().selectedVariantIds().isEmpty();
      if (!hasPayload && active.plan().candidates() != null) {
        for (var candidate : active.plan().candidates()) {
          if (candidate.variants() != null && !candidate.variants().isEmpty()) hasPayload = true;
        }
      }
      if (!hasPayload) return false;
      var run = active.run();
      if (run == null) return true;
      return "COMPLETED".equals(run.state())
          && run.result() != null
          && "confirmed_horizontal_idor".equals(run.result().finalClassification());
    }
    if (job != null
        && ("authentication_logic".equals(job.selectionSource())
            || "jwt_oauth".equals(job.selectionSource())
            || "context_access_control".equals(job.selectionSource()))) {
      var active = job.authenticationActive();
      return !isActiveBusy(job)
          && active != null
          && active.run() != null
          && active.confirmation() == null
          && "COMPLETED".equals(active.run().state())
          && active.run().result() != null
          && "confirmed_bypass".equals(active.run().result().finalClassification());
    }
    if (job == null
        || isActiveBusy(job)
        || job.activeRun() == null
        || job.activeRun().selectedCandidate() == null
        || job.activeRun().result() == null) return false;
    var run = job.activeRun();
    var result = run.result();
    var summary =
        result.evidenceSummary() != null ? result.evidenceSummary() : run.evidenceSummary();
    if (isSstiJob(job))
      return "COMPLETED".equals(run.state())
          && "template_evaluated".equals(result.finalClassification());
    return "COMPLETED".equals(run.state())
        && (("possible_xss_needs_browser_verify".equals(result.finalClassification())
                && summary != null
                && "passed".equals(summary.verificationStatus()))
            || ("no_active_reflection_signal".equals(result.finalClassification())
                && result.limitations() != null
                && result.limitations().contains("stored_form_not_in_http_body"))
            || bypassReadyForConfirm(job));
  }

  private boolean bypassReadyForConfirm(AnalysisJob job) {
    var bypass = job.bypassRun();
    if (bypass == null || !"completed".equals(bypass.state()) || bypass.payloadAttempts() == null)
      return false;
    return bypass.payloadAttempts().stream().anyMatch(attempt -> attempt.executed());
  }

  private boolean canRunBypassLoop(AnalysisJob job) {
    if (job == null
        || isActiveBusy(job)
        || job.activeRun() == null
        || job.activeRun().selectedCandidate() == null
        || job.activeRun().result() == null) return false;
    if (isSstiJob(job)) return sstiBypassReady(job.activeRun());
    var run = job.activeRun();
    return "COMPLETED".equals(run.state())
        && java.util.Set.of("query", "form").contains(run.selectedCandidate().source())
        && (encodedReflectionReady(run) || rawReflectionReady(run) || llmRequestedBypass(run));
  }

  private static boolean sstiBypassReady(model.XssActiveRun run) {
    if (!"COMPLETED".equals(run.state()) || run.result() == null) return false;
    if ("template_evaluated".equals(run.result().finalClassification())) return false;
    return run.decisionTrace() != null
        && run.decisionTrace().stream()
            .anyMatch(
                entry ->
                    "REQUEST_BYPASS".equals(entry.proposedAction())
                        && "accepted".equals(entry.policyResult()));
  }

  private boolean encodedReflectionReady(model.XssActiveRun run) {
    var summary =
        run.result().evidenceSummary() != null
            ? run.result().evidenceSummary()
            : run.evidenceSummary();
    return "harmless_encoded_reflection".equals(run.result().finalClassification())
        && summary != null
        && "passed".equals(summary.verificationStatus());
  }

  private boolean rawReflectionReady(model.XssActiveRun run) {
    var summary =
        run.result().evidenceSummary() != null
            ? run.result().evidenceSummary()
            : run.evidenceSummary();
    return "reflected_but_needs_bypass_attempt".equals(run.result().finalClassification())
        && summary != null
        && "passed".equals(summary.verificationStatus());
  }

  private boolean llmRequestedBypass(model.XssActiveRun run) {
    if (run.decisionTrace() == null) return false;
    return run.decisionTrace().stream()
        .anyMatch(
            entry ->
                "REQUEST_BYPASS".equals(entry.proposedAction())
                    && "accepted".equals(entry.policyResult()));
  }

  private void appendConfirmedConclusion(StringBuilder out, AnalysisJob job) {
    if (job.browserVerification() == null) return;
    if ("confirmed_ssti".equals(job.browserVerification().verdict())) {
      out.append(
          "\nConclusion: Confirm Execution saw the computed result on the attack page and not on the baseline. This is an SSTI bug.\n");
      return;
    }
    if (!"confirmed_xss".equals(job.browserVerification().verdict())) return;
    out.append(
        "\nConclusion: Confirm Execution recorded a dialog on the attack page and no dialog on the baseline. This is an XSS bug.\n");
  }

  private void appendBrowserVerification(StringBuilder out, AnalysisJob job) {
    if (job.browserVerificationError() != null)
      out.append("\nBrowser Verification Error:\n")
          .append(job.browserVerificationError())
          .append("\n");
    if (job.browserVerification() == null) return;
    BrowserVerificationResponse verification = job.browserVerification();
    boolean sstiConfirm = "ssti".equals(job.selectionSource());
    out.append(sstiConfirm ? "\nConfirm Execution:\n" : "\nBrowser Verification:\n");
    out.append("- id: ").append(verification.verificationId()).append("\n");
    out.append("- state: ").append(verification.state()).append("\n");
    out.append("- mode: ")
        .append("headless".equals(verification.mode()) ? "headless_chromium" : verification.mode())
        .append("\n");
    out.append("- target parameter: ").append(verification.targetParameter()).append("\n");
    out.append("- verdict: ")
        .append(verification.verdict())
        .append(" confidence=")
        .append(verification.confidence())
        .append("\n");
    out.append("- reason: ")
        .append(sstiConfirm ? sstiConfirmReason(verification) : browserReason(verification))
        .append("\n");
    if (verification.error() != null)
      out.append("- error: ").append(verification.error()).append("\n");
    if (sstiConfirm) {
      appendSstiConfirm(out, verification);
    } else if (verification.payloadAttempts() != null
        && !verification.payloadAttempts().isEmpty()) {
      out.append("\nPayload Attempts:\n");
      for (var attempt : verification.payloadAttempts())
        appendPayloadAttempt(out, verification, attempt);
    } else {
      appendSignals(out, "Baseline Signals", verification.baselineSignals());
      appendSignals(out, "Attack Signals", verification.attackSignals());
    }
    if (!sstiConfirm && verification.evidence() != null && !verification.evidence().isEmpty()) {
      out.append("\nBrowser Evidence:\n");
      for (var evidence : verification.evidence())
        out.append("- ")
            .append(evidence.evidenceId())
            .append(": ")
            .append(evidence.summary())
            .append("\n")
            .append(evidence.details())
            .append("\n");
    }
    if (verification.limitations() != null && !verification.limitations().isEmpty())
      out.append("Browser limitations: ")
          .append(String.join(", ", verification.limitations()))
          .append("\n");
    if ("dom_marker_observed_but_no_execution_signal".equals(browserReason(verification)))
      out.append(
          "Explanation: The payload marker appeared in the rendered DOM, but no console/window/dialog execution marker was observed. Therefore browser execution was not confirmed.\n");
  }

  private void appendBypassLoop(StringBuilder out, AnalysisJob job) {
    if (job.bypassError() != null)
      out.append("\nBypass Loop Error:\n").append(job.bypassError()).append("\n");
    if (job.bypassRun() == null) return;
    XssBypassRun run = job.bypassRun();
    out.append("\nBypass Loop:\n");
    out.append("- id: ").append(run.bypassRunId()).append("\n");
    out.append("- state: ").append(run.state()).append("\n");
    out.append("- target parameter: ").append(run.targetParameter()).append("\n");
    out.append("- verdict: ")
        .append(run.verdict())
        .append(" confidence=")
        .append(run.confidence())
        .append("\n");
    out.append("- confirmed_by: ")
        .append(run.confirmedBy())
        .append(" (")
        .append(bypassConfirmedByExplanation(run))
        .append(")\n");
    out.append("- qwen_success: ")
        .append(run.qwenSuccess())
        .append(" (")
        .append(bypassQwenSuccessExplanation(run))
        .append(")\n");
    out.append("- reason: ").append(browserReason(run)).append("\n");
    if (run.stoppedReason() != null)
      out.append("- stopped_reason: ").append(run.stoppedReason()).append("\n");
    String verdictExplanation = bypassVerdictExplanation(run);
    if (verdictExplanation != null)
      out.append("- result meaning: ").append(verdictExplanation).append("\n");
    if (run.error() != null) out.append("- error: ").append(run.error()).append("\n");
    if (run.rounds() != null && !run.rounds().isEmpty()) {
      out.append("\nBypass Rounds:\n");
      for (var round : run.rounds()) {
        out.append("- round #")
            .append(round.roundNumber())
            .append(" parser=")
            .append(round.parserStatus())
            .append(" proposed=")
            .append(round.proposedPayloadCount())
            .append(" accepted=")
            .append(round.acceptedPayloadCount())
            .append(" executed=")
            .append(round.executedPayloadCount())
            .append("\n");
        if (round.rawQwenOutputHash() != null)
          out.append("  - raw_qwen_hash: ").append(round.rawQwenOutputHash()).append("\n");
        if (round.schemaError() != null)
          out.append("  - schema_error: ").append(round.schemaError()).append("\n");
        if (round.rawQwenOutputPreview() != null && !round.rawQwenOutputPreview().isBlank())
          out.append("  - raw_qwen_preview: ").append(round.rawQwenOutputPreview()).append("\n");
      }
    }
    if (run.payloadAttempts() != null && !run.payloadAttempts().isEmpty()) {
      out.append("\nBypass Payload Attempts:\n");
      for (var attempt : run.payloadAttempts()) appendPayloadAttempt(out, run, attempt);
    } else {
      appendSignals(out, "Bypass Baseline Signals", run.baselineSignals());
      appendSignals(out, "Bypass Attack Signals", run.attackSignals());
    }
    if (run.evidence() != null && !run.evidence().isEmpty()) {
      out.append("\nBypass Evidence:\n");
      for (var evidence : run.evidence())
        out.append("- ")
            .append(evidence.evidenceId())
            .append(": ")
            .append(evidence.summary())
            .append("\n")
            .append(evidence.details())
            .append("\n");
    }
    if (run.limitations() != null && !run.limitations().isEmpty())
      out.append("Bypass limitations: ").append(String.join(", ", run.limitations())).append("\n");
    if ("dom_marker_observed_but_no_execution_signal".equals(browserReason(run)))
      out.append(
          "Explanation: The payload marker appeared in the rendered DOM, but no console/window/dialog execution marker was observed. Therefore browser execution was not confirmed.\n");
  }

  private String bypassConfirmedByExplanation(XssBypassRun run) {
    return switch (run.confirmedBy()) {
      case "qwen" -> "Qwen-generated payload produced the execution signal";
      case "fallback" -> "deterministic fallback payload produced the execution signal";
      default -> "no payload confirmed XSS execution";
    };
  }

  private String bypassQwenSuccessExplanation(XssBypassRun run) {
    if (run.qwenSuccess()) return "a Qwen-generated payload produced the execution signal";
    if ("fallback".equals(run.confirmedBy()))
      return "Qwen did not produce the confirmed payload; fallback confirmed it";
    return "no Qwen-generated payload produced an execution signal";
  }

  private String bypassVerdictExplanation(XssBypassRun run) {
    if (run.verdict() == null) return null;
    return switch (run.verdict()) {
      case "ready_for_confirm" ->
          "a payload was sent. Press Confirm Execution to record the browser dialog evidence";
      case "confirmed_xss" ->
          "browser observed an execution-level signal only after the attack payload";
      case "not_confirmed_after_bypass_budget" ->
          "bounded payload attempts completed, but no execution-level browser signal was observed";
      case "payload_rejected_by_policy" ->
          "proposed payloads were rejected by policy before browser execution";
      case "inconclusive" -> "the bypass attempt did not produce enough evidence for a verdict";
      default -> null;
    };
  }

  private void appendPayloadAttempt(
      StringBuilder out,
      BrowserVerificationResponse verification,
      model.BrowserPayloadAttempt attempt) {
    appendPayloadAttempt(
        out, attempt, verification.baselineSignals(), verification.attackSignals());
  }

  private void appendPayloadAttempt(
      StringBuilder out, XssBypassRun run, model.BrowserPayloadAttempt attempt) {
    appendPayloadAttempt(out, attempt, run.baselineSignals(), run.attackSignals());
  }

  private void appendPayloadAttempt(
      StringBuilder out,
      model.BrowserPayloadAttempt attempt,
      List<BrowserVerificationSignal> baselineSignals,
      List<BrowserVerificationSignal> attackSignals) {
    out.append("- #")
        .append(attempt.attemptNumber())
        .append(" ")
        .append(attempt.payloadId())
        .append("\n");
    out.append("  - source: ").append(attempt.payloadSource()).append("\n");
    out.append("  - policy: ").append(attempt.policyStatus()).append("\n");
    out.append("  - expected_signal: ").append(attempt.expectedSignal()).append("\n");
    out.append("  - executed: ").append(attempt.executed()).append("\n");
    if (attempt.payloadTemplatePreview() != null)
      out.append("  - payload_preview: ").append(attempt.payloadTemplatePreview()).append("\n");
    if (attempt.payloadHash() != null)
      out.append("  - payload_hash: ").append(attempt.payloadHash()).append("\n");
    if (attempt.encodedPayloadPreview() != null)
      out.append("  - encoded_payload_preview: ")
          .append(attempt.encodedPayloadPreview())
          .append("\n");
    if (attempt.rejectReason() != null)
      out.append("  - reject_reason: ").append(attempt.rejectReason()).append("\n");
    if (attempt.skippedReason() != null)
      out.append("  - skipped_reason: ").append(attempt.skippedReason()).append("\n");
    appendPhaseSignals(
        out, "baseline", signalsForAttempt(baselineSignals, attempt.attemptNumber()));
    appendPhaseSignals(out, "attack", signalsForAttempt(attackSignals, attempt.attemptNumber()));
    out.append("  - result: ")
        .append(attemptResult(baselineSignals, attackSignals, attempt.attemptNumber()))
        .append("\n");
  }

  private String attemptResult(BrowserVerificationResponse verification, int attemptNumber) {
    return attemptResult(
        verification.baselineSignals(), verification.attackSignals(), attemptNumber);
  }

  private String attemptResult(
      List<BrowserVerificationSignal> baselineSignals,
      List<BrowserVerificationSignal> attackSignals,
      int attemptNumber) {
    var baseline = signalsForAttempt(baselineSignals, attemptNumber);
    var attack = signalsForAttempt(attackSignals, attemptNumber);
    boolean baselineExecution = executionSignalObserved(baseline);
    boolean attackExecution = executionSignalObserved(attack);
    if (attackExecution && !baselineExecution) return "execution_signal_observed";
    if (domMarkerObserved(attack)) return "dom_marker_observed_but_no_execution_signal";
    return "no_browser_marker_observed";
  }

  private void appendSstiConfirm(StringBuilder out, BrowserVerificationResponse verification) {
    if (verification.payloadAttempts() != null)
      for (var attempt : verification.payloadAttempts())
        if (attempt.payloadTemplatePreview() != null)
          out.append("- probe: ").append(attempt.payloadTemplatePreview()).append("\n");
    if (verification.evidence() == null) return;
    for (var evidence : verification.evidence())
      out.append("- ")
          .append(evidence.summary())
          .append("\n")
          .append(evidence.details())
          .append("\n");
  }

  private String sstiConfirmReason(BrowserVerificationResponse verification) {
    return "confirmed_ssti".equals(verification.verdict())
        ? "template_evaluation_observed"
        : "template_evaluation_not_observed";
  }

  private String browserReason(BrowserVerificationResponse verification) {
    boolean baselineExecution = executionSignalObserved(verification.baselineSignals());
    boolean attackExecution = executionSignalObserved(verification.attackSignals());
    if (attackExecution && !baselineExecution) return "attack_execution_signal_observed";
    if (domMarkerObserved(verification.attackSignals()))
      return "dom_marker_observed_but_no_execution_signal";
    return "no_browser_marker_observed";
  }

  private String browserReason(XssBypassRun run) {
    if ("running".equals(run.state()) || "queued".equals(run.state()))
      return "bypass_still_running";
    boolean baselineExecution = executionSignalObserved(run.baselineSignals());
    boolean attackExecution = executionSignalObserved(run.attackSignals());
    if (attackExecution && !baselineExecution) return "attack_execution_signal_observed";
    if (domMarkerObserved(run.attackSignals()))
      return "dom_marker_observed_but_no_execution_signal";
    return "no_browser_marker_observed";
  }

  private boolean executionSignalObserved(List<BrowserVerificationSignal> signals) {
    if (signals == null) return false;
    return signals.stream()
        .anyMatch(
            signal ->
                signal.observed()
                    && List.of("console_marker", "window_marker", "dialog_marker")
                        .contains(signal.signalType()));
  }

  private boolean domMarkerObserved(List<BrowserVerificationSignal> signals) {
    if (signals == null) return false;
    return signals.stream()
        .anyMatch(signal -> signal.observed() && "dom_marker".equals(signal.signalType()));
  }

  private List<BrowserVerificationSignal> signalsForAttempt(
      List<BrowserVerificationSignal> signals, int attemptNumber) {
    if (signals == null) return List.of();
    return signals.stream()
        .filter(signal -> signal.attemptNumber() != null && signal.attemptNumber() == attemptNumber)
        .toList();
  }

  private void appendPhaseSignals(
      StringBuilder out, String phase, List<BrowserVerificationSignal> signals) {
    out.append("  - ").append(phase).append(":\n");
    for (var signalType :
        List.of("console_marker", "window_marker", "dialog_marker", "dom_marker")) {
      var signal = findSignal(signals, signalType);
      out.append("    - ")
          .append(signalType)
          .append(": ")
          .append(signal != null && signal.observed());
      if (signal != null && signal.notes() != null) out.append(" notes=").append(signal.notes());
      out.append("\n");
    }
  }

  private BrowserVerificationSignal findSignal(
      List<BrowserVerificationSignal> signals, String signalType) {
    var first =
        signals.stream()
            .filter(signal -> signalType.equals(signal.signalType()))
            .findFirst()
            .orElse(null);
    return signals.stream()
        .filter(signal -> signalType.equals(signal.signalType()))
        .filter(BrowserVerificationSignal::observed)
        .findFirst()
        .orElse(first);
  }

  private void appendSignals(
      StringBuilder out, String title, List<BrowserVerificationSignal> signals) {
    if (signals == null || signals.isEmpty()) return;
    out.append("\n").append(title).append(":\n");
    for (var signal : signals)
      out.append("- ")
          .append(signal.signalId())
          .append(" ")
          .append(signal.phase())
          .append("/")
          .append(signal.signalType())
          .append(" observed=")
          .append(signal.observed())
          .append(" source=")
          .append(signal.source())
          .append(signal.notes() == null ? "" : " notes=" + signal.notes())
          .append("\n");
  }

  private void exportReport() {
    FindingTableModel.requireEdt();
    boolean mock = selected == null;
    AnalysisJob reportJob = mock ? MockReportFactory.authenticationLogin() : selected;
    boolean commandInjection = "os_command_injection".equals(reportJob.selectionSource());
    if (mock && !mockRunCompleted) return;
    if (!mock
        && (reportJob.result() == null
            && (reportJob.authenticationActive() == null
                || reportJob.authenticationActive().confirmation() == null)
            && (reportJob.authorizationActive() == null
                || reportJob.authorizationActive().confirmation() == null)
            && (!commandInjection
                || reportJob.commandInjectionActive() == null
                || reportJob.commandInjectionActive().run() == null))) return;
    boolean ssti = "ssti".equals(reportJob.selectionSource());
    boolean xxe = "xxe".equals(reportJob.selectionSource());
    boolean authentication = "authentication_logic".equals(reportJob.selectionSource());
    boolean jwtOauth = "jwt_oauth".equals(reportJob.selectionSource());
    boolean ctxAccess = "context_access_control".equals(reportJob.selectionSource());
    boolean authorization = "authorization_logic".equals(reportJob.selectionSource());
    var chooser = new JFileChooser();
    chooser.setDialogTitle(
        mock
            ? "Export mockup Authentication report"
            : authorization
                ? "Export Horizontal IDOR report"
                : ctxAccess
                    ? "Export Context-Dependent Access Control report"
                    : jwtOauth
                        ? "Export JWT & OAuth report"
                        : authentication
                            ? "Export Authentication report"
                            : commandInjection
                                ? "Export Command Injection report"
                                : xxe
                                    ? "Export XXE report"
                                    : ssti ? "Export SSTI report" : "Export XSS report");
    chooser.setSelectedFile(
        new java.io.File(
            mock
                ? "infinite-monkey-mockup-authentication-report.pdf"
                : authorization
                    ? "infinite-monkey-horizontal-idor-report.pdf"
                    : ctxAccess
                        ? "infinite-monkey-context-access-report.pdf"
                        : jwtOauth
                            ? "infinite-monkey-jwt-oauth-report.pdf"
                            : authentication
                                ? "infinite-monkey-authentication-report.pdf"
                                : ssti
                                    ? "infinite-monkey-ssti-report.pdf"
                                    : commandInjection
                                        ? "infinite-monkey-command-injection-report.pdf"
                                        : xxe
                                            ? "infinite-monkey-xxe-report.pdf"
                                            : "infinite-monkey-xss-report.pdf"));
    var markdown = new FileNameExtensionFilter("Markdown report (*.md)", "md");
    var pdf = new FileNameExtensionFilter("PDF report (*.pdf)", "pdf");
    chooser.addChoosableFileFilter(pdf);
    chooser.addChoosableFileFilter(markdown);
    chooser.setFileFilter(pdf);
    if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
    var file = chooser.getSelectedFile();
    if (file == null) return;
    boolean asPdf = chooser.getFileFilter() == pdf || file.getName().toLowerCase().endsWith(".pdf");
    if (!file.getName().contains("."))
      file = new java.io.File(file.getParentFile(), file.getName() + (asPdf ? ".pdf" : ".md"));
    try {
      String report = XssReport.markdown(reportJob);
      if (asPdf) Files.write(file.toPath(), XssReport.pdf(reportJob));
      else Files.writeString(file.toPath(), report);
      status.setText((mock ? "Mockup report saved: " : "Report saved: ") + file.getAbsolutePath());
    } catch (Exception exception) {
      status.setText("Report was not saved: " + exception.getMessage());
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
    jobDeletionListener.accept(List.of(id));
    clearHistoryButton.setEnabled(jobs.getRowCount() > 0);
    status.setText("Selected job deleted.");
  }

  private void clearCurrentView() {
    FindingTableModel.requireEdt();
    table.clearSelection();
    showPreviewWorkspace();
  }

  private void showPreviewWorkspace() {
    selected = null;
    stopMockFlowTimer();
    mockRunCompleted = false;
    mockStage = MockStage.PREVIEW;
    styleModeBadge(true);
    clearButton.setEnabled(false);
    deleteSelectedItem.setEnabled(false);
    WorkspacePreview.populateFindings(findingNames);
    WorkspacePreview.show(requestViewer, WorkspacePreview::request);
    WorkspacePreview.show(responseViewer, WorkspacePreview::response);
    WorkspacePreview.show(technologyViewer, WorkspacePreview::technology);
    details.showFinding(null);
    exportReportButton.setEnabled(false);
    activeCandidateChooser.removeAllItems();
    createActivePlanButton.setEnabled(false);
    runActiveAgentButton.setEnabled(false);
    verifyInBrowserButton.setEnabled(false);
    runBypassLoopButton.setEnabled(false);
    cancelActiveButton.setEnabled(false);
    boundaryPanel.showJob(null);
    showActive(null);
    status.setText("Mockup preview active. Select a captured Burp job to switch to live data.");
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
    clearHistoryButton.setEnabled(false);
    clearCurrentView();
    status.setText("History cleared.");
  }

  public void showStatus(String message) {
    onEdt(
        () -> {
          if (jobs.getRowCount() > 0) status.setText(message);
        });
  }

  public void close() {
    if (!closed.compareAndSet(false, true)) return;
    Runnable stopTimers =
        () -> {
          stopMockFlowTimer();
          flowSpinner.setSpinning(false);
          if (themeTimer != null) themeTimer.stop();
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

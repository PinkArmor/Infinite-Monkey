package ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Files;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import model.AnalysisJob;
import model.BrowserVerificationResponse;
import model.BrowserVerificationSignal;
import model.XssActiveCandidate;
import model.XssBypassRun;

public final class InfiniteMonkeyTab extends JPanel {
  private final AnalysisTableModel jobs = new AnalysisTableModel();
  private final JTable table = new JTable(jobs);
  private final DefaultListModel<String> findingNames = new DefaultListModel<>();
  private final JList<String> findings = new JList<>(findingNames);
  private final FindingDetailPanel details = new FindingDetailPanel();
  private final JTextArea requestViewer = new JTextArea();
  private final JTextArea responseViewer = new JTextArea();
  private final JTextArea technologyViewer = new JTextArea();
  private final JTextPane activeViewer =
      new JTextPane() {
        @Override
        public boolean getScrollableTracksViewportWidth() {
          return true;
        }
      };
  private final JComboBox<XssActiveCandidate> activeCandidateChooser = new JComboBox<>();
  private final JButton createActivePlanButton = new JButton("Create Active Plan");
  private final JButton runActiveAgentButton = new JButton("Run Active Agent");
  private final JButton runBypassLoopButton = new JButton("Try Bypass Payloads");
  private final JButton verifyInBrowserButton = new JButton("Confirm Execution");
  private final JButton cancelActiveButton = new JButton("Cancel Active");
  private final BugBoundaryPanel boundaryPanel = new BugBoundaryPanel();
  private final JButton clearHistoryButton = new JButton("Clear History");
  private final JButton exportReportButton = new JButton("Export Report");
  private final JButton clearButton = new JButton("Clear");
  private final JMenuItem deleteSelectedItem = new JMenuItem("Delete selected");
  private final BooleanSupplier confirmHistoryDeletion;
  private final JLabel status =
      new JLabel("Select HTTP History rows, then Send to Infinite Monkey.");
  private final AtomicBoolean closed = new AtomicBoolean();
  private volatile Consumer<List<String>> jobDeletionListener = ignored -> {};
  private volatile BiConsumer<String, JobAction> jobActionListener = (id, action) -> {};
  private volatile BiConsumer<String, String> activeRunListener = (id, candidateId) -> {};
  private volatile BooleanSupplier confirmOverride;
  private volatile Predicate<AnalysisJob> securityTestChooser =
      job -> SecurityTestDialog.choose(this, job);
  private AnalysisJob selected;

  public InfiniteMonkeyTab() {
    this(null);
  }

  InfiniteMonkeyTab(BooleanSupplier confirmHistoryDeletion) {
    super(new BorderLayout(8, 8));
    FindingTableModel.requireEdt();
    this.confirmHistoryDeletion = confirmHistoryDeletion;
    setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
    var header = new JPanel(new BorderLayout());
    header.add(new JLabel("Infinite Monkey v0.0"), BorderLayout.WEST);
    var actions = new JPanel();
    clearButton.setEnabled(false);
    clearButton.addActionListener(ignored -> deleteSelectedJob());
    clearHistoryButton.setEnabled(false);
    clearHistoryButton.addActionListener(ignored -> clearHistory());
    actions.add(clearButton);
    actions.add(clearHistoryButton);
    header.add(actions, BorderLayout.EAST);
    add(header, BorderLayout.NORTH);
    requestViewer.setEditable(false);
    responseViewer.setEditable(false);
    technologyViewer.setEditable(false);
    activeViewer.setEditable(false);
    technologyViewer.setLineWrap(true);
    technologyViewer.setWrapStyleWord(true);
    activeViewer.setEditable(false);
    var textFont = new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12);
    requestViewer.setFont(textFont);
    responseViewer.setFont(textFont);
    technologyViewer.setFont(textFont);
    activeViewer.setFont(textFont);
    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    table.setAutoCreateRowSorter(true);
    table.setFillsViewportHeight(true);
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
    var detailTabs = new JTabbedPane();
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
    var footer = new JPanel(new BorderLayout(8, 0));
    footer.add(status, BorderLayout.CENTER);
    footer.add(exportReportButton, BorderLayout.EAST);
    add(footer, BorderLayout.SOUTH);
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

  public void setOverrideConfirmation(BooleanSupplier confirmation) {
    confirmOverride = confirmation;
  }

  void setSecurityTestChooser(Predicate<AnalysisJob> chooser) {
    securityTestChooser = chooser;
  }

  private void runSecurityTest() {
    FindingTableModel.requireEdt();
    AnalysisJob job = selected;
    if (!SecurityTestDialog.isXssRunnable(job)) return;
    if (!securityTestChooser.test(job)) return;
    if (selected == null || !selected.id().equals(job.id())) return;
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
    return JOptionPane.showConfirmDialog(
            this,
            "Try bypass payloads against this selected transaction?\n\n"
                + "Target: "
                + host
                + "\n\n"
                + "Infinite Monkey will send bounded active XSS payloads only to the selected "
                + "URL/parameter. Continue only for labs or targets you are allowed to test.",
            "Confirm active XSS bypass",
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
    boundaryPanel.showJob(selected);
    showActive(selected);
    clearButton.setEnabled(selected != null);
    deleteSelectedItem.setEnabled(selected != null);
    exportReportButton.setEnabled(selected != null && selected.result() != null);
    findingNames.clear();
    if (selected == null) {
      requestViewer.setText("");
      responseViewer.setText("");
      technologyViewer.setText("");
      showActive(null);
      status.setText("Select an analysis job.");
      details.showMessage("Select an analysis job.");
      return;
    }
    requestViewer.setText(selected.requestText());
    responseViewer.setText(selected.responseText());
    showTechnologies(
        selected.triage() != null
            ? selected.triage().technologies()
            : selected.result() == null ? null : selected.result().technologies());
    requestViewer.setCaretPosition(0);
    responseViewer.setCaretPosition(0);
    status.setText("Selected job: " + selected.status());
    if (selected.errorMessage() != null) {
      details.showMessage("Failed: " + selected.errorMessage());
      return;
    }
    if (selected.result() == null) {
      details.showMessage("Status: " + selected.status());
      return;
    }
    var scope = selected.result().analysisScope();
    if (scope != null) {
      status.setText(
          "XSS analysis: "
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

  private void showTechnologies(List<model.TechnologyHint> technologies) {
    if (technologies == null) {
      technologyViewer.setText("Technology fingerprints will appear after triage.");
      return;
    }
    if (technologies.isEmpty()) {
      technologyViewer.setText("No technology fingerprints observed in this captured transaction.");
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
    technologyViewer.setText(text.toString());
    technologyViewer.setCaretPosition(0);
  }

  private JPanel activePanel() {
    activeCandidateChooser.setRenderer(
        new DefaultListCellRenderer() {
          @Override
          public java.awt.Component getListCellRendererComponent(
              JList<?> list, Object value, int index, boolean selected, boolean focus) {
            super.getListCellRendererComponent(list, value, index, selected, focus);
            if (value instanceof XssActiveCandidate candidate) setText(candidate.label());
            return this;
          }
        });
    createActivePlanButton.addActionListener(
        ignored -> performJobAction(JobAction.CREATE_ACTIVE_PLAN));
    runActiveAgentButton.addActionListener(
        ignored -> {
          FindingTableModel.requireEdt();
          if (selected == null) return;
          var candidate = (XssActiveCandidate) activeCandidateChooser.getSelectedItem();
          if (candidate == null) return;
          activeRunListener.accept(selected.id(), candidate.candidateId());
        });
    cancelActiveButton.addActionListener(ignored -> performJobAction(JobAction.CANCEL_ACTIVE));
    verifyInBrowserButton.addActionListener(
        ignored -> performJobAction(JobAction.VERIFY_IN_BROWSER));
    runBypassLoopButton.addActionListener(ignored -> performJobAction(JobAction.RUN_BYPASS_LOOP));
    activeCandidateChooser.setPreferredSize(new Dimension(360, 28));
    activeCandidateChooser.setMaximumRowCount(12);
    var buttons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT));
    buttons.add(createActivePlanButton);
    buttons.add(runActiveAgentButton);
    buttons.add(runBypassLoopButton);
    buttons.add(verifyInBrowserButton);
    buttons.add(cancelActiveButton);
    var candidateRow = new JPanel(new BorderLayout(6, 0));
    candidateRow.add(new JLabel("Input:"), BorderLayout.WEST);
    candidateRow.add(activeCandidateChooser, BorderLayout.CENTER);
    var actions = new JPanel(new BorderLayout(0, 4));
    actions.add(buttons, BorderLayout.NORTH);
    actions.add(candidateRow, BorderLayout.SOUTH);
    var panel = new JPanel(new BorderLayout(8, 8));
    panel.add(actions, BorderLayout.NORTH);
    panel.add(new JScrollPane(activeViewer), BorderLayout.CENTER);
    showActive(null);
    return panel;
  }

  private void showActive(AnalysisJob job) {
    FindingTableModel.requireEdt();
    activeCandidateChooser.removeAllItems();
    boolean canCreate =
        job != null && job.transaction() != null && job.result() != null && !isActiveBusy(job);
    createActivePlanButton.setEnabled(canCreate);
    runActiveAgentButton.setEnabled(false);
    verifyInBrowserButton.setEnabled(false);
    runBypassLoopButton.setEnabled(false);
    cancelActiveButton.setEnabled(
        job != null && job.status() == model.AnalysisStatus.ACTIVE_RUNNING);
    if (job == null) {
      ColoredText.show(
          activeViewer, "Select a completed XSS analysis job to create an active plan.");
      return;
    }
    StringBuilder out = new StringBuilder();
    out.append("XSS active testing sends bounded safe probes to the selected target.\n\n");
    if (job.activeError() != null) out.append("Error: ").append(job.activeError()).append("\n\n");
    if (job.activePlan() == null) {
      out.append("Create an active plan after passive XSS analysis completes.");
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    out.append("Plan: ").append(job.activePlan().planId()).append("\n");
    out.append("Candidates:\n");
    for (var candidate : job.activePlan().candidates()) {
      activeCandidateChooser.addItem(candidate);
      out.append("- ").append(candidate.label()).append("\n");
    }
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
        out.append("- reflection: ").append(run.evidenceSummary().reflectionStatus()).append("\n");
        out.append("- transformation: ")
            .append(run.evidenceSummary().transformationStatus())
            .append("\n");
        out.append("- structural: ").append(run.evidenceSummary().structuralStatus()).append("\n");
        out.append("- differential: ")
            .append(run.evidenceSummary().differentialStatus())
            .append("\n");
        out.append("- fresh_token_verification: ")
            .append(run.evidenceSummary().verificationStatus())
            .append("\n");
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
      }
    }
    appendBrowserVerification(out, job);
    appendBypassLoop(out, job);
    appendConfirmedConclusion(out, job);
    ColoredText.show(activeViewer, out.toString());
  }

  private boolean isActiveBusy(AnalysisJob job) {
    return job.status() == model.AnalysisStatus.ACTIVE_PLANNING
        || job.status() == model.AnalysisStatus.ACTIVE_RUNNING
        || job.status() == model.AnalysisStatus.BROWSER_VERIFY_RUNNING
        || job.status() == model.AnalysisStatus.BYPASS_RUNNING;
  }

  private boolean canVerifyInBrowser(AnalysisJob job) {
    if (job == null
        || isActiveBusy(job)
        || job.activeRun() == null
        || job.activeRun().selectedCandidate() == null
        || job.activeRun().result() == null) return false;
    var run = job.activeRun();
    var result = run.result();
    var summary =
        result.evidenceSummary() != null ? result.evidenceSummary() : run.evidenceSummary();
    return "COMPLETED".equals(run.state())
        && ("possible_xss_needs_browser_verify".equals(result.finalClassification())
                && summary != null
                && "passed".equals(summary.verificationStatus())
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
    var run = job.activeRun();
    return "COMPLETED".equals(run.state())
        && java.util.Set.of("query", "form").contains(run.selectedCandidate().source())
        && (encodedReflectionReady(run) || llmRequestedBypass(run));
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

  private boolean llmRequestedBypass(model.XssActiveRun run) {
    if (run.decisionTrace() == null) return false;
    return run.decisionTrace().stream()
        .anyMatch(
            entry ->
                "REQUEST_BYPASS".equals(entry.proposedAction())
                    && "accepted".equals(entry.policyResult()));
  }

  private void appendConfirmedConclusion(StringBuilder out, AnalysisJob job) {
    if (job.browserVerification() == null
        || !"confirmed_xss".equals(job.browserVerification().verdict())) return;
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
    out.append("\nBrowser Verification:\n");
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
    out.append("- reason: ").append(browserReason(verification)).append("\n");
    if (verification.error() != null)
      out.append("- error: ").append(verification.error()).append("\n");
    if (verification.payloadAttempts() != null && !verification.payloadAttempts().isEmpty()) {
      out.append("\nPayload Attempts:\n");
      for (var attempt : verification.payloadAttempts())
        appendPayloadAttempt(out, verification, attempt);
    } else {
      appendSignals(out, "Baseline Signals", verification.baselineSignals());
      appendSignals(out, "Attack Signals", verification.attackSignals());
    }
    if (verification.evidence() != null && !verification.evidence().isEmpty()) {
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
    if (selected == null || selected.result() == null) return;
    var chooser = new JFileChooser();
    chooser.setDialogTitle("Export XSS report");
    chooser.setSelectedFile(new java.io.File("infinite-monkey-xss-report.pdf"));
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
      String report = XssReport.markdown(selected);
      if (asPdf) Files.write(file.toPath(), XssReport.pdf(selected));
      else Files.writeString(file.toPath(), report);
      status.setText("Report saved: " + file.getAbsolutePath());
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
    selected = null;
    clearButton.setEnabled(false);
    deleteSelectedItem.setEnabled(false);
    findingNames.clear();
    requestViewer.setText("");
    responseViewer.setText("");
    technologyViewer.setText("");
    activeViewer.setText("");
    exportReportButton.setEnabled(false);
    activeCandidateChooser.removeAllItems();
    createActivePlanButton.setEnabled(false);
    runActiveAgentButton.setEnabled(false);
    verifyInBrowserButton.setEnabled(false);
    runBypassLoopButton.setEnabled(false);
    cancelActiveButton.setEnabled(false);
    details.showFinding(null);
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

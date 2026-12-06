package ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.DefaultComboBoxModel;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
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

/**
 * Active-test workspace for the selected transaction: current stage, plan, request budget and
 * result on top, the bounded actions below them, then the execution log. It only reflects job state
 * and forwards button presses; every run still passes the confirmation dialogs here, and nothing is
 * sent until the user starts it.
 */
final class ActiveTestPanel extends JPanel {
  private final ThemedTextPane activeViewer = new ThemedTextPane();
  private final JComboBox<Object> activeCandidateChooser = new JComboBox<>();
  private final CandidateList candidates = new CandidateList();
  private final JLabel candidateLabel = new JLabel("Target input");
  private final JButton createActivePlanButton = new JButton("Create Active Plan");
  private final JButton runActiveAgentButton = new JButton("Run Active Agent");
  private final JButton runBypassLoopButton = new JButton("Try Bypass Payloads");
  private final JButton verifyInBrowserButton = new JButton("Confirm Execution");
  private final JButton cancelActiveButton = new JButton("Cancel Active");
  private final FactGrid summary = new FactGrid(3);
  private final JProgressBar progress = new JProgressBar();
  private final JLabel logTitle = new JLabel("Execution log");
  private final JPanel controls = new JPanel();
  private Consumer<JobAction> actionListener = ignored -> {};
  private BiConsumer<String, String> runListener = (id, candidateId) -> {};
  private Runnable stateListener = () -> {};
  private volatile BooleanSupplier confirmOverride;
  private UiPalette palette = UiPalette.LIGHT;
  private AnalysisJob selected;
  private String chosenFamily;

  /**
   * Candidates gathered while one job snapshot is rendered. They reach the combo box only when the
   * list differs from what it already shows, so a polling refresh neither rebuilds the box nor
   * overrides the input the user picked. Before any candidate is added it reports the user's
   * current pick, which the per-family code uses as the preferred candidate.
   */
  private static final class CandidateList {
    private final List<Object> items = new ArrayList<>();
    private int selectedIndex = -1;
    private Object previous;

    void begin(Object currentSelection) {
      previous = currentSelection;
      items.clear();
      selectedIndex = -1;
    }

    void removeAllItems() {
      items.clear();
      selectedIndex = -1;
    }

    void addItem(Object item) {
      items.add(item);
      if (items.size() == 1) selectedIndex = 0;
    }

    int getItemCount() {
      return items.size();
    }

    Object getItemAt(int index) {
      return items.get(index);
    }

    void setSelectedIndex(int index) {
      selectedIndex = index;
    }

    Object getSelectedItem() {
      return selectedIndex >= 0 && selectedIndex < items.size()
          ? items.get(selectedIndex)
          : previous;
    }

    void commit(JComboBox<Object> chooser) {
      List<Object> shown = new ArrayList<>();
      for (int index = 0; index < chooser.getItemCount(); index++)
        shown.add(candidateOf(chooser.getItemAt(index)));
      if (shown.equals(items)) return;
      Object[] wrapped = new Object[items.size()];
      for (int index = 0; index < wrapped.length; index++)
        wrapped[index] = new Shown(items.get(index), labelOf(items.get(index)));
      chooser.setModel(new DefaultComboBoxModel<>(wrapped));
      if (selectedIndex >= 0 && selectedIndex < items.size())
        chooser.setSelectedIndex(selectedIndex);
    }
  }

  /**
   * A candidate as the box holds it. The label is also its {@code toString}, so the box shows it
   * even when the host look and feel swaps in its own renderer.
   */
  private record Shown(Object candidate, String label) {
    @Override
    public String toString() {
      return label;
    }
  }

  private static Object candidateOf(Object item) {
    return item instanceof Shown shown ? shown.candidate() : item;
  }

  private static String labelOf(Object value) {
    if (value instanceof XssActiveCandidate candidate) return candidate.label();
    if (value instanceof AuthenticationActiveCandidate candidate) return candidate.displayLabel();
    if (value instanceof AuthorizationActiveCandidate candidate) return candidate.label();
    if (value instanceof CommandInjectionCandidate candidate) return candidate.label();
    if (value instanceof XxeActiveCandidate candidate) return candidate.label();
    return String.valueOf(value);
  }

  /** The candidate picked in the box, or null when the box is empty. */
  private Object selectedCandidate() {
    return candidateOf(activeCandidateChooser.getSelectedItem());
  }

  ActiveTestPanel() {
    super(new BorderLayout(0, 0));
    activeCandidateChooser.setRenderer(
        new DefaultListCellRenderer() {
          @Override
          public java.awt.Component getListCellRendererComponent(
              JList<?> list, Object value, int index, boolean selected, boolean focus) {
            super.getListCellRendererComponent(list, value, index, selected, focus);
            putClientProperty("html.disable", true);
            if (value != null) setText(labelOf(candidateOf(value)));
            return this;
          }
        });
    createActivePlanButton.addActionListener(
        ignored -> {
          if (selected == null) return;
          if ("xxe".equals(selected.selectionSource())) {
            actionListener.accept(JobAction.CREATE_XXE_ACTIVE_PLAN);
            return;
          }
          actionListener.accept(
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
          if (selected == null) return;
          String candidateId = activeCandidateId(selectedCandidate());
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
          runListener.accept(selected.id(), candidateId);
        });
    cancelActiveButton.addActionListener(
        ignored -> {
          if (selected != null) actionListener.accept(JobAction.CANCEL_ACTIVE);
        });
    verifyInBrowserButton.addActionListener(
        ignored -> {
          if (selected == null) return;
          actionListener.accept(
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
          if (selected != null) actionListener.accept(JobAction.RUN_BYPASS_LOOP);
        });
    activeCandidateChooser.setMaximumRowCount(12);
    activeCandidateChooser.setToolTipText(
        "Input or scenario the run will test; filled in when a plan exists");
    createActivePlanButton.setToolTipText("Ask the backend for a bounded plan; sends no probe");
    runActiveAgentButton.setToolTipText("Start the planned run after a confirmation dialog");
    runBypassLoopButton.setToolTipText("Send the remaining bounded payloads after confirmation");
    verifyInBrowserButton.setToolTipText("Replay the result independently to confirm it");
    cancelActiveButton.setToolTipText("Stop the running active test before its next request");

    var buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
    buttons.setOpaque(false);
    buttons.add(candidateLabel);
    buttons.add(activeCandidateChooser);
    buttons.add(createActivePlanButton);
    buttons.add(runActiveAgentButton);
    buttons.add(runBypassLoopButton);
    buttons.add(verifyInBrowserButton);
    buttons.add(cancelActiveButton);
    buttons.setAlignmentX(LEFT_ALIGNMENT);
    summary.setAlignmentX(LEFT_ALIGNMENT);
    summary.setBorder(BorderFactory.createEmptyBorder(0, 6, 6, 6));
    progress.setAlignmentX(LEFT_ALIGNMENT);
    progress.setStringPainted(false);
    logTitle.setAlignmentX(LEFT_ALIGNMENT);
    logTitle.setBorder(BorderFactory.createEmptyBorder(8, 6, 4, 6));
    controls.setLayout(new BoxLayout(controls, BoxLayout.Y_AXIS));
    controls.setBorder(BorderFactory.createEmptyBorder(8, 6, 0, 6));
    controls.add(summary);
    controls.add(buttons);
    controls.add(javax.swing.Box.createVerticalStrut(6));
    controls.add(progress);
    controls.add(logTitle);
    add(controls, BorderLayout.NORTH);
    add(new JScrollPane(activeViewer), BorderLayout.CENTER);
    showJob(null);
  }

  void setActionListener(Consumer<JobAction> listener) {
    actionListener = listener;
  }

  void setRunListener(BiConsumer<String, String> listener) {
    runListener = listener;
  }

  /** Called after each refresh so the toolbar can mirror the cancel state. */
  void setStateListener(Runnable listener) {
    stateListener = listener;
  }

  /**
   * Family the user chose for the job about to be shown. The five families that only read captured
   * traffic have no active plan of their own, so the panel must not offer the generic XSS plan on
   * a row that says, for example, SQL Injection.
   */
  void setChosenFamily(String familyKey) {
    chosenFamily = familyKey;
  }

  private boolean passiveOnlyFamily(AnalysisJob job) {
    return job != null
        && job.activePlan() == null
        && job.activeRun() == null
        && chosenFamily != null
        && List.of(
                "sql_injection",
                "nosql_injection",
                "mfa",
                "password_reset",
                "vertical_access_control")
            .contains(chosenFamily);
  }

  void setConfirmOverride(BooleanSupplier confirmation) {
    confirmOverride = confirmation;
  }

  /** Stage, plan, budget and result as "Label: value" lines. */
  String summaryText() {
    return summary.text();
  }

  boolean cancelEnabled() {
    return cancelActiveButton.isEnabled();
  }

  void cancel() {
    cancelActiveButton.doClick();
  }

  void showJob(AnalysisJob job) {
    FindingTableModel.requireEdt();
    boolean sameJob = selected != null && job != null && selected.id().equals(job.id());
    selected = job;
    candidates.begin(sameJob ? selectedCandidate() : null);
    showActive(job);
    candidates.commit(activeCandidateChooser);
    showSummary(job);
    boolean choose = activeCandidateChooser.getItemCount() > 0;
    candidateLabel.setVisible(choose);
    activeCandidateChooser.setVisible(choose);
    activeCandidateChooser.setEnabled(runActiveAgentButton.isEnabled());
    stateListener.run();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    this.palette = palette;
    Font display = fonts.display();
    int lineHeight = getFontMetrics(display).getHeight();
    activeCandidateChooser.setPreferredSize(new Dimension(320, lineHeight + 10));
    progress.setPreferredSize(new Dimension(200, 5));
    progress.setMaximumSize(new Dimension(Integer.MAX_VALUE, 5));
    controls.setBackground(palette.background());
    candidateLabel.setForeground(palette.muted());
    logTitle.setFont(display.deriveFont(Font.BOLD));
    logTitle.setForeground(palette.muted());
    summary.applyAppearance(palette, fonts);
    activeViewer.applyAppearance(palette, fonts);
    showSummary(selected);
  }

  /** Stage, plan, budget and result of the active test, read from the job snapshot only. */
  private void showSummary(AnalysisJob job) {
    List<FactGrid.Fact> facts = new ArrayList<>();
    Integer used = null;
    Integer total = null;
    if (job != null) {
      String stage = null;
      String plan = null;
      String result = null;
      String decisions = null;
      String source = job.selectionSource();
      if ("os_command_injection".equals(source)) {
        var active = job.commandInjectionActive();
        if (active != null && active.plan() != null) {
          plan = active.plan().planId();
          total = active.plan().requestBudgetTotal();
        }
        if (active != null && active.run() != null) {
          var run = active.run();
          stage = phase(run.state(), run.stage());
          used = run.requestBudgetUsed();
          total = run.requestBudgetTotal();
          if (run.result() != null) result = run.result().verdict();
        }
      } else if ("xxe".equals(source)) {
        var active = job.xxeActive();
        if (active != null && active.plan() != null) {
          plan = active.plan().planId();
          total = active.plan().requestBudgetTotal();
        }
        if (job.result() != null
            && job.result().findings() != null
            && !job.result().findings().isEmpty()) {
          stage = "COMPLETED";
          result = job.result().findings().get(0).weakness();
        }
      } else if ("authorization_logic".equals(source)) {
        var active = job.authorizationActive();
        if (active != null && active.plan() != null) plan = active.plan().planId();
        if (active != null && active.run() != null) {
          stage = phase(active.run().state(), null);
          if (active.run().result() != null) result = active.run().result().finalClassification();
        }
      } else if ("authentication_logic".equals(source)
          || "jwt_oauth".equals(source)
          || "context_access_control".equals(source)) {
        var active = job.authenticationActive();
        if (active != null && active.plan() != null) plan = active.plan().planId();
        if (active != null && active.run() != null) {
          stage = phase(active.run().state(), null);
          if (active.run().result() != null) result = active.run().result().finalClassification();
        }
      } else {
        if (job.activePlan() != null) plan = job.activePlan().planId();
        if (job.activeRun() != null) {
          var run = job.activeRun();
          stage = phase(run.state(), run.stage());
          used = run.requestBudgetUsed();
          total = run.requestBudgetTotal();
          decisions = run.modelDecisionsUsed() + " of " + run.modelDecisionsTotal();
          if (run.result() != null) result = run.result().finalClassification();
        }
      }
      if (stage == null)
        stage =
            isActiveBusy(job)
                ? flowText(job)
                : plan != null ? "Plan ready, not started" : "No active plan";
      facts.add(FactGrid.Fact.of("Stage", stage));
      facts.add(FactGrid.Fact.of("Plan", plan == null ? "\u2014" : plan));
      if (total != null)
        facts.add(
            FactGrid.Fact.of(
                "Requests sent",
                used == null ? "none yet; up to " + total : used + " of " + total));
      if (decisions != null) facts.add(FactGrid.Fact.of("LLM decisions used", decisions));
      if (result != null) facts.add(FactGrid.Fact.of("Result", resultLabel(result)));
      var verification = JobSummary.verification(job);
      facts.add(
          FactGrid.Fact.toned(
              "Verification", verification.label(), Tones.verification(palette, verification)));
      String next = nextStep(job, verification);
      if (next != null) facts.add(FactGrid.Fact.wide("Next step", next));
    }
    emphasizeNext(job);
    summary.show(facts);
    summary.setVisible(!facts.isEmpty());
    boolean busy = job != null && isActiveBusy(job);
    if (used != null && total != null && total > 0) {
      progress.setIndeterminate(false);
      progress.setMaximum(total);
      progress.setValue(Math.min(used, total));
      progress.setVisible(true);
    } else if (busy) {
      progress.setIndeterminate(true);
      progress.setVisible(true);
    } else {
      progress.setIndeterminate(false);
      progress.setValue(0);
      progress.setVisible(false);
    }
  }

  /** "Completed" for a finished run; "Running · sending probe" while a stage is in progress. */
  static String phase(String state, String stage) {
    String first = words(state);
    if (stage == null || stage.isBlank() || stage.equalsIgnoreCase(state)) return first;
    return first + " · " + words(stage).toLowerCase(java.util.Locale.ROOT);
  }

  private static String words(String code) {
    if (code == null || code.isBlank()) return "—";
    String text = code.replace('_', ' ').toLowerCase(java.util.Locale.ROOT);
    return Character.toUpperCase(text.charAt(0)) + text.substring(1);
  }

  /** The backend's result code in plain words; an unknown code is shown with spaces. */
  static String resultLabel(String code) {
    if (code == null) return "";
    return switch (code) {
      case "no_active_reflection_signal" -> "The input was not reflected";
      case "active_reflection_evidence" -> "The input is reflected; execution not shown yet";
      case "harmless_encoded_reflection" -> "Reflected, but encoded (harmless)";
      case "reflected_but_needs_bypass_attempt" -> "Reflected; a filter may be bypassable";
      case "possible_xss_needs_browser_verify" -> "Likely XSS; needs the browser check";
      case "template_evaluated" -> "The template expression was evaluated";
      case "confirmed_output" -> "Confirmed: command output observed";
      case "confirmed_bypass" -> "Bypass observed; confirmation pending";
      case "confirmed_horizontal_idor" -> "Cross-user access observed; confirmation pending";
      default -> words(code);
    };
  }

  /** What to press next, worked out from the buttons the current state enables. */
  private String nextStep(AnalysisJob job, JobSummary.Verification verification) {
    if (isActiveBusy(job))
      return "A step is running. Cancel Active stops it before its next request.";
    if (verification == JobSummary.Verification.CONFIRMED)
      return "Confirmed. Export the result from the Report tab.";
    if (verifyInBrowserButton.isEnabled())
      return "Press Confirm Execution to verify the result independently.";
    if (runBypassLoopButton.isVisible() && runBypassLoopButton.isEnabled())
      return "Press Try Bypass Payloads to send the remaining bounded payloads; a payload that"
          + " executes can then be confirmed.";
    if (runActiveAgentButton.isEnabled())
      return "Pick the target input, then press "
          + runActiveAgentButton.getText()
          + ". Requests are sent only after you confirm.";
    if (verification == JobSummary.Verification.NEEDS_VERIFICATION
        && createActivePlanButton.isEnabled())
      return "This run ended without a result that can be verified, so Confirm Execution is not"
          + " available. Press Create Active Plan and run it again.";
    if (createActivePlanButton.isEnabled())
      return "Press Create Active Plan to ask the backend for a bounded plan. It sends no"
          + " request to the target.";
    return null;
  }

  /** Bold marks the one button the next step names; the others stay plain. */
  private void emphasizeNext(AnalysisJob job) {
    JButton next = null;
    if (job != null && !isActiveBusy(job)) {
      if (JobSummary.verification(job) == JobSummary.Verification.CONFIRMED) next = null;
      else if (verifyInBrowserButton.isEnabled()) next = verifyInBrowserButton;
      else if (runBypassLoopButton.isVisible() && runBypassLoopButton.isEnabled())
        next = runBypassLoopButton;
      else if (runActiveAgentButton.isEnabled()) next = runActiveAgentButton;
      else if (createActivePlanButton.isEnabled()) next = createActivePlanButton;
    }
    for (JButton button :
        List.of(
            createActivePlanButton,
            runActiveAgentButton,
            runBypassLoopButton,
            verifyInBrowserButton,
            cancelActiveButton)) {
      Font font = button.getFont();
      if (font != null) button.setFont(font.deriveFont(button == next ? Font.BOLD : Font.PLAIN));
    }
  }

  /** Asked by the tab before a bypass run is forwarded. */
  boolean confirmActivePayload(AnalysisJob job) {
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
                    ? "Infinite Monkey will send the remaining SSTI arithmetic probes only to the"
                        + " selected "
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
    var candidate = selectedCandidate();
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

  private void showActive(AnalysisJob job) {
    FindingTableModel.requireEdt();
    candidates.removeAllItems();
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
      ColoredText.show(
          activeViewer,
          "Select a transaction to plan an active test. No request is sent until you start a run.");
      return;
    }
    if (passiveOnlyFamily(job)) {
      createActivePlanButton.setEnabled(false);
      boolean probing =
          chosenFamily.equals("sql_injection") || chosenFamily.equals("nosql_injection");
      ColoredText.show(
          activeViewer,
          JobSummary.familyLabel(chosenFamily)
              + " has no active plan on this tab.\n\n"
              + (probing
                  ? job.result() != null && job.result().probe() != null
                      ? "Its active probes already ran; the requests are listed with the finding"
                          + " on the Analysis tab and in the report."
                      : "Its active probes start from the test chooser: send the request again,"
                          + " open Run Security Test... and keep \"Active probing\" ticked."
                  : "It analyses the captured request and response only."));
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
      candidates.addItem(candidate);
      out.append("- ").append(candidate.label()).append("\n");
    }
    if (candidates.getItemCount() > 0) candidates.setSelectedIndex(0);
    runActiveAgentButton.setEnabled(candidates.getItemCount() > 0 && !isActiveBusy(job));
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
        candidates.addItem(candidate);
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
    runActiveAgentButton.setEnabled(candidates.getItemCount() > 0 && !isActiveBusy(job));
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
            "Command Injection uses one fresh baseline and two independent benign output probes. If"
                + " output checks do not confirm the issue, it runs three interleaved 1-second"
                + " timing/control pairs. It does not run arbitrary commands.\n\n");
    if (active != null && active.error() != null)
      out.append("Error: ").append(active.error()).append("\n\n");
    if (active == null || active.plan() == null) {
      out.append(
          "Create an active plan from this captured request. Query, form, and JSON values are"
              + " listed; input names only affect priority.");
      ColoredText.show(activeViewer, out.toString());
      return;
    }
    var plan = active.plan();
    String preferredCandidateId =
        candidates.getSelectedItem() instanceof CommandInjectionCandidate selected
            ? selected.candidateId()
            : null;
    candidates.removeAllItems();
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
        candidates.addItem(candidate);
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
    if (candidates.getItemCount() > 0) candidates.setSelectedIndex(selectedCandidateIndex);
    runActiveAgentButton.setEnabled(candidates.getItemCount() > 0 && !isActiveBusy(job));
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
            "XXE planning enumerates XML text and attribute locations. A run tests one selected"
                + " text location with a fresh baseline, one internal-entity control, and two"
                + " independent loopback callbacks. Attribute values are listed but not probed"
                + " because XML does not allow external entity references there.\n\n");
    var state = job.xxeActive();
    if (state != null && state.error() != null)
      out.append("Error: ").append(state.error()).append("\n\n");
    var plan = state == null ? null : state.plan();
    if (plan == null) {
      out.append(
          "Click Create Active Plan to enumerate XML input locations and review the four-request"
              + " check.");
      createActivePlanButton.setEnabled(!isActiveBusy(job));
      runActiveAgentButton.setEnabled(false);
    } else if (job.result() == null
        || job.result().findings() == null
        || job.result().findings().isEmpty()) {
      String preferredId =
          candidates.getSelectedItem() instanceof XxeActiveCandidate selectedCandidate
              ? selectedCandidate.candidateId()
              : state.selectedCandidateId();
      candidates.removeAllItems();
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
            candidates.addItem(candidate);
            if (candidate.candidateId().equals(preferredId)) selectedIndex = candidateIndex;
            candidateIndex++;
          } else {
            out.append(" — not tested: ").append(candidate.reason());
          }
          out.append("\n");
        }
      }
      if (candidates.getItemCount() > 0) candidates.setSelectedIndex(selectedIndex);
      runActiveAgentButton.setEnabled(
          candidates.getItemCount() > 0
              && candidates.getSelectedItem() instanceof XxeActiveCandidate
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
    Object selectedCandidate = selectedCandidate();
    String candidate =
        selectedCandidate instanceof CommandInjectionCandidate item
            ? item.label()
            : "selected input";
    String host = requestHost(job.url());
    return JOptionPane.showConfirmDialog(
            this,
            "Send a fresh baseline and two benign Command Injection probes? If output checks do not"
                + " confirm the issue, run three interleaved timing/control pairs?\n\n"
                + "Target: "
                + host
                + "\nMethod: "
                + job.method()
                + "\nInput: "
                + candidate
                + "\n"
                + "Maximum: 9 requests total; timing probes use a fixed 1-second delay and run only"
                + " when output checks do not confirm the issue.\n\n"
                + "Continue only for a lab or target you are allowed to test.",
            "Confirm Command Injection active test",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE)
        == JOptionPane.OK_OPTION;
  }

  private boolean confirmXxeActiveTest(AnalysisJob job) {
    if (confirmOverride != null) return confirmOverride.getAsBoolean();
    Object selectedCandidate = selectedCandidate();
    String candidate =
        selectedCandidate instanceof XxeActiveCandidate item ? item.path() : "selected XML input";
    return JOptionPane.showConfirmDialog(
            this,
            "Send one fresh baseline, one internal-entity control, and two external-entity probes"
                + " with unique loopback callbacks? The test does not read files or run"
                + " commands.\n\n"
                + "Target: "
                + requestHost(job.url())
                + "\nMethod: "
                + job.method()
                + "\nXML input: "
                + candidate
                + "\n"
                + "Maximum: 4 requests; active XXE checks are currently limited to HTTP(S) loopback"
                + " labs.\n\n"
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
    var chosen = selectedCandidate();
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
      candidates.addItem(candidate);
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
    for (int index = 0; index < candidates.getItemCount(); index++) {
      Object item = candidates.getItemAt(index);
      if (item instanceof AuthenticationActiveCandidate authCandidate
          && authCandidate.candidateId().equals(active.plan().selectedCandidateId())) {
        candidates.setSelectedIndex(index);
        break;
      }
    }
    runActiveAgentButton.setEnabled(candidates.getItemCount() > 0 && !isActiveBusy(job));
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

  static boolean isSstiJob(AnalysisJob job) {
    if (job == null) return false;
    if ("ssti".equals(job.selectionSource())) return true;
    if (job.result() == null || job.result().findings() == null) return false;
    for (var finding : job.result().findings()) {
      if (finding.weakness() != null && finding.weakness().contains("Template Injection"))
        return true;
    }
    return false;
  }

  static boolean isCommandInjectionJob(AnalysisJob job) {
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
          "\n"
              + "Conclusion: Confirm Execution saw the computed result on the attack page and not"
              + " on the baseline. This is an SSTI bug.\n");
      return;
    }
    if (!"confirmed_xss".equals(job.browserVerification().verdict())) return;
    out.append(
        "\n"
            + "Conclusion: Confirm Execution recorded a dialog on the attack page and no dialog on"
            + " the baseline. This is an XSS bug.\n");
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
          "Explanation: The payload marker appeared in the rendered DOM, but no"
              + " console/window/dialog execution marker was observed. Therefore browser execution"
              + " was not confirmed.\n");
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
          "Explanation: The payload marker appeared in the rendered DOM, but no"
              + " console/window/dialog execution marker was observed. Therefore browser execution"
              + " was not confirmed.\n");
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
}

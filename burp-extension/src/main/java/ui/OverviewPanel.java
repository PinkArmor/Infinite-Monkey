package ui;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import model.AnalysisJob;

/** One-screen summary of the selected transaction, built only from the job snapshot. */
final class OverviewPanel extends JPanel {
  private final JLabel title = new JLabel();
  private final Chip statusChip = new Chip();
  private final Chip verificationChip = new Chip();
  private final Chip severityChip = new Chip();
  private final FactGrid facts = new FactGrid(2);
  private final JPanel body = new JPanel(new BorderLayout());
  private UiPalette palette = UiPalette.LIGHT;
  private UiFonts fonts = UiFonts.DEFAULT;
  private AnalysisJob job;
  private String familyKey;
  private Long durationMillis;

  OverviewPanel() {
    super(new BorderLayout());
    title.putClientProperty("html.disable", true);
    var chips = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
    chips.setOpaque(false);
    chips.add(statusChip);
    chips.add(verificationChip);
    chips.add(severityChip);
    var header = new JPanel(new BorderLayout(0, 6));
    header.setOpaque(false);
    header.add(title, BorderLayout.NORTH);
    header.add(chips, BorderLayout.CENTER);
    header.setBorder(BorderFactory.createEmptyBorder(0, 0, 10, 0));
    body.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
    body.add(header, BorderLayout.NORTH);
    var top = new JPanel(new BorderLayout());
    top.setOpaque(false);
    top.add(facts, BorderLayout.NORTH);
    body.add(top, BorderLayout.CENTER);
    var scroll = new JScrollPane(body);
    scroll.setBorder(null);
    add(scroll, BorderLayout.CENTER);
    showJob(null, null, null);
  }

  void showJob(AnalysisJob job, String familyKey, Long durationMillis) {
    this.job = job;
    this.familyKey = familyKey;
    this.durationMillis = durationMillis;
    render();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    this.palette = palette;
    this.fonts = fonts;
    Font display = fonts.display();
    title.setFont(display.deriveFont(Font.BOLD, display.getSize2D() + 1f));
    title.setForeground(palette.text());
    for (Chip chip : List.of(statusChip, verificationChip, severityChip)) chip.setFont(display);
    body.setBackground(palette.surface());
    facts.applyAppearance(palette, fonts);
    render();
  }

  String text() {
    return title.getText() + "\n" + facts.text();
  }

  private void render() {
    if (job == null) {
      title.setText("No transaction selected");
      title.setForeground(palette.muted());
      for (Chip chip : List.of(statusChip, verificationChip, severityChip))
        chip.showText(null, palette.muted(), palette);
      facts.show(
          List.of(
              FactGrid.Fact.wide(
                  "Next step",
                  "Right-click a request in Proxy or Repeater and choose Send to Infinite Monkey,"
                      + " then select it in the table above.")));
      return;
    }
    title.setForeground(palette.text());
    title.setText(job.method() + " " + job.url());
    title.setToolTipText(JobCells.tip(job.url()));
    var kind = JobSummary.statusKind(job.status());
    var verification = JobSummary.verification(job);
    var severity = JobSummary.topSeverity(job);
    statusChip.showText(JobSummary.statusLabel(job.status()), Tones.status(palette, kind), palette);
    verificationChip.showText(
        // Failed and cancelled already show in the status badge.
        switch (verification) {
          case NONE, CANCELLED -> null;
          case FAILED -> kind == JobSummary.StatusKind.FAILED ? null : "Verification failed";
          default -> verification.label();
        },
        Tones.verification(palette, verification),
        palette);
    severityChip.showText(
        severity == null ? null : severity.label() + " severity",
        Tones.severity(palette, severity),
        palette);

    List<FactGrid.Fact> rows = new ArrayList<>();
    rows.add(FactGrid.Fact.of("Host", JobSummary.host(job.url())));
    rows.add(FactGrid.Fact.of("Method", job.method()));
    rows.add(FactGrid.Fact.of("Vulnerability family", JobSummary.familyLabel(familyKey)));
    rows.add(
        FactGrid.Fact.toned(
            "Status", JobSummary.statusLabel(job.status()), Tones.status(palette, kind)));
    Integer count = JobSummary.findingCount(job);
    rows.add(FactGrid.Fact.of("Findings", count == null ? "No analysis result yet" : "" + count));
    rows.add(
        severity == null
            ? FactGrid.Fact.of("Highest severity", "—")
            : FactGrid.Fact.toned(
                "Highest severity", severity.label(), Tones.severity(palette, severity)));
    rows.add(
        FactGrid.Fact.toned(
            "Verification", verification.label(), Tones.verification(palette, verification)));
    String mode = JobSummary.backendMode(job);
    rows.add(FactGrid.Fact.of("Backend analyzer mode", mode == null ? "Not reported yet" : mode));
    if (job.triage() != null && job.triage().bugBoundary() != null) {
      String suggested = job.triage().bugBoundary().suggestedFamily();
      rows.add(
          FactGrid.Fact.of(
              "Triage suggestion",
              suggested == null
                  ? "No strong suggestion"
                  : SecurityTestDialog.familyLabel(suggested)));
    }
    if (job.transaction() != null)
      rows.add(
          FactGrid.Fact.of(
              "Captured response",
              job.transaction().response() == null
                  ? "None"
                  : "HTTP " + job.transaction().response().statusCode()));
    String preliminary = preliminaryLine(job);
    if (preliminary != null) rows.add(FactGrid.Fact.wide("Preliminary test", preliminary));
    rows.add(FactGrid.Fact.wide("Workflow step", workflowStep(job, count)));
    if (durationMillis != null)
      rows.add(FactGrid.Fact.of("Last operation took", JobSummary.duration(durationMillis)));
    if (job.result() != null && job.result().analysisScope() != null) {
      var scope = job.result().analysisScope();
      rows.add(
          FactGrid.Fact.wide(
              "Analysis coverage",
              scope.analyzedCandidates()
                  + " of "
                  + scope.eligibleCandidates()
                  + " candidates analyzed"
                  + (scope.truncated()
                      ? "; " + scope.omittedCandidates() + " omitted due to model-call budget"
                      : "")));
    }
    String error = JobSummary.firstError(job);
    if (error != null) rows.add(new FactGrid.Fact("Error", error, palette.danger(), true));
    String next = nextStep(job, count, familyKey);
    if (next != null) rows.add(FactGrid.Fact.wide("Next step", next));
    facts.show(rows);
  }

  /** A SQL / NoSQL Injection run that read the capture only, without sending probes. */
  private static boolean passiveInjectionOnly(AnalysisJob job, String familyKey) {
    return ("sql_injection".equals(familyKey) || "nosql_injection".equals(familyKey))
        && job.result() != null
        && job.result().probe() == null;
  }

  /** One line on what the preliminary test did for this job; null before any run. */
  private static String preliminaryLine(AnalysisJob job) {
    var state = job.preliminary();
    if (state == null || state.run() == null) return null;
    var run = state.run();
    if (!run.terminal())
      return "Running: "
          + run.requestBudgetUsed()
          + " of "
          + run.requestBudgetTotal()
          + " requests sent.";
    int observations = run.observations() == null ? 0 : run.observations().size();
    List<String> recommended = recommendedFamilies(job);
    return PreliminaryPanel.stateLabel(run.state())
        + ": "
        + run.requestBudgetUsed()
        + " requests, "
        + observations
        + (observations == 1 ? " observation" : " observations")
        + ". Recommended: "
        + (recommended.isEmpty() ? "none" : String.join(", ", recommended))
        + ".";
  }

  private static List<String> recommendedFamilies(AnalysisJob job) {
    List<String> out = new ArrayList<>();
    var state = job.preliminary();
    if (state == null || state.run() == null || state.run().recommendations() == null) return out;
    for (var item : state.run().recommendations())
      if ("recommended".equals(item.priority()))
        out.add(SecurityTestDialog.familyLabel(item.family()));
    return out;
  }

  /** Where the job stands in the workflow, from importing the request to reporting. */
  static String workflowStep(AnalysisJob job, Integer count) {
    boolean surveyed =
        job.preliminary() != null
            && job.preliminary().run() != null
            && job.preliminary().run().terminal();
    var verification = JobSummary.verification(job);
    return switch (job.status()) {
      case QUEUED, TRIAGE_RUNNING -> "1 of 6 · Imported: triage and input mapping";
      case TRIAGE_FAILED -> "1 of 6 · Imported: triage failed";
      case PRELIMINARY_RUNNING -> "2 of 6 · Preliminary testing";
      case WAITING_CONFIRMATION ->
          surveyed
              ? "3 of 6 · Observed: hypotheses ranked, choose the specialised tests"
              : "2 of 6 · Inputs mapped: preliminary test not run yet";
      case ANALYZING,
          XSS_ANALYZING,
          AUTHENTICATION_ANALYZING,
          AUTHORIZATION_ANALYZING,
          ACTIVE_PLANNING,
          ACTIVE_READY,
          ACTIVE_RUNNING,
          AUTHENTICATION_ACTIVE_PLANNING,
          AUTHENTICATION_ACTIVE_READY,
          AUTHENTICATION_ACTIVE_RUNNING,
          AUTHORIZATION_ACTIVE_PLANNING,
          AUTHORIZATION_ACTIVE_READY,
          AUTHORIZATION_ACTIVE_RUNNING ->
          "4 of 6 · Specialised testing";
      case BROWSER_VERIFY_RUNNING, BYPASS_RUNNING -> "5 of 6 · Verification";
      default ->
          switch (verification) {
            case CONFIRMED -> "6 of 6 · Confirmed: ready to report";
            case NEEDS_VERIFICATION -> "5 of 6 · Verification still needed";
            case NOT_CONFIRMED -> "6 of 6 · Completed: not confirmed";
            case FAILED -> "Stopped: the last step failed";
            case CANCELLED -> "Stopped: cancelled";
            default ->
                count != null && count > 0
                    ? "5 of 6 · Findings to review; none is confirmed"
                    : "6 of 6 · Completed: no finding";
          };
    };
  }

  private static String nextStep(AnalysisJob job, Integer count, String familyKey) {
    boolean hasResponse = job.transaction() != null && job.transaction().response() != null;
    boolean surveyed =
        job.preliminary() != null
            && job.preliminary().run() != null
            && job.preliminary().run().terminal();
    var verification = JobSummary.verification(job);
    return switch (job.status()) {
      case QUEUED, TRIAGE_RUNNING -> "Triage is running.";
      case PRELIMINARY_RUNNING ->
          "The preliminary test is sending its probes. Progress is on the Preliminary Test tab.";
      case WAITING_CONFIRMATION ->
          (surveyed
                  ? "Review the Behavioral Analysis tab, then choose tests with Run Security"
                      + " Test... The recommended ones are ticked for you."
                  : "Open the Preliminary Test tab to survey how the inputs behave, or go"
                      + " straight to Run Security Test... if you already know what to test.")
              + (hasResponse
                  ? ""
                  : " No response was captured, so only tests that take a fresh baseline can"
                      + " start.");
      case TRIAGE_FAILED -> "Triage failed. Use Retry Triage on the Security Test Planner tab.";
      case ANALYZING, XSS_ANALYZING, AUTHENTICATION_ANALYZING, AUTHORIZATION_ANALYZING ->
          "Analysis is running.";
      case ACTIVE_PLANNING, AUTHENTICATION_ACTIVE_PLANNING, AUTHORIZATION_ACTIVE_PLANNING ->
          "The backend is preparing an active plan.";
      case ACTIVE_READY, AUTHENTICATION_ACTIVE_READY, AUTHORIZATION_ACTIVE_READY ->
          "An active plan is ready. Review it on the Active Test tab; no request is sent until"
              + " you start the run.";
      case ACTIVE_RUNNING,
          AUTHENTICATION_ACTIVE_RUNNING,
          AUTHORIZATION_ACTIVE_RUNNING,
          BYPASS_RUNNING,
          BROWSER_VERIFY_RUNNING ->
          "An active test is running. Progress is on the Active Test tab.";
      case COMPLETED, AUTHENTICATION_COMPLETED, AUTHORIZATION_COMPLETED ->
          verification == JobSummary.Verification.CONFIRMED
              ? "Confirmed. Review the evidence on the Analysis tab and export it from the Report"
                  + " tab."
              : count != null && count > 0
                  ? "Review the findings on the Analysis tab. Passive findings and hypotheses are"
                      + " not confirmed vulnerabilities."
                  : passiveInjectionOnly(job, familyKey)
                      ? "No findings, and this test only read the captured request, which"
                          + " carries no payload. To let the tool probe, send the request again"
                          + " and run the Preliminary Test, or keep \"Active probing\" ticked in"
                          + " the test chooser."
                      : "No findings from the checks performed; this is not a guarantee of"
                          + " safety.";
      case ACTIVE_COMPLETED,
          BYPASS_COMPLETED,
          AUTHENTICATION_ACTIVE_COMPLETED,
          AUTHORIZATION_ACTIVE_COMPLETED ->
          switch (verification) {
            case CONFIRMED ->
                "Confirmed. Review the evidence and export it from the Report tab.";
            case NEEDS_VERIFICATION ->
                "The active test found evidence that is not proof yet. Open the Active Test tab"
                    + " and use Confirm Execution; if that button is disabled, this run cannot"
                    + " be verified and Run Active Agent has to be repeated.";
            default ->
                "The active test did not confirm a vulnerability. The details are on the Active"
                    + " Test tab.";
          };
      case BROWSER_VERIFY_COMPLETED, AUTHENTICATION_CONFIRMED, AUTHORIZATION_CONFIRMED ->
          verification == JobSummary.Verification.CONFIRMED
              ? "Confirmed. Review the evidence and export it from the Report tab."
              : verification == JobSummary.Verification.FAILED
                  ? "Verification could not run; see Error above. Fix that and use Confirm"
                      + " Execution again."
                  : "Verification ran and did not confirm execution. The details are on the"
                      + " Active Test tab.";
      case ACTIVE_FAILED,
          BYPASS_FAILED,
          BROWSER_VERIFY_FAILED,
          AUTHENTICATION_ACTIVE_FAILED,
          AUTHORIZATION_ACTIVE_FAILED,
          XSS_FAILED,
          FAILED,
          AUTHENTICATION_FAILED,
          AUTHORIZATION_FAILED ->
          "The last step failed; see Error above. It can be retried from the tab that started"
              + " it.";
      default -> null;
    };
  }
}

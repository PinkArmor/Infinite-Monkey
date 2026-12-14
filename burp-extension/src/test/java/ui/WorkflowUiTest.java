package ui;

import static org.junit.jupiter.api.Assertions.*;
import static ui.UiTestSupport.*;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import model.AnalysisJob;
import model.AnalysisStatus;
import model.PreliminarySelection;
import model.PreliminaryState;
import org.junit.jupiter.api.Test;
import ui.JobSummary.Verification;
import ui.ReportModel.Mode;
import ui.ReportModel.Options;

/**
 * The behavior-driven workflow on fixture jobs: map inputs, preliminary test, observations and
 * recommendations, specialised probes, report. No backend and no target is involved.
 */
class WorkflowUiTest {
  private static PreliminaryPanel preliminary(InfiniteMonkeyTab tab) {
    return (PreliminaryPanel) detailTab(tab, "Preliminary Test");
  }

  private static BehaviorPanel behavior(InfiniteMonkeyTab tab) {
    return (BehaviorPanel) detailTab(tab, "Behavioral Analysis");
  }

  private static JCheckBox option(JPanel panel, String prefix) {
    for (JCheckBox box : findAll(panel, JCheckBox.class))
      if (box.getText().startsWith(prefix)) return box;
    return null;
  }

  @Test
  void mappedInputsAreListedAndOnlyTheSuggestedOnesStartTicked() throws Exception {
    var tab = newTab();
    var sent = new ArrayList<PreliminarySelection>();
    tab.setPreliminaryListener((id, selection) -> sent.add(selection));
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.productMapped());
          var panel = preliminary(tab);
          String inputs = panel.inputsText();
          assertTrue(inputs.contains("true | productId | Query | 1 | Integer"), inputs);
          assertTrue(inputs.contains("false | session | Cookie"), inputs);
          assertTrue(inputs.contains("false | User-Agent | Header"), inputs);
          assertTrue(inputs.contains("XML values are listed but cannot be changed yet."), inputs);
          JTable table = find(panel, JTable.class);
          assertTrue(table.isCellEditable(0, 0));
          assertFalse(
              table.isCellEditable(3, 0), "an input that cannot be changed cannot be ticked");
          // Two baselines plus marker (1), character handling (4) and type validation (2).
          assertEquals(9, panel.estimatedRequests());
          assertTrue(findButton(panel, "Run Preliminary Test").isEnabled());
          assertFalse(findButton(panel, "Cancel").isEnabled());
          assertTrue(sent.isEmpty(), "mapping and selecting send nothing");
          assertEquals(
              "2 of 6 · Inputs mapped: preliminary test not run yet",
              OverviewPanel.workflowStep(PreviewFixtures.productMapped(), null));
        });
    tab.close();
  }

  @Test
  void preliminaryTestStartsOnlyAfterConfirmationWithExactlyTheSelection() throws Exception {
    var tab = newTab();
    var sent = new ArrayList<PreliminarySelection>();
    var ids = new ArrayList<String>();
    var questions = new ArrayList<String>();
    var answer = new AtomicBoolean(false);
    tab.setPreliminaryListener(
        (id, selection) -> {
          ids.add(id);
          sent.add(selection);
        });
    tab.setPreliminaryConfirmation(
        question -> {
          questions.add(question);
          return answer.get();
        });
    AnalysisJob job = PreviewFixtures.productMapped();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, job);
          var panel = preliminary(tab);
          var run = findButton(panel, "Run Preliminary Test");
          run.doClick();
          assertEquals(1, questions.size());
          assertTrue(questions.get(0).contains("GET " + PreviewFixtures.PRODUCT_URL));
          assertTrue(questions.get(0).contains("up to 9 (budget 12)"), questions.get(0));
          assertTrue(sent.isEmpty(), "declining the dialog sends nothing");

          find(panel, JTextArea.class).setText("'%{}<>\n\n");
          assertEquals(10, panel.estimatedRequests());
          answer.set(true);
          run.doClick();
          assertEquals(List.of(job.id()), ids);
          var selection = sent.get(0);
          assertEquals(List.of(PreviewFixtures.PRODUCT_INPUT), selection.inputIds());
          assertEquals(
              List.of("reflection", "special_characters", "type_validation"), selection.profiles());
          assertEquals(List.of("'%{}<>"), selection.customPayloads(), "sent exactly as typed");
          assertEquals("append", selection.customMode());
          assertEquals(12, selection.requestBudget());

          // With no input ticked the run is refused before any dialog.
          JTable table = find(panel, JTable.class);
          table.setValueAt(false, 0, 0);
          run.doClick();
          assertEquals(2, questions.size());
          assertEquals(1, sent.size());
          assertEquals("Tick at least one input to survey.", panel.messageText());
        });
    tab.close();
  }

  @Test
  void runningTestBlocksTheChooserAndCanBeCancelledFromToolbar() throws Exception {
    var tab = newTab();
    var actions = new ArrayList<JobAction>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.productPreliminaryRunning());
          assertEquals(
              "Preliminary Testing", jobTable(tab).getValueAt(0, AnalysisTableModel.STATUS));
          assertFalse(findButton(tab, "Run Security Test...").isEnabled());
          var panel = preliminary(tab);
          assertFalse(findButton(panel, "Run Preliminary Test").isEnabled());
          assertTrue(panel.runText().contains("Requests sent: 4 of 12"), panel.runText());
          assertEquals(0, behavior(tab).observationCount(), "nothing is shown before it ends");
          var cancel =
              findAll(tab, JButton.class).stream()
                  .filter(button -> "Cancel".equals(button.getText()) && button.isEnabled())
                  .toList();
          assertEquals(2, cancel.size(), "the toolbar and the tab both offer Cancel");
          cancel.get(0).doClick();
          assertEquals(List.of(JobAction.CANCEL_PRELIMINARY), actions);
        });
    tab.close();
  }

  @Test
  void finishedTestShowsObservationsAndRanksTheChooser() throws Exception {
    var tab = newTab();
    AnalysisJob job = PreviewFixtures.productSurveyed();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, job);
          var panel = behavior(tab);
          assertEquals(3, panel.observationCount());
          assertTrue(panel.detailText().contains("Behavior: Error signature"));
          assertTrue(panel.detailText().contains("#5  GET /vulnerable/product?productId=1%27"));
          assertTrue(panel.detailText().contains("One error message does not prove"));
          String ranked = panel.recommendationsText();
          assertTrue(ranked.startsWith("SQL Injection | Recommended | A single quote"), ranked);
          assertTrue(ranked.contains("XSS | Insufficient evidence"), ranked);
          assertTrue(ranked.contains("Vertical Access Control | Context required"), ranked);
          assertTrue(findButton(panel, "Run Recommended Tests...").isEnabled());
          String overview = find(tab, OverviewPanel.class).text();
          assertTrue(overview.contains("Workflow step: 3 of 6 · Observed"), overview);
          assertTrue(overview.contains("3 observations. Recommended: SQL Injection."), overview);

          JPanel chooser = SecurityTestDialog.createPanel(job);
          assertTrue(option(chooser, "SQL Injection").getText().endsWith("Recommended"));
          assertTrue(option(chooser, "SQL Injection").isSelected());
          assertTrue(option(chooser, "XSS").getText().endsWith("Insufficient evidence"));
          assertFalse(option(chooser, "XSS").isSelected());
          assertTrue(option(chooser, "XSS").isEnabled(), "a low rank does not lock a test");
          var probing = option(chooser, "Active probing");
          assertTrue(probing.isSelected(), "after a preliminary test the user is working actively");
          assertEquals(
              List.of(JobAction.PROBE_SQL_INJECTION), SecurityTestDialog.selectedActions(chooser));
          probing.setSelected(false);
          assertEquals(
              List.of(JobAction.RUN_SQL_INJECTION), SecurityTestDialog.selectedActions(chooser));

          // Without a preliminary test nothing is ranked or pre-ticked, but picking SQL Injection
          // still probes by default: a clean request gives the passive check nothing to read.
          JPanel plain = SecurityTestDialog.createPanel(PreviewFixtures.productMapped());
          assertFalse(option(plain, "SQL Injection").isSelected());
          assertTrue(option(plain, "Active probing").isSelected());
          option(plain, "SQL Injection").doClick();
          assertEquals(
              List.of(JobAction.PROBE_SQL_INJECTION), SecurityTestDialog.selectedActions(plain));
        });
    tab.close();
  }

  @Test
  void finishingWhileWatchingMovesToBehavioralAnalysis() throws Exception {
    var tab = newTab();
    AnalysisJob running = PreviewFixtures.productPreliminaryRunning();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, running);
          var tabs = find(tab, JTabbedPane.class);
          tabs.setSelectedIndex(tabs.indexOfTab("Preliminary Test"));
          var finished = PreviewFixtures.productSurveyed().preliminary();
          tab.updateJob(running.preliminaryFinished(finished));
          assertEquals("Behavioral Analysis", tabs.getTitleAt(tabs.getSelectedIndex()));

          // A run that ended with an error stays where the error is shown.
          tabs.setSelectedIndex(tabs.indexOfTab("Preliminary Test"));
          tab.updateJob(running);
          tab.updateJob(
              running.preliminaryFinished(
                  new PreliminaryState(
                      PreviewFixtures.inputSurface(), null, "Backend unavailable")));
          assertEquals("Preliminary Test", tabs.getTitleAt(tabs.getSelectedIndex()));
          assertTrue(preliminary(tab).runText().contains("Error: Backend unavailable"));
        });
    tab.close();
  }

  @Test
  void specialisedProbesNeedConfirmationAndAPassedControlMarksTheFindingConfirmed()
      throws Exception {
    var tab = newTab();
    var actions = new ArrayList<JobAction>();
    var confirm = new AtomicBoolean(false);
    tab.setJobActionListener((id, action) -> actions.add(action));
    tab.setOverrideConfirmation(confirm::get);
    var script = PreviewFixtures.productSqlConfirmed();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, script.stages().get(0));
          tab.setSecurityTestChooser(job -> JobAction.PROBE_SQL_INJECTION);
          findButton(tab, "Run Security Test...").doClick();
          assertTrue(actions.isEmpty(), "probes are not sent without confirmation");
          confirm.set(true);
          findButton(tab, "Run Security Test...").doClick();
          assertEquals(List.of(JobAction.PROBE_SQL_INJECTION), actions);
          for (int stage = 1; stage < script.stages().size(); stage++)
            tab.updateJob(script.stages().get(stage));
          var table = jobTable(tab);
          assertEquals("SQL Injection", table.getValueAt(0, AnalysisTableModel.FAMILY));
          assertTrue(
              ((String) table.getValueAt(0, AnalysisTableModel.STATUS)).startsWith("Confirmed · "));
          String overview = find(tab, OverviewPanel.class).text();
          assertTrue(overview.contains("Workflow step: 6 of 6 · Confirmed"), overview);
          // The notes retrieved for the confirmed weakness are listed with their source.
          var knowledge = find(tab, KnowledgePanel.class);
          assertEquals(2, knowledge.noteCount());
          String note = knowledge.detailText();
          assertTrue(note.contains("Note ID: sql_injection/boolean-blind#confirmation"), note);
          assertTrue(note.contains("Retrieved for: Active probe"), note);
          assertTrue(note.contains("Source: https://portswigger.net/web-security/sql-injection/"));
          assertTrue(note.contains("Note text:\nSend a pair that differs only"), note);
        });
    AnalysisJob done = script.last();
    assertEquals(Verification.CONFIRMED, JobSummary.verification(done));
    assertTrue(InfiniteMonkeyTab.isConfirmed(done));

    var report = ReportAssembler.document(done, "sql_injection", 0, Options.defaults());
    String markdown = ReportMarkdown.render(report);
    assertTrue(markdown.startsWith("# SQL Injection (boolean-based differential) in productId"));
    assertFalse(markdown.contains("Draft."), "a confirmed result is not labelled a draft");
    assertTrue(markdown.contains("Confirmed by the control check of the active probe run."));
    assertTrue(markdown.contains("2. Send the probe request. Probe #4 (boolean true)"));
    assertTrue(markdown.contains("| Vulnerable parameter | productId (query) |"));
    assertTrue(markdown.contains("5. Run the control check. The true condition returned"));
    assertTrue(markdown.contains("**Probe requests sent by the tool**"));
    assertTrue(markdown.contains("productId=1%20AND%201=2"));
    assertFalse(markdown.contains("The tool sent no request"));
    assertFalse(markdown.contains("Preliminary test"), "observations stay out of the report body");

    String technical =
        ReportMarkdown.render(
            ReportAssembler.document(
                done, "sql_injection", 0, Options.defaults().withMode(Mode.TECHNICAL)));
    assertTrue(technical.contains("Active probing of the selected inputs"));
    assertTrue(technical.contains("## Knowledge references"), technical);
    assertTrue(technical.contains("sql_injection/boolean-blind#confirmation"));
    assertTrue(technical.contains("No model call for this result"), technical);
    assertFalse(markdown.contains("Knowledge references"), "only the technical mode lists notes");
    assertTrue(technical.contains("requests used: 5 of 12"));
    assertTrue(technical.contains("## Preliminary test"));
    assertTrue(technical.contains("obs-1 · productId (Query) · Error signature (strong)"));
    assertTrue(technical.contains("Observations record how the endpoint behaved."));
  }

  @Test
  void probeFindingWithoutAPassedControlNeedsVerificationAndIsADraft() {
    var script = PreviewFixtures.productSqlConfirmed();
    var finding = PreviewFixtures.booleanSqlFinding();
    var evidence = new ArrayList<>(finding.evidence());
    evidence.set(
        3, new model.Evidence("probe.control", "The doubled quote also returned HTTP 500."));
    var unconfirmed =
        new model.Finding(
            "SQL Injection (error-based indicator)",
            "CWE-89",
            "high",
            0.8,
            evidence,
            finding.explanation(),
            finding.recommendation());
    var result = script.last().result();
    AnalysisJob job =
        script
            .stages()
            .get(0)
            .completed(
                new model.AnalysisResponse(
                    "success", List.of(unconfirmed), null, null, result.probe()));
    assertEquals(Verification.NEEDS_VERIFICATION, JobSummary.verification(job));
    assertFalse(InfiniteMonkeyTab.isConfirmed(job));
    String markdown =
        ReportMarkdown.render(
            ReportAssembler.document(job, "sql_injection", 0, Options.defaults()));
    assertTrue(markdown.contains("Draft. This result is not confirmed"));
    assertTrue(markdown.contains("no control check passed"));

    // Probes that found nothing leave the job "not confirmed", never "confirmed".
    AnalysisJob nothing =
        script
            .stages()
            .get(0)
            .completed(
                new model.AnalysisResponse("success", List.of(), null, null, result.probe()));
    assertEquals(Verification.NOT_CONFIRMED, JobSummary.verification(nothing));
  }

  @Test
  void activeTestResultIsItsOwnReportSubjectApartFromPassiveFindings() {
    AnalysisJob job = ReportFixtures.xssNeedsVerification();
    List<String> items = ReportAssembler.items(job);
    assertEquals("Active test result", items.get(0));
    assertTrue(items.size() > 1, "the passive findings follow");
    String active =
        ReportMarkdown.render(ReportAssembler.document(job, "xss", 0, Options.defaults()));
    assertTrue(active.startsWith("# Potential Cross-Site Scripting"));
    assertTrue(active.contains("Draft. This result is not confirmed"));
    assertTrue(active.contains("Needs verification"));
    String passive =
        ReportMarkdown.render(ReportAssembler.document(job, "xss", 1, Options.defaults()));
    assertFalse(passive.startsWith("# Potential Cross-Site Scripting (XSS) in q"), passive);
    assertTrue(passive.contains(items.get(1).split(" \\(")[0]), passive);
  }

  @Test
  void activeTestSummarySpeaksPlainlyAndNamesTheNextButton() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.commandInjectionPlanReady());
          var active = find(tab, ActiveTestPanel.class);
          String summary = active.summaryText();
          assertTrue(summary.contains("Next step: Pick the target input, then press"), summary);
          assertTrue(findButton(active, "Run Active Agent").getFont().isBold());
          assertFalse(findButton(active, "Create Active Plan").getFont().isBold());
          // The box shows the label under any renderer, because the item's text is the label.
          for (JComboBox<?> box : findAll(active, JComboBox.class))
            for (int index = 0; index < box.getItemCount(); index++)
              assertFalse(box.getItemAt(index).toString().contains("["), "raw record text");
        });
    tab.close();
    assertEquals("Completed", ActiveTestPanel.phase("COMPLETED", "COMPLETED"));
    assertEquals("Running · sending probe", ActiveTestPanel.phase("RUNNING", "SENDING_PROBE"));
    assertEquals(
        "The input is reflected; execution not shown yet",
        ActiveTestPanel.resultLabel("active_reflection_evidence"));
    assertEquals("Some new code", ActiveTestPanel.resultLabel("some_new_code"));
    assertEquals(
        AnalysisStatus.PRELIMINARY_RUNNING, PreviewFixtures.productPreliminaryRunning().status());
  }

  @Test
  void finishedTriageLeadsToThePreliminaryTestTab() throws Exception {
    var tab = newTab();
    AnalysisJob mapped = PreviewFixtures.productMapped();
    AnalysisJob queued = AnalysisJob.queued("GET", PreviewFixtures.PRODUCT_URL);
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(queued);
          var tabs = find(tab, JTabbedPane.class);
          assertEquals("Overview", tabs.getTitleAt(tabs.getSelectedIndex()));
          tab.updateJob(queued.triageRunning());
          tab.updateJob(
              queued
                  .withTransaction(mapped.transaction())
                  .waiting(mapped.triage())
                  .withPreliminary(mapped.preliminary()));
          assertEquals("Preliminary Test", tabs.getTitleAt(tabs.getSelectedIndex()));
        });
    tab.close();
  }

  @Test
  void passiveFamilyRowDoesNotOfferTheXssActivePlan() throws Exception {
    var tab = newTab();
    var actions = new ArrayList<JobAction>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    AnalysisJob mapped = PreviewFixtures.productMapped();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, mapped);
          tab.setSecurityTestChooser(job -> JobAction.RUN_SQL_INJECTION);
          findButton(tab, "Run Security Test...").doClick();
          tab.updateJob(mapped.completed(new model.AnalysisResponse("success", List.of())));
          var active = find(tab, ActiveTestPanel.class);
          assertFalse(findButton(active, "Create Active Plan").isEnabled());
          assertFalse(findButton(active, "Run Active Agent").isEnabled());
          String overview = find(tab, OverviewPanel.class).text();
          assertTrue(overview.contains("this test only read the captured request"), overview);
        });
    assertEquals(List.of(JobAction.RUN_SQL_INJECTION), actions);
    tab.close();
  }
}

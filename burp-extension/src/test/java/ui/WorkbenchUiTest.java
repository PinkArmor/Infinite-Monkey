package ui;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static ui.UiTestSupport.*;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import java.awt.Font;
import java.time.Duration;
import java.util.List;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JCheckBox;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import model.AnalysisJob;
import org.junit.jupiter.api.Test;
import ui.JobSummary.Severity;
import ui.JobSummary.Verification;

/** Layout, state mapping and wiring of the redesigned workbench, on fixture jobs only. */
class WorkbenchUiTest {
  @Test
  void allThirteenFamiliesStaySelectableAndMapToAnAction() throws Exception {
    assertEquals(13, WorkbenchToolbar.FAMILY_KEYS.size());
    AnalysisJob job = PreviewFixtures.xmlWaitingForChoice();
    SwingUtilities.invokeAndWait(
        () -> {
          var pane = SecurityTestDialog.createOptionPane(job);
          var panel = (JPanel) pane.getMessage();
          var run = (JButton) pane.getOptions()[1];
          var radios = findAll(panel, JCheckBox.class);
          for (String key : WorkbenchToolbar.FAMILY_KEYS) {
            String label = SecurityTestDialog.familyLabel(key);
            JCheckBox radio =
                radios.stream()
                    .filter(item -> item.getText().startsWith(label + "  ["))
                    .findFirst()
                    .orElse(null);
            assertNotNull(radio, label);
            assertTrue(radio.isEnabled(), label);
            if (!radio.isSelected()) radio.doClick();
            assertTrue(run.isEnabled(), label);
            assertTrue(SecurityTestDialog.selectedFamilies(panel).contains(key), label);
          }
          assertEquals(
              13,
              radios.stream()
                  .filter(box -> box.isEnabled() && box.getText().contains("  ["))
                  .count());
          assertEquals(WorkbenchToolbar.FAMILY_KEYS.size(), 13);
          assertEquals(13, SecurityTestDialog.selectedActions(panel).size());
        });
  }

  @Test
  void chooserTakesSeveralTestsAndSelectAllTicksEveryRunnableOne() throws Exception {
    AnalysisJob job = PreviewFixtures.xmlWaitingForChoice();
    SwingUtilities.invokeAndWait(
        () -> {
          var pane = SecurityTestDialog.createOptionPane(job);
          var panel = (JPanel) pane.getMessage();
          var run = (JButton) pane.getOptions()[1];
          assertFalse(run.isEnabled(), "nothing is suggested, so nothing starts ticked");
          findButton(panel, "Select all").doClick();
          assertEquals(13, SecurityTestDialog.selectedActions(panel).size());
          assertEquals("Run 13 Selected Tests", run.getText());
          assertTrue(run.isEnabled());
          findButton(panel, "Clear").doClick();
          assertTrue(SecurityTestDialog.selectedActions(panel).isEmpty());
          assertFalse(run.isEnabled());
          for (JCheckBox option : findAll(panel, JCheckBox.class))
            if (option.getText().startsWith("SQL Injection")
                || option.getText().startsWith("MFA / 2FA")) option.doClick();
          assertEquals(
              List.of(JobAction.PROBE_SQL_INJECTION, JobAction.RUN_MFA),
              SecurityTestDialog.selectedActions(panel));
          // Unticking active probing brings SQL Injection back to reading the capture only.
          for (JCheckBox box : findAll(panel, JCheckBox.class))
            if (box.getText().startsWith("Active probing")) box.setSelected(false);
          assertEquals(
              List.of(JobAction.RUN_SQL_INJECTION, JobAction.RUN_MFA),
              SecurityTestDialog.selectedActions(panel));
          assertEquals(
              List.of("sql_injection", "mfa"), SecurityTestDialog.selectedFamilies(panel));
          assertEquals("Run 2 Selected Tests", run.getText());
          run.doClick();
          assertSame(run, pane.getValue());
        });
  }

  @Test
  void severalChosenTestsEachStartOnTheirOwnRow() throws Exception {
    var tab = newTab();
    var started = new java.util.ArrayList<String>();
    AnalysisJob job = PreviewFixtures.waitingForChoice();
    tab.setJobActionListener((id, action) -> started.add(id + " " + action));
    tab.setSecurityTestsChooser(
        ignored ->
            List.of(JobAction.RUN_SQL_INJECTION, JobAction.RUN_NOSQL_INJECTION, JobAction.RUN_MFA));
    var copies = new java.util.ArrayList<String>();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(job);
          var table = jobTable(tab);
          // Without a way to copy the job only the first test can start, and the user is told.
          findButton(tab, "Run Security Test...").doClick();
          assertEquals(List.of(job.id() + " RUN_SQL_INJECTION"), started);
          assertEquals(1, table.getRowCount());
          assertTrue(find(tab, StatusBar.class).message().contains("Started 1 of 3"));

          started.clear();
          tab.setJobDuplicator(
              id -> {
                AnalysisJob copy = job.duplicate();
                copies.add(copy.id());
                tab.addJob(copy);
                return copy.id();
              });
          findButton(tab, "Run Security Test...").doClick();
          assertEquals(2, copies.size());
          assertEquals(
              List.of(
                  job.id() + " RUN_SQL_INJECTION",
                  copies.get(0) + " RUN_NOSQL_INJECTION",
                  copies.get(1) + " RUN_MFA"),
              started);
          assertEquals(3, table.getRowCount());
          assertEquals("SQL Injection", table.getValueAt(0, AnalysisTableModel.FAMILY));
          assertEquals("NoSQL Injection", table.getValueAt(1, AnalysisTableModel.FAMILY));
          assertEquals("MFA / 2FA", table.getValueAt(2, AnalysisTableModel.FAMILY));
          assertEquals(0, table.getSelectedRow(), "the selection stays on the original row");
          assertTrue(find(tab, StatusBar.class).message().contains("Started 3 tests"));
        });
    tab.close();
  }

  @Test
  void confirmedRowIsEmphasizedAndLabelledConfirmed() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(PreviewFixtures.sqlInjectionCompleted());
          tab.addJob(PreviewFixtures.commandInjectionConfirmed());
          tab.addJob(PreviewFixtures.waitingForChoice());
          var table = jobTable(tab);
          assertTrue(InfiniteMonkeyTab.isConfirmed(PreviewFixtures.commandInjectionConfirmed()));
          assertFalse(InfiniteMonkeyTab.isConfirmed(PreviewFixtures.sqlInjectionCompleted()));
          String status = (String) table.getValueAt(1, AnalysisTableModel.STATUS);
          assertTrue(status.startsWith("Confirmed · "), status);
          assertFalse(
              ((String) table.getValueAt(0, AnalysisTableModel.STATUS)).startsWith("Confirmed"));
          table.setRowSelectionInterval(2, 2);
          for (int column = 0; column < table.getColumnCount(); column++) {
            var plain = table.prepareRenderer(table.getCellRenderer(0, column), 0, column);
            assertFalse(plain.getFont().isBold(), "unconfirmed row, column " + column);
            assertEquals(table.getBackground(), plain.getBackground());
            var marked = table.prepareRenderer(table.getCellRenderer(1, column), 1, column);
            assertTrue(marked.getFont().isBold(), "confirmed row, column " + column);
            assertNotEquals(table.getBackground(), marked.getBackground());
          }
          // The selected row keeps the selection colors so the selection stays readable.
          table.setRowSelectionInterval(1, 1);
          var selected = table.prepareRenderer(table.getCellRenderer(1, 0), 1, 0);
          assertEquals(table.getSelectionBackground(), selected.getBackground());
          assertTrue(selected.getFont().isBold());
        });
    tab.close();
  }

  @Test
  void transactionTableShowsStructuredColumnsAndKeepsSelectionAcrossUpdates() throws Exception {
    var tab = newTab();
    var script = PreviewFixtures.sqlInjection();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.waitingForChoice());
          play(tab, script, 1);
          var table = jobTable(tab);
          assertEquals(1, table.getSelectedRow(), "selection survives the job's own updates");
          assertEquals(2, table.getValueAt(1, AnalysisTableModel.ID));
          assertEquals("GET", table.getValueAt(1, AnalysisTableModel.METHOD));
          assertEquals("127.0.0.1:9000", table.getValueAt(1, AnalysisTableModel.HOST));
          assertEquals("/product?productId=1'", table.getValueAt(1, AnalysisTableModel.ENDPOINT));
          assertEquals("SQL Injection", table.getValueAt(1, AnalysisTableModel.FAMILY));
          assertEquals("Completed", table.getValueAt(1, AnalysisTableModel.STATUS));
          assertEquals(1, table.getValueAt(1, AnalysisTableModel.FINDINGS));
          assertEquals(Severity.HIGH, table.getValueAt(1, AnalysisTableModel.SEVERITY));
          assertNotNull(table.getValueAt(1, AnalysisTableModel.DURATION));
          // The untouched job has no family, findings, severity or duration to show.
          assertEquals("", table.getValueAt(0, AnalysisTableModel.FAMILY));
          assertNull(table.getValueAt(0, AnalysisTableModel.FINDINGS));
          assertNull(table.getValueAt(0, AnalysisTableModel.SEVERITY));
          assertNull(table.getValueAt(0, AnalysisTableModel.DURATION));
          assertTrue(find(tab, StatusBar.class).counters().contains("2 transactions"));
          assertTrue(find(tab, StatusBar.class).counters().contains("1 awaiting action"));
          assertTrue(find(tab, StatusBar.class).counters().contains("1 finding"));
        });
    tab.close();
  }

  @Test
  void captureUrlsWithRawCharactersStillSplitIntoHostAndEndpoint() {
    String url = "http://127.0.0.1:9000/filter?category=Gifts'||1||'";
    assertEquals("127.0.0.1:9000", JobSummary.host(url));
    assertEquals("/filter?category=Gifts'||1||'", JobSummary.endpoint(url));
    assertEquals("", JobSummary.host("/relative"));
    assertEquals("/relative", JobSummary.endpoint("/relative"));
    assertEquals("example.test", JobSummary.host("https://user@example.test?x=1"));
    assertEquals("/?x=1", JobSummary.endpoint("https://user@example.test?x=1"));
    assertEquals(
        "mfa", JobSummary.familyKey(AnalysisJob.queued("SEQUENCE", "mfa (2 transactions)"), null));
  }

  @Test
  @SuppressWarnings("unchecked")
  void filtersNarrowTransactionsByTextFamilyAndStatus() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          int row = 0;
          for (var script : PreviewFixtures.scripts()) play(tab, script, row++);
          var table = jobTable(tab);
          var toolbar = find(tab, WorkbenchToolbar.class);
          var search = find(toolbar, JTextField.class);
          var combos = findAll(toolbar, JComboBox.class);
          JComboBox<String> family = combos.get(0);
          JComboBox<String> status = combos.get(1);
          assertEquals(8, table.getRowCount());
          assertEquals(14, family.getItemCount(), "All families plus the thirteen families");

          search.setText("9003");
          toolbar.applyPendingFilter();
          assertEquals(1, table.getRowCount());
          assertEquals("/vulnerable/form", table.getValueAt(0, AnalysisTableModel.ENDPOINT));
          search.setText("");
          toolbar.applyPendingFilter();

          family.setSelectedItem("NoSQL Injection");
          assertEquals(1, table.getRowCount());
          assertEquals("Analyzing", table.getValueAt(0, AnalysisTableModel.STATUS));
          family.setSelectedIndex(0);

          status.setSelectedItem("Failed");
          assertEquals(1, table.getRowCount());
          assertEquals("Triage Failed", table.getValueAt(0, AnalysisTableModel.STATUS));
          status.setSelectedItem("Needs action");
          assertEquals(1, table.getRowCount());

          search.setText("no such transaction");
          assertEquals(1, table.getRowCount(), "typing filters only after a short pause");
          toolbar.applyPendingFilter();
          assertEquals(0, table.getRowCount());
          assertFalse(findButton(tab, "Clear").isEnabled(), "no row is selected any more");
          assertTrue(findButton(tab, "Clear History").isEnabled(), "the history still exists");

          search.setText("");
          toolbar.applyPendingFilter();
          status.setSelectedIndex(0);
          assertEquals(8, table.getRowCount());
        });
    tab.close();
  }

  @Test
  void analysisTabShowsOneStructuredFindingWithoutClaimingConfirmation() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          play(tab, PreviewFixtures.sqlInjection(), 0);
          jobTable(tab).setRowSelectionInterval(0, 0);
          assertEquals(1, find(tab, FindingsPanel.class).findingRowCount());
          String detail = find(tab, FindingDetailPanel.class).detailText();
          assertTrue(detail.contains("Weakness: SQL Injection (error-based indicator)"));
          assertTrue(detail.contains("Severity: High"));
          assertTrue(detail.contains("Verification: Potential finding"));
          assertTrue(detail.contains("CWE: CWE-89"));
          assertTrue(detail.contains("Vulnerability family: SQL Injection"));
          assertTrue(detail.contains("Endpoint: GET /product?productId=1'"));
          assertTrue(detail.contains("Evidence location: query.productId, response.body"));
          assertTrue(detail.contains("Explanation:"));
          assertTrue(detail.contains("Recommendation:"));
          assertFalse(detail.contains("Verification: Confirmed"));
          String overview = find(tab, OverviewPanel.class).text();
          assertTrue(overview.contains("Verification: Potential finding"));
          assertTrue(overview.contains("Highest severity: High"));
          assertTrue(overview.contains("not confirmed vulnerabilities"));
        });
    tab.close();
  }

  @Test
  void aRunThatEvaluatedNothingIsNotConfirmed() {
    for (String ended :
        List.of(
            "no_active_reflection_signal",
            "harmless_encoded_reflection",
            "no_template_signal",
            "reflected_not_evaluated"))
      assertEquals(
          Verification.NOT_CONFIRMED,
          JobSummary.verification(ReportFixtures.activeRunEnded(ended)),
          ended);
    assertEquals(
        Verification.NEEDS_VERIFICATION,
        JobSummary.verification(ReportFixtures.activeRunEnded("template_evaluated")));
  }

  @Test
  void onlyAnExplicitConfirmationCountsAsConfirmed() {
    assertEquals(
        Verification.POTENTIAL, JobSummary.verification(PreviewFixtures.sqlInjectionCompleted()));
    assertEquals(
        Verification.NEEDS_VERIFICATION,
        JobSummary.verification(PreviewFixtures.authorizationReviewed()));
    assertEquals(
        Verification.CONFIRMED, JobSummary.verification(PreviewFixtures.authenticationConfirmed()));
    assertEquals(
        Verification.CONFIRMED,
        JobSummary.verification(PreviewFixtures.commandInjectionConfirmed()));
    assertEquals(
        Verification.NONE, JobSummary.verification(PreviewFixtures.commandInjectionPlanReady()));
    assertEquals(Verification.NONE, JobSummary.verification(PreviewFixtures.waitingForChoice()));
    assertEquals(Verification.NONE, JobSummary.verification(PreviewFixtures.analyzing()));
    assertEquals(Verification.FAILED, JobSummary.verification(PreviewFixtures.triageFailed()));
    assertEquals(Verification.NONE, JobSummary.verification(PreviewFixtures.xssNoFinding()));
    for (var row : FindingPresenter.rows(PreviewFixtures.authorizationReviewed()))
      assertEquals(Verification.NEEDS_VERIFICATION, row.status());
    assertNull(Severity.parse("unheard-of"), "an unknown severity is not guessed");
  }

  @Test
  void knowledgeTabListsEachRetrievedNoteOnceWithBackendScores() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.authenticationConfirmed());
          show(tab, PreviewFixtures.authorizationReviewed());
          show(tab, PreviewFixtures.sqlInjectionCompleted());
          var knowledge = find(tab, KnowledgePanel.class);
          jobTable(tab).setRowSelectionInterval(0, 0);
          assertEquals(2, knowledge.noteCount(), "review and plan notes are merged by note id");
          String cited = knowledge.detailText();
          assertTrue(cited.contains("Note ID: LOGIC-PARSER-001"));
          assertTrue(cited.contains("Retrieval score: 0.91"));
          assertTrue(cited.contains("The model cited this note for the active plan."));

          jobTable(tab).setRowSelectionInterval(1, 1);
          assertEquals(2, knowledge.noteCount());
          String passive = knowledge.detailText();
          assertTrue(passive.contains("Note ID: AUTHZ-IDOR-003"));
          assertTrue(passive.contains("Retrieval score: 0.87"));
          assertTrue(passive.contains("Not reported at this stage."));
          assertTrue(passive.contains("Numeric identifiers in a path"));

          jobTable(tab).setRowSelectionInterval(2, 2);
          assertEquals(0, knowledge.noteCount(), "no knowledge is invented for other families");
        });
    tab.close();
  }

  @Test
  void activeTestTabShowsStageBudgetResultAndAVisibleTargetChooser() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.commandInjectionConfirmed());
          jobTable(tab).setRowSelectionInterval(0, 0);
          var active = find(tab, ActiveTestPanel.class);
          String summary = active.summaryText();
          assertTrue(summary.contains("Stage: Completed"));
          assertTrue(summary.contains("Plan: plan-9c1e"));
          assertTrue(summary.contains("Requests sent: 3 of 9"));
          assertTrue(summary.contains("Result: Confirmed: command output observed"));
          assertTrue(summary.contains("Verification: Confirmed"));
          var progress = find(active, JProgressBar.class);
          assertTrue(progress.isVisible());
          assertEquals(3, progress.getValue());
          assertEquals(9, progress.getMaximum());
          var chooser = find(active, JComboBox.class);
          assertTrue(chooser.isVisible(), "the target input can be seen and changed");
          assertEquals(2, chooser.getItemCount());
          String log = find(active, JTextPane.class).getText();
          assertTrue(log.contains("Verdict: confirmed_output"));
          assertTrue(log.contains("Requests used: 3 / 9"));
        });
    tab.close();
  }

  @Test
  void startingARunStillPassesTheConfirmationDialog() throws Exception {
    var tab = newTab();
    var runs = new java.util.ArrayList<String>();
    var confirm = new java.util.concurrent.atomic.AtomicBoolean(false);
    tab.setActiveRunListener((id, candidateId) -> runs.add(candidateId));
    tab.setOverrideConfirmation(confirm::get);
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.commandInjectionPlanReady());
          jobTable(tab).setRowSelectionInterval(0, 0);
          var active = find(tab, ActiveTestPanel.class);
          assertTrue(active.summaryText().contains("Stage: Plan ready, not started"));
          assertTrue(active.summaryText().contains("Requests sent: none yet; up to 9"));
          assertFalse(find(active, JProgressBar.class).isVisible());
          JButton run = findButton(tab, "Run Active Agent");
          assertTrue(run.isEnabled());
          run.doClick();
          assertTrue(runs.isEmpty(), "a declined confirmation forwards nothing");
          confirm.set(true);
          find(active, JComboBox.class).setSelectedIndex(1);
          run.doClick();
          assertEquals(List.of("ci-2"), runs, "the run uses the input the user picked");
        });
    tab.close();
  }

  @Test
  void backendIndicatorReflectsOnlyTheLastBackendExchange() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          var toolbar = find(tab, WorkbenchToolbar.class);
          JLabel backend =
              findAll(toolbar, JLabel.class).stream()
                  .filter(label -> label.getText().startsWith("Backend:"))
                  .findFirst()
                  .orElseThrow();
          assertEquals("Backend: not contacted", backend.getText());
          show(tab, PreviewFixtures.waitingForChoice());
          assertEquals("Backend: connected · rule mode", backend.getText());
          var local = AnalysisJob.queued("GET", "http://127.0.0.1:9000/big");
          tab.addJob(local);
          tab.updateJob(local.triageFailed("Missing request or body over size limit."));
          assertEquals(
              "Backend: connected · rule mode",
              backend.getText(),
              "a local failure says nothing about the backend");
          show(tab, PreviewFixtures.triageFailed());
          assertEquals("Backend: last request failed", backend.getText());
        });
    tab.close();
  }

  @Test
  void capturedTextIsShownLiterallyAndNeverAsHtml() throws Exception {
    var tab = newTab();
    String url = "http://127.0.0.1:9000/<html><b>bold</b>";
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, AnalysisJob.queued("<html><i>GET", url));
          var table = jobTable(tab);
          table.setRowSelectionInterval(0, 0);
          for (int column : new int[] {AnalysisTableModel.METHOD, AnalysisTableModel.ENDPOINT}) {
            var cell =
                (JLabel)
                    table
                        .getCellRenderer(0, column)
                        .getTableCellRendererComponent(
                            table, table.getValueAt(0, column), false, false, 0, column);
            assertEquals(Boolean.TRUE, cell.getClientProperty("html.disable"));
            assertTrue(cell.getText().contains("<"), "markup stays visible as text");
          }
          assertEquals("/<html><b>bold</b>", table.getValueAt(0, AnalysisTableModel.ENDPOINT));
          var title = find(find(tab, OverviewPanel.class), JLabel.class);
          assertEquals(Boolean.TRUE, title.getClientProperty("html.disable"));
          assertTrue(title.getText().endsWith(url));
        });
    tab.close();
  }

  @Test
  void reportTabPreviewsOnlyTransactionsThatCanBeExported() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, PreviewFixtures.waitingForChoice());
          show(tab, PreviewFixtures.authenticationConfirmed());
          var report = find(tab, ReportPanel.class);
          JButton export = findButton(tab, "Export PDF");
          jobTable(tab).setRowSelectionInterval(0, 0);
          assertFalse(export.isEnabled());
          assertFalse(findButton(tab, "Export Markdown").isEnabled());
          assertFalse(findButton(tab, "Copy Markdown").isEnabled());
          assertTrue(report.previewText().contains("A report is available once"));
          jobTable(tab).setRowSelectionInterval(1, 1);
          assertTrue(export.isEnabled());
          String confirmed = report.previewText();
          assertTrue(confirmed.startsWith("# Authentication Logic Flaw: missing_field_loose_comparison"));
          assertTrue(confirmed.contains("Report IM-AUTH-"));
          assertTrue(confirmed.contains("| Status | Confirmed."));

          // A passive family gets the same report structure, marked as unverified.
          play(tab, PreviewFixtures.sqlInjection(), 2);
          jobTable(tab).setRowSelectionInterval(2, 2);
          assertTrue(export.isEnabled());
          String passive = report.previewText();
          assertTrue(passive.startsWith("# Potential SQL Injection (error-based indicator)"));
          assertTrue(passive.contains("| Status | Potential finding."));
          assertTrue(passive.contains("| CWE | CWE-89 |"));
          assertTrue(passive.contains("## Steps to reproduce"));
          assertFalse(passive.contains("XSS"));
        });
    tab.close();
  }

  @Test
  void requestTabUsesBurpsMessageEditorWhenTheHostProvidesOne() throws Exception {
    var burp = mock(UserInterface.class);
    var editor = mock(HttpRequestEditor.class);
    var editorComponent = new JPanel();
    var editorFont = new Font(Font.MONOSPACED, Font.ITALIC, 17);
    var editorInner = new JLabel("owned by Burp");
    editorInner.setFont(editorFont);
    editorComponent.add(editorInner);
    when(burp.currentTheme()).thenReturn(Theme.LIGHT);
    when(burp.currentDisplayFont()).thenReturn(new Font(Font.DIALOG, Font.PLAIN, 13));
    when(burp.currentEditorFont()).thenReturn(new Font(Font.MONOSPACED, Font.PLAIN, 12));
    when(burp.createHttpRequestEditor(EditorOptions.READ_ONLY)).thenReturn(editor);
    when(editor.uiComponent()).thenReturn(editorComponent);
    var message = mock(HttpRequest.class);
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.followBurpTheme(burp);
          var requestTab = detailTab(tab, "Request");
          var responseTab = detailTab(tab, "Response");
          assertSame(requestTab, editorComponent.getParent());
          assertEquals(editorFont, editorInner.getFont(), "Burp keeps control of its editor");
          try (var factory = mockStatic(HttpRequest.class)) {
            factory.when(() -> HttpRequest.httpRequest(anyString())).thenReturn(message);
            show(tab, PreviewFixtures.sqlInjectionCompleted());
            jobTable(tab).setRowSelectionInterval(0, 0);
            verify(editor, never()).setRequest(any());
            ((HttpMessageView) requestTab).flush();
            verify(editor).setRequest(message);
            assertTrue(editorComponent.isVisible(), "Burp's editor is the visible request view");
          }
          // No response editor was offered, so the response falls back to colored text.
          assertTrue(find(responseTab, JTextPane.class).getText().contains("HTTP/1.1 500"));
          // Outside Burp the message factory is unavailable: the text view takes over for good.
          jobTable(tab).clearSelection();
          jobTable(tab).setRowSelectionInterval(0, 0);
          ((HttpMessageView) requestTab).flush();
          assertFalse(editorComponent.isVisible());
          assertTrue(
              find(requestTab, JTextPane.class).getText().contains("GET /product?productId=1'"));
        });
    tab.close();
  }

  @Test
  void settingsShowTheLoadedConnectionValuesReadOnly() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.setConnectionInfo(
              "http://127.0.0.1:8000/api/v1/analyze", Duration.ofSeconds(150), 100000);
          var panel = tab.settingsPanel();
          String text = find(panel, FactGrid.class).text();
          assertTrue(text.contains("Backend URL: http://127.0.0.1:8000/api/v1/analyze"));
          assertTrue(text.contains("Request timeout: 150 seconds"));
          assertTrue(text.contains("Maximum body size: 100000 bytes per message"));
          for (JTextField field : findAll(panel, JTextField.class)) assertFalse(field.isEditable());
          assertTrue(findAll(panel, JButton.class).isEmpty(), "nothing here changes behaviour");
        });
    tab.close();
  }
}

package ui;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Font;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.*;
import javax.swing.text.StyleConstants;
import model.*;
import org.junit.jupiter.api.Test;

class InfiniteMonkeyTabTest {
  @Test
  void followsBurpThemeAndKeepsTheSelectedJobAndHttpText() throws Exception {
    var theme = new AtomicReference<>(Theme.LIGHT);
    var burpUi = mock(UserInterface.class);
    when(burpUi.currentTheme()).thenAnswer(ignored -> theme.get());
    when(burpUi.currentDisplayFont()).thenReturn(new Font(Font.DIALOG, Font.PLAIN, 13));
    when(burpUi.currentEditorFont()).thenReturn(new Font(Font.MONOSPACED, Font.PLAIN, 12));
    var switched = new CountDownLatch(1);
    var host = new JPanel(new BorderLayout());
    var ref = new AtomicReference<InfiniteMonkeyTab>();
    var job =
        AnalysisJob.queued("GET", "https://example.test/")
            .withCapturedMessages("GET / HTTP/1.1", "HTTP/1.1 200 OK")
            .triageFailed("Backend <offline>");

    try {
      SwingUtilities.invokeAndWait(
          () -> {
            var tab = new InfiniteMonkeyTab();
            ref.set(tab);
            tab.followBurpTheme(burpUi);
            host.add(tab);
            host.addNotify();
            assertTrue(tab.isShowing());
            var table = find(tab, JTable.class);
            assertEquals(UiPalette.LIGHT.surface(), table.getBackground());
            assertEquals(14, table.getFont().getSize());
            assertTrue(table.getRowHeight() >= 30);
            var planner = find(find(tab, BugBoundaryPanel.class), JTextPane.class);
            assertEquals(14, planner.getFont().getSize());
            assertTrue(planner.getText().contains(UiPalette.hex(UiPalette.LIGHT.surface())));
            assertTrue(planner.getText().replaceAll("\\s+", " ").contains("Routing preview"));
            tab.addJob(job);
            table.setRowSelectionInterval(0, 0);
            var response = responsePane(tab);
            response.select(0, 8);
            assertEquals(UiPalette.LIGHT.success(), firstTextColor(response));
            tab.addPropertyChangeListener(
                "background",
                event -> {
                  if (UiPalette.DARK.background().equals(event.getNewValue())) switched.countDown();
                });
            theme.set(Theme.DARK);
          });
      assertTrue(switched.await(3, TimeUnit.SECONDS));
      SwingUtilities.invokeAndWait(
          () -> {
            var tab = ref.get();
            var table = find(tab, JTable.class);
            assertEquals(0, table.getSelectedRow());
            assertEquals(1, table.getRowCount());
            assertEquals(UiPalette.DARK.surface(), table.getBackground());
            assertEquals(14, table.getFont().getSize());
            var response = responsePane(tab);
            assertEquals("HTTP/1.1", response.getSelectedText());
            assertEquals(UiPalette.DARK.success(), firstTextColor(response));
            assertEquals(13, response.getFont().getSize());
            assertEquals(
                14,
                StyleConstants.getFontSize(
                    response.getStyledDocument().getCharacterElement(0).getAttributes()));
            var planner = find(find(tab, BugBoundaryPanel.class), JTextPane.class);
            assertTrue(planner.getText().contains(UiPalette.hex(UiPalette.DARK.danger())));
            assertTrue(
                planner.getText().replaceAll("\\s+", " ").contains("Backend &lt;offline&gt;"));
          });
    } finally {
      SwingUtilities.invokeAndWait(
          () -> {
            if (ref.get() != null) ref.get().close();
            if (host.isDisplayable()) host.removeNotify();
          });
    }
  }

  @Test
  void runningXxeJobEnablesBackendCancellation() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var request =
        new HttpRequestData(
            "POST",
            "http://127.0.0.1:9006/vulnerable/xml",
            Map.of("Content-Type", "application/xml"),
            "<message><text>hello</text></message>",
            Map.of());
    var job =
        AnalysisJob.queued("POST", request.url())
            .withTransaction(new HttpTransaction(request, null))
            .xxeAnalyzing("cand-1");
    try {
      SwingUtilities.invokeAndWait(
          () -> {
            tab.addJob(job);
            find(tab, JTable.class).setRowSelectionInterval(0, 0);
            assertTrue(findButton(tab, "Cancel Active").isEnabled());
          });
    } finally {
      SwingUtilities.invokeAndWait(tab::close);
    }
  }

  private static JTextPane responsePane(InfiniteMonkeyTab tab) {
    var tabs = find(tab, JTabbedPane.class);
    return find((Container) tabs.getComponentAt(tabs.indexOfTab("Response")), JTextPane.class);
  }

  private static java.awt.Color firstTextColor(JTextPane pane) {
    return StyleConstants.getForeground(
        pane.getStyledDocument().getCharacterElement(0).getAttributes());
  }

  @Test
  void authenticationWithZeroHypothesesCanCreatePlanAndHasNoBypassButton() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var transaction =
        new HttpTransaction(
            new HttpRequestData(
                "POST",
                "http://127.0.0.1:9010/php/login",
                Map.of("cookie", "im_php_session=preauth"),
                "",
                Map.of()),
            new HttpResponseData(200, Map.of(), "{\"status\":\"success\"}"));
    var review =
        new AuthenticationAnalysisResult(
            "authentication", "POST /php/login.", "Shop login.", List.of(), List.of(), true);
    var job =
        AnalysisJob.queued("POST", transaction.request().url())
            .withTransaction(transaction)
            .authenticationAnalyzing()
            .authenticationCompleted(review);
    tab.addJob(job);
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          assertTrue(findButton(tab, "Create Active Plan").isEnabled());
          assertFalse(findButton(tab, "Try Bypass Payloads").isVisible());
        });
    tab.close();
  }

  @Test
  void selectingAuthenticationEnablesRunSelectedTestImmediately() throws Exception {
    var transaction =
        new HttpTransaction(
            new HttpRequestData(
                "POST",
                "http://127.0.0.1:9010/node/api/register/verify",
                Map.of("Content-Type", "application/json"),
                "{\"emailVerified\":\"1\"}",
                Map.of()),
            new HttpResponseData(200, Map.of(), "{\"verified\":true}"));
    var disabled =
        new TriageActionState("disabled", "weak_correlation", "Weak match", false, List.of());
    var override =
        new TriageActionState(
            "enabled", "manual_override_available", "Manual option", true, List.of());
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("injection", "xss", "supported_now"),
                new FamilyCapability("authentication", "authentication_logic", "supported_now")),
            new BugBoundaryResult(
                List.of(), List.of(), new BugBoundaryResult.Actions(disabled, override), null),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    var job =
        AnalysisJob.queued("POST", transaction.request().url())
            .withTransaction(transaction)
            .waiting(triage);
    SwingUtilities.invokeAndWait(
        () -> {
          var pane = SecurityTestDialog.createOptionPane(job);
          var panel = (JPanel) pane.getMessage();
          var run = (JButton) pane.getOptions()[1];
          assertFalse(run.isEnabled());
          findRadio(panel, "Authentication Logic Review").doClick();
          assertTrue(run.isEnabled());
          run.doClick();
          assertSame(run, pane.getValue());
        });
  }

  @Test
  void boundaryActionsRequireSelectionAndOverrideConfirmation() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var actions = new java.util.ArrayList<JobAction>();
    var confirmed = new AtomicBoolean(false);
    tab.setJobActionListener((id, action) -> actions.add(action));
    tab.setOverrideConfirmation(confirmed::get);
    tab.setSecurityTestChooser(job -> JobAction.ANALYZE_XSS_ANYWAY);
    var transaction =
        new HttpTransaction(
            new HttpRequestData("GET", "https://lab.test/search?q=a", Map.of(), null, Map.of()),
            new HttpResponseData(200, Map.of(), "<p>a</p>"));
    var run = new TriageActionState("disabled", "weak_correlation", "Weak match", false, List.of());
    var override =
        new TriageActionState(
            "enabled", "manual_override_available", "Manual option", true, List.of());
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(new FamilyCapability("injection", "xss", "supported_now")),
            new BugBoundaryResult(
                List.of(), List.of(), new BugBoundaryResult.Actions(run, override), null),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    var job = AnalysisJob.queued("GET", transaction.request().url()).withTransaction(transaction);
    tab.addJob(job);
    tab.updateJob(job.waiting(triage));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          assertTrue(findButton(tab, "Run Security Test...").isEnabled());
          assertNull(findButton(tab, "Analyze XSS anyway"));
          assertFalse(
              findRadio(SecurityTestDialog.createPanel(job.waiting(triage)), "XSS").isSelected());
          var dialog = SecurityTestDialog.createOptionPane(job.waiting(triage));
          var xssOption = findRadio((JPanel) dialog.getMessage(), "XSS");
          var runOption = (JButton) dialog.getOptions()[1];
          xssOption.doClick();
          assertTrue(runOption.isEnabled());
          runOption.doClick();
          assertSame(runOption, dialog.getValue(), "Run Selected Test must submit the dialog");
          findButton(tab, "Run Security Test...").doClick();
          assertTrue(actions.isEmpty());
          confirmed.set(true);
          findButton(tab, "Run Security Test...").doClick();
          assertEquals(List.of(JobAction.ANALYZE_XSS_ANYWAY), actions);
          assertTrue(
              find(tab, BugBoundaryPanel.class)
                  .summaryText()
                  .contains("Backend analyzer mode: rule"));
          assertTrue(
              find(tab, BugBoundaryPanel.class)
                  .summaryText()
                  .contains("suggested: No strong suggestion"));
        });
    tab.close();
  }

  @Test
  void suggestedXssRunsWithoutExtraConfirmationAndMissingResponseDisablesChooser()
      throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var actions = new java.util.ArrayList<JobAction>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    tab.setSecurityTestChooser(job -> JobAction.RUN_XSS);
    tab.setOverrideConfirmation(() -> fail("Suggested XSS needs no override confirmation"));
    var request = new HttpRequestData("GET", "https://lab.test/?q=a", Map.of(), null, Map.of());
    var response = new HttpResponseData(200, Map.of(), "<p>a</p>");
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("injection", "xss", "supported_now"),
                new FamilyCapability("injection", "sqli", "triage_only"),
                new FamilyCapability("authentication", "authentication_logic", "supported_now"),
                new FamilyCapability("authentication", "mfa", "supported_now"),
                new FamilyCapability("authentication", "login_flow", "future")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("enabled", "correlated", "Suggested", true, List.of()),
                    new TriageActionState("disabled", "not_needed", "", false, List.of())),
                null),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    var job =
        AnalysisJob.queued("GET", request.url())
            .withTransaction(new HttpTransaction(request, response));
    tab.addJob(job);
    tab.updateJob(job.waiting(triage));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var chooser = findButton(tab, "Run Security Test...");
          assertTrue(chooser.isEnabled());
          chooser.doClick();
          assertEquals(List.of(JobAction.RUN_XSS), actions);
          var panel = SecurityTestDialog.createPanel(job.waiting(triage));
          assertTrue(findRadio(panel, "XSS").isEnabled());
          assertTrue(findRadio(panel, "XSS").isSelected());
          assertFalse(findRadio(panel, "SQL Injection").isEnabled());
          var auth = findRadio(panel, "Authentication Logic Review");
          assertTrue(auth.isEnabled());
          assertFalse(auth.isSelected());
          assertTrue(findRadio(panel, "MFA / 2FA").isEnabled());
          assertFalse(findRadio(panel, "Login flow review").isEnabled());
          var dialog = SecurityTestDialog.createOptionPane(job.waiting(triage));
          var runOption = (JButton) dialog.getOptions()[1];
          assertTrue(runOption.isEnabled());
          runOption.doClick();
          assertSame(runOption, dialog.getValue());
        });
    var requestOnly =
        AnalysisJob.queued("GET", request.url())
            .withTransaction(new HttpTransaction(request, null));
    tab.addJob(requestOnly);
    tab.updateJob(requestOnly.waiting(triage));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(1, 1);
          assertFalse(findButton(tab, "Run Security Test...").isEnabled());
          assertFalse(
              findRadio(SecurityTestDialog.createPanel(requestOnly.waiting(triage)), "XSS")
                  .isEnabled());
        });
    tab.close();
  }

  @Test
  void jobLifecycleSortedSelectionEmptyAndFailedResults() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var job = AnalysisJob.queued("GET", "/z");
    var other = AnalysisJob.queued("POST", "/a");
    tab.addJob(job);
    tab.addJob(other);
    SwingUtilities.invokeAndWait(
        () -> assertEquals("Queued", find(tab, JTable.class).getValueAt(0, 2)));
    tab.updateJob(job.analyzing());
    SwingUtilities.invokeAndWait(
        () -> assertEquals("Analyzing", find(tab, JTable.class).getValueAt(0, 2)));
    var finding =
        new Finding(
            "Reflection",
            null,
            "info",
            1.0,
            List.of(new Evidence("response.body", "<html>literal</html>")),
            "explanation",
            "recommendation");
    tab.updateJob(job.completed(new AnalysisResponse("success", List.of(finding, finding))));
    tab.updateJob(other.failed("Backend unavailable"));
    SwingUtilities.invokeAndWait(
        () -> {
          var table = find(tab, JTable.class);
          table.getRowSorter().toggleSortOrder(1);
          table.setRowSelectionInterval(0, 0);
          assertTrue(
              find(tab, FindingDetailPanel.class).detailText().contains("Backend unavailable"));
          table.setRowSelectionInterval(1, 1);
          assertEquals("2", table.getValueAt(1, 3));
          assertEquals(2, find(tab, JList.class).getModel().getSize());
          assertTrue(
              find(tab, FindingDetailPanel.class).detailText().contains("<html>literal</html>"));
        });
    tab.updateJob(job.completed(new AnalysisResponse("success", List.of())));
    SwingUtilities.invokeAndWait(
        () -> assertTrue(find(tab, FindingDetailPanel.class).detailText().contains("No findings")));
    tab.close();
    tab.addJob(AnalysisJob.queued("GET", "ignored"));
    SwingUtilities.invokeAndWait(() -> assertEquals(2, find(tab, JTable.class).getRowCount()));
  }

  @Test
  void modelRequiresEdtAndRepeatedUrlsHaveIndependentIds() throws Exception {
    var model = new AnalysisTableModel();
    var first = AnalysisJob.queued("GET", "/");
    var second = AnalysisJob.queued("GET", "/");
    assertThrows(IllegalStateException.class, () -> model.add(first));
    SwingUtilities.invokeAndWait(
        () -> {
          model.add(first);
          model.add(second);
          model.update(first.failed("error"));
          assertEquals("Failed", model.getValueAt(0, 2));
          assertEquals("Queued", model.getValueAt(1, 2));
        });
  }

  @Test
  void emptyWorkspaceShowsLabelledMockupsWithoutFakeJobs() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    SwingUtilities.invokeAndWait(
        () -> {
          assertEquals(0, find(tab, JTable.class).getRowCount());
          assertTrue(viewer(tab, "Request").getText().contains("MOCKUP PREVIEW"));
          assertTrue(viewer(tab, "Request").getText().contains("php/login"));
          assertTrue(viewer(tab, "Response").getText().contains("MOCKUP PREVIEW"));
          assertTrue(viewer(tab, "Response").getText().contains("Unauthorized"));
          assertTrue(viewer(tab, "Technology").getText().contains("authentication.faiss"));
          assertTrue(find(tab, FindingDetailPanel.class).detailText().contains("MOCKUP PREVIEW"));
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("TRIGGER"));
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("MOCKUP PREVIEW"));
        });
    tab.close();
  }

  @Test
  void mockActiveButtonsDriveAnimatedPreviewWithoutCallingTheRealFlow() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var actions = new java.util.ArrayList<JobAction>();
    var runs = new java.util.ArrayList<String>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    tab.setActiveRunListener((id, candidateId) -> runs.add(candidateId));
    SwingUtilities.invokeAndWait(
        () -> {
          assertEquals(0, find(tab, JTable.class).getRowCount());
          assertTrue(findButton(tab, "Create Active Plan").isEnabled());
          assertFalse(findButton(tab, "Run Active Agent").isEnabled());
          assertFalse(findButton(tab, "Confirm Execution").isEnabled());
          findButton(tab, "Create Active Plan").doClick();
          assertFalse(findButton(tab, "Create Active Plan").isEnabled());
          assertTrue(find(activePanel(tab), ActivitySpinner.class).isSpinning());
        });
    Thread.sleep(1250);
    SwingUtilities.invokeAndWait(
        () -> {
          assertFalse(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertTrue(findButton(tab, "Run Active Agent").isEnabled());
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("preview-7d2f"));
          findButton(tab, "Run Active Agent").doClick();
          assertTrue(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertFalse(findButton(tab, "Confirm Execution").isEnabled());
        });
    Thread.sleep(1550);
    SwingUtilities.invokeAndWait(
        () -> {
          assertFalse(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertTrue(findButton(tab, "Confirm Execution").isEnabled());
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("Access token"));
          findButton(tab, "Confirm Execution").doClick();
          assertTrue(find(activePanel(tab), ActivitySpinner.class).isSpinning());
        });
    Thread.sleep(1150);
    SwingUtilities.invokeAndWait(
        () -> {
          assertFalse(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("Confirmed"));
          assertTrue(actions.isEmpty());
          assertTrue(runs.isEmpty());
          assertEquals(0, find(tab, JTable.class).getRowCount());
        });
    tab.close();
  }

  @Test
  void mockBypassAndCancelButtonsStayInsideThePreview() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var actions = new java.util.ArrayList<JobAction>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    SwingUtilities.invokeAndWait(() -> findButton(tab, "Create Active Plan").doClick());
    Thread.sleep(1250);
    SwingUtilities.invokeAndWait(
        () -> {
          assertTrue(findButton(tab, "Try Bypass Payloads").isEnabled());
          findButton(tab, "Try Bypass Payloads").doClick();
          assertTrue(find(activePanel(tab), ActivitySpinner.class).isSpinning());
        });
    Thread.sleep(1000);
    SwingUtilities.invokeAndWait(
        () -> {
          assertFalse(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("v3"));
          assertTrue(findButton(tab, "Run Active Agent").isEnabled());
          findButton(tab, "Run Active Agent").doClick();
          assertTrue(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          findButton(tab, "Cancel Active").doClick();
          assertFalse(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertTrue(find(activePanel(tab), JTextPane.class).getText().contains("CANCELLED"));
          assertTrue(actions.isEmpty());
          assertEquals(0, find(tab, JTable.class).getRowCount());
        });
    tab.close();
  }

  @Test
  void mockBypassAfterACompletedRunKeepsConfirmAndExportAvailable() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    SwingUtilities.invokeAndWait(() -> findButton(tab, "Create Active Plan").doClick());
    Thread.sleep(1250);
    SwingUtilities.invokeAndWait(() -> findButton(tab, "Run Active Agent").doClick());
    Thread.sleep(1550);
    SwingUtilities.invokeAndWait(
        () -> {
          assertTrue(findButton(tab, "Confirm Execution").isEnabled());
          assertTrue(findButton(tab, "Export Report").isEnabled());
          findButton(tab, "Try Bypass Payloads").doClick();
          assertTrue(find(activePanel(tab), ActivitySpinner.class).isSpinning());
        });
    Thread.sleep(1000);
    SwingUtilities.invokeAndWait(
        () -> {
          assertFalse(find(activePanel(tab), ActivitySpinner.class).isSpinning());
          assertTrue(findButton(tab, "Confirm Execution").isEnabled());
          assertTrue(findButton(tab, "Export Report").isEnabled());
        });
    tab.close();
  }

  @Test
  void securityTestPlannerPreviewUsesTheRealChooserShapeWithoutExtraRetryButtons()
      throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var actions = new java.util.ArrayList<JobAction>();
    var chosenJob = new AtomicReference<AnalysisJob>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    tab.setSecurityTestChooser(
        job -> {
          chosenJob.set(job);
          return JobAction.RUN_XSS;
        });
    SecurityTestDialog.consumeChoice();
    SwingUtilities.invokeAndWait(
        () -> {
          assertNull(findButton(tab, "Retry Horizontal IDOR"));
          assertFalse(findButton(tab, "Retry Triage").isVisible());
          assertFalse(findButton(tab, "Retry XSS").isVisible());
          assertFalse(findButton(tab, "Retry Authentication Logic").isVisible());
          JButton choose = findButton(tab, "Run Security Test...");
          assertTrue(choose.isVisible());
          assertTrue(choose.isEnabled());
          choose.doClick();
          assertNotNull(chosenJob.get());
          assertSame(AnalysisStatus.WAITING_CONFIRMATION, chosenJob.get().status());
          assertTrue(find(tab, BugBoundaryPanel.class).summaryText().contains("Mockup selection"));
          assertTrue(actions.isEmpty());

          var chooser =
              SecurityTestDialog.createOptionPane(MockReportFactory.plannerSelectionJob());
          var panel = (JPanel) chooser.getMessage();
          assertNotNull(findRadio(panel, "Authentication Logic Review"));
        });
    tab.close();
  }

  @Test
  void mockAuthenticationReportContainsRealisticEvidence() {
    String report = XssReport.markdown(MockReportFactory.authenticationLogin());
    assertTrue(report.contains("Report `AUTH-"));
    assertTrue(report.contains("Confirmed on loopback lab"));
    assertTrue(report.contains("missing_field_loose_comparison"));
    assertTrue(report.contains("LOGIC-PARSER-001"));
    assertTrue(report.contains("CWE-697"));
    assertTrue(report.contains("HTTP/1.1 401 Unauthorized"));
    assertTrue(report.contains("HTTP/1.1 200 OK"));
  }

  @Test
  void selectedJobShowsPartialXssCoverage() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var job = AnalysisJob.queued("GET", "/search");
    tab.addJob(job);
    tab.updateJob(
        job.completed(
            new AnalysisResponse(
                "success", List.of(), new AnalysisScope(7, 3, 4, true, "MODEL_CALL_BUDGET"))));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var status =
              find(
                  (Container)
                      ((BorderLayout) tab.getLayout()).getLayoutComponent(BorderLayout.SOUTH),
                  JLabel.class);
          assertTrue(status.getText().contains("3 / 7"));
          assertTrue(status.getText().contains("4 omitted"));
        });
    tab.close();
  }

  @Test
  void selectedJobExplainsWhenNoXssCandidateReachedTheModel() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var job = AnalysisJob.queued("GET", "/dvwa/vulnerabilities/xss_r/?name=encoded");
    tab.addJob(job);
    tab.updateJob(
        job.completed(
            new AnalysisResponse("success", List.of(), new AnalysisScope(0, 0, 0, false, null))));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          String message = find(tab, FindingDetailPanel.class).detailText();
          assertTrue(message.contains("No eligible XSS candidates"));
          assertTrue(message.contains("model was not called"));
          assertTrue(message.contains("not a guarantee of safety"));
        });
    tab.close();
  }

  @Test
  void selectedJobShowsTechnologyVersionAndClearsItWithSelection() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var job = AnalysisJob.queued("GET", "/");
    tab.addJob(job);
    tab.updateJob(
        job.completed(
            new AnalysisResponse(
                "success",
                List.of(),
                null,
                List.of(
                    new TechnologyHint(
                        "nginx",
                        "WEB_SERVER",
                        "HIGH",
                        "1.24.0",
                        "OBSERVED",
                        "DIRECT",
                        List.of("nginx.server"),
                        List.of("nginx.server")),
                    new TechnologyHint(
                        "Captured response time: 231 ms",
                        "HTTP_RESPONSE_METADATA",
                        "INFO",
                        null,
                        "NOT_APPLICABLE",
                        "HTTP_METADATA",
                        List.of("http.response.time.captured"),
                        List.of())))));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          String text = viewer(tab, "Technology").getText();
          assertTrue(text.contains("nginx"));
          assertTrue(text.contains("1.24.0"));
          assertTrue(text.contains("Version evidence: nginx.server"));
          assertTrue(text.contains("HTTP request/response metadata"));
          assertTrue(text.contains("- Captured response time: 231 ms"));
          findButton(tab, "Clear").doClick();
          assertTrue(viewer(tab, "Technology").getText().contains("MOCKUP PREVIEW"));
          assertTrue(viewer(tab, "Technology").getText().contains("authentication.faiss"));
        });
    tab.close();
  }

  @Test
  void selectedJobShowsHttpMetadataFallbackAndFriendlyPlannerName() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var job = AnalysisJob.queued("POST", "/login");
    var metadataHints =
        List.of(
            new TechnologyHint(
                "The LLM could not identify the web technologies in use from this HTTP request and response.",
                "HTTP_SUMMARY_METADATA",
                "INFO",
                null,
                "NOT_APPLICABLE",
                "HTTP_METADATA",
                List.of("http.metadata.no_technology"),
                List.of()),
            new TechnologyHint(
                "Request method: POST",
                "HTTP_REQUEST_METADATA",
                "INFO",
                null,
                "NOT_APPLICABLE",
                "HTTP_METADATA",
                List.of("http.request.method"),
                List.of()),
            new TechnologyHint(
                "HTTP status code: 404",
                "HTTP_RESPONSE_METADATA",
                "INFO",
                null,
                "NOT_APPLICABLE",
                "HTTP_METADATA",
                List.of("http.response.status_code"),
                List.of()));
    tab.addJob(job);
    tab.updateJob(job.completed(new AnalysisResponse("success", List.of(), null, metadataHints)));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var tabs = find(tab, JTabbedPane.class);
          assertTrue(tabs.indexOfTab("Security Test Planner") >= 0);
          assertEquals(-1, tabs.indexOfTab("Bug Boundary"));
          String text = viewer(tab, "Technology").getText();
          assertTrue(text.contains("HTTP request/response metadata"));
          assertTrue(text.contains("The LLM could not identify the web technologies"));
          assertTrue(text.contains("- Request method: POST"));
          assertTrue(text.contains("- HTTP status code: 404"));
          assertFalse(text.contains("fingerprint confidence"));
        });
    tab.close();
  }

  @Test
  void activeTabShowsQuickBrowserConfirmAndBypassButtonsForEligibleActiveRun() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var actions = new java.util.ArrayList<JobAction>();
    tab.setJobActionListener((id, action) -> actions.add(action));
    var request = new HttpRequestData("GET", "https://lab.test/?q=seed", Map.of(), null, Map.of());
    var response = new HttpResponseData(200, Map.of(), "<p>seed</p>");
    var base =
        AnalysisJob.queued("GET", request.url())
            .withTransaction(new HttpTransaction(request, response))
            .completed(new AnalysisResponse("success", List.of()));
    var candidate =
        new XssActiveCandidate(
            "cand-1", "query", "q", 1, null, "seed", "hash", List.of("html_text"), "observed");
    var plan =
        new XssActivePlan(
            "success",
            "plan-1",
            600,
            List.of(candidate),
            List.of(new XssPayloadOption("marker_probe", "marker_probe", "Confirm marker")),
            List.of("SEND_CONTEXT_PROBE", "REQUEST_VERIFICATION"),
            "preview");
    var summary =
        new XssEvidenceSummary(
            "observed", "none", "risky_context_observed", "not_tested", "passed");
    var run =
        new XssActiveRun(
            "success",
            "run-1",
            "plan-1",
            "COMPLETED",
            "COMPLETED",
            4,
            5,
            2,
            2,
            candidate,
            List.of(),
            List.of(),
            summary,
            List.of(),
            new XssActiveRunResult(
                "possible_xss_needs_browser_verify",
                0.7,
                "Browser execution is not confirmed.",
                List.of(),
                summary),
            null);
    var ready = base.activeReady(plan).activeUpdated(run);
    tab.addJob(base);
    tab.updateJob(ready);
    tab.setOverrideConfirmation(() -> true);
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var verify = findButton(tab, "Confirm Execution");
          assertNotNull(verify);
          assertTrue(verify.isEnabled());
          verify.doClick();
          assertEquals(List.of(JobAction.VERIFY_IN_BROWSER), actions);
          var bypass = findButton(tab, "Try Bypass Payloads");
          assertNotNull(bypass);
          assertFalse(bypass.isEnabled());
        });
    tab.close();
  }

  @Test
  void tryBypassPayloadsStaysDarkUntilQwenRequestIsAccepted() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var request = new HttpRequestData("GET", "https://lab.test/?q=seed", Map.of(), null, Map.of());
    var response = new HttpResponseData(200, Map.of(), "<p>seed</p>");
    var base =
        AnalysisJob.queued("GET", request.url())
            .withTransaction(new HttpTransaction(request, response))
            .completed(new AnalysisResponse("success", List.of()));
    var candidate =
        new XssActiveCandidate(
            "cand-1", "query", "q", 1, null, "seed", "hash", List.of("html_text"), "observed");
    var plan =
        new XssActivePlan(
            "success",
            "plan-1",
            600,
            List.of(candidate),
            List.of(new XssPayloadOption("marker_probe", "marker_probe", "Confirm marker")),
            List.of("REQUEST_BYPASS"),
            "preview");
    var summary =
        new XssEvidenceSummary("observed", "none", "structure_reflected", "not_tested", "not_run");
    var accepted =
        new XssDecisionTraceEntry(
            "d1",
            "policy",
            "policy_accept",
            List.of(),
            "REQUEST_BYPASS",
            null,
            "accepted",
            null,
            "Qwen opened the bypass loop.",
            null,
            "2026-01-01T00:00:00Z");
    var run =
        new XssActiveRun(
            "success",
            "run-1",
            "plan-1",
            "COMPLETED",
            "COMPLETED",
            2,
            5,
            1,
            2,
            candidate,
            List.of(),
            List.of(),
            summary,
            List.of(accepted),
            new XssActiveRunResult(
                "active_reflection_evidence", 0.6, "Reflected input.", List.of(), summary),
            null);
    tab.addJob(base);
    tab.updateJob(base.activeReady(plan).activeUpdated(run));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var bypass = findButton(tab, "Try Bypass Payloads");
          assertNotNull(bypass);
          assertTrue(bypass.isEnabled());
          var verify = findButton(tab, "Confirm Execution");
          assertNotNull(verify);
          assertFalse(verify.isEnabled());
        });
    tab.close();
  }

  @Test
  void absentMarkerResultOpensConfirm() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var request =
        new HttpRequestData("GET", "https://lab.test/post?postId=3", Map.of(), null, Map.of());
    var response = new HttpResponseData(200, Map.of(), "<form></form>");
    var base =
        AnalysisJob.queued("GET", request.url())
            .withTransaction(new HttpTransaction(request, response))
            .completed(new AnalysisResponse("success", List.of()));
    var candidate =
        new XssActiveCandidate(
            "cand-1", "form", "comment", 1, null, "", "hash", List.of("html_text"), "observed");
    var plan =
        new XssActivePlan(
            "success", "plan-1", 600, List.of(candidate), List.of(), List.of("STOP"), "preview");
    var summary =
        new XssEvidenceSummary(
            "not_observed", "not_in_http_body", "structure_absent", "not_tested", "failed");
    var run =
        new XssActiveRun(
            "success",
            "run-1",
            "plan-1",
            "COMPLETED",
            "COMPLETED",
            3,
            5,
            1,
            2,
            candidate,
            List.of(),
            List.of(),
            summary,
            List.of(),
            new XssActiveRunResult(
                "no_active_reflection_signal",
                0.8,
                "Marker was not in the HTTP body.",
                List.of("stored_form_not_in_http_body"),
                summary),
            null);
    tab.addJob(base);
    tab.updateJob(base.activeReady(plan).activeUpdated(run));
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          assertTrue(findButton(tab, "Confirm Execution").isEnabled());
          assertFalse(findButton(tab, "Try Bypass Payloads").isEnabled());
        });
    tab.close();
  }

  @Test
  void encodedReflectionOpensBypassAndConfirmAfterAPayloadIsSent() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var request =
        new HttpRequestData("GET", "https://lab.test/?search=seed", Map.of(), null, Map.of());
    var response = new HttpResponseData(200, Map.of(), "<p>seed</p>");
    var base =
        AnalysisJob.queued("GET", request.url())
            .withTransaction(new HttpTransaction(request, response))
            .completed(new AnalysisResponse("success", List.of()));
    var candidate =
        new XssActiveCandidate(
            "cand-1", "query", "search", 1, null, "seed", "hash", List.of("html_text"), "observed");
    var plan =
        new XssActivePlan(
            "success",
            "plan-1",
            600,
            List.of(candidate),
            List.of(),
            List.of("REQUEST_BYPASS"),
            "preview");
    var summary =
        new XssEvidenceSummary(
            "observed_encoded",
            "html_entity_encoded",
            "structure_reflected",
            "not_tested",
            "passed");
    var run =
        new XssActiveRun(
            "success",
            "run-1",
            "plan-1",
            "COMPLETED",
            "COMPLETED",
            3,
            5,
            1,
            2,
            candidate,
            List.of(),
            List.of(),
            summary,
            List.of(),
            new XssActiveRunResult(
                "harmless_encoded_reflection", 0.55, "Encoded reflection.", List.of(), summary),
            null);
    var ready = base.activeReady(plan).activeUpdated(run);
    tab.addJob(base);
    tab.updateJob(ready);
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          assertTrue(findButton(tab, "Try Bypass Payloads").isEnabled());
          assertFalse(findButton(tab, "Confirm Execution").isEnabled());
        });
    var attempt =
        new BrowserPayloadAttempt(
            1,
            "lab_sheet_js_string_angle",
            "lab_sheet",
            "search",
            "dialog_marker",
            "';alert(document.domain)//",
            "hash",
            null,
            "accepted",
            null,
            null,
            true);
    tab.updateJob(
        ready.bypassUpdated(
            new XssBypassRun(
                "success",
                "bypass-1",
                "run-1",
                "plan-1",
                "cand-1",
                "completed",
                "search",
                List.of(),
                List.of(attempt),
                List.of(),
                List.of(),
                "ready_for_confirm",
                1.0,
                "fallback",
                false,
                null,
                List.of(),
                List.of("lab_sheet:js_string_angle"),
                null,
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z")));
    SwingUtilities.invokeAndWait(
        () -> assertTrue(findButton(tab, "Confirm Execution").isEnabled()));
    tab.close();
  }

  @Test
  void browserVerificationDisplaysObservedSignalWhenAttemptHasDuplicateSignalTypes()
      throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var attempt =
        new BrowserPayloadAttempt(
            4,
            "fallback_console_img_onerror",
            "fallback",
            "q",
            "console_marker",
            "<img src=x onerror=\"console.log('__TOKEN__')\">",
            "hash",
            "<img src=x onerror=\"console.log('imxss_token')\">",
            "accepted",
            null,
            null,
            true);
    var baseline =
        List.of(
            new BrowserVerificationSignal(
                "baseline-console",
                4,
                "fallback_console_img_onerror",
                "baseline",
                "console_marker",
                "imxss_token",
                false,
                "console",
                "",
                "checked_no_marker"));
    var attack =
        List.of(
            new BrowserVerificationSignal(
                "attack-console-noise",
                4,
                "fallback_console_img_onerror",
                "attack",
                "console_marker",
                "imxss_token",
                false,
                "console",
                "unrelated console log",
                null),
            new BrowserVerificationSignal(
                "attack-console-token",
                4,
                "fallback_console_img_onerror",
                "attack",
                "console_marker",
                "imxss_token",
                true,
                "console",
                "imxss_token",
                null),
            new BrowserVerificationSignal(
                "attack-dom",
                4,
                "fallback_console_img_onerror",
                "attack",
                "dom_marker",
                "imxss_token",
                true,
                "dom",
                "<img>",
                null));
    var verification =
        new BrowserVerificationResponse(
            "success",
            "verify-1",
            "run-1",
            "plan-1",
            "cand-1",
            "completed",
            "headless",
            "q",
            List.of(attempt),
            baseline,
            attack,
            "confirmed_xss",
            1.0,
            List.of(),
            List.of(),
            null,
            "now",
            "now");
    var candidate =
        new XssActiveCandidate(
            "cand-1", "query", "q", 1, null, "seed", "hash", List.of("html_text"), "observed");
    var plan =
        new XssActivePlan(
            "success",
            "plan-1",
            600,
            List.of(candidate),
            List.of(),
            List.of("SEND_CONTEXT_PROBE", "REQUEST_VERIFICATION"),
            "preview");
    var summary =
        new XssEvidenceSummary(
            "observed", "none", "risky_context_observed", "not_tested", "passed");
    var run =
        new XssActiveRun(
            "success",
            "run-1",
            "plan-1",
            "COMPLETED",
            "COMPLETED",
            4,
            5,
            2,
            2,
            candidate,
            List.of(),
            List.of(),
            summary,
            List.of(),
            new XssActiveRunResult(
                "possible_xss_needs_browser_verify",
                0.7,
                "Browser execution is not confirmed.",
                List.of(),
                summary),
            null);
    var job =
        AnalysisJob.queued("GET", "/xss/html?q=seed")
            .completed(new AnalysisResponse("success", List.of()))
            .activeReady(plan)
            .activeUpdated(run)
            .browserVerificationUpdated(verification);
    tab.addJob(job);
    tab.updateJob(job);
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var tabs = find(tab, JTabbedPane.class);
          var activePanel = (Container) tabs.getComponentAt(tabs.indexOfTab("Active Test"));
          String detail = find(activePanel, JTextPane.class).getText();
          assertTrue(detail.contains("- reason: attack_execution_signal_observed"));
          assertTrue(detail.contains("    - console_marker: true"));
          assertTrue(detail.contains("  - result: execution_signal_observed"));
          assertTrue(
              detail.contains(
                  "Conclusion: Confirm Execution recorded a dialog on the attack page and no dialog on the baseline. This is an XSS bug."));
        });
    tab.close();
  }

  @Test
  void bypassLoopReportExplainsConfirmationSourceAndBudgetOutcome() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var candidate =
        new XssActiveCandidate(
            "cand-1", "query", "q", 1, null, "seed", "hash", List.of("html_text"), "observed");
    var plan =
        new XssActivePlan(
            "success",
            "plan-1",
            600,
            List.of(candidate),
            List.of(),
            List.of("SEND_CONTEXT_PROBE", "REQUEST_VERIFICATION"),
            "preview");
    var fallbackRun =
        bypassRun(
            "confirmed_xss",
            "fallback",
            false,
            List.of(),
            List.of(
                new BrowserVerificationSignal(
                    "attack-console",
                    1,
                    "fallback_console_img_onerror",
                    "attack",
                    "console_marker",
                    "imxss_token",
                    true,
                    "console",
                    "imxss_token",
                    null)));
    var job =
        AnalysisJob.queued("GET", "/xss/html?q=seed")
            .completed(new AnalysisResponse("success", List.of()))
            .activeReady(plan)
            .bypassUpdated(fallbackRun);
    tab.addJob(job);
    tab.updateJob(job);
    SwingUtilities.invokeAndWait(
        () -> {
          find(tab, JTable.class).setRowSelectionInterval(0, 0);
          var activePanel = activePanel(tab);
          String detail = find(activePanel, JTextPane.class).getText();
          assertTrue(
              detail.contains(
                  "- confirmed_by: fallback (deterministic fallback payload produced the execution signal)"));
          assertTrue(
              detail.contains(
                  "- qwen_success: false (Qwen did not produce the confirmed payload; fallback confirmed it)"));
          assertTrue(
              detail.contains(
                  "- result meaning: browser observed an execution-level signal only after the attack payload"));
        });

    var notConfirmedRun =
        bypassRun(
            "not_confirmed_after_bypass_budget",
            "none",
            false,
            List.of(),
            List.of(
                new BrowserVerificationSignal(
                    "attack-dom",
                    1,
                    "img_probe",
                    "attack",
                    "dom_marker",
                    "imxss_token",
                    true,
                    "dom",
                    "<img>",
                    null)));
    var notConfirmedJob = job.bypassUpdated(notConfirmedRun);
    tab.updateJob(notConfirmedJob);
    SwingUtilities.invokeAndWait(
        () -> {
          String detail = find(activePanel(tab), JTextPane.class).getText();
          assertTrue(detail.contains("- confirmed_by: none (no payload confirmed XSS execution)"));
          assertTrue(
              detail.contains(
                  "- qwen_success: false (no Qwen-generated payload produced an execution signal)"));
          assertTrue(
              detail.contains(
                  "- result meaning: bounded payload attempts completed, but no execution-level browser signal was observed"));
        });
    tab.close();
  }

  @Test
  void clearDeletesSelectedRowAndClearHistoryHonorsCancelThenDelete() throws Exception {
    var confirm = new AtomicBoolean(false);
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab(confirm::get)));
    var tab = ref.get();
    var deletedIds = new java.util.ArrayList<String>();
    tab.setJobDeletionListener(deletedIds::addAll);
    var first =
        AnalysisJob.queued("GET", "/a").withCapturedMessages("GET /a HTTP/1.1", "HTTP/1.1 200 OK");
    var second =
        AnalysisJob.queued("POST", "/b")
            .withCapturedMessages("POST /b HTTP/1.1", "HTTP/1.1 201 Created");
    tab.addJob(first);
    tab.addJob(second);
    SwingUtilities.invokeAndWait(
        () -> {
          var table = find(tab, JTable.class);
          table.setRowSelectionInterval(0, 0);
          assertEquals("GET /a HTTP/1.1", viewer(tab, "Request").getText().trim());
          assertEquals("HTTP/1.1 200 OK", viewer(tab, "Response").getText().trim());
          findButton(tab, "Clear").doClick();
          assertEquals(List.of(first.id()), deletedIds);
          assertEquals(1, table.getRowCount());
          assertEquals(-1, table.getSelectedRow());
          assertTrue(viewer(tab, "Request").getText().contains("MOCKUP PREVIEW"));
          assertTrue(viewer(tab, "Response").getText().contains("MOCKUP PREVIEW"));
          assertTrue(find(tab, FindingDetailPanel.class).detailText().contains("MOCKUP PREVIEW"));
          findButton(tab, "Clear History").doClick();
          assertEquals(1, table.getRowCount());
          confirm.set(true);
          findButton(tab, "Clear History").doClick();
          assertEquals(0, table.getRowCount());
          assertEquals(List.of(first.id(), second.id()), deletedIds);
          assertFalse(findButton(tab, "Clear History").isEnabled());
          assertTrue(viewer(tab, "Request").getText().contains("MOCKUP PREVIEW"));
          assertTrue(viewer(tab, "Response").getText().contains("MOCKUP PREVIEW"));
        });
    tab.updateJob(first.completed(new AnalysisResponse("success", List.of())));
    SwingUtilities.invokeAndWait(() -> assertEquals(0, find(tab, JTable.class).getRowCount()));
    tab.close();
  }

  @Test
  void rightClickDeletesOnlyClickedRowEvenWhenSortedAndLateUpdateCannotRestoreIt()
      throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var first = AnalysisJob.queued("GET", "/z");
    var second = AnalysisJob.queued("POST", "/a");
    tab.addJob(first);
    tab.addJob(second);
    SwingUtilities.invokeAndWait(
        () -> {
          var table = find(tab, JTable.class);
          table.setSize(800, 100);
          table.getRowSorter().toggleSortOrder(1);
          table.setRowSelectionInterval(1, 1);
          var target = table.getCellRect(0, 0, true);
          table.dispatchEvent(
              new MouseEvent(
                  table,
                  MouseEvent.MOUSE_PRESSED,
                  System.currentTimeMillis(),
                  MouseEvent.BUTTON3_DOWN_MASK,
                  target.x + 2,
                  target.y + 2,
                  1,
                  false,
                  MouseEvent.BUTTON3));
          assertEquals(0, table.getSelectedRow());
          var item = (JMenuItem) table.getComponentPopupMenu().getComponent(0);
          assertEquals("Delete selected", item.getText());
          item.doClick();
          assertEquals(1, table.getRowCount());
          assertEquals("/z", table.getValueAt(0, 1));
          assertTrue(viewer(tab, "Request").getText().contains("MOCKUP PREVIEW"));
        });
    tab.updateJob(second.completed(new AnalysisResponse("success", List.of())));
    SwingUtilities.invokeAndWait(() -> assertEquals(1, find(tab, JTable.class).getRowCount()));
    tab.close();
  }

  private static JTextPane viewer(InfiniteMonkeyTab tab, String title) {
    var tabs = find(tab, JTabbedPane.class);
    var pane = (JScrollPane) tabs.getComponentAt(tabs.indexOfTab(title));
    return (JTextPane) pane.getViewport().getView();
  }

  private static Container activePanel(InfiniteMonkeyTab tab) {
    var tabs = find(tab, JTabbedPane.class);
    return (Container) tabs.getComponentAt(tabs.indexOfTab("Active Test"));
  }

  private static XssBypassRun bypassRun(
      String verdict,
      String confirmedBy,
      boolean qwenSuccess,
      List<BrowserVerificationSignal> baselineSignals,
      List<BrowserVerificationSignal> attackSignals) {
    return new XssBypassRun(
        "success",
        "bypass-1",
        "run-1",
        "plan-1",
        "cand-1",
        "completed",
        "q",
        List.of(),
        List.of(),
        baselineSignals,
        attackSignals,
        verdict,
        "confirmed_xss".equals(verdict) ? 1.0 : 0.6,
        confirmedBy,
        qwenSuccess,
        null,
        List.of(
            new BrowserVerificationEvidence(
                "evidence-1",
                List.of("attack-console"),
                "Bypass loop verdict: " + verdict,
                "confirmed_by=" + confirmedBy + " qwen_success=" + qwenSuccess)),
        List.of(),
        null,
        "now",
        "now");
  }

  private static JButton findButton(Container parent, String title) {
    for (Component child : parent.getComponents()) {
      if (child instanceof JButton button && title.equals(button.getText())) return button;
      if (child instanceof Container container) {
        JButton result = findButton(container, title);
        if (result != null) return result;
      }
    }
    return null;
  }

  @Test
  void pdfSstiReportUsesSstiReferences() {
    var finding =
        new Finding(
            "Server-Side Template Injection",
            "CWE-1336",
            "low",
            0.6,
            List.of(),
            "Engine hint: Jinja2.",
            "Create an active SSTI plan");
    var job =
        AnalysisJob.queued("GET", "http://127.0.0.1:9002/ssti/jinja?message=hi")
            .completed(new AnalysisResponse("success", List.of(finding)));
    String text = new String(XssReport.pdf(job), java.nio.charset.StandardCharsets.US_ASCII);
    assertTrue(text.contains("SSTI not confirmed"));
    assertTrue(text.contains("CWE-1336"));
    assertTrue(text.contains("A03:2021"));
    assertTrue(text.contains("WSTG-INPV-18"));
    assertTrue(text.contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"));
    assertFalse(text.contains("CWE-79"));
    assertFalse(text.contains("XSS"));
  }

  @Test
  void pdfReportUsesSectionHeadingsAndTables() {
    var job =
        AnalysisJob.queued("GET", "https://lab.test/?search=heheheeh")
            .completed(new AnalysisResponse("success", List.of()));
    String text = new String(XssReport.pdf(job), java.nio.charset.StandardCharsets.US_ASCII);
    assertTrue(text.startsWith("%PDF-1.4"));
    assertTrue(text.contains("Description and impact"));
    assertTrue(text.contains("Root cause"));
    assertTrue(text.contains("Steps to reproduce"));
    assertTrue(text.contains("(Send GET https://lab.test/?search=heheheeh.)"));
    assertTrue(text.contains("(Probe the selected input with the inert marker.)"));
    assertFalse(text.contains("?2."));
    assertTrue(text.contains("Probe steps"));
    assertTrue(text.contains("Helvetica-Bold"));
  }

  @Test
  void authenticationReportExplainsOriginalAndMutatedHttpExchange() {
    var originalRequest =
        new AuthenticationActiveEvidence.Request(
            "POST",
            "http://127.0.0.1:9010/php/login",
            "application/json",
            "{\"username\":\"avc\",\"password\":\"[redacted]\"}",
            List.of(
                "Host: 127.0.0.1:9010",
                "Content-Type: application/json",
                "Content-Length: 46",
                "Cookie: im_php_session=[redacted]"));
    var originalResponse =
        new AuthenticationActiveEvidence.Response(
            401,
            "application/json",
            "{\"status\":\"error\",\"message\":\"Invalid credentials\"}",
            List.of("Content-Type: application/json", "Content-Length: 50"));
    var mutatedRequest =
        new AuthenticationActiveEvidence.Request(
            "POST",
            "http://127.0.0.1:9010/php/login",
            "application/x-www-form-urlencoded",
            "",
            List.of(
                "Host: 127.0.0.1:9010",
                "Content-Type: application/x-www-form-urlencoded",
                "Content-Length: 0",
                "Cookie: im_php_session=[redacted]"));
    var mutatedResponse =
        new AuthenticationActiveEvidence.Response(
            200,
            "application/json",
            "{\"status\":\"success\",\"access_token\":\"[redacted]\"}",
            List.of(
                "Content-Type: application/json",
                "Content-Length: 59",
                "Set-Cookie: im_php_session=[redacted]; Path=/php"));
    var evidence =
        new AuthenticationActiveEvidence(
            "Applied variant 'missing_field_loose_comparison-1-v1': "
                + "Empty form body with omitted credentials.",
            originalRequest,
            originalResponse,
            mutatedRequest,
            mutatedResponse,
            List.of(
                new AuthenticationActiveChange(
                    "request",
                    "removed",
                    "body.username",
                    "\"avc\"",
                    null,
                    "Removed request field username."),
                new AuthenticationActiveChange(
                    "request",
                    "removed",
                    "body.password",
                    "[redacted]",
                    null,
                    "Removed request field password."),
                new AuthenticationActiveChange(
                    "request",
                    "changed",
                    "Content-Type",
                    "application/json",
                    "application/x-www-form-urlencoded",
                    "The request parser changed selection."),
                new AuthenticationActiveChange(
                    "response",
                    "changed",
                    "status_code",
                    "401",
                    "200",
                    "The response status changed."),
                new AuthenticationActiveChange(
                    "response",
                    "added",
                    "body.access_token",
                    null,
                    "[redacted]",
                    "Added response field access_token.")),
            List.of("status=success", "access_token=present"));
    var mutation =
        new AuthenticationActiveMutation(
            "missing_field_loose_comparison-1-v1",
            "replace_body",
            List.of("username", "password"),
            "",
            "Replace the body with an empty form body.",
            List.of("LOGIC-COMPARE-001"));
    var variant =
        new AuthenticationVariant(
            "missing_field_loose_comparison-1-v1",
            "Empty form body with omitted credentials",
            List.of(mutation),
            "",
            "application/x-www-form-urlencoded",
            "HTTP 200 with an access token.");
    var candidate =
        new AuthenticationActiveCandidate(
            "missing_field_loose_comparison-1",
            "missing_field_loose_comparison",
            "Empty form body with omitted credentials",
            "The missing fields reach a loose comparison.",
            List.of(mutation),
            List.of(variant),
            "",
            "HTTP 200 with an access token.",
            List.of("LOGIC-COMPARE-001"),
            "Missing fields may reach a loose comparison.");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "plan-1",
            600,
            List.of(candidate),
            candidate.candidateId(),
            List.of(variant.variantId()),
            List.of("LOGIC-COMPARE-001"),
            "Missing fields may reach a loose comparison.",
            "The retrieved comparison logic matches the missing-field observation.",
            List.of(
                new AuthenticationSource(
                    "LOGIC-COMPARE-001",
                    "missing_field_loose_comparison",
                    "https://example.test/logic",
                    0.91)),
            "preview");
    var result =
        new AuthenticationActiveRunResult(
            "confirmed_bypass",
            candidate.bugType(),
            "medium",
            "CWE-697 Incorrect Comparison",
            6.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "The login mutation returned an authenticated success state.",
            List.of(mutation),
            List.of(evidence),
            List.of(variant.variantId()),
            variant.variantId(),
            List.of(),
            List.of());
    var run =
        new AuthenticationActiveRun(
            "success", "run-1", "plan-1", "COMPLETED", candidate, result, null);
    var confirmation =
        new AuthenticationActiveConfirm(
            "success",
            "run-1",
            true,
            "confirmed_bypass",
            candidate.bugType(),
            result.severity(),
            result.cwe(),
            result.cvssScore(),
            result.cvssVector(),
            result.mutations(),
            result.evidence(),
            result.evidence(),
            result.explanation());
    var review =
        new AuthenticationAnalysisResult(
            "authentication",
            "POST /php/login. Empty form body.",
            "Password login.",
            List.of(
                new AuthenticationHypothesis(
                    candidate.bugType(),
                    "Missing fields may be compared as null.",
                    List.of("Body is empty."),
                    List.of("Field presence rule."),
                    List.of("Send the bounded mutation."))),
            List.of(plan.retrievedSources().get(0)),
            true);
    var job =
        AnalysisJob.queued("POST", originalRequest.url())
            .authenticationAnalyzing()
            .authenticationCompleted(review)
            .authenticationActivePlanning()
            .authenticationActiveReady(plan)
            .authenticationActiveCompleted(run)
            .authenticationConfirmed(confirmation);

    String markdown = XssReport.markdown(job);
    assertTrue(markdown.contains("### Original HTTP request"));
    assertTrue(markdown.contains("### Mutated HTTP request"));
    assertTrue(markdown.contains("HTTP/1.1 401 Unauthorized"));
    assertTrue(markdown.contains("HTTP/1.1 200 OK"));
    assertFalse(markdown.contains("Content-Length: 0\n\nnone"));
    assertTrue(markdown.contains("`missing_field_loose_comparison-1-v1`"));
    assertTrue(markdown.contains("Scenario coverage"));
    assertTrue(markdown.contains("RAG retrieved notes"));
    assertTrue(markdown.contains("RAG notes used by the LLM"));
    assertTrue(markdown.contains("LOGIC-COMPARE-001"));
    assertTrue(markdown.contains("request `removed` `body.username`"));
    assertTrue(markdown.contains("before: `\"avc\"`"));
    assertTrue(markdown.contains("CWE-697 Incorrect Comparison"));
    assertTrue(markdown.contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"));

    String pdf = new String(XssReport.pdf(job), java.nio.charset.StandardCharsets.US_ASCII);
    assertTrue(pdf.contains("Original request"));
    assertTrue(pdf.contains("Mutated request"));
    assertTrue(pdf.contains("HTTP/1.1 401 Unauthorized"));
    assertTrue(pdf.contains("HTTP/1.1 200 OK"));
    assertTrue(pdf.contains("Request/response changes"));
    assertTrue(pdf.contains("RAG retrieved notes"));
    assertTrue(pdf.contains("Confirmation replay"));
    assertTrue(pdf.contains("CWE-697"));
    assertTrue(pdf.contains("CWE reference:"));
  }

  @Test
  void jwtOauthDialogOptionAndReportFormattingWorkEndToEnd() {
    var tx =
        new HttpTransaction(
            new HttpRequestData(
                "GET",
                "http://127.0.0.1:9007/vulnerable/jwt/alg-none/admin",
                Map.of("authorization", "Bearer tok"),
                "",
                Map.of()),
            new HttpResponseData(403, Map.of(), "{\"error\":\"admin required\"}"));
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("authentication", "jwt_oauth", "supported_now"),
                new FamilyCapability("injection", "xss", "supported_now")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("disabled", "weak_correlation", "", false, List.of()),
                    new TriageActionState("enabled", "manual_override_available", "", true, List.of())),
                "jwt_oauth"),
            new TriageResponse.BackendCapabilities("llm_context", true, true, true));
    var job = AnalysisJob.queued("GET", tx.request().url()).withTransaction(tx).waiting(triage);
    assertTrue(SecurityTestDialog.isJwtOauthRunnable(job));
    JPanel panel = SecurityTestDialog.createPanel(job);
    JRadioButton radio = findRadio(panel, "JWT & OAuth Review");
    assertNotNull(radio);
    assertTrue(radio.isEnabled());
    assertTrue(radio.isSelected());

    var candidate =
        new AuthenticationActiveCandidate(
            "jwt_alg_none-1",
            "jwt_alg_none",
            "JWT alg=none",
            "Unsigned JWT",
            List.of(),
            "Bearer none",
            "200 OK");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "jwt-plan-ui",
            600,
            List.of(candidate),
            "jwt_alg_none-1",
            "Selected alg=none",
            List.of(
                new AuthenticationSource(
                    "LOGIC-JWT-001", "jwt_alg_none", "https://portswigger.net/web-security/jwt", 0.9)),
            "preview");
    var confirm =
        new AuthenticationActiveConfirm(
            "success",
            "jwt-run-ui",
            true,
            "confirmed_bypass",
            "jwt_alg_none",
            "high",
            "CWE-347",
            8.1,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            List.of(),
            List.of(),
            "Replay confirmed.");
    var completed =
        job.jwtOauthAnalyzing()
            .authenticationActivePlanning()
            .authenticationActiveReady(plan)
            .authenticationConfirmed(confirm);
    String md = XssReport.markdown(completed);
    assertTrue(md.contains("# JWT & OAuth Review — jwt_alg_none"));
    assertTrue(md.contains("Report `JWTOAUTH-"));
    String pdf = new String(XssReport.pdf(completed), java.nio.charset.StandardCharsets.US_ASCII);
    assertTrue(pdf.contains("JWT & OAuth Review"));
  }

  @Test
  void contextAccessDialogOptionAndReportFormattingWorkEndToEnd() {
    var tx =
        new HttpTransaction(
            new HttpRequestData(
                "POST",
                "http://127.0.0.1:9008/vulnerable/context/checkout/confirm",
                Map.of("content-type", "application/json"),
                "{\"step\":1}",
                Map.of()),
            new HttpResponseData(403, Map.of(), "{\"error\":\"verification required\"}"));
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("authorization", "context_access_control", "supported_now"),
                new FamilyCapability("injection", "xss", "supported_now")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("disabled", "weak_correlation", "", false, List.of()),
                    new TriageActionState(
                        "enabled", "manual_override_available", "", true, List.of())),
                "context_access_control"),
            new TriageResponse.BackendCapabilities("llm_context", true, true, true));
    var job = AnalysisJob.queued("POST", tx.request().url()).withTransaction(tx).waiting(triage);
    assertTrue(SecurityTestDialog.isContextAccessRunnable(job));
    JPanel panel = SecurityTestDialog.createPanel(job);
    JRadioButton radio = findRadio(panel, "Context-Dependent Access Control");
    assertNotNull(radio);
    assertTrue(radio.isEnabled());
    assertTrue(radio.isSelected());

    var candidate =
        new AuthenticationActiveCandidate(
            "context_workflow_step_skip-1",
            "context_workflow_step_skip",
            "Multi-step skip",
            "Step skip",
            List.of(),
            "step=3",
            "200 OK");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "ctx-plan-ui",
            600,
            List.of(candidate),
            "context_workflow_step_skip-1",
            "Selected step=3",
            List.of(
                new AuthenticationSource(
                    "LOGIC-CTX-001",
                    "context_workflow_step_skip",
                    "https://portswigger.net/web-security/access-control#multi-step-processes",
                    0.91)),
            "preview");
    var confirm =
        new AuthenticationActiveConfirm(
            "success",
            "ctx-run-ui",
            true,
            "confirmed_bypass",
            "context_workflow_step_skip",
            "high",
            "CWE-841",
            7.5,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            List.of(),
            List.of(),
            "Replay confirmed.");
    var completed =
        job.contextAccessAnalyzing()
            .authenticationActivePlanning()
            .authenticationActiveReady(plan)
            .authenticationConfirmed(confirm);
    String md = XssReport.markdown(completed);
    assertTrue(md.contains("# Context-Dependent Access Control — context_workflow_step_skip"));
    assertTrue(md.contains("Report `CTXAC-"));
    String pdf = new String(XssReport.pdf(completed), java.nio.charset.StandardCharsets.US_ASCII);
    assertTrue(pdf.contains("Context-Dependent Access Control"));
  }

  private static JRadioButton findRadio(Container parent, String prefix) {
    for (Component child : parent.getComponents()) {
      if (child instanceof JRadioButton radio && radio.getText().startsWith(prefix)) return radio;
      if (child instanceof Container container) {
        JRadioButton result = findRadio(container, prefix);
        if (result != null) return result;
      }
    }
    return null;
  }

  private static <T> T find(Container parent, Class<T> type) {
    for (Component child : parent.getComponents()) {
      if (type.isInstance(child)) return type.cast(child);
      if (child instanceof Container container) {
        T result = find(container, type);
        if (result != null) return result;
      }
    }
    return null;
  }
}

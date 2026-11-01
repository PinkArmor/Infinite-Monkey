package ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.*;
import model.*;
import org.junit.jupiter.api.Test;

class InfiniteMonkeyTabTest {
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
                List.of(), List.of(), new BugBoundaryResult.Actions(run, override)),
            new TriageResponse.BackendCapabilities("rule", true));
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
              find(tab, BugBoundaryPanel.class).summaryText().contains("XSS suggested: false"));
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
                new FamilyCapability("authentication", "mfa", "supported_now"),
                new FamilyCapability("authentication", "login_flow", "future")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("enabled", "correlated", "Suggested", true, List.of()),
                    new TriageActionState("disabled", "not_needed", "", false, List.of()))),
            new TriageResponse.BackendCapabilities("rule", true));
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
          assertEquals("", viewer(tab, "Technology").getText());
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
          assertEquals("GET /a HTTP/1.1", viewer(tab, "Request").getText());
          assertEquals("HTTP/1.1 200 OK", viewer(tab, "Response").getText());
          findButton(tab, "Clear").doClick();
          assertEquals(List.of(first.id()), deletedIds);
          assertEquals(1, table.getRowCount());
          assertEquals(-1, table.getSelectedRow());
          assertEquals("", viewer(tab, "Request").getText());
          assertEquals("", viewer(tab, "Response").getText());
          assertTrue(
              find(tab, FindingDetailPanel.class).detailText().contains("Select an analysis job"));
          findButton(tab, "Clear History").doClick();
          assertEquals(1, table.getRowCount());
          confirm.set(true);
          findButton(tab, "Clear History").doClick();
          assertEquals(0, table.getRowCount());
          assertEquals(List.of(first.id(), second.id()), deletedIds);
          assertFalse(findButton(tab, "Clear History").isEnabled());
          assertEquals("", viewer(tab, "Request").getText());
          assertEquals("", viewer(tab, "Response").getText());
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
          assertEquals("", viewer(tab, "Request").getText());
        });
    tab.updateJob(second.completed(new AnalysisResponse("success", List.of())));
    SwingUtilities.invokeAndWait(() -> assertEquals(1, find(tab, JTable.class).getRowCount()));
    tab.close();
  }

  private static JTextArea viewer(InfiniteMonkeyTab tab, String title) {
    var tabs = find(tab, JTabbedPane.class);
    var pane = (JScrollPane) tabs.getComponentAt(tabs.indexOfTab(title));
    return (JTextArea) pane.getViewport().getView();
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
  void pdfReportUsesSectionHeadingsAndTables() {
    var job =
        AnalysisJob.queued("GET", "https://lab.test/?search=heheheeh")
            .completed(new AnalysisResponse("success", List.of()));
    String text = new String(XssReport.pdf(job), java.nio.charset.StandardCharsets.US_ASCII);
    assertTrue(text.startsWith("%PDF-1.4"));
    assertTrue(text.contains("Description and impact"));
    assertTrue(text.contains("Root cause"));
    assertTrue(text.contains("Steps to reproduce"));
    assertTrue(text.contains("(1. Send GET https://lab.test/?search=heheheeh.)"));
    assertTrue(text.contains("(2. Probe the selected input with the inert marker.)"));
    assertFalse(text.contains("?2."));
    assertTrue(text.contains("Probe steps"));
    assertTrue(text.contains("Helvetica-Bold"));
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

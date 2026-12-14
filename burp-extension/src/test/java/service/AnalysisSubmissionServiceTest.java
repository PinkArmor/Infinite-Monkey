package service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import http.AiHttpClient;
import http.BackendAnalysisException;
import http.HttpTransactionExtractor;
import java.awt.Component;
import java.awt.Container;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.function.UnaryOperator;
import javax.swing.JButton;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import model.*;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import ui.InfiniteMonkeyTab;
import ui.JobAction;
import ui.SequenceAnalysisDialog;

class AnalysisSubmissionServiceTest {
  private static JButton findButton(Container parent, String title) {
    for (Component child : parent.getComponents()) {
      if (child instanceof JButton button && title.equals(button.getText())) return button;
      if (child instanceof Container container) {
        JButton found = findButton(container, title);
        if (found != null) return found;
      }
    }
    return null;
  }

  private static <T> T find(Container parent, Class<T> type) {
    for (Component child : parent.getComponents()) {
      if (type.isInstance(child)) return type.cast(child);
      if (child instanceof Container container) {
        T found = find(container, type);
        if (found != null) return found;
      }
    }
    return null;
  }

  private static HttpTransaction transaction(boolean responsePresent) {
    return new HttpTransaction(
        new HttpRequestData("GET", "https://lab.test/search?q=monkey", Map.of(), null, Map.of()),
        responsePresent ? new HttpResponseData(200, Map.of(), "<p>monkey</p>") : null);
  }

  private static TriageResponse authTriage() {
    return new TriageResponse(
        "success",
        List.of(),
        List.of(
            new FamilyCapability("injection", "xss", "supported_now"),
            new FamilyCapability("authentication", "authentication_logic", "supported_now")),
        new BugBoundaryResult(
            List.of(),
            List.of(),
            new BugBoundaryResult.Actions(
                new TriageActionState(
                    "disabled", "weak_correlation", "Evidence review", false, List.of()),
                new TriageActionState(
                    "enabled", "manual_override_available", "Manual review", true, List.of())),
            null),
        new TriageResponse.BackendCapabilities("rule", true, true, true));
  }

  private static TriageResponse triageResponse(boolean suggested) {
    var run =
        new TriageActionState(
            suggested ? "enabled" : "disabled",
            suggested ? "xss_correlation_found" : "weak_correlation",
            "Evidence review",
            false,
            suggested ? List.of("b1") : List.of());
    var override =
        new TriageActionState(
            "enabled", "manual_override_available", "Manual review", true, List.of());
    return new TriageResponse(
        "success",
        List.of(),
        List.of(new FamilyCapability("injection", "xss", "supported_now")),
        new BugBoundaryResult(
            List.of(), List.of(), new BugBoundaryResult.Actions(run, override), null),
        new TriageResponse.BackendCapabilities("rule", true, true, true));
  }

  @SuppressWarnings("unchecked")
  private static AtomicReference<BiConsumer<String, JobAction>> captureActions(
      InfiniteMonkeyTab tab) {
    var listener = new AtomicReference<BiConsumer<String, JobAction>>();
    doAnswer(
            call -> {
              listener.set(call.getArgument(0));
              return null;
            })
        .when(tab)
        .setJobActionListener(any());
    return listener;
  }

  @SuppressWarnings("unchecked")
  private static AtomicReference<BiConsumer<String, String>> captureActiveRuns(
      InfiniteMonkeyTab tab) {
    var listener = new AtomicReference<BiConsumer<String, String>>();
    doAnswer(
            call -> {
              listener.set(call.getArgument(0));
              return null;
            })
        .when(tab)
        .setActiveRunListener(any());
    return listener;
  }

  private static XssActiveCandidate activeCandidate() {
    return new XssActiveCandidate(
        "cand-1", "query", "q", 1, null, "monkey", "hash", List.of("html_text"), "observed");
  }

  private static XssActivePlan activePlan(XssActiveCandidate candidate) {
    return new XssActivePlan(
        "success",
        "plan-1",
        600,
        List.of(candidate),
        List.of(new XssPayloadOption("marker_probe", "marker_probe", "Confirm marker")),
        List.of("SEND_CONTEXT_PROBE", "REQUEST_VERIFICATION"),
        "preview");
  }

  private static XssActiveRun eligibleActiveRun(XssActiveCandidate candidate) {
    var summary =
        new XssEvidenceSummary(
            "observed", "none", "risky_context_observed", "not_tested", "passed");
    return new XssActiveRun(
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
        List.of(),
        new XssActiveRunResult(
            "possible_xss_needs_browser_verify", 0.7, "Needs browser verify.", List.of(), summary),
        null);
  }

  private static BrowserVerificationResponse browserVerification(String state) {
    return new BrowserVerificationResponse(
        "success",
        "verify-1",
        "run-1",
        "plan-1",
        "cand-1",
        state,
        "headless",
        "q",
        List.of(
            new BrowserPayloadAttempt(
                1,
                "qwen_payload_1",
                "qwen",
                "q",
                "im-browser-token",
                "<svg/onload=console.log('__TOKEN__')>",
                "hash",
                "%3Csvg...",
                "accepted",
                null,
                null,
                true)),
        List.of(),
        List.of(
            new BrowserVerificationSignal(
                "s1", "attack", "console", "im-browser-token", true, "console", "marker", null)),
        "browser_signal_observed",
        0.9,
        List.of(
            new BrowserVerificationEvidence("be1", List.of("s1"), "Console marker", "Observed")),
        List.of(),
        null,
        "2026-10-02T00:00:00Z",
        "2026-10-02T00:00:01Z");
  }

  private static HttpRequestResponse pair(boolean responsePresent) {
    var pair = mock(HttpRequestResponse.class);
    var request = mock(HttpRequest.class);
    when(pair.request()).thenReturn(request);
    when(request.method()).thenReturn("GET");
    when(request.url()).thenReturn("https://lab.test/search?q=monkey");
    when(request.toString()).thenReturn("GET /search?q=monkey HTTP/1.1");
    if (responsePresent) {
      var response = mock(HttpResponse.class);
      when(pair.response()).thenReturn(response);
      when(response.toString()).thenReturn("HTTP/1.1 200 OK");
    }
    return pair;
  }

  @Test
  void clearingRunningTriageCancelsItAndLetsNextQueuedJobProceed() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    var entered = new CountDownLatch(1);
    var interrupted = new CountDownLatch(1);
    when(client.triage(eq(transaction), anyString()))
        .thenAnswer(
            ignored -> {
              entered.countDown();
              try {
                new CountDownLatch(1).await(5, TimeUnit.SECONDS);
              } catch (InterruptedException e) {
                interrupted.countDown();
                throw e;
              }
              return triageResponse(true);
            })
        .thenReturn(triageResponse(true));
    var tabRef = new AtomicReference<InfiniteMonkeyTab>();
    SwingUtilities.invokeAndWait(() -> tabRef.set(new InfiniteMonkeyTab()));
    var tab = tabRef.get();
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      service.submit(List.of(pair));
      assertTrue(entered.await(3, TimeUnit.SECONDS));
      SwingUtilities.invokeAndWait(
          () -> {
            var table = find(tab, JTable.class);
            assertEquals(2, table.getRowCount());
            table.setRowSelectionInterval(0, 0);
            findButton(tab, "Clear").doClick();
            assertEquals(1, table.getRowCount());
          });
      assertTrue(interrupted.await(3, TimeUnit.SECONDS));
      verify(client, timeout(3000).times(2)).triage(eq(transaction), anyString());
      SwingUtilities.invokeAndWait(() -> assertEquals(1, find(tab, JTable.class).getRowCount()));
    } finally {
      tab.close();
    }
  }

  @Test
  void triageWaitsForUserBeforeCallingAnalyzeAndKeepsOneJob() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triageResponse(true));
    when(client.analyze(eq(transaction), anyString()))
        .thenReturn(new AnalysisResponse("success", List.of()));
    var actions = captureActions(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.WAITING_CONFIRMATION
                          && job.triage() != null
                          && job.transaction().equals(transaction)));
      verify(client, never()).analyze(any(), anyString());
      actions.get().accept(id, JobAction.RUN_XSS);
      verify(client, timeout(3000)).analyze(eq(transaction), eq(id));
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.COMPLETED));
      verify(tab, times(1)).addJob(any());
    }
  }

  @Test
  void authenticationRunsOnItsOwnEndpointAndRetriesAfterFailure() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(authTriage());
    when(client.analyzeAuthentication(eq(transaction), anyString()))
        .thenThrow(new BackendAnalysisException("AUTH_INDEX_NOT_READY", "index"))
        .thenReturn(
            new AuthenticationAnalysisResult(
                "authentication", "POST /php/login.", "Shop login.", List.of(), List.of(), true));
    var actions = captureActions(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.RUN_AUTHENTICATION_LOGIC);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_FAILED));
      verify(client, never()).analyze(any(), any());
      verify(client, never()).analyzeSsti(any(), any());
      actions.get().accept(id, JobAction.RETRY_AUTHENTICATION_LOGIC);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.AUTHENTICATION_COMPLETED
                          && job.authenticationResult() != null
                          && job.authenticationResult().needsVerification()));
      verify(client, times(2)).analyzeAuthentication(eq(transaction), eq(id));
    }
  }

  @Test
  void authenticationActiveFlowReusesExistingPlanRunConfirmActions() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    var analysis =
        new AuthenticationAnalysisResult(
            "authentication",
            "POST /verify.",
            "Verify account.",
            List.of(
                new AuthenticationHypothesis(
                    "loose_equality_coercion",
                    "String one is accepted.",
                    List.of("POST /verify."),
                    List.of(),
                    List.of())),
            List.of(
                new AuthenticationSource(
                    "LOGIC-EQUAL-001", "loose_equality_coercion", "synthetic://auth/equal", 0.8)),
            true);
    var candidate =
        new AuthenticationActiveCandidate(
            "cand-auth",
            "loose_equality_coercion",
            "String one",
            "Set the claim",
            List.of(
                new AuthenticationActiveMutation(
                    "set", List.of("emailVerified"), "\"1\"", "Set the claim")),
            "{\"emailVerified\":\"1\"}",
            "verified=true");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "auth-plan",
            600,
            List.of(candidate),
            "cand-auth",
            "String coercion matches the observation.",
            List.of(
                new AuthenticationSource(
                    "LOGIC-EQUAL-001", "loose_equality_coercion", "synthetic://auth/equal", 0.8)),
            "preview");
    var evidence =
        new AuthenticationActiveEvidence(
            "Mutated request",
            new AuthenticationActiveEvidence.Request(
                "POST",
                "https://lab.test/verify",
                "application/json",
                "{\"emailVerified\":true,\"code\":\"123456\"}",
                List.of("Content-Type: application/json")),
            new AuthenticationActiveEvidence.Response(
                200,
                "application/json",
                "{\"verified\":false}",
                List.of("Content-Type: application/json")),
            new AuthenticationActiveEvidence.Request(
                "POST",
                "https://lab.test/verify",
                "application/json",
                "{\"emailVerified\":\"1\"}",
                List.of("Content-Type: application/json")),
            new AuthenticationActiveEvidence.Response(
                200,
                "application/json",
                "{\"verified\":true}",
                List.of("Content-Type: application/json")),
            List.of(
                new AuthenticationActiveChange(
                    "request",
                    "changed",
                    "body.emailVerified",
                    "true",
                    "\"1\"",
                    "Changed request field emailVerified.")),
            List.of("verified=true"));
    var run =
        new AuthenticationActiveRun(
            "success",
            "auth-run",
            "auth-plan",
            "COMPLETED",
            candidate,
            new AuthenticationActiveRunResult(
                "confirmed_bypass",
                "loose_equality_coercion",
                "medium",
                "CWE-697 Incorrect Comparison",
                6.5,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "The string claim verified the account.",
                candidate.mutations(),
                List.of(evidence)),
            null);
    var confirmation =
        new AuthenticationActiveConfirm(
            "success",
            "auth-run",
            true,
            "confirmed_bypass",
            "loose_equality_coercion",
            "medium",
            "CWE-697 Incorrect Comparison",
            6.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            candidate.mutations(),
            List.of(evidence),
            "Confirmed.");
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(authTriage());
    when(client.analyzeAuthentication(eq(transaction), anyString())).thenReturn(analysis);
    when(client.createAuthenticationActivePlan(eq(transaction), anyList(), anyString()))
        .thenReturn(plan);
    when(client.startAuthenticationActiveRun(eq("auth-plan"), eq("cand-auth"), anyString()))
        .thenReturn(run);
    when(client.confirmAuthenticationActiveRun(eq("auth-run"), anyString()))
        .thenReturn(confirmation);
    var actions = captureActions(tab);
    var activeRuns = captureActiveRuns(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.RUN_AUTHENTICATION_LOGIC);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_COMPLETED));
      actions.get().accept(id, JobAction.CREATE_AUTHENTICATION_ACTIVE_PLAN);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.AUTHENTICATION_ACTIVE_READY
                          && job.authenticationActive().plan().equals(plan)));
      activeRuns.get().accept(id, candidate.candidateId());
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.AUTHENTICATION_ACTIVE_COMPLETED
                          && job.authenticationActive().run().equals(run)));
      actions.get().accept(id, JobAction.CONFIRM_AUTHENTICATION_ACTIVE);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.AUTHENTICATION_CONFIRMED
                          && job.authenticationActive().confirmation().equals(confirmation)));
    }
  }

  @Test
  void requestOnlyTriageDoesNotRunXssEvenIfActionIsInvoked() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(false);
    var transaction = transaction(false);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triageResponse(false));
    var actions = captureActions(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(added.getValue().id(), JobAction.ANALYZE_XSS_ANYWAY);
      actions.get().accept(added.getValue().id(), JobAction.RUN_XSS);
      verify(client, never()).analyze(any(), anyString());
    }
  }

  @Test
  void failedTriageAndXssCanRetryWithoutLosingTheCapturedTransaction() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString()))
        .thenThrow(new IOException("offline"))
        .thenReturn(triageResponse(false));
    when(client.analyze(eq(transaction), anyString()))
        .thenThrow(new IOException("timeout"))
        .thenReturn(new AnalysisResponse("success", List.of()));
    var actions = captureActions(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.TRIAGE_FAILED
                          && job.transaction().equals(transaction)));
      actions.get().accept(id, JobAction.RETRY_TRIAGE);
      verify(client, timeout(3000).times(2)).triage(eq(transaction), eq(id));
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.ANALYZE_XSS_ANYWAY);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.XSS_FAILED
                          && job.triage() != null
                          && "manual_override".equals(job.selectionSource())));
      actions.get().accept(id, JobAction.RETRY_XSS);
      verify(client, timeout(3000).times(2)).analyze(eq(transaction), eq(id));
      verify(tab, timeout(3000))
          .updateJob(
              argThat(job -> job.status() == AnalysisStatus.COMPLETED && job.triage() != null));
      verify(extractor, times(1)).extractForTriage(pair);
    }
  }

  @Test
  void browserVerificationActionUsesCompletedActiveRunAndPublishesBrowserResult() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    var candidate = activeCandidate();
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triageResponse(true));
    when(client.analyze(eq(transaction), anyString()))
        .thenReturn(new AnalysisResponse("success", List.of()));
    when(client.createXssActivePlan(eq(transaction), anyString()))
        .thenReturn(activePlan(candidate));
    when(client.startXssActiveRun(eq("plan-1"), eq("cand-1"), anyString()))
        .thenReturn(eligibleActiveRun(candidate));
    when(client.startXssBrowserVerification(eq("run-1"), eq("cand-1"), anyString()))
        .thenReturn(browserVerification("completed"));
    var actions = captureActions(tab);
    var activeRuns = captureActiveRuns(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.RUN_XSS);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.COMPLETED));
      actions.get().accept(id, JobAction.CREATE_ACTIVE_PLAN);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.ACTIVE_READY));
      activeRuns.get().accept(id, "cand-1");
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.ACTIVE_COMPLETED));
      actions.get().accept(id, JobAction.VERIFY_IN_BROWSER);
      verify(client, timeout(3000)).startXssBrowserVerification("run-1", "cand-1", id);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.BROWSER_VERIFY_COMPLETED
                          && job.browserVerification() != null
                          && "browser_signal_observed"
                              .equals(job.browserVerification().verdict())));
    }
  }

  private static TriageResponse jwtOauthTriage() {
    return new TriageResponse(
        "success",
        List.of(),
        List.of(
            new FamilyCapability("injection", "xss", "supported_now"),
            new FamilyCapability("authentication", "jwt_oauth", "supported_now")),
        new BugBoundaryResult(
            List.of(),
            List.of(),
            new BugBoundaryResult.Actions(
                new TriageActionState(
                    "disabled", "weak_correlation", "Evidence review", false, List.of()),
                new TriageActionState(
                    "enabled", "manual_override_available", "Manual review", true, List.of())),
            "jwt_oauth"),
        new TriageResponse.BackendCapabilities("rule", true, true, true));
  }

  @Test
  void jwtOauthActiveFlowUsesJwtOauthEndpoints() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    var analysis =
        new AuthenticationAnalysisResult(
            "jwt_oauth",
            "GET /vulnerable/jwt/alg-none/admin.",
            "Admin JWT route.",
            List.of(
                new AuthenticationHypothesis(
                    "jwt_alg_none",
                    "Alg none bypass.",
                    List.of("GET /vulnerable/jwt/alg-none/admin."),
                    List.of(),
                    List.of())),
            List.of(
                new AuthenticationSource(
                    "LOGIC-JWT-001", "jwt_alg_none", "https://portswigger.net/web-security/jwt", 0.9)),
            true);
    var candidate =
        new AuthenticationActiveCandidate(
            "jwt_alg_none-1",
            "jwt_alg_none",
            "JWT alg=none",
            "Alg none check",
            List.of(
                new AuthenticationActiveMutation(
                    "set", List.of("header.alg"), "none", "Set alg=none")),
            "Bearer ...",
            "200 OK");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "jwt-plan",
            600,
            List.of(candidate),
            "jwt_alg_none-1",
            "JWT alg=none fits the observation.",
            List.of(
                new AuthenticationSource(
                    "LOGIC-JWT-001", "jwt_alg_none", "https://portswigger.net/web-security/jwt", 0.9)),
            "preview");
    var run =
        new AuthenticationActiveRun(
            "success",
            "jwt-run",
            "jwt-plan",
            "COMPLETED",
            candidate,
            new AuthenticationActiveRunResult(
                "confirmed_bypass",
                "jwt_alg_none",
                "high",
                "CWE-347",
                8.1,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "Accepted alg=none",
                candidate.mutations(),
                List.of()),
            null);
    var confirmation =
        new AuthenticationActiveConfirm(
            "success",
            "jwt-run",
            true,
            "confirmed_bypass",
            "jwt_alg_none",
            "high",
            "CWE-347",
            8.1,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            candidate.mutations(),
            List.of(),
            "Confirmed.");
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(jwtOauthTriage());
    when(client.analyzeJwtOauth(eq(transaction), anyString())).thenReturn(analysis);
    when(client.createJwtOauthActivePlan(eq(transaction), anyList(), anyString())).thenReturn(plan);
    when(client.startJwtOauthActiveRun(eq("jwt-plan"), eq("jwt_alg_none-1"), anyString()))
        .thenReturn(run);
    when(client.confirmJwtOauthActiveRun(eq("jwt-run"), anyString())).thenReturn(confirmation);
    var actions = captureActions(tab);
    var activeRuns = captureActiveRuns(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.RUN_JWT_OAUTH);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.AUTHENTICATION_COMPLETED
                          && "jwt_oauth".equals(job.selectionSource())));
      actions.get().accept(id, JobAction.CREATE_JWT_OAUTH_ACTIVE_PLAN);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_ACTIVE_READY));
      activeRuns.get().accept(id, "jwt_alg_none-1");
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_ACTIVE_COMPLETED));
      actions.get().accept(id, JobAction.CONFIRM_JWT_OAUTH_ACTIVE);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_CONFIRMED));
    }
  }

  @Test
  void contextAccessActiveFlowUsesContextAccessEndpoints() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("injection", "xss", "supported_now"),
                new FamilyCapability("authorization", "context_access_control", "supported_now")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("disabled", "weak_correlation", "", false, List.of()),
                    new TriageActionState(
                        "enabled", "manual_override_available", "", true, List.of())),
                "context_access_control"),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    var analysis =
        new AuthenticationAnalysisResult(
            "context_access_control",
            "POST /vulnerable/context/checkout/confirm.",
            "Checkout confirm route.",
            List.of(
                new AuthenticationHypothesis(
                    "context_workflow_step_skip",
                    "Step skip.",
                    List.of("POST /vulnerable/context/checkout/confirm."),
                    List.of(),
                    List.of())),
            List.of(
                new AuthenticationSource(
                    "LOGIC-CTX-001",
                    "context_workflow_step_skip",
                    "https://portswigger.net/web-security/access-control#multi-step-processes",
                    0.91)),
            true);
    var candidate =
        new AuthenticationActiveCandidate(
            "context_workflow_step_skip-1",
            "context_workflow_step_skip",
            "Multi-step skip",
            "Skip step",
            List.of(
                new AuthenticationActiveMutation("set", List.of("step"), "3", "Set step=3")),
            "{\"step\":3}",
            "200 OK");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "ctx-plan",
            600,
            List.of(candidate),
            "context_workflow_step_skip-1",
            "Workflow skip fits the observation.",
            List.of(
                new AuthenticationSource(
                    "LOGIC-CTX-001",
                    "context_workflow_step_skip",
                    "https://portswigger.net/web-security/access-control#multi-step-processes",
                    0.91)),
            "preview");
    var run =
        new AuthenticationActiveRun(
            "success",
            "ctx-run",
            "ctx-plan",
            "COMPLETED",
            candidate,
            new AuthenticationActiveRunResult(
                "confirmed_bypass",
                "context_workflow_step_skip",
                "high",
                "CWE-841",
                7.5,
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                "Accepted step=3",
                candidate.mutations(),
                List.of()),
            null);
    var confirmation =
        new AuthenticationActiveConfirm(
            "success",
            "ctx-run",
            true,
            "confirmed_bypass",
            "context_workflow_step_skip",
            "high",
            "CWE-841",
            7.5,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            candidate.mutations(),
            List.of(),
            "Confirmed.");
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triage);
    when(client.analyzeContextAccess(eq(transaction), anyString())).thenReturn(analysis);
    when(client.createContextAccessActivePlan(eq(transaction), anyList(), anyString()))
        .thenReturn(plan);
    when(client.startContextAccessActiveRun(
            eq("ctx-plan"), eq("context_workflow_step_skip-1"), anyString()))
        .thenReturn(run);
    when(client.confirmContextAccessActiveRun(eq("ctx-run"), anyString())).thenReturn(confirmation);
    var actions = captureActions(tab);
    var activeRuns = captureActiveRuns(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.RUN_CONTEXT_ACCESS);
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.AUTHENTICATION_COMPLETED
                          && "context_access_control".equals(job.selectionSource())));
      actions.get().accept(id, JobAction.CREATE_CONTEXT_ACCESS_ACTIVE_PLAN);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_ACTIVE_READY));
      activeRuns.get().accept(id, "context_workflow_step_skip-1");
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_ACTIVE_COMPLETED));
      actions.get().accept(id, JobAction.CONFIRM_CONTEXT_ACCESS_ACTIVE);
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.AUTHENTICATION_CONFIRMED));
    }
  }

  @Test
  void multiSelectionIsRejectedAndClosedServiceRejectsNewWork() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var service = new AnalysisSubmissionService(extractor, client, tab, logging);
    service.submit(List.of(pair, pair));
    verify(tab, never()).addJob(any());
    service.close();
    service.submit(List.of(pair));
    verify(logging).logToOutput(contains("0 queued, 1 rejected"));
    verify(extractor, never()).extractForTriage(any(HttpRequestResponse.class));
  }

  @Test
  void selectedFamilyRunsOnlyItsDedicatedEndpoint() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(new FamilyCapability("authentication", "mfa", "supported_now")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("disabled", "none", "", false, List.of()),
                    new TriageActionState("enabled", "manual", "", true, List.of())),
                null),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triage);
    when(client.analyzeFamily(eq(transaction), anyString(), eq("mfa")))
        .thenReturn(new AnalysisResponse("success", List.of()));
    var actions = captureActions(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
      actions.get().accept(id, JobAction.RUN_MFA);
      verify(client, timeout(3000)).analyzeFamily(eq(transaction), eq(id), eq("mfa"));
      verify(client, never()).analyze(any(), anyString());
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.COMPLETED));
    }
  }

  @SuppressWarnings("unchecked")
  private static AtomicReference<UnaryOperator<String>> captureDuplicator(InfiniteMonkeyTab tab) {
    var duplicator = new AtomicReference<UnaryOperator<String>>();
    doAnswer(
            call -> {
              duplicator.set(call.getArgument(0));
              return null;
            })
        .when(tab)
        .setJobDuplicator(any());
    return duplicator;
  }

  @Test
  void copyOfAWaitingJobIsANewRowThatRunsItsOwnTest() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("authentication", "mfa", "supported_now"),
                new FamilyCapability("authentication", "password_reset", "supported_now")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(
                    new TriageActionState("disabled", "none", "", false, List.of()),
                    new TriageActionState("enabled", "manual", "", true, List.of())),
                null),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triage);
    when(client.analyzeFamily(eq(transaction), anyString(), anyString()))
        .thenReturn(new AnalysisResponse("success", List.of()));
    var actions = captureActions(tab);
    var duplicator = captureDuplicator(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));

      String copyId = duplicator.get().apply(id);
      assertNotNull(copyId);
      assertNotEquals(id, copyId);
      verify(tab, times(2)).addJob(added.capture());
      AnalysisJob copy = added.getValue();
      assertEquals(copyId, copy.id());
      assertEquals(AnalysisStatus.WAITING_CONFIRMATION, copy.status());
      assertSame(transaction, copy.transaction());
      assertSame(triage, copy.triage());
      // Triage ran once: the copy reuses it instead of asking the backend again.
      verify(client, times(1)).triage(any(), anyString());

      actions.get().accept(id, JobAction.RUN_MFA);
      actions.get().accept(copyId, JobAction.RUN_PASSWORD_RESET);
      verify(client, timeout(3000)).analyzeFamily(eq(transaction), eq(id), eq("mfa"));
      verify(client, timeout(3000))
          .analyzeFamily(eq(transaction), eq(copyId), eq("password_reset"));
      verify(tab, timeout(3000))
          .updateJob(
              argThat(job -> job.id().equals(copyId) && job.status() == AnalysisStatus.COMPLETED));
      verify(tab, timeout(3000))
          .updateJob(
              argThat(job -> job.id().equals(id) && job.status() == AnalysisStatus.COMPLETED));
      assertNull(duplicator.get().apply(id), "a job that already ran a test cannot be copied");
      assertNull(duplicator.get().apply("no-such-job"));
    }
  }

  @Test
  void confirmedJobHighlightsItsBurpItemOnceAndKeepsAnExistingNote() throws Exception {
    for (boolean hasNotes : List.of(false, true)) {
      var extractor = mock(HttpTransactionExtractor.class);
      var client = mock(AiHttpClient.class);
      var tab = mock(InfiniteMonkeyTab.class);
      var logging = mock(Logging.class);
      var pair = pair(true);
      var annotations = mock(Annotations.class);
      when(pair.annotations()).thenReturn(annotations);
      when(annotations.hasNotes()).thenReturn(hasNotes);
      var transaction = transaction(true);
      var candidate = activeCandidate();
      var observed = browserVerification("completed");
      var confirmed =
          new BrowserVerificationResponse(
              observed.status(),
              observed.verificationId(),
              observed.sourceActiveRunId(),
              observed.sourcePlanId(),
              observed.candidateId(),
              observed.state(),
              observed.mode(),
              observed.targetParameter(),
              observed.payloadAttempts(),
              observed.baselineSignals(),
              observed.attackSignals(),
              "confirmed_xss",
              observed.confidence(),
              observed.evidence(),
              observed.limitations(),
              observed.error(),
              observed.createdAt(),
              observed.updatedAt());
      when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
      when(client.triage(eq(transaction), anyString())).thenReturn(triageResponse(true));
      when(client.analyze(eq(transaction), anyString()))
          .thenReturn(new AnalysisResponse("success", List.of()));
      when(client.createXssActivePlan(eq(transaction), anyString()))
          .thenReturn(activePlan(candidate));
      when(client.startXssActiveRun(eq("plan-1"), eq("cand-1"), anyString()))
          .thenReturn(eligibleActiveRun(candidate));
      when(client.startXssBrowserVerification(eq("run-1"), eq("cand-1"), anyString()))
          .thenReturn(confirmed);
      var actions = captureActions(tab);
      var activeRuns = captureActiveRuns(tab);
      try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
        service.submit(List.of(pair));
        var added = ArgumentCaptor.forClass(AnalysisJob.class);
        verify(tab).addJob(added.capture());
        String id = added.getValue().id();
        verify(tab, timeout(3000))
            .updateJob(argThat(job -> job.status() == AnalysisStatus.WAITING_CONFIRMATION));
        actions.get().accept(id, JobAction.RUN_XSS);
        verify(tab, timeout(3000))
            .updateJob(argThat(job -> job.status() == AnalysisStatus.COMPLETED));
        actions.get().accept(id, JobAction.CREATE_ACTIVE_PLAN);
        verify(tab, timeout(3000))
            .updateJob(argThat(job -> job.status() == AnalysisStatus.ACTIVE_READY));
        activeRuns.get().accept(id, "cand-1");
        verify(tab, timeout(3000))
            .updateJob(argThat(job -> job.status() == AnalysisStatus.ACTIVE_COMPLETED));
        // Nothing is confirmed yet, so the Burp item is still untouched.
        verify(annotations, never()).setHighlightColor(any());
        actions.get().accept(id, JobAction.VERIFY_IN_BROWSER);
        verify(tab, timeout(3000))
            .updateJob(
                argThat(
                    job ->
                        job.status() == AnalysisStatus.BROWSER_VERIFY_COMPLETED
                            && InfiniteMonkeyTab.isConfirmed(job)));
        verify(annotations, timeout(3000).times(1)).setHighlightColor(HighlightColor.RED);
        if (hasNotes) verify(annotations, after(200).never()).setNotes(anyString());
        else verify(annotations, timeout(3000).times(1)).setNotes("Infinite Monkey: confirmed");
      }
    }
  }

  @SuppressWarnings("unchecked")
  private static AtomicReference<BiConsumer<String, PreliminarySelection>> capturePreliminary(
      InfiniteMonkeyTab tab) {
    var listener = new AtomicReference<BiConsumer<String, PreliminarySelection>>();
    doAnswer(
            call -> {
              listener.set(call.getArgument(0));
              return null;
            })
        .when(tab)
        .setPreliminaryListener(any());
    return listener;
  }

  private static InputSurface surface() {
    return new InputSurface(
        "success",
        List.of(
            new PreliminaryInput("query:q:1", "query", "q", "monkey", "string", 1, true, true, null),
            new PreliminaryInput(
                "cookie:sid:1", "cookie", "sid", "abc", "string", 1, true, false, null)),
        List.of(new ProbeProfile("reflection", "Unique marker", "", 1, true)),
        12,
        3,
        40,
        List.of());
  }

  private static PreliminaryRun preliminaryRun(String state) {
    var exchanges =
        List.of(
            new ProbeExchange(
                1, null, "baseline", "baseline", "", "monkey", "GET /search?q=monkey", 200, 13, 2,
                "Baseline"),
            new ProbeExchange(
                2, "query:q:1", "reflection", "marker", "im1", "monkeyim1",
                "GET /search?q=monkeyim1", 200, 16, 2, "Marker reflected"));
    return new PreliminaryRun(
        "success",
        "prelim-1",
        state,
        12,
        state.equals("RUNNING") ? 1 : 2,
        null,
        state.equals("RUNNING") ? exchanges.subList(0, 1) : exchanges,
        List.of(),
        List.of(),
        List.of(),
        null);
  }

  @Test
  void preliminaryRunStartsOnlyOnRequestAndReturnsTheJobToTheChooser() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triageResponse(false));
    when(client.inputSurface(eq(transaction), anyString())).thenReturn(surface());
    when(client.startPreliminaryRun(any(), anyString())).thenReturn(preliminaryRun("RUNNING"));
    when(client.getPreliminaryRun("prelim-1")).thenReturn(preliminaryRun("COMPLETED"));
    when(client.probeFamily(eq(transaction), anyString(), eq("sql_injection"), any()))
        .thenReturn(new AnalysisResponse("success", List.of()));
    var actions = captureActions(tab);
    var preliminary = capturePreliminary(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      // Triage maps the inputs and stops there: no run is started for the user.
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.WAITING_CONFIRMATION
                          && job.preliminary() != null
                          && job.preliminary().surface().inputs().size() == 2
                          && job.preliminary().run() == null));
      verify(client, never()).startPreliminaryRun(any(), anyString());

      var selection =
          new PreliminarySelection(
              List.of("query:q:1"), List.of("reflection"), List.of("'%{}<>"), "append", 9);
      preliminary.get().accept(id, selection);
      var request = ArgumentCaptor.forClass(PreliminaryStartRequest.class);
      verify(client, timeout(3000)).startPreliminaryRun(request.capture(), eq(id));
      assertSame(transaction, request.getValue().transaction());
      assertEquals(List.of("query:q:1"), request.getValue().inputIds());
      assertEquals(List.of("'%{}<>"), request.getValue().customPayloads());
      assertEquals(9, request.getValue().requestBudget());
      assertTrue(request.getValue().userConfirmed());
      verify(tab, timeout(3000).atLeastOnce())
          .updateJob(argThat(job -> job.status() == AnalysisStatus.PRELIMINARY_RUNNING));
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.WAITING_CONFIRMATION
                          && job.preliminary() != null
                          && job.preliminary().run() != null
                          && "COMPLETED".equals(job.preliminary().run().state())
                          && job.preliminary().error() == null));

      // The specialised probes go to the inputs the preliminary test covered, not to all inputs.
      actions.get().accept(id, JobAction.PROBE_SQL_INJECTION);
      verify(client, timeout(3000))
          .probeFamily(eq(transaction), eq(id), eq("sql_injection"), eq(List.of("query:q:1")));
      verify(client, never()).analyzeFamily(any(), anyString(), anyString());
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.COMPLETED));
    }
  }

  @Test
  void failedPreliminaryRunKeepsTheJobUsableAndShowsTheError() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var pair = pair(true);
    var transaction = transaction(true);
    when(extractor.extractForTriage(pair)).thenReturn(Optional.of(transaction));
    when(client.triage(eq(transaction), anyString())).thenReturn(triageResponse(false));
    // Mapping fails: triage still completes, and the tab can say why no input is listed.
    when(client.inputSurface(eq(transaction), anyString())).thenThrow(new IOException("down"));
    when(client.startPreliminaryRun(any(), anyString()))
        .thenThrow(
            new BackendAnalysisException(
                "PRELIMINARY_INPUT_INVALID", "A selected input is not part of this request."));
    var preliminary = capturePreliminary(tab);
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submit(List.of(pair));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      String id = added.getValue().id();
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.WAITING_CONFIRMATION
                          && job.preliminary() != null
                          && job.preliminary().surface() == null
                          && job.preliminary().error() != null));
      preliminary
          .get()
          .accept(
              id,
              new PreliminarySelection(
                  List.of("query:gone:1"), List.of("reflection"), List.of(), "append", 12));
      verify(tab, timeout(3000))
          .updateJob(
              argThat(
                  job ->
                      job.status() == AnalysisStatus.WAITING_CONFIRMATION
                          && job.preliminary() != null
                          && "A selected input is not part of this request."
                              .equals(job.preliminary().error())));
      verify(client, never()).getPreliminaryRun(anyString());
    }
  }

  @Test
  void labelledSequenceRunsDedicatedAnalysisWithoutTriageOrReplay() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var low = pair(true);
    var high = pair(true);
    var lowTransaction = transaction(true);
    var highTransaction = transaction(true);
    when(extractor.extractForTriage(low)).thenReturn(Optional.of(lowTransaction));
    when(extractor.extractForTriage(high)).thenReturn(Optional.of(highTransaction));
    when(client.analyzeSequence(any(), anyString()))
        .thenReturn(new AnalysisResponse("success", List.of()));
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      service.submitSequence(
          List.of(low, high),
          new SequenceAnalysisDialog.Plan("vertical_access_control", List.of("low", "high")));
      var added = ArgumentCaptor.forClass(AnalysisJob.class);
      verify(tab).addJob(added.capture());
      var request = ArgumentCaptor.forClass(SequenceAnalysisRequest.class);
      verify(client, timeout(3000)).analyzeSequence(request.capture(), eq(added.getValue().id()));
      assertEquals("vertical_access_control", request.getValue().family());
      assertEquals(
          List.of("low", "high"),
          request.getValue().items().stream().map(SequenceItem::role).toList());
      verify(client, never()).triage(any(), anyString());
      verify(client, never()).analyzeFamily(any(), anyString(), anyString());
      verify(tab, timeout(3000))
          .updateJob(argThat(job -> job.status() == AnalysisStatus.COMPLETED));
    }
  }

  @Test
  void sequenceWithoutRolesSendsTheOrderForEveryOtherRelation() throws Exception {
    var extractor = mock(HttpTransactionExtractor.class);
    var client = mock(AiHttpClient.class);
    var tab = mock(InfiniteMonkeyTab.class);
    var logging = mock(Logging.class);
    var refused = pair(true);
    var accepted = pair(true);
    when(extractor.extractForTriage(refused)).thenReturn(Optional.of(transaction(true)));
    when(extractor.extractForTriage(accepted)).thenReturn(Optional.of(transaction(true)));
    when(client.analyzeSequence(any(), anyString()))
        .thenReturn(new AnalysisResponse("success", List.of()));
    try (var service = new AnalysisSubmissionService(extractor, client, tab, logging)) {
      for (String family : List.of("vertical_access_control", "sql_injection", "nosql_injection"))
        service.submitSequence(
            List.of(refused, accepted), new SequenceAnalysisDialog.Plan(family, List.of()));
      var request = ArgumentCaptor.forClass(SequenceAnalysisRequest.class);
      verify(client, timeout(3000).times(3)).analyzeSequence(request.capture(), anyString());
      for (var sent : request.getAllValues()) {
        assertEquals(
            java.util.Arrays.asList(null, null),
            sent.items().stream().map(SequenceItem::role).toList());
        assertEquals(List.of(1, 2), sent.items().stream().map(SequenceItem::step).toList());
      }
      // A family the backend has no relation for, or roles for only some items, is refused.
      service.submitSequence(
          List.of(refused, accepted), new SequenceAnalysisDialog.Plan("xss", List.of()));
      service.submitSequence(
          List.of(refused, accepted),
          new SequenceAnalysisDialog.Plan("vertical_access_control", List.of("low")));
      verify(tab, timeout(3000).times(3)).addJob(any());
    }
  }
}

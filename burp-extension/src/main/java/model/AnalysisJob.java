package model;

import java.util.UUID;

/** Immutable snapshots shared between worker and EDT. IDs distinguish repeated submissions. */
public record AnalysisJob(
    String id,
    String method,
    String url,
    AnalysisStatus status,
    AnalysisResponse result,
    String errorMessage,
    String requestText,
    String responseText,
    HttpTransaction transaction,
    TriageResponse triage,
    String triageError,
    String xssError,
    String selectionSource,
    XssActivePlan activePlan,
    XssActiveRun activeRun,
    String activeError,
    BrowserVerificationResponse browserVerification,
    String browserVerificationError,
    XssBypassRun bypassRun,
    String bypassError) {
  public static AnalysisJob queued(String method, String url) {
    return new AnalysisJob(
        UUID.randomUUID().toString(),
        method,
        url,
        AnalysisStatus.QUEUED,
        null,
        null,
        "",
        "",
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null);
  }

  public AnalysisJob withCapturedMessages(String requestText, String responseText) {
    return copy(
        status,
        result,
        errorMessage,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError,
        requestText,
        responseText);
  }

  private AnalysisJob copy(
      AnalysisStatus nextStatus,
      AnalysisResponse nextResult,
      String nextError,
      HttpTransaction nextTransaction,
      TriageResponse nextTriage,
      String nextTriageError,
      String nextXssError,
      String nextSelectionSource,
      XssActivePlan nextActivePlan,
      XssActiveRun nextActiveRun,
      String nextActiveError,
      BrowserVerificationResponse nextBrowserVerification,
      String nextBrowserVerificationError,
      XssBypassRun nextBypassRun,
      String nextBypassError) {
    return copy(
        nextStatus,
        nextResult,
        nextError,
        nextTransaction,
        nextTriage,
        nextTriageError,
        nextXssError,
        nextSelectionSource,
        nextActivePlan,
        nextActiveRun,
        nextActiveError,
        nextBrowserVerification,
        nextBrowserVerificationError,
        nextBypassRun,
        nextBypassError,
        requestText,
        responseText);
  }

  private AnalysisJob copy(
      AnalysisStatus nextStatus,
      AnalysisResponse nextResult,
      String nextError,
      HttpTransaction nextTransaction,
      TriageResponse nextTriage,
      String nextTriageError,
      String nextXssError,
      String nextSelectionSource,
      XssActivePlan nextActivePlan,
      XssActiveRun nextActiveRun,
      String nextActiveError,
      BrowserVerificationResponse nextBrowserVerification,
      String nextBrowserVerificationError,
      XssBypassRun nextBypassRun,
      String nextBypassError,
      String nextRequestText,
      String nextResponseText) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        nextResult,
        nextError,
        nextRequestText,
        nextResponseText,
        nextTransaction,
        nextTriage,
        nextTriageError,
        nextXssError,
        nextSelectionSource,
        nextActivePlan,
        nextActiveRun,
        nextActiveError,
        nextBrowserVerification,
        nextBrowserVerificationError,
        nextBypassRun,
        nextBypassError);
  }

  public AnalysisJob withTransaction(HttpTransaction transaction) {
    return copy(
        status,
        result,
        errorMessage,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob triageRunning() {
    return copy(
        AnalysisStatus.TRIAGE_RUNNING,
        result,
        null,
        transaction,
        triage,
        null,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob waiting(TriageResponse triage) {
    return copy(
        AnalysisStatus.WAITING_CONFIRMATION,
        result,
        null,
        transaction,
        triage,
        null,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob triageFailed(String error) {
    return copy(
        AnalysisStatus.TRIAGE_FAILED,
        result,
        error,
        transaction,
        triage,
        error,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob xssAnalyzing(String source) {
    return copy(
        AnalysisStatus.XSS_ANALYZING,
        null,
        null,
        transaction,
        triage,
        triageError,
        null,
        source,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob xssFailed(String error) {
    return copy(
        AnalysisStatus.XSS_FAILED,
        null,
        error,
        transaction,
        triage,
        triageError,
        error,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob analyzing() {
    return copy(
        AnalysisStatus.ANALYZING,
        null,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob completed(AnalysisResponse result) {
    return copy(
        AnalysisStatus.COMPLETED,
        result,
        null,
        transaction,
        triage,
        triageError,
        null,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob failed(String error) {
    return copy(
        AnalysisStatus.FAILED,
        null,
        error,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob activePlanning() {
    return copy(
        AnalysisStatus.ACTIVE_PLANNING,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        null,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob activeReady(XssActivePlan plan) {
    return copy(
        AnalysisStatus.ACTIVE_READY,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        plan,
        null,
        null,
        null,
        null,
        null,
        null);
  }

  public AnalysisJob activeRunning(XssActiveRun run) {
    return copy(
        AnalysisStatus.ACTIVE_RUNNING,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        run,
        null,
        null,
        null,
        null,
        null);
  }

  public AnalysisJob activeUpdated(XssActiveRun run) {
    var nextStatus =
        switch (run.state()) {
          case "COMPLETED" -> AnalysisStatus.ACTIVE_COMPLETED;
          case "FAILED", "STOPPED_BY_LIMIT" -> AnalysisStatus.ACTIVE_FAILED;
          case "CANCELLED" -> AnalysisStatus.ACTIVE_CANCELLED;
          default -> AnalysisStatus.ACTIVE_RUNNING;
        };
    return copy(
        nextStatus,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        run,
        null,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob activeFailed(String error) {
    return copy(
        AnalysisStatus.ACTIVE_FAILED,
        result,
        error,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        error,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError);
  }

  public AnalysisJob browserVerificationStarting() {
    return copy(
        AnalysisStatus.BROWSER_VERIFY_RUNNING,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        null,
        null,
        bypassRun,
        bypassError);
  }

  public AnalysisJob browserVerificationUpdated(BrowserVerificationResponse verification) {
    var nextStatus =
        verification.terminal()
            ? "completed".equals(verification.state())
                ? AnalysisStatus.BROWSER_VERIFY_COMPLETED
                : AnalysisStatus.BROWSER_VERIFY_FAILED
            : AnalysisStatus.BROWSER_VERIFY_RUNNING;
    return copy(
        nextStatus,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        verification,
        verification.error(),
        bypassRun,
        bypassError);
  }

  public AnalysisJob browserVerificationFailed(String error) {
    return copy(
        AnalysisStatus.BROWSER_VERIFY_FAILED,
        result,
        error,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        error,
        bypassRun,
        bypassError);
  }

  public AnalysisJob bypassStarting() {
    return copy(
        AnalysisStatus.BYPASS_RUNNING,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        null,
        null);
  }

  public AnalysisJob bypassUpdated(XssBypassRun run) {
    var nextStatus =
        run.terminal()
            ? "completed".equals(run.state())
                ? AnalysisStatus.BYPASS_COMPLETED
                : AnalysisStatus.BYPASS_FAILED
            : AnalysisStatus.BYPASS_RUNNING;
    return copy(
        nextStatus,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        run,
        run.error());
  }

  public AnalysisJob bypassFailed(String error) {
    return copy(
        AnalysisStatus.BYPASS_FAILED,
        result,
        error,
        transaction,
        triage,
        triageError,
        xssError,
        selectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        error);
  }
}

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
    String bypassError,
    AuthenticationAnalysisResult authenticationResult,
    String authenticationError,
    AuthenticationActiveState authenticationActive,
    AuthorizationAnalysisResult authorizationResult,
    AuthorizationActiveState authorizationActive,
    String authorizationError,
    CommandInjectionActiveState commandInjectionActive,
    XxeActiveState xxeActive,
    PreliminaryState preliminary) {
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

  /** Attaches the mapped inputs or a new run snapshot without changing the job status. */
  public AnalysisJob withPreliminary(PreliminaryState next) {
    return preliminaryCopy(status, next);
  }

  /** A preliminary test run is sending requests for this job. */
  public AnalysisJob preliminaryRunning(PreliminaryState next) {
    return preliminaryCopy(AnalysisStatus.PRELIMINARY_RUNNING, next);
  }

  /** The run ended; the job waits for a test choice again, or shows its triage failure. */
  public AnalysisJob preliminaryFinished(PreliminaryState next) {
    return preliminaryCopy(
        triage == null ? AnalysisStatus.TRIAGE_FAILED : AnalysisStatus.WAITING_CONFIRMATION, next);
  }

  private AnalysisJob preliminaryCopy(AnalysisStatus nextStatus, PreliminaryState next) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        result,
        errorMessage,
        requestText,
        responseText,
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
        authenticationResult,
        authenticationError,
        authenticationActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        commandInjectionActive,
        xxeActive,
        next);
  }

  /** The same captured exchange, triage and state under a new id, so another test can run. */
  public AnalysisJob duplicate() {
    return new AnalysisJob(
        UUID.randomUUID().toString(),
        method,
        url,
        status,
        result,
        errorMessage,
        requestText,
        responseText,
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
        authenticationResult,
        authenticationError,
        authenticationActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        commandInjectionActive,
        xxeActive,
        preliminary);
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
        nextBypassError,
        authenticationResult,
        authenticationError,
        authenticationActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        commandInjectionActive,
        xxeActive,
        preliminary);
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

  public AnalysisJob sstiAnalyzing() {
    return copy(
        AnalysisStatus.ANALYZING,
        null,
        null,
        transaction,
        triage,
        triageError,
        null,
        "ssti",
        null,
        null,
        null,
        null,
        null,
        null,
        null);
  }

  public AnalysisJob xxeSelected() {
    return copyXxeActive(
        AnalysisStatus.WAITING_CONFIRMATION, null, null, new XxeActiveState(null, null, null));
  }

  public AnalysisJob xxePlanning() {
    return copyXxeActive(
        AnalysisStatus.ACTIVE_PLANNING,
        null,
        null,
        new XxeActiveState(xxeActive == null ? null : xxeActive.plan(), null, null));
  }

  public AnalysisJob xxePlanReady(XxeActivePlan plan) {
    return copyXxeActive(
        AnalysisStatus.ACTIVE_READY,
        null,
        null,
        new XxeActiveState(plan, plan.recommendedCandidateId(), null));
  }

  public AnalysisJob xxePlanFailed(String error) {
    return copyXxeActive(
        AnalysisStatus.ACTIVE_FAILED,
        null,
        error,
        new XxeActiveState(
            xxeActive == null ? null : xxeActive.plan(),
            xxeActive == null ? null : xxeActive.selectedCandidateId(),
            error));
  }

  public AnalysisJob xxeAnalyzing(String candidateId) {
    return copyXxeActive(
        AnalysisStatus.ACTIVE_RUNNING,
        null,
        null,
        new XxeActiveState(xxeActive == null ? null : xxeActive.plan(), candidateId, null));
  }

  public AnalysisJob xxeCancelled(AnalysisResponse result) {
    return copyXxeActive(
        AnalysisStatus.ACTIVE_CANCELLED, result, "XXE active check cancelled by user.", xxeActive);
  }

  private AnalysisJob copyXxeActive(
      AnalysisStatus nextStatus,
      AnalysisResponse nextResult,
      String nextError,
      XxeActiveState nextXxeActive) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        nextResult,
        nextError,
        requestText,
        responseText,
        transaction,
        triage,
        triageError,
        xssError,
        "xxe",
        activePlan,
        activeRun,
        nextError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError,
        authenticationResult,
        authenticationError,
        authenticationActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        commandInjectionActive,
        nextXxeActive,
        preliminary);
  }

  public AnalysisJob sstiChosen() {
    return copy(
        AnalysisStatus.WAITING_CONFIRMATION,
        result,
        null,
        transaction,
        triage,
        triageError,
        xssError,
        "ssti",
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

  public AnalysisJob commandInjectionPlanning() {
    return copyCommandInjectionActive(
        AnalysisStatus.ACTIVE_PLANNING,
        "os_command_injection",
        new CommandInjectionActiveState(null, null, null));
  }

  public AnalysisJob commandInjectionPlanReady(CommandInjectionActivePlan plan) {
    return copyCommandInjectionActive(
        AnalysisStatus.ACTIVE_READY,
        "os_command_injection",
        new CommandInjectionActiveState(plan, null, null));
  }

  public AnalysisJob commandInjectionRunUpdated(CommandInjectionActiveRun run) {
    AnalysisStatus nextStatus =
        switch (run.state()) {
          case "COMPLETED" -> AnalysisStatus.ACTIVE_COMPLETED;
          case "FAILED", "STOPPED_BY_LIMIT" -> AnalysisStatus.ACTIVE_FAILED;
          case "CANCELLED" -> AnalysisStatus.ACTIVE_CANCELLED;
          default -> AnalysisStatus.ACTIVE_RUNNING;
        };
    return copyCommandInjectionActive(
        nextStatus,
        "os_command_injection",
        new CommandInjectionActiveState(
            commandInjectionActive == null ? null : commandInjectionActive.plan(),
            run,
            run.error()));
  }

  public AnalysisJob commandInjectionActiveFailed(String error) {
    return copyCommandInjectionActive(
        AnalysisStatus.ACTIVE_FAILED,
        "os_command_injection",
        new CommandInjectionActiveState(
            commandInjectionActive == null ? null : commandInjectionActive.plan(),
            commandInjectionActive == null ? null : commandInjectionActive.run(),
            error));
  }

  private AnalysisJob copyCommandInjectionActive(
      AnalysisStatus nextStatus,
      String nextSelectionSource,
      CommandInjectionActiveState nextCommandInjectionActive) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        result,
        null,
        requestText,
        responseText,
        transaction,
        triage,
        triageError,
        xssError,
        nextSelectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError,
        authenticationResult,
        authenticationError,
        authenticationActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        nextCommandInjectionActive,
        xxeActive,
        preliminary);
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

  public AnalysisJob authenticationAnalyzing() {
    return copyAuthentication(
        AnalysisStatus.AUTHENTICATION_ANALYZING, null, null, "authentication_logic");
  }

  public AnalysisJob jwtOauthAnalyzing() {
    return copyAuthentication(AnalysisStatus.AUTHENTICATION_ANALYZING, null, null, "jwt_oauth");
  }

  public AnalysisJob contextAccessAnalyzing() {
    return copyAuthentication(
        AnalysisStatus.AUTHENTICATION_ANALYZING, null, null, "context_access_control");
  }

  public AnalysisJob authenticationCompleted(AuthenticationAnalysisResult result) {
    return copyAuthentication(AnalysisStatus.AUTHENTICATION_COMPLETED, result, null, null);
  }

  public AnalysisJob authenticationFailed(String error) {
    return copyAuthentication(AnalysisStatus.AUTHENTICATION_FAILED, null, error, null);
  }

  public AnalysisJob authenticationActivePlanning() {
    return copyAuthenticationActive(
        AnalysisStatus.AUTHENTICATION_ACTIVE_PLANNING,
        new AuthenticationActiveState(null, null, null, null));
  }

  public AnalysisJob authenticationActiveReady(AuthenticationActivePlan plan) {
    return copyAuthenticationActive(
        AnalysisStatus.AUTHENTICATION_ACTIVE_READY,
        new AuthenticationActiveState(plan, null, null, null));
  }

  public AnalysisJob authenticationActiveRunning(AuthenticationActiveRun run) {
    return copyAuthenticationActive(
        AnalysisStatus.AUTHENTICATION_ACTIVE_RUNNING,
        new AuthenticationActiveState(
            authenticationActive == null ? null : authenticationActive.plan(), run, null, null));
  }

  public AnalysisJob authenticationActiveCompleted(AuthenticationActiveRun run) {
    return copyAuthenticationActive(
        AnalysisStatus.AUTHENTICATION_ACTIVE_COMPLETED,
        new AuthenticationActiveState(
            authenticationActive == null ? null : authenticationActive.plan(), run, null, null));
  }

  public AnalysisJob authenticationActiveFailed(String error) {
    return copyAuthenticationActive(
        AnalysisStatus.AUTHENTICATION_ACTIVE_FAILED,
        new AuthenticationActiveState(
            authenticationActive == null ? null : authenticationActive.plan(),
            authenticationActive == null ? null : authenticationActive.run(),
            null,
            error));
  }

  public AnalysisJob authenticationConfirmed(AuthenticationActiveConfirm confirmation) {
    return copyAuthenticationActive(
        AnalysisStatus.AUTHENTICATION_CONFIRMED,
        new AuthenticationActiveState(
            authenticationActive == null ? null : authenticationActive.plan(),
            authenticationActive == null ? null : authenticationActive.run(),
            confirmation,
            null));
  }

  private AnalysisJob copyAuthentication(
      AnalysisStatus nextStatus,
      AuthenticationAnalysisResult nextResult,
      String nextError,
      String nextSelectionSource) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        result,
        errorMessage,
        requestText,
        responseText,
        transaction,
        triage,
        triageError,
        xssError,
        nextSelectionSource == null ? selectionSource : nextSelectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError,
        nextResult,
        nextError,
        authenticationActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        commandInjectionActive,
        xxeActive,
        preliminary);
  }

  private AnalysisJob copyAuthenticationActive(
      AnalysisStatus nextStatus, AuthenticationActiveState nextActive) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        result,
        errorMessage,
        requestText,
        responseText,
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
        authenticationResult,
        authenticationError,
        nextActive,
        authorizationResult,
        authorizationActive,
        authorizationError,
        commandInjectionActive,
        xxeActive,
        preliminary);
  }

  public AnalysisJob authorizationAnalyzing() {
    return copyAuthorization(
        AnalysisStatus.AUTHORIZATION_ANALYZING, null, null, "authorization_logic");
  }

  public AnalysisJob authorizationCompleted(AuthorizationAnalysisResult result) {
    return copyAuthorization(AnalysisStatus.AUTHORIZATION_COMPLETED, result, null, null);
  }

  public AnalysisJob authorizationFailed(String error) {
    return copyAuthorization(AnalysisStatus.AUTHORIZATION_FAILED, null, error, null);
  }

  public AnalysisJob authorizationActivePlanning() {
    return copyAuthorizationActive(
        AnalysisStatus.AUTHORIZATION_ACTIVE_PLANNING,
        new AuthorizationActiveState(null, null, null, null));
  }

  public AnalysisJob authorizationActiveReady(AuthorizationActivePlan plan) {
    return copyAuthorizationActive(
        AnalysisStatus.AUTHORIZATION_ACTIVE_READY,
        new AuthorizationActiveState(plan, null, null, null));
  }

  public AnalysisJob authorizationActiveRunning(AuthorizationActiveRun run) {
    return copyAuthorizationActive(
        AnalysisStatus.AUTHORIZATION_ACTIVE_RUNNING,
        new AuthorizationActiveState(
            authorizationActive == null ? null : authorizationActive.plan(), run, null, null));
  }

  public AnalysisJob authorizationActiveCompleted(AuthorizationActiveRun run) {
    return copyAuthorizationActive(
        AnalysisStatus.AUTHORIZATION_ACTIVE_COMPLETED,
        new AuthorizationActiveState(
            authorizationActive == null ? null : authorizationActive.plan(), run, null, null));
  }

  public AnalysisJob authorizationActiveFailed(String error) {
    return copyAuthorizationActive(
        AnalysisStatus.AUTHORIZATION_ACTIVE_FAILED,
        new AuthorizationActiveState(
            authorizationActive == null ? null : authorizationActive.plan(),
            authorizationActive == null ? null : authorizationActive.run(),
            null,
            error));
  }

  public AnalysisJob authorizationConfirmed(AuthorizationActiveConfirm confirmation) {
    return copyAuthorizationActive(
        AnalysisStatus.AUTHORIZATION_CONFIRMED,
        new AuthorizationActiveState(
            authorizationActive == null ? null : authorizationActive.plan(),
            authorizationActive == null ? null : authorizationActive.run(),
            confirmation,
            null));
  }

  private AnalysisJob copyAuthorization(
      AnalysisStatus nextStatus,
      AuthorizationAnalysisResult nextResult,
      String nextError,
      String nextSelectionSource) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        result,
        errorMessage,
        requestText,
        responseText,
        transaction,
        triage,
        triageError,
        xssError,
        nextSelectionSource == null ? selectionSource : nextSelectionSource,
        activePlan,
        activeRun,
        activeError,
        browserVerification,
        browserVerificationError,
        bypassRun,
        bypassError,
        authenticationResult,
        authenticationError,
        authenticationActive,
        nextResult,
        authorizationActive,
        nextError,
        commandInjectionActive,
        xxeActive,
        preliminary);
  }

  private AnalysisJob copyAuthorizationActive(
      AnalysisStatus nextStatus, AuthorizationActiveState nextActive) {
    return new AnalysisJob(
        id,
        method,
        url,
        nextStatus,
        result,
        errorMessage,
        requestText,
        responseText,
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
        authenticationResult,
        authenticationError,
        authenticationActive,
        authorizationResult,
        nextActive,
        authorizationError,
        commandInjectionActive,
        xxeActive,
        preliminary);
  }
}

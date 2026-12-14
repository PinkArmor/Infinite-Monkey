package ui;

import java.util.Locale;
import model.AnalysisJob;
import model.AnalysisStatus;

/** Read-only facts derived from a job snapshot for tables, badges and the overview. */
final class JobSummary {
  private JobSummary() {}

  enum Severity {
    INFO("Info"),
    LOW("Low"),
    MEDIUM("Medium"),
    HIGH("High"),
    CRITICAL("Critical");

    private final String label;

    Severity(String label) {
      this.label = label;
    }

    String label() {
      return label;
    }

    /** Unknown or missing backend values stay null rather than being guessed. */
    static Severity parse(String value) {
      if (value == null) return null;
      return switch (value.trim().toLowerCase(Locale.ROOT)) {
        case "info", "informational", "none" -> INFO;
        case "low" -> LOW;
        case "medium", "moderate" -> MEDIUM;
        case "high" -> HIGH;
        case "critical" -> CRITICAL;
        default -> null;
      };
    }

    @Override
    public String toString() {
      return label;
    }
  }

  /** How far the evidence for a job or finding has been taken. */
  enum Verification {
    NONE("—"),
    INFORMATIONAL("Informational"),
    POTENTIAL("Potential finding"),
    NEEDS_VERIFICATION("Needs verification"),
    CONFIRMED("Confirmed"),
    NOT_CONFIRMED("Not confirmed"),
    FAILED("Failed"),
    CANCELLED("Cancelled");

    private final String label;

    Verification(String label) {
      this.label = label;
    }

    String label() {
      return label;
    }

    @Override
    public String toString() {
      return label;
    }
  }

  enum StatusKind {
    BUSY,
    NEEDS_ACTION,
    DONE,
    FAILED,
    CANCELLED
  }

  record AuthReference(String level, String cwe, String cvss) {}

  static StatusKind statusKind(AnalysisStatus status) {
    return switch (status) {
      case QUEUED,
          ANALYZING,
          TRIAGE_RUNNING,
          PRELIMINARY_RUNNING,
          XSS_ANALYZING,
          ACTIVE_PLANNING,
          ACTIVE_RUNNING,
          BROWSER_VERIFY_RUNNING,
          BYPASS_RUNNING,
          AUTHENTICATION_ANALYZING,
          AUTHENTICATION_ACTIVE_PLANNING,
          AUTHENTICATION_ACTIVE_RUNNING,
          AUTHORIZATION_ANALYZING,
          AUTHORIZATION_ACTIVE_PLANNING,
          AUTHORIZATION_ACTIVE_RUNNING ->
          StatusKind.BUSY;
      case WAITING_CONFIRMATION,
          ACTIVE_READY,
          AUTHENTICATION_ACTIVE_READY,
          AUTHORIZATION_ACTIVE_READY ->
          StatusKind.NEEDS_ACTION;
      case FAILED,
          TRIAGE_FAILED,
          XSS_FAILED,
          ACTIVE_FAILED,
          BROWSER_VERIFY_FAILED,
          BYPASS_FAILED,
          AUTHENTICATION_FAILED,
          AUTHENTICATION_ACTIVE_FAILED,
          AUTHORIZATION_FAILED,
          AUTHORIZATION_ACTIVE_FAILED ->
          StatusKind.FAILED;
      case ACTIVE_CANCELLED -> StatusKind.CANCELLED;
      default -> StatusKind.DONE;
    };
  }

  static boolean busy(AnalysisStatus status) {
    return statusKind(status) == StatusKind.BUSY;
  }

  static String statusLabel(AnalysisStatus status) {
    return switch (status) {
      case QUEUED -> "Queued";
      case ANALYZING -> "Analyzing";
      case COMPLETED -> "Completed";
      case FAILED -> "Failed";
      case TRIAGE_RUNNING -> "Triage Running";
      case WAITING_CONFIRMATION -> "Waiting Confirmation";
      case TRIAGE_FAILED -> "Triage Failed";
      case PRELIMINARY_RUNNING -> "Preliminary Testing";
      case XSS_ANALYZING -> "XSS Analyzing";
      case XSS_FAILED -> "XSS Failed";
      case ACTIVE_PLANNING -> "Active Planning";
      case ACTIVE_READY -> "Active Ready";
      case ACTIVE_RUNNING -> "Active Running";
      case ACTIVE_COMPLETED -> "Active Completed";
      case ACTIVE_FAILED -> "Active Failed";
      case ACTIVE_CANCELLED -> "Active Cancelled";
      case BROWSER_VERIFY_RUNNING -> "Browser Verify Running";
      case BROWSER_VERIFY_COMPLETED -> "Browser Verify Completed";
      case BROWSER_VERIFY_FAILED -> "Browser Verify Failed";
      case BYPASS_RUNNING -> "Bypass Running";
      case BYPASS_COMPLETED -> "Bypass Completed";
      case BYPASS_FAILED -> "Bypass Failed";
      case AUTHENTICATION_ANALYZING -> "Authentication Analyzing";
      case AUTHENTICATION_COMPLETED -> "Authentication Completed";
      case AUTHENTICATION_FAILED -> "Authentication Failed";
      case AUTHENTICATION_ACTIVE_PLANNING -> "Authentication Active Planning";
      case AUTHENTICATION_ACTIVE_READY -> "Authentication Active Ready";
      case AUTHENTICATION_ACTIVE_RUNNING -> "Authentication Active Running";
      case AUTHENTICATION_ACTIVE_COMPLETED -> "Authentication Active Completed";
      case AUTHENTICATION_ACTIVE_FAILED -> "Authentication Active Failed";
      case AUTHENTICATION_CONFIRMED -> "Authentication Confirmed";
      case AUTHORIZATION_ANALYZING -> "Authorization Analyzing";
      case AUTHORIZATION_COMPLETED -> "Authorization Completed";
      case AUTHORIZATION_FAILED -> "Authorization Failed";
      case AUTHORIZATION_ACTIVE_PLANNING -> "Authorization Active Planning";
      case AUTHORIZATION_ACTIVE_READY -> "Authorization Active Ready";
      case AUTHORIZATION_ACTIVE_RUNNING -> "Authorization Active Running";
      case AUTHORIZATION_ACTIVE_COMPLETED -> "Authorization Active Completed";
      case AUTHORIZATION_ACTIVE_FAILED -> "Authorization Active Failed";
      case AUTHORIZATION_CONFIRMED -> "Authorization Confirmed";
    };
  }

  /**
   * Host and port as captured; empty when the job URL is not absolute. Parsed by hand because a
   * captured URL may hold characters that java.net.URI rejects.
   */
  static String host(String url) {
    if (url == null) return "";
    int scheme = url.indexOf("://");
    if (scheme <= 0) return "";
    int start = scheme + 3;
    int end = url.length();
    for (int index = start; index < url.length(); index++) {
      char c = url.charAt(index);
      if (c == '/' || c == '?' || c == '#') {
        end = index;
        break;
      }
    }
    String authority = url.substring(start, end);
    int userInfo = authority.lastIndexOf('@');
    return userInfo < 0 ? authority : authority.substring(userInfo + 1);
  }

  /** Path and query; the raw value when the job URL is not absolute. */
  static String endpoint(String url) {
    if (url == null) return "";
    int scheme = url.indexOf("://");
    if (scheme <= 0) return url;
    for (int index = scheme + 3; index < url.length(); index++) {
      char c = url.charAt(index);
      if (c == '/') return url.substring(index);
      if (c == '?' || c == '#') return "/" + url.substring(index);
    }
    return "/";
  }

  /**
   * Family key for a job. The passive family routes do not record their family on the job, so the
   * tab passes the family the user picked; other families are read from the job itself.
   */
  static String familyKey(AnalysisJob job, String chosen) {
    if (job == null) return null;
    if ("SEQUENCE".equals(job.method()) && job.url() != null) {
      int cut = job.url().indexOf(" (");
      return cut < 0 ? job.url() : job.url().substring(0, cut);
    }
    String source = job.selectionSource();
    if (source != null) {
      return switch (source) {
        case "ssti",
            "xxe",
            "os_command_injection",
            "authentication_logic",
            "jwt_oauth",
            "context_access_control",
            "authorization_logic" ->
            source;
        default -> chosen != null ? chosen : "xss";
      };
    }
    return chosen;
  }

  static String familyLabel(String familyKey) {
    return familyKey == null ? "Not chosen yet" : SecurityTestDialog.familyLabel(familyKey);
  }

  private static boolean authorizationOnly(AnalysisJob job) {
    return job.authorizationResult() != null
        && job.authenticationResult() == null
        && job.result() == null;
  }

  private static boolean authenticationOnly(AnalysisJob job) {
    return job.authenticationResult() != null && job.result() == null;
  }

  /** Findings or hypotheses reported so far; null while no analysis result exists. */
  static Integer findingCount(AnalysisJob job) {
    if (authorizationOnly(job)) {
      var hypotheses = job.authorizationResult().hypotheses();
      return hypotheses == null ? 0 : hypotheses.size();
    }
    if (authenticationOnly(job)) {
      var hypotheses = job.authenticationResult().hypotheses();
      return hypotheses == null ? 0 : hypotheses.size();
    }
    return job.result() == null || job.result().findings() == null
        ? null
        : job.result().findings().size();
  }

  /** Highest severity the backend reported, or a reference level for a hypothesis type. */
  static Severity topSeverity(AnalysisJob job) {
    Severity top = null;
    if (job.authenticationActive() != null && job.authenticationActive().confirmation() != null)
      top = max(top, Severity.parse(job.authenticationActive().confirmation().severity()));
    if (job.authorizationActive() != null && job.authorizationActive().confirmation() != null)
      top = max(top, Severity.parse(job.authorizationActive().confirmation().severity()));
    if (authorizationOnly(job)) {
      var hypotheses = job.authorizationResult().hypotheses();
      if (hypotheses != null && !hypotheses.isEmpty()) top = max(top, Severity.MEDIUM);
    } else if (authenticationOnly(job)) {
      var hypotheses = job.authenticationResult().hypotheses();
      if (hypotheses != null)
        for (var hypothesis : hypotheses)
          top = max(top, Severity.parse(referenceFor(hypothesis.type()).level()));
    } else if (job.result() != null && job.result().findings() != null) {
      for (var finding : job.result().findings())
        top = max(top, Severity.parse(finding.severity()));
    }
    return top;
  }

  private static Severity max(Severity a, Severity b) {
    if (a == null) return b;
    if (b == null) return a;
    return a.compareTo(b) >= 0 ? a : b;
  }

  /**
   * Only an explicit confirmation artifact from the backend counts as confirmed. Passive findings
   * and model hypotheses never do.
   */
  static Verification verification(AnalysisJob job) {
    if (job == null) return Verification.NONE;
    var browser = job.browserVerification();
    if (browser != null) {
      if ("confirmed_xss".equals(browser.verdict()) || "confirmed_ssti".equals(browser.verdict()))
        return Verification.CONFIRMED;
      // A browser that could not start verified nothing; that is a failure, not a negative.
      if ("browser_unavailable".equals(browser.verdict())) return Verification.FAILED;
      if (browser.terminal()) return Verification.NOT_CONFIRMED;
    }
    if (job.bypassRun() != null && "confirmed_xss".equals(job.bypassRun().verdict()))
      return Verification.CONFIRMED;
    if (job.authenticationActive() != null && job.authenticationActive().confirmation() != null)
      return job.authenticationActive().confirmation().confirmed()
          ? Verification.CONFIRMED
          : Verification.NOT_CONFIRMED;
    if (job.authorizationActive() != null && job.authorizationActive().confirmation() != null)
      return job.authorizationActive().confirmation().confirmed()
          ? Verification.CONFIRMED
          : Verification.NOT_CONFIRMED;
    var command = job.commandInjectionActive();
    if (command != null && command.run() != null && command.run().result() != null) {
      String verdict = command.run().result().verdict();
      return verdict != null && verdict.startsWith("confirmed")
          ? Verification.CONFIRMED
          : Verification.NOT_CONFIRMED;
    }
    if (job.status() == AnalysisStatus.ACTIVE_CANCELLED) return Verification.CANCELLED;
    if ("xxe".equals(job.selectionSource())
        && job.result() != null
        && job.result().findings() != null
        && !job.result().findings().isEmpty())
      return findingVerification(job, job.result().findings().get(0));
    if (job.activeRun() != null && job.activeRun().result() != null) {
      String classification = job.activeRun().result().finalClassification();
      // The last two are the SSTI run's negative outcomes: nothing evaluated the probe.
      return "no_active_reflection_signal".equals(classification)
              || "harmless_encoded_reflection".equals(classification)
              || "no_template_signal".equals(classification)
              || "reflected_not_evaluated".equals(classification)
          ? Verification.NOT_CONFIRMED
          : Verification.NEEDS_VERIFICATION;
    }
    // A run that reports a bypass still needs Confirm Execution before it counts as confirmed.
    var authentication = job.authenticationActive();
    if (authentication != null
        && authentication.run() != null
        && authentication.run().result() != null)
      return "confirmed_bypass".equals(authentication.run().result().finalClassification())
          ? Verification.NEEDS_VERIFICATION
          : Verification.NOT_CONFIRMED;
    var authorization = job.authorizationActive();
    if (authorization != null
        && authorization.run() != null
        && authorization.run().result() != null)
      return "confirmed_horizontal_idor".equals(authorization.run().result().finalClassification())
          ? Verification.NEEDS_VERIFICATION
          : Verification.NOT_CONFIRMED;
    // A specialised probe run states its outcome through the evidence it attached.
    if (job.result() != null && job.result().probe() != null) {
      Verification best = Verification.NOT_CONFIRMED;
      if (job.result().findings() != null)
        for (var finding : job.result().findings()) {
          Verification own = probeVerification(finding);
          if (own == Verification.CONFIRMED) return own;
          if (own == Verification.NEEDS_VERIFICATION) best = own;
        }
      return best;
    }
    Integer count = findingCount(job);
    if ((authorizationOnly(job) || authenticationOnly(job)) && count != null && count > 0)
      return Verification.NEEDS_VERIFICATION;
    if (count != null && count > 0) {
      Severity top = topSeverity(job);
      return top == Severity.INFO ? Verification.INFORMATIONAL : Verification.POTENTIAL;
    }
    if (statusKind(job.status()) == StatusKind.FAILED) return Verification.FAILED;
    return Verification.NONE;
  }

  /** Status of one backend finding. The XXE check states its own outcome in the weakness. */
  static Verification findingVerification(AnalysisJob job, model.Finding finding) {
    if ("xxe".equals(job.selectionSource()) && finding.weakness() != null) {
      String weakness = finding.weakness().toLowerCase(Locale.ROOT);
      if (weakness.contains("cancelled")) return Verification.CANCELLED;
      if (weakness.contains("not confirmed")) return Verification.NOT_CONFIRMED;
      if (weakness.contains("confirmed")) return Verification.CONFIRMED;
      return Verification.NEEDS_VERIFICATION;
    }
    Verification probed = probeVerification(finding);
    if (probed != null) return probed;
    if (job.result() != null && job.result().probe() != null)
      return Severity.parse(finding.severity()) == Severity.INFO
          ? Verification.INFORMATIONAL
          : Verification.POTENTIAL;
    Verification whole = verification(job);
    if (whole == Verification.CONFIRMED || whole == Verification.NOT_CONFIRMED) return whole;
    return Severity.parse(finding.severity()) == Severity.INFO
        ? Verification.INFORMATIONAL
        : Verification.POTENTIAL;
  }

  /**
   * Outcome an active probe attached to a finding: confirmed when its control check passed, needs
   * verification when probes produced the finding without a passing control, null when the finding
   * does not come from a probe.
   */
  static Verification probeVerification(model.Finding finding) {
    if (finding == null || finding.evidence() == null) return null;
    boolean probed = false;
    for (var evidence : finding.evidence()) {
      String location = evidence.location();
      if (location == null || !location.startsWith("probe.")) continue;
      if (location.equals("probe.confirmation")) return Verification.CONFIRMED;
      probed = true;
    }
    return probed ? Verification.NEEDS_VERIFICATION : null;
  }

  /** First error message recorded on the job, in the order the stages run; null when none. */
  static String firstError(AnalysisJob job) {
    for (String error :
        new String[] {
          job.errorMessage(),
          job.triageError(),
          job.xssError(),
          job.authenticationError(),
          job.authorizationError(),
          job.activeError(),
          job.browserVerificationError(),
          job.bypassError()
        }) if (error != null && !error.isBlank()) return error;
    return null;
  }

  /** Analyzer mode the backend reported during triage; null before triage. */
  static String backendMode(AnalysisJob job) {
    if (job == null || job.triage() == null || job.triage().backendCapabilities() == null)
      return null;
    return job.triage().backendCapabilities().analyzerMode();
  }

  static String duration(Long millis) {
    if (millis == null) return "";
    if (millis < 1000) return millis + " ms";
    if (millis < 60_000) return String.format(Locale.ROOT, "%.1f s", millis / 1000.0);
    return String.format(Locale.ROOT, "%d min %02d s", millis / 60_000, (millis / 1000) % 60);
  }

  static AuthReference referenceFor(String type) {
    String score = "Reference only, not a confirmed score. ";
    return switch (type == null ? "" : type) {
      case "missing_field_loose_comparison", "loose_equality_coercion" ->
          new AuthReference(
              "medium",
              "CWE-697 Incorrect Comparison",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "parser_content_type" ->
          new AuthReference(
              "medium",
              "CWE-436 Interpretation Conflict",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "scalar_type_coercion", "form_collection_truthiness" ->
          new AuthReference(
              "medium",
              "CWE-704 Incorrect Type Conversion or Cast",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "missing_boolean_zero_value", "nullable_default_fail_open" ->
          new AuthReference(
              "medium",
              "CWE-453 Insecure Default Variable Initialization",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N");
      case "username_enumeration" ->
          new AuthReference(
              "low",
              "CWE-204 Observable Response Discrepancy",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
      case "authentication_workflow" ->
          new AuthReference(
              "medium",
              "CWE-287 Improper Authentication",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
      case "session_validation" ->
          new AuthReference(
              "medium",
              "CWE-384 Session Fixation",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N");
      case "session_invalidation" ->
          new AuthReference(
              "low",
              "CWE-613 Insufficient Session Expiration",
              score + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
      default -> new AuthReference("info", "—", "Not scored");
    };
  }
}

package ui;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import model.AnalysisJob;
import model.AuthenticationSource;
import model.Finding;
import ui.JobSummary.Severity;
import ui.JobSummary.Verification;

/**
 * Turns a job snapshot into finding rows and one structured detail. It only rearranges what the
 * backend returned; a passive finding or a model hypothesis is never labelled confirmed here.
 */
final class FindingPresenter {
  private FindingPresenter() {}

  record Row(Severity severity, String title, String cwe, String confidence, Verification status) {}

  /** A severity or verification value selects the tone of the fact; both null means plain. */
  record Fact(String label, String value, Severity severity, Verification verification) {
    static Fact of(String label, String value) {
      return new Fact(label, value, null, null);
    }
  }

  record Detail(
      String title, Severity severity, Verification status, List<Fact> facts, String body) {}

  private static boolean authorizationOnly(AnalysisJob job) {
    return job.authorizationResult() != null
        && job.authenticationResult() == null
        && job.result() == null;
  }

  private static boolean authenticationOnly(AnalysisJob job) {
    return job.authenticationResult() != null && job.result() == null;
  }

  static List<Row> rows(AnalysisJob job) {
    List<Row> rows = new ArrayList<>();
    if (job == null || job.errorMessage() != null) return rows;
    if (authorizationOnly(job)) {
      var review = job.authorizationResult();
      Verification status = hypothesisStatus(job, review.needsVerification());
      if (review.hypotheses() == null || review.hypotheses().isEmpty())
        rows.add(new Row(Severity.INFO, "No supported object boundary", "", "", Verification.NONE));
      else
        for (var hypothesis : review.hypotheses())
          rows.add(new Row(Severity.MEDIUM, hypothesis.type(), "CWE-639", "", status));
      return rows;
    }
    if (authenticationOnly(job)) {
      var review = job.authenticationResult();
      Verification status = hypothesisStatus(job, review.needsVerification());
      if (review.hypotheses() == null || review.hypotheses().isEmpty())
        rows.add(new Row(Severity.INFO, "No supported mechanism", "", "", Verification.NONE));
      else
        for (var hypothesis : review.hypotheses()) {
          var reference = JobSummary.referenceFor(hypothesis.type());
          rows.add(
              new Row(
                  Severity.parse(reference.level()),
                  hypothesis.type(),
                  cweId(reference.cwe()),
                  "",
                  status));
        }
      return rows;
    }
    if (job.result() == null || job.result().findings() == null) return rows;
    for (Finding finding : job.result().findings())
      rows.add(
          new Row(
              Severity.parse(finding.severity()),
              finding.weakness(),
              finding.cwe() == null ? "" : finding.cwe(),
              confidence(finding.confidence()),
              JobSummary.findingVerification(job, finding)));
    return rows;
  }

  /** Text for the detail area when the job has no rows to select. */
  static String message(AnalysisJob job) {
    if (job == null) return "Select a transaction to see its analysis.";
    if (job.errorMessage() != null) return "Failed: " + job.errorMessage();
    if (job.result() == null) {
      if (job.authorizationError() != null && job.authenticationResult() == null)
        return "Failed: " + job.authorizationError();
      if (job.authenticationError() != null) return job.authenticationError();
      String status = JobSummary.statusLabel(job.status());
      return switch (JobSummary.statusKind(job.status())) {
        case BUSY -> status + ". Waiting for the backend; results appear here when it answers.";
        case NEEDS_ACTION ->
            job.status() == model.AnalysisStatus.WAITING_CONFIRMATION
                ? status + ". No analysis result yet; choose a test with Run Security Test..."
                : status + ". The plan is waiting on the Active Test tab.";
        default -> status + ". No analysis result.";
      };
    }
    var scope = job.result().analysisScope();
    if (scope != null && scope.eligibleCandidates() == 0)
      return "Completed. No eligible XSS candidates in the captured response; "
          + "the model was not called. This is not a guarantee of safety.";
    return "Completed. No findings from the checks performed; this is not a guarantee of safety.";
  }

  static Detail detail(AnalysisJob job, int index, String familyKey) {
    if (job == null || index < 0) return null;
    if (authorizationOnly(job)) return authorizationDetail(job, index, familyKey);
    if (authenticationOnly(job)) return authenticationDetail(job, index, familyKey);
    if (job.result() == null
        || job.result().findings() == null
        || index >= job.result().findings().size()) return null;
    return findingDetail(job, job.result().findings().get(index), familyKey);
  }

  private static Detail findingDetail(AnalysisJob job, Finding finding, String familyKey) {
    Severity severity = Severity.parse(finding.severity());
    Verification status = JobSummary.findingVerification(job, finding);
    List<Fact> facts = new ArrayList<>();
    facts.add(
        new Fact(
            "Severity",
            severity == null ? blank(finding.severity(), "—") : severity.label(),
            severity,
            null));
    facts.add(new Fact("Verification", status.label(), null, status));
    facts.add(Fact.of("CWE", blank(finding.cwe(), "—")));
    facts.add(
        Fact.of(
            "Assessment confidence",
            confidence(finding.confidence()) + " (not exploit probability)"));
    facts.add(Fact.of("Vulnerability family", JobSummary.familyLabel(familyKey)));
    facts.add(Fact.of("Endpoint", job.method() + " " + JobSummary.endpoint(job.url())));
    var locations = new LinkedHashSet<String>();
    if (finding.evidence() != null)
      for (var evidence : finding.evidence())
        if (evidence.location() != null
            && !evidence.location().startsWith("script:")
            && !evidence.location().startsWith("probe."))
          locations.add(evidence.location());
    if (!locations.isEmpty()) facts.add(Fact.of("Evidence location", String.join(", ", locations)));

    StringBuilder body = new StringBuilder("Evidence:\n");
    if (finding.evidence() == null || finding.evidence().isEmpty())
      body.append("No evidence provided.\n");
    else
      for (var evidence : finding.evidence())
        body.append(locationLabel(evidence.location()))
            .append("\n")
            .append(EvidenceText.present(evidence.description(), job.responseText()))
            .append("\n\n");
    String script = EvidenceText.searchScript(job.requestText(), job.responseText());
    if (script != null && !body.toString().contains(script))
      body.append("Script source and sink:\n").append(script).append("\n\n");
    body.append("\nExplanation:\n")
        .append(EvidenceText.sentences(finding.explanation()))
        .append("\n\nRecommendation:\n")
        .append(EvidenceText.sentences(finding.recommendation()));
    return new Detail(finding.weakness(), severity, status, facts, body.toString());
  }

  private static Detail authorizationDetail(AnalysisJob job, int index, String familyKey) {
    var review = job.authorizationResult();
    var hypotheses = review.hypotheses();
    boolean missing = hypotheses == null || hypotheses.isEmpty() || index >= hypotheses.size();
    Verification status =
        missing ? Verification.NONE : hypothesisStatus(job, review.needsVerification());
    List<Fact> facts = new ArrayList<>();
    Severity severity = missing ? Severity.INFO : Severity.MEDIUM;
    facts.add(new Fact("Severity", severity.label(), severity, null));
    facts.add(new Fact("Verification", status.label(), null, status));
    facts.add(Fact.of("CWE", "CWE-639"));
    facts.add(Fact.of("CVSS", "6.5 reference only, not a confirmed score"));
    facts.add(Fact.of("Vulnerability family", JobSummary.familyLabel(familyKey)));
    facts.add(Fact.of("Endpoint", job.method() + " " + JobSummary.endpoint(job.url())));
    String parameters = objectParameters(job.url());
    if (!parameters.isEmpty()) facts.add(Fact.of("Parameters", parameters));

    StringBuilder body = new StringBuilder();
    String title;
    if (missing) {
      title = "No supported object boundary";
      body.append("No horizontal object-boundary hypothesis was opened.\n");
    } else {
      var hypothesis = hypotheses.get(index);
      title = hypothesis.type();
      body.append("Reason:\n").append(hypothesis.reason()).append("\n\nEvidence:\n");
      appendLines(body, hypothesis.evidence(), "No evidence provided.");
      body.append("\nThis passive review is not a confirmed IDOR.\n");
    }
    body.append("\nEndpoint function: ")
        .append(review.endpointFunction())
        .append("\n\nObserved:\n")
        .append(review.observed())
        .append("\n\n")
        .append(
            "RAG: FAISS retrieved the notes below. Qwen read this HTTP transaction and those"
                + " notes, then wrote the hypothesis. Qwen did not search the index. This is not a"
                + " confirmed IDOR until Confirm Execution.\n\nRetrieved sources:\n");
    appendSources(body, review.sources());
    return new Detail(title, severity, status, facts, body.toString());
  }

  private static Detail authenticationDetail(AnalysisJob job, int index, String familyKey) {
    var review = job.authenticationResult();
    var hypotheses = review.hypotheses();
    List<Fact> facts = new ArrayList<>();
    StringBuilder body = new StringBuilder();
    if (hypotheses == null || hypotheses.isEmpty() || index >= hypotheses.size()) {
      facts.add(new Fact("Severity", Severity.INFO.label(), Severity.INFO, null));
      facts.add(Fact.of("CWE", "—"));
      facts.add(Fact.of("CVSS", "Not scored"));
      facts.add(Fact.of("Vulnerability family", JobSummary.familyLabel(familyKey)));
      facts.add(Fact.of("Endpoint", job.method() + " " + JobSummary.endpoint(job.url())));
      body.append("No supported authentication mechanism was identified.")
          .append("\nThis does not prove the endpoint is secure.")
          .append("\nThe retrieved notes stayed closed because this observation")
          .append(" did not show their required signal.")
          .append("\n\n")
          .append(authenticationContext(job));
      return new Detail(
          "No supported mechanism", Severity.INFO, Verification.NONE, facts, body.toString());
    }
    var hypothesis = hypotheses.get(index);
    var reference = JobSummary.referenceFor(hypothesis.type());
    Severity severity = Severity.parse(reference.level());
    Verification status = hypothesisStatus(job, review.needsVerification());
    facts.add(
        new Fact(
            "Severity", severity == null ? reference.level() : severity.label(), severity, null));
    facts.add(new Fact("Verification", status.label(), null, status));
    facts.add(Fact.of("CWE", reference.cwe()));
    facts.add(Fact.of("CVSS", reference.cvss()));
    facts.add(Fact.of("Vulnerability family", JobSummary.familyLabel(familyKey)));
    facts.add(Fact.of("Endpoint", job.method() + " " + JobSummary.endpoint(job.url())));
    body.append("Reason:\n").append(hypothesis.reason()).append("\n\nEvidence:\n");
    appendLines(body, hypothesis.evidence(), "No evidence provided.");
    body.append("\nMissing information:\n");
    appendLines(body, hypothesis.missingInformation(), "None.");
    body.append("\nRecommended checks:\n");
    appendLines(body, hypothesis.recommendedChecks(), "None.");
    body.append("\n").append(authenticationContext(job));
    return new Detail(hypothesis.type(), severity, status, facts, body.toString());
  }

  /** A hypothesis is at most "needs verification" until the job carries a confirmation. */
  private static Verification hypothesisStatus(AnalysisJob job, boolean needsVerification) {
    Verification whole = JobSummary.verification(job);
    if (whole == Verification.CONFIRMED || whole == Verification.NOT_CONFIRMED) return whole;
    return needsVerification ? Verification.NEEDS_VERIFICATION : Verification.POTENTIAL;
  }

  private static String authenticationContext(AnalysisJob job) {
    var review = job.authenticationResult();
    StringBuilder text = new StringBuilder();
    text.append("Endpoint function: ").append(review.endpointFunction()).append("\n\n");
    text.append(technologyAndCookies(job)).append("\n");
    text.append("Observed:\n").append(review.observed()).append("\n\nRetrieved sources:\n");
    appendSources(text, review.sources());
    return text.toString();
  }

  private static void appendSources(StringBuilder out, List<AuthenticationSource> sources) {
    if (sources == null || sources.isEmpty()) {
      out.append("None.\n");
      return;
    }
    for (var source : sources)
      out.append(source.logicId())
          .append(" | ")
          .append(source.category())
          .append(" | ")
          .append(source.score())
          .append("\n");
    out.append("Open the Knowledge / RAG tab for each note's mechanism and source.\n");
  }

  private static String technologyAndCookies(AnalysisJob job) {
    StringBuilder text = new StringBuilder();
    text.append("Technology signals:\n");
    String url = job.url() == null ? "" : job.url().toLowerCase(Locale.ROOT);
    boolean hinted = false;
    hinted |= appendTech(text, url, "/php", "PHP");
    hinted |= appendTech(text, url, "/node", "Node.js");
    hinted |= appendTech(text, url, "/java", "Java");
    hinted |= appendTech(text, url, "/go", "Go");
    hinted |= appendTech(text, url, "/dotnet", ".NET");
    hinted |= appendTech(text, url, "/ruby", "Ruby");
    String server = headerValue(job, false, "server");
    String powered = headerValue(job, false, "x-powered-by");
    if (!server.isBlank()) {
      text.append("- Server: ").append(server).append("\n");
      hinted = true;
    }
    if (!powered.isBlank()) {
      text.append("- X-Powered-By: ").append(powered).append("\n");
      hinted = true;
    }
    if (!hinted) {
      text.append("- No runtime prefix, Server, or X-Powered-By header was observed.\n");
    }
    text.append("\nCookies:\n");
    String requestCookie = headerValue(job, true, "cookie");
    String responseCookie = headerValue(job, false, "set-cookie");
    text.append("- Request: ")
        .append(requestCookie.isBlank() ? "none" : redactCookie(requestCookie))
        .append("\n");
    text.append("- Response: ")
        .append(responseCookie.isBlank() ? "none" : redactCookie(responseCookie))
        .append("\n");
    if (requestCookie.toLowerCase(Locale.ROOT).contains("php")
        || responseCookie.toLowerCase(Locale.ROOT).contains("php")) {
      text.append("- A cookie name contains \"php\", so the session handler may be PHP.\n");
    }
    return text.toString();
  }

  private static boolean appendTech(StringBuilder text, String url, String prefix, String name) {
    if (!url.contains(prefix + "/") && !url.endsWith(prefix)) return false;
    text.append("- Path prefix ")
        .append(prefix)
        .append(" suggests ")
        .append(name)
        .append(". This is a route hint, not a Server fingerprint.\n");
    return true;
  }

  private static String headerValue(AnalysisJob job, boolean request, String name) {
    if (job.transaction() == null) return "";
    var requestMessage = request ? job.transaction().request() : null;
    var responseMessage = request ? null : job.transaction().response();
    java.util.List<model.HeaderEntry> entries =
        request
            ? requestMessage == null ? null : requestMessage.headerEntries()
            : responseMessage == null ? null : responseMessage.headerEntries();
    java.util.Map<String, String> headers =
        request
            ? requestMessage == null ? null : requestMessage.headers()
            : responseMessage == null ? null : responseMessage.headers();
    StringBuilder found = new StringBuilder();
    if (entries != null) {
      for (var entry : entries) {
        if (entry.name() != null && entry.name().equalsIgnoreCase(name)) {
          if (!found.isEmpty()) found.append("; ");
          found.append(entry.value() == null ? "" : entry.value());
        }
      }
    }
    if (found.isEmpty() && headers != null) {
      for (var entry : headers.entrySet()) {
        if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(name)) {
          if (!found.isEmpty()) found.append("; ");
          found.append(entry.getValue() == null ? "" : entry.getValue());
        }
      }
    }
    return found.toString();
  }

  private static String redactCookie(String header) {
    StringBuilder out = new StringBuilder();
    for (String part : header.split(";")) {
      String piece = part.trim();
      if (piece.isEmpty()) continue;
      if (!out.isEmpty()) out.append("; ");
      int split = piece.indexOf('=');
      if (split <= 0) out.append(piece);
      else out.append(piece, 0, split + 1).append("[redacted]");
    }
    return out.toString();
  }

  private static void appendLines(StringBuilder detail, List<String> lines, String empty) {
    if (lines == null || lines.isEmpty()) {
      detail.append(empty).append("\n");
      return;
    }
    for (String line : lines) detail.append(line).append("\n");
  }

  /** Decoded query parameters as "name=value" pairs, the object references of an IDOR review. */
  private static String objectParameters(String url) {
    if (url == null) return "";
    int query = url.indexOf('?');
    if (query < 0 || query == url.length() - 1) return "";
    String raw = url.substring(query + 1);
    int hash = raw.indexOf('#');
    if (hash >= 0) raw = raw.substring(0, hash);
    List<String> pairs = new ArrayList<>();
    for (String pair : raw.split("&")) {
      if (pair.isBlank()) continue;
      int eq = pair.indexOf('=');
      String name = eq < 0 ? pair : pair.substring(0, eq);
      String value = eq < 0 ? "" : pair.substring(eq + 1);
      try {
        name = java.net.URLDecoder.decode(name, java.nio.charset.StandardCharsets.UTF_8);
        value = java.net.URLDecoder.decode(value, java.nio.charset.StandardCharsets.UTF_8);
      } catch (IllegalArgumentException ex) {
        // Keep the raw parameter when the query is not valid percent-encoding.
      }
      pairs.add(name + "=" + value);
    }
    return String.join(", ", pairs);
  }

  private static String cweId(String cwe) {
    if (cwe == null) return "";
    int space = cwe.indexOf(' ');
    return space < 0 ? cwe : cwe.substring(0, space);
  }

  private static String confidence(double value) {
    return String.format(Locale.ROOT, "%.2f", value);
  }

  private static String blank(String value, String fallback) {
    return value == null || value.isBlank() ? fallback : value;
  }

  /** Evidence written by an active probe run gets a readable heading; others keep their path. */
  static String locationLabel(String location) {
    if (location == null) return "";
    return switch (location) {
      case "probe.request" -> "Request sent by the tool";
      case "probe.confirmation" -> "Control check: passed";
      case "probe.control" -> "Control check: not passed";
      default -> location;
    };
  }
}

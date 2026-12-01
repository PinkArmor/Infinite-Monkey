package ui;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import model.AnalysisJob;
import model.AuthenticationActiveCandidate;
import model.AuthenticationActiveEvidence;
import model.AuthenticationActivePlan;
import model.AuthenticationActiveRunResult;
import model.AuthorizationEvidence;
import model.BrowserVerificationSignal;
import model.CommandInjectionDecisionTrace;
import model.CommandInjectionExchange;
import model.Finding;

/** Markdown and plain-text PDF export of one analysis job. */
final class XssReport {
  private XssReport() {}

  static String markdown(AnalysisJob job) {
    if (xxe(job)) return xxeMarkdown(job);
    if (commandInjection(job)) return commandInjectionMarkdown(job);
    if (authorization(job)) return authorizationMarkdown(job);
    if (authentication(job)) return authenticationMarkdown(job);
    if (ssti(job)) return sstiMarkdown(job);
    boolean bug = confirmed(job);
    String parameter = testedParameter(job);
    String payload = confirmedPayload(job);
    StringBuilder out = new StringBuilder();
    out.append("# ").append(title(job, bug, parameter)).append("\n\n");
    out.append("Report `").append(reportId(job)).append("`\n\n");
    out.append("## Description and impact\n\n");
    out.append(EvidenceText.sentences(description(job, bug, parameter, payload))).append("\n\n");
    out.append("## Root cause\n\n");
    out.append(EvidenceText.sentences(rootCause(job, bug, parameter))).append("\n\n");
    out.append("## Steps to reproduce\n\n");
    out.append(EvidenceText.sentences(steps(job, bug, parameter, payload))).append("\n\n");
    out.append("## Attachments\n\n");
    out.append("Request:\n\n```\n").append(excerpt(job.requestText())).append("\n```\n\n");
    out.append("Response excerpt:\n\n```\n")
        .append(excerpt(job.responseText()))
        .append("\n```\n\n");
    if (!payload.equals("none"))
      out.append("Payload: `").append(payload.replace("`", "'")).append("`\n\n");
    out.append("## Recommendations\n\n");
    out.append(EvidenceText.sentences(recommendations(bug, parameter))).append("\n\n");
    out.append("## References\n\n");
    out.append("- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)\n");
    out.append(
        "- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)\n\n");
    out.append("## Collected evidence\n\n");
    appendCollected(out, job);
    return out.toString();
  }

  private static void appendCollected(StringBuilder out, AnalysisJob job) {
    if (job.result() == null
        || job.result().findings() == null
        || job.result().findings().isEmpty()) {
      out.append("No analysis finding was recorded.\n\n");
    } else {
      for (Finding finding : job.result().findings()) appendFinding(out, finding, job);
    }
    appendSearchScript(out, job);
    out.append("## Active test\n\n");
    if (job.activePlan() == null) {
      out.append("No active plan was created.\n\n");
    } else {
      out.append("- Plan: ").append(job.activePlan().planId()).append("\n");
      out.append("- Candidates:\n");
      if (job.activePlan().candidates() != null) {
        for (var candidate : job.activePlan().candidates())
          out.append("  - ").append(candidate.label()).append("\n");
      }
      out.append("\n");
    }
    if (job.activeRun() == null) {
      out.append("No active run was started.\n\n");
    } else {
      var run = job.activeRun();
      out.append("- Run: ").append(run.runId()).append("\n");
      out.append("- State: ").append(run.state()).append(" / ").append(run.stage()).append("\n");
      if (run.selectedCandidate() != null)
        out.append("- Tested input: ").append(run.selectedCandidate().label()).append("\n");
      if (run.evidenceSummary() != null) {
        var summary = run.evidenceSummary();
        out.append("- Evidence reflection: ").append(summary.reflectionStatus()).append("\n");
        out.append("- Evidence transformation: ")
            .append(summary.transformationStatus())
            .append("\n");
        out.append("- Evidence structural: ").append(summary.structuralStatus()).append("\n");
        out.append("- Fresh token verification: ")
            .append(summary.verificationStatus())
            .append("\n");
      }
      if (run.result() != null) {
        out.append("- Active result: ").append(run.result().finalClassification()).append("\n");
        out.append("- Confidence: ").append(run.result().observationConfidence()).append("\n\n");
        out.append(text(run.result().explanation())).append("\n\n");
      }
      out.append("### Probe steps\n\n");
      if (run.steps() != null) {
        for (var step : run.steps())
          out.append("- #")
              .append(step.requestNumber())
              .append(" ")
              .append(step.action())
              .append(" ")
              .append(step.payloadId())
              .append(": ")
              .append(text(step.observation()))
              .append("\n");
      }
      out.append("\n");
    }
    if (job.activeError() != null)
      out.append("Active error: ").append(job.activeError()).append("\n\n");
    out.append("## Browser verification\n\n");
    appendBrowser(out, job);
    out.append("## Bypass\n\n");
    appendBypass(out, job);
  }

  static byte[] pdf(AnalysisJob job) {
    if (xxe(job)) return xxePdf(job);
    if (commandInjection(job)) return commandInjectionPdf(job);
    if (authorization(job)) return authorizationPdf(job);
    if (authentication(job)) return authenticationPdf(job);
    if (ssti(job)) return sstiPdf(job);
    boolean bug = confirmed(job);
    String parameter = testedParameter(job);
    String payload = confirmedPayload(job);
    var doc = new PdfDoc();
    doc.title(title(job, bug, parameter));
    doc.note("Report " + reportId(job));
    doc.heading("Summary");
    doc.table(
        new String[] {"Field", "Value"},
        List.of(
            new String[] {"Target", text(job.method()) + " " + text(job.url())},
            new String[] {"Parameter", parameter},
            new String[] {"Active result", classification(job)},
            new String[] {"Reflection", evidenceField(job, true)},
            new String[] {"Transformation", evidenceField(job, false)},
            new String[] {"Fresh token", verification(job)},
            new String[] {"Bypass", bypassVerdict(job)},
            new String[] {"Confirm", confirmVerdict(job)}));
    doc.heading("Description and impact");
    doc.paragraph(EvidenceText.sentences(description(job, bug, parameter, payload)));
    doc.heading("Root cause");
    doc.paragraph(EvidenceText.sentences(rootCause(job, bug, parameter)));
    doc.heading("Steps to reproduce");
    doc.paragraph(EvidenceText.sentences(steps(job, bug, parameter, payload)));
    doc.heading("Probe steps");
    doc.table(new String[] {"#", "Action", "Observation"}, probeRows(job));
    doc.heading("Payloads");
    doc.table(new String[] {"#", "Type", "Payload"}, payloadRows(job));
    doc.heading("Recommendations");
    doc.paragraph(EvidenceText.sentences(recommendations(bug, parameter)));
    appendPdfEvidence(doc, job);
    doc.heading("References");
    doc.note("CWE-79: Improper Neutralization of Input During Web Page Generation");
    doc.note("OWASP Cross Site Scripting Prevention Cheat Sheet");
    return doc.bytes();
  }

  private static boolean commandInjection(AnalysisJob job) {
    return job != null && "os_command_injection".equals(job.selectionSource());
  }

  private static boolean xxe(AnalysisJob job) {
    return job != null && "xxe".equals(job.selectionSource());
  }

  private static Finding xxeFinding(AnalysisJob job) {
    if (job.result() == null
        || job.result().findings() == null
        || job.result().findings().isEmpty()) return null;
    return job.result().findings().get(0);
  }

  private static String xxeMarkdown(AnalysisJob job) {
    Finding finding = xxeFinding(job);
    StringBuilder out = new StringBuilder();
    out.append("# XML External Entity (XXE) active test\n\n")
        .append("Report `XXE-")
        .append(shortId(job))
        .append("`\n\n")
        .append("## Summary\n\n")
        .append("- Target: `")
        .append(text(job.method()))
        .append(" ")
        .append(text(job.url()))
        .append("`\n")
        .append("- Result: `")
        .append(finding == null ? "not run" : text(finding.weakness()))
        .append("`\n")
        .append("- CWE: ")
        .append(finding == null ? "CWE-611" : text(finding.cwe()))
        .append("\n")
        .append("- Severity: ")
        .append(finding == null ? "not available" : text(finding.severity()))
        .append("\n")
        .append("- Confidence: ")
        .append(finding == null ? "not available" : finding.confidence())
        .append("\n\n## Interpretation\n\n")
        .append(
            finding == null
                ? "No XXE active-test result was recorded."
                : text(finding.explanation()))
        .append("\n\n## Request and response evidence\n\n");
    if (finding == null || finding.evidence() == null || finding.evidence().isEmpty()) {
      out.append("No exchange evidence was recorded.\n");
    } else {
      for (var evidence : finding.evidence())
        out.append("- ")
            .append(text(evidence.location()))
            .append(": ")
            .append(text(evidence.description()))
            .append("\n");
    }
    if (finding != null)
      out.append("\n## Recommendation\n\n").append(text(finding.recommendation())).append("\n");
    out.append(
        "\nThe check is restricted to loopback targets and does not perform local-file reads, arbitrary URL fetches, or command execution. Missing callbacks do not prove that the parser is safe.\n");
    return out.toString();
  }

  private static byte[] xxePdf(AnalysisJob job) {
    Finding finding = xxeFinding(job);
    var doc = new PdfDoc();
    doc.title("XML External Entity (XXE) active test");
    doc.note("Report XXE-" + shortId(job));
    doc.heading("Summary");
    doc.table(
        new String[] {"Field", "Value"},
        List.of(
            new String[] {"Target", text(job.method()) + " " + text(job.url())},
            new String[] {"Result", finding == null ? "not run" : text(finding.weakness())},
            new String[] {"CWE", finding == null ? "CWE-611" : text(finding.cwe())},
            new String[] {"Severity", finding == null ? "not available" : text(finding.severity())},
            new String[] {
              "Confidence",
              finding == null ? "not available" : Double.toString(finding.confidence())
            }));
    doc.heading("Interpretation");
    doc.paragraph(
        finding == null ? "No XXE active-test result was recorded." : text(finding.explanation()));
    doc.heading("Request and response evidence");
    if (finding != null && finding.evidence() != null)
      for (var evidence : finding.evidence())
        doc.paragraph(text(evidence.location()) + ": " + text(evidence.description()));
    doc.heading("Recommendation");
    doc.paragraph(
        finding == null ? "Review the XML parser configuration." : text(finding.recommendation()));
    doc.heading("Limitations");
    doc.paragraph(
        "The check is restricted to loopback targets and does not perform local-file reads, arbitrary URL fetches, or command execution. Missing callbacks do not prove that the parser is safe.");
    return doc.bytes();
  }

  private static String commandInjectionMarkdown(AnalysisJob job) {
    var active = job.commandInjectionActive();
    var plan = active == null ? null : active.plan();
    var run = active == null ? null : active.run();
    String candidate =
        run != null && run.selectedCandidate() != null
            ? run.selectedCandidate().label()
            : "not selected";
    String verdict = run == null || run.result() == null ? "not run" : run.result().verdict();
    StringBuilder out = new StringBuilder();
    out.append("# Command Injection active test — ")
        .append(verdict)
        .append("\n\n")
        .append("Report `CMDI-")
        .append(shortId(job))
        .append("`\n\n")
        .append("## Target and method\n\n")
        .append("- Target: `")
        .append(text(job.method()))
        .append(" ")
        .append(text(job.url()))
        .append("`\n")
        .append("- Tested input: ")
        .append(candidate)
        .append("\n")
        .append("- Result: `")
        .append(verdict)
        .append("`\n");
    if (run != null && run.result() != null) {
      out.append("- Confidence: ")
          .append(run.result().confidence())
          .append("\n")
          .append("- Explanation: ")
          .append(text(run.result().explanation()))
          .append("\n")
          .append("- Evidence summary: ")
          .append(text(run.result().evidenceSummary()))
          .append("\n");
      if (run.result().limitations() != null)
        for (String limitation : run.result().limitations())
          out.append("- Limitation: ").append(text(limitation)).append("\n");
    }
    out.append("\n## Planner\n\n");
    if (plan == null) out.append("No active plan was created.\n");
    else {
      out.append("- Source: ")
          .append(text(plan.plannerSource()))
          .append("\n")
          .append("- Reason: ")
          .append(text(plan.plannerReason()))
          .append("\n")
          .append("- Recommended probes: ")
          .append(
              plan.recommendedProbeIds() == null
                  ? "none"
                  : String.join(", ", plan.recommendedProbeIds()))
          .append("\n");
    }
    out.append("\n## Decision trace\n\n");
    if (run == null || run.decisionTrace() == null || run.decisionTrace().isEmpty())
      out.append("No planner or policy decisions were recorded.\n");
    else {
      for (CommandInjectionDecisionTrace decision : run.decisionTrace())
        out.append("- ")
            .append(text(decision.source()))
            .append(" / ")
            .append(text(decision.stage()))
            .append(": ")
            .append(text(decision.reason()))
            .append("\n");
    }
    out.append("\n## Request and response evidence\n\n");
    if (run == null || run.exchanges() == null || run.exchanges().isEmpty())
      out.append("No active exchanges were recorded.\n\n");
    else {
      for (CommandInjectionExchange exchange : run.exchanges()) {
        out.append("### Request #")
            .append(exchange.requestNumber())
            .append(" — ")
            .append(exchange.kind())
            .append("\n\n")
            .append("- Probe: `")
            .append(text(exchange.probeId()))
            .append("`\n")
            .append("- Request: `")
            .append(text(exchange.method()))
            .append(" ")
            .append(text(exchange.url()))
            .append("`\n")
            .append("- Mutated value: `")
            .append(text(exchange.mutatedInputValue()))
            .append("`\n")
            .append("- Status: ")
            .append(exchange.responseStatusCode())
            .append("; marker observed: ")
            .append(exchange.markerObserved())
            .append("; new vs baseline: ")
            .append(exchange.markerIsNewVsBaseline())
            .append("; elapsed ms: ")
            .append(exchange.elapsedMs())
            .append("\n\nResponse excerpt:\n\n````text\n")
            .append(text(exchange.responseBodyExcerpt()))
            .append("\n````\n\n");
      }
    }
    out.append("## Interpretation\n\n")
        .append(
            "Two independent output markers absent from baseline confirm output-based command evaluation. If output checks do not confirm the issue, three interleaved timing/control pairs are measured; a time-based result requires consistent paired deltas and bounded median absolute deviation.\n");
    return out.toString();
  }

  private static byte[] commandInjectionPdf(AnalysisJob job) {
    var active = job.commandInjectionActive();
    var plan = active == null ? null : active.plan();
    var run = active == null ? null : active.run();
    var doc = new PdfDoc();
    doc.title(
        "Command Injection active test — "
            + (run == null || run.result() == null ? "not run" : run.result().verdict()));
    doc.note("Report CMDI-" + shortId(job));
    doc.heading("Summary");
    doc.table(
        new String[] {"Field", "Value"},
        List.of(
            new String[] {"Target", text(job.method()) + " " + text(job.url())},
            new String[] {
              "Input",
              run == null || run.selectedCandidate() == null
                  ? "not selected"
                  : run.selectedCandidate().label()
            },
            new String[] {
              "Verdict", run == null || run.result() == null ? "not run" : run.result().verdict()
            },
            new String[] {
              "Confidence",
              run == null || run.result() == null
                  ? "not available"
                  : Double.toString(run.result().confidence())
            },
            new String[] {"Planner", plan == null ? "not run" : plan.plannerSource()}));
    doc.heading("Interpretation");
    doc.paragraph(
        run == null || run.result() == null
            ? "No active Command Injection run was recorded."
            : run.result().explanation() + " " + run.result().evidenceSummary());
    doc.heading("Decision trace");
    if (run == null || run.decisionTrace() == null || run.decisionTrace().isEmpty()) {
      doc.paragraph("No planner or policy decisions were recorded.");
    } else {
      for (CommandInjectionDecisionTrace decision : run.decisionTrace())
        doc.paragraph(
            text(decision.source())
                + " / "
                + text(decision.stage())
                + ": "
                + text(decision.reason()));
    }
    doc.heading("Request and response evidence");
    if (run != null && run.exchanges() != null) {
      for (CommandInjectionExchange exchange : run.exchanges()) {
        doc.note(
            "Request #"
                + exchange.requestNumber()
                + " "
                + exchange.kind()
                + " | "
                + exchange.method()
                + " "
                + exchange.url());
        doc.paragraph(
            "Probe: "
                + text(exchange.probeId())
                + "; mutated value: "
                + text(exchange.mutatedInputValue())
                + "; status: "
                + exchange.responseStatusCode()
                + "; marker observed: "
                + exchange.markerObserved()
                + "; new vs baseline: "
                + exchange.markerIsNewVsBaseline()
                + "; elapsed ms: "
                + exchange.elapsedMs());
        doc.paragraph("Response excerpt: " + text(exchange.responseBodyExcerpt()));
      }
    }
    doc.heading("Limitations");
    doc.paragraph(
        "This run sends one baseline and two benign output probes. If the output checks do not confirm the issue, it follows with three interleaved timing/control pairs with a fixed 1-second delay.");
    return doc.bytes();
  }

  private static boolean authentication(AnalysisJob job) {
    return "authentication_logic".equals(job.selectionSource())
        || "jwt_oauth".equals(job.selectionSource())
        || "context_access_control".equals(job.selectionSource());
  }

  private static boolean jwtOauth(AnalysisJob job) {
    return "jwt_oauth".equals(job.selectionSource());
  }

  private static boolean contextAccess(AnalysisJob job) {
    return "context_access_control".equals(job.selectionSource());
  }

  private static boolean authorization(AnalysisJob job) {
    return "authorization_logic".equals(job.selectionSource());
  }

  private static String authorizationMarkdown(AnalysisJob job) {
    var active = job.authorizationActive();
    var confirmation = active == null ? null : active.confirmation();
    var run = active == null ? null : active.run();
    var result = run == null ? null : run.result();
    var selected = selectedAuthorizationEvidence(result);
    StringBuilder out = new StringBuilder();
    out.append("# Horizontal IDOR\n\n");
    out.append("Report `AUTHZ-").append(shortId(job)).append("`\n\n");
    out.append("## Summary\n\n");
    out.append("| Field | Value |\n| --- | --- |\n");
    out.append("| Status | ")
        .append(
            confirmation != null && confirmation.confirmed() ? "Confirmed" : "Needs verification")
        .append(" |\n");
    out.append("| Target | ")
        .append(cell(text(job.method()) + " " + text(job.url())))
        .append(" |\n");
    out.append("| Selected | ")
        .append(cell(result == null ? "none" : result.winningVariantId()))
        .append(" |\n");
    out.append("| Selected request | ").append(cell(requestLine(selected))).append(" |\n");
    out.append("| Successful note | ").append(cell(winningReportNotes(result))).append(" |\n");
    out.append("| Owner | ").append(cell(selected == null ? "" : selected.owner())).append(" |\n");
    out.append("| Marker | ")
        .append(cell(selected == null ? "" : selected.marker()))
        .append(" |\n");
    out.append("| CWE | CWE-639 |\n");
    out.append("| CVSS | 6.5 reference only |\n\n");
    out.append("## Attempts\n\n");
    out.append("| # | Variant | Request | Status | Owner | Marker | Selected |\n");
    out.append("| --- | --- | --- | --- | --- | --- | --- |\n");
    if (result == null || result.evidence() == null || result.evidence().isEmpty()) {
      out.append("| 1 | none | none | none | none | none | no |\n\n");
    } else {
      var tested = result.testedVariantIds();
      for (int index = 0; index < result.evidence().size(); index++) {
        var item = result.evidence().get(index);
        String variant =
            tested != null && index < tested.size() ? tested.get(index) : "attempt " + (index + 1);
        boolean chosen = variant.equals(result.winningVariantId());
        out.append("| ")
            .append(index + 1)
            .append(" | ")
            .append(cell(variant))
            .append(" | ")
            .append(cell(requestLine(item)))
            .append(" | ")
            .append(item.response() == null ? "none" : item.response().statusCode())
            .append(" | ")
            .append(cell(item.owner()))
            .append(" | ")
            .append(cell(item.marker()))
            .append(" | ")
            .append(chosen ? "yes" : "no")
            .append(" |\n");
      }
      out.append("\n");
    }
    out.append("## Selected exchange\n\n");
    appendSelectedExchange(out, selected, result == null ? null : result.winningVariantId());
    out.append("## Confirmation\n\n");
    if (confirmation == null) {
      out.append("Not run.\n\n");
    } else {
      out.append(
          confirmation.confirmed()
              ? "Qwen accepted this replay.\n\n"
              : "Qwen did not accept this replay.\n\n");
      out.append(text(confirmation.explanation())).append("\n\n");
      var replay =
          confirmation.evidence() == null || confirmation.evidence().isEmpty()
              ? null
              : confirmation.evidence().get(0);
      appendSelectedExchange(out, replay, "replay");
    }
    out.append("## Notes\n\n");
    out.append("| Note | Category | Score | Used by Qwen |\n| --- | --- | --- | --- |\n");
    if (active != null && active.plan() != null && active.plan().retrievedSources() != null) {
      var used =
          active.plan().usedLogicIds() == null ? List.<String>of() : active.plan().usedLogicIds();
      for (var source : active.plan().retrievedSources()) {
        out.append("| ")
            .append(cell(source.logicId()))
            .append(" | ")
            .append(cell(source.category()))
            .append(" | ")
            .append(source.score())
            .append(" | ")
            .append(used.contains(source.logicId()) ? "yes" : "no")
            .append(" |\n");
      }
      out.append("\n");
      out.append(text(active.plan().decisionReason())).append("\n\n");
    } else {
      out.append("| none | none | none | no |\n\n");
    }
    out.append("Status 200 alone is not proof of a horizontal IDOR.\n");
    return out.toString();
  }

  private static void appendSelectedExchange(
      StringBuilder out, AuthorizationEvidence item, String label) {
    if (item == null) {
      out.append("None.\n\n");
      return;
    }
    out.append("Label: ").append(text(label)).append("\n\n");
    out.append("Request:\n\n```\n").append(requestBlock(item)).append("\n```\n\n");
    out.append("Response status: ")
        .append(item.response() == null ? "none" : item.response().statusCode())
        .append("\n\n");
    out.append("Owner: ").append(text(item.owner())).append("\n\n");
    out.append("Marker: ").append(text(item.marker())).append("\n\n");
    out.append("Body:\n\n```\n")
        .append(shortReportBody(item.response() == null ? "" : item.response().body()))
        .append("\n```\n\n");
  }

  private static AuthorizationEvidence selectedAuthorizationEvidence(
      model.AuthorizationActiveRunResult result) {
    if (result == null || result.evidence() == null || result.evidence().isEmpty()) return null;
    var tested = result.testedVariantIds();
    if (result.winningVariantId() != null && tested != null) {
      int index = tested.indexOf(result.winningVariantId());
      if (index >= 0 && index < result.evidence().size()) return result.evidence().get(index);
    }
    for (var item : result.evidence()) {
      if (item.marker() != null && !item.marker().isBlank()) return item;
    }
    return result.evidence().get(result.evidence().size() - 1);
  }

  private static String winningReportNotes(model.AuthorizationActiveRunResult result) {
    if (result == null || result.winningVariantId() == null || result.mutations() == null)
      return "none";
    java.util.LinkedHashSet<String> notes = new java.util.LinkedHashSet<>();
    for (var mutation : result.mutations()) {
      if (mutation == null || !result.winningVariantId().equals(mutation.variantId())) continue;
      if (mutation.logicIds() == null) continue;
      notes.addAll(mutation.logicIds());
    }
    return notes.isEmpty() ? "none" : String.join(", ", notes);
  }

  private static String requestLine(AuthorizationEvidence item) {
    return requestBlock(item).replace("\n", " ");
  }

  private static String requestBlock(AuthorizationEvidence item) {
    if (item == null || item.request() == null) return "none";
    StringBuilder line = new StringBuilder();
    line.append(text(item.request().method()))
        .append(" ")
        .append(shownReportUrl(item.request().url()));
    if (item.request().relevantHeaders() != null) {
      for (String header : item.request().relevantHeaders()) {
        if (header == null || header.toLowerCase(java.util.Locale.ROOT).contains("[redacted]"))
          continue;
        line.append("\n").append(header);
      }
    }
    if (item.request().body() != null && !item.request().body().isBlank())
      line.append("\n").append(item.request().body());
    return line.toString();
  }

  private static String shownReportUrl(String url) {
    if (url == null) return "none";
    try {
      return java.net.URLDecoder.decode(url, StandardCharsets.UTF_8);
    } catch (IllegalArgumentException ex) {
      return url;
    }
  }

  private static String cell(String value) {
    String clean =
        value == null ? "" : value.replace("\r", " ").replace("\n", " ").replace("|", "/");
    if (clean.isBlank()) return "none";
    return clean.length() > 90 ? clean.substring(0, 90) + "..." : clean;
  }

  private static String shortReportBody(String body) {
    if (body == null || body.isBlank()) return "(empty)";
    String clean = body.replace("\r", "").strip();
    String lower = clean.toLowerCase(java.util.Locale.ROOT);
    if (lower.startsWith("<!doctype") || lower.startsWith("<html"))
      return "HTML page, " + clean.length() + " characters";
    return clean.length() > 500 ? clean.substring(0, 500) + "\n... truncated" : clean;
  }

  private static byte[] authorizationPdf(AnalysisJob job) {
    var active = job.authorizationActive();
    var confirmation = active == null ? null : active.confirmation();
    var run = active == null ? null : active.run();
    var result = run == null ? null : run.result();
    var selected = selectedAuthorizationEvidence(result);
    var doc = new PdfDoc();
    doc.title("Horizontal IDOR");
    doc.note("Report AUTHZ-" + shortId(job));
    doc.heading("Summary");
    List<String[]> summary = new ArrayList<>();
    summary.add(
        new String[] {
          "Status",
          confirmation != null && confirmation.confirmed() ? "Confirmed" : "Needs verification"
        });
    summary.add(new String[] {"Target", text(job.method()) + " " + text(job.url())});
    summary.add(
        new String[] {"Selected", result == null ? "none" : text(result.winningVariantId())});
    summary.add(new String[] {"Request", requestLine(selected)});
    summary.add(new String[] {"Owner", selected == null ? "none" : text(selected.owner())});
    summary.add(new String[] {"Marker", selected == null ? "none" : text(selected.marker())});
    summary.add(new String[] {"CWE", "CWE-639"});
    summary.add(new String[] {"CVSS", "6.5 reference only"});
    doc.table(new String[] {"Field", "Value"}, summary);
    doc.heading("Attempts");
    List<String[]> attempts = new ArrayList<>();
    if (result != null && result.evidence() != null) {
      var tested = result.testedVariantIds();
      for (int index = 0; index < result.evidence().size(); index++) {
        var item = result.evidence().get(index);
        String variant =
            tested != null && index < tested.size() ? tested.get(index) : "attempt " + (index + 1);
        attempts.add(
            new String[] {
              Integer.toString(index + 1),
              variant,
              item.response() == null ? "none" : Integer.toString(item.response().statusCode()),
              text(item.owner()),
              text(item.marker()),
              variant.equals(result.winningVariantId()) ? "yes" : "no"
            });
      }
    }
    if (attempts.isEmpty()) attempts.add(new String[] {"1", "none", "none", "none", "none", "no"});
    doc.table(new String[] {"#", "Variant", "Status", "Owner", "Marker", "Selected"}, attempts);
    doc.heading("Selected request");
    doc.note(requestLine(selected));
    if (selected != null && selected.response() != null) {
      doc.note("Status: " + selected.response().statusCode());
      doc.mono(shortReportBody(selected.response().body()));
    }
    doc.heading("Notes");
    List<String[]> notes = new ArrayList<>();
    if (active != null && active.plan() != null && active.plan().retrievedSources() != null) {
      var used =
          active.plan().usedLogicIds() == null ? List.<String>of() : active.plan().usedLogicIds();
      for (var source : active.plan().retrievedSources()) {
        notes.add(
            new String[] {
              source.logicId(), source.category(), used.contains(source.logicId()) ? "yes" : "no"
            });
      }
    }
    if (notes.isEmpty()) notes.add(new String[] {"none", "none", "no"});
    doc.table(new String[] {"Note", "Category", "Used"}, notes);
    return doc.bytes();
  }

  private static String authenticationMarkdown(AnalysisJob job) {
    var active = job.authenticationActive();
    var confirmation = active == null ? null : active.confirmation();
    var run = active == null ? null : active.run();
    var candidate = run == null ? null : run.selectedCandidate();
    boolean jwt = jwtOauth(job);
    boolean ctx = contextAccess(job);
    String bug =
        confirmation != null
            ? confirmation.bugType()
            : ctx ? "context_access_control" : jwt ? "jwt_oauth" : "authentication_logic";
    String state =
        confirmation == null
            ? "Needs verification"
            : confirmation.confirmed() ? "Confirmed on loopback lab" : "Not confirmed";
    StringBuilder out = new StringBuilder();
    out.append(
            ctx
                ? "# Context-Dependent Access Control — "
                : jwt ? "# JWT & OAuth Review — " : "# Authentication Logic — ")
        .append(bug)
        .append("\n\n");
    out.append(ctx ? "Report `CTXAC-" : jwt ? "Report `JWTOAUTH-" : "Report `AUTH-")
        .append(shortId(job))
        .append("`\n\n");
    out.append("## Summary\n\n");
    out.append("- Status: **").append(state).append("**\n");
    out.append("- Vulnerability: `").append(text(bug)).append("`\n");
    out.append("- Target: `")
        .append(text(job.method()))
        .append(" ")
        .append(text(job.url()))
        .append("`\n");
    if (run != null && run.result() != null) {
      out.append("- Severity: `").append(text(run.result().severity())).append("`\n");
      out.append("- CWE: `").append(text(run.result().cwe())).append("`\n");
      out.append("- CVSS: `")
          .append(run.result().cvssScore())
          .append(" ")
          .append(text(run.result().cvssVector()))
          .append("`\n");
    } else {
      out.append("- Severity: `info`\n");
      out.append("- CWE: `not mapped until verification`\n");
      out.append("- CVSS: `not scored until verification`\n");
    }
    out.append("- Needs verification: `true`\n\n");
    out.append("## Root cause and impact\n\n");
    if (job.authenticationResult() != null && job.authenticationResult().hypotheses() != null) {
      for (var hypothesis : job.authenticationResult().hypotheses()) {
        if (bug.equals(hypothesis.type()) || out.indexOf("Mechanism:") < 0) {
          out.append("Mechanism: `").append(text(hypothesis.type())).append("`\n\n");
          out.append(text(hypothesis.reason())).append("\n\n");
          break;
        }
      }
    }
    if (confirmation != null) out.append(text(confirmation.explanation())).append("\n\n");
    out.append(authenticationImpact(bug)).append("\n\n");
    if (active != null && active.plan() != null) {
      out.append("LLM selected candidate: `")
          .append(text(active.plan().selectedCandidateId()))
          .append("`\n\n");
      out.append("LLM selected variants: ");
      out.append(
          active.plan().selectedVariantIds() == null
              ? "not reported"
              : String.join(", ", active.plan().selectedVariantIds()));
      out.append("\n\nLLM hypothesis: ").append(text(active.plan().hypothesis())).append("\n\n");
      out.append(text(active.plan().decisionReason())).append("\n\n");
      if (active.plan().retrievedSources() != null && !active.plan().retrievedSources().isEmpty()) {
        out.append("### RAG retrieved notes\n\n");
        for (var source : active.plan().retrievedSources()) {
          out.append("- `")
              .append(text(source.logicId()))
              .append("` ")
              .append(text(source.category()))
              .append(" score=")
              .append(source.score())
              .append("\n  Mechanism: ")
              .append(authenticationExcerpt(source.mechanism(), 500))
              .append("\n  Source: ")
              .append(text(source.sourceUrl()))
              .append("\n");
        }
        out.append("\n### RAG notes used by the LLM\n\n");
        if (active.plan().usedLogicIds() == null || active.plan().usedLogicIds().isEmpty()) {
          out.append("- none reported\n\n");
        } else {
          for (String logicId : active.plan().usedLogicIds())
            out.append("- `").append(text(logicId)).append("`\n");
          out.append("\n");
        }
      }
    }
    out.append("## Reproduction\n\n");
    out.append(
        "1. Capture the original request and response while the target follows its normal "
            + "authentication path.\n");
    out.append(
        "2. Retrieve mechanism notes and let the LLM select one bounded scenario with one "
            + "to three mutation variants and explicit note citations.\n");
    out.append(
        "3. Run the active agent with explicit confirmation. The backend executes one "
            + "variant at a time, stops on the first confirmed bypass, and records every "
            + "planned but untested variant.\n");
    out.append(
        "4. Compare the original and mutated HTTP exchanges, including status, "
            + "authentication fields, and Set-Cookie.\n");
    out.append(
        "5. Confirm Execution replays the winning variant in a reset lab and records a "
            + "separate HTTP exchange.\n\n");
    out.append("## Bypass mutations\n\n");
    if (candidate == null || candidate.variants() == null) {
      out.append("No active mutation was run.\n\n");
    } else {
      for (var variant : candidate.variants()) {
        out.append("- `")
            .append(text(variant.variantId()))
            .append("` ")
            .append(text(variant.label()))
            .append("; Content-Type `")
            .append(text(variant.contentType()))
            .append("`; body `")
            .append(bodyPreview(variant.bodyPreview()))
            .append("`\n");
        for (var mutation : variant.mutations()) {
          out.append("  - `")
              .append(text(mutation.operation()))
              .append("` ")
              .append(text(String.join(", ", mutation.fields())))
              .append(": ")
              .append(text(mutation.description()))
              .append("\n");
        }
      }
      out.append("\n");
    }
    out.append("## Active result\n\n");
    if (run != null && run.result() != null) {
      out.append("- Classification: `")
          .append(text(run.result().finalClassification()))
          .append("`\n- Severity: `")
          .append(text(run.result().severity()))
          .append("`\n- CWE: `")
          .append(text(run.result().cwe()))
          .append("`\n- CVSS: `")
          .append(run.result().cvssScore())
          .append(" ")
          .append(text(run.result().cvssVector()))
          .append("`\n\n");
      out.append(authenticationCoverageMarkdown(run.result(), candidate, active.plan()))
          .append("\n");
      var winningEvidence =
          run.result().winningVariantId() == null
              ? null
              : run.result().evidence().stream()
                  .filter(
                      item ->
                          item.description().contains("'" + run.result().winningVariantId() + "'"))
                  .findFirst()
                  .orElse(null);
      if (winningEvidence != null) {
        var evidence = winningEvidence;
        out.append("### Evidence summary\n\n").append(text(evidence.description())).append("\n\n");
        out.append("### Original HTTP request\n\n```http\n")
            .append(authenticationRequestText(evidence.originalRequest()))
            .append("\n```\n\n### Original HTTP response\n\n```http\n")
            .append(authenticationResponseText(evidence.originalResponse()))
            .append("\n```\n\n### Mutated HTTP request\n\n```http\n")
            .append(authenticationRequestText(evidence.request()))
            .append("\n```\n\n### Mutated HTTP response\n\n```http\n")
            .append(authenticationResponseText(evidence.response()))
            .append("\n```\n\n### Request/response changes\n\n");
        for (var change : evidence.changes()) {
          out.append("- ")
              .append(text(change.target()))
              .append(" `")
              .append(text(change.operation()))
              .append("` `")
              .append(text(change.location()));
          out.append("`");
          if (change.before() != null)
            out.append("; before: `").append(text(change.before())).append("`");
          if (change.after() != null) out.append(" → `").append(text(change.after())).append("`");
          out.append(". ").append(text(change.description()));
          out.append("\n");
        }
        out.append("\nObserved signals: ")
            .append(text(String.join(", ", evidence.observedSignals())))
            .append("\n\n");
      }
      out.append("\n");
    } else {
      out.append("No active run was completed.\n\n");
    }
    if (confirmation != null
        && confirmation.evidence() != null
        && !confirmation.evidence().isEmpty()) {
      out.append("## Confirmation replay\n\n");
      out.append("Replay result: `")
          .append(confirmation.confirmed() ? "confirmed_bypass" : "not_confirmed")
          .append("`\n\n");
      for (var evidence : confirmation.evidence()) {
        out.append("### Confirmation HTTP request\n\n```http\n")
            .append(authenticationRequestText(evidence.request()))
            .append("\n```\n\n### Confirmation HTTP response\n\n```http\n")
            .append(authenticationResponseText(evidence.response()))
            .append("\n```\n\n");
        out.append("Observed signals: ")
            .append(text(String.join(", ", evidence.observedSignals())))
            .append("\n\n");
      }
    }
    out.append("## Retrieved logic\n\n");
    if (job.authenticationResult() == null
        || job.authenticationResult().sources() == null
        || job.authenticationResult().sources().isEmpty()) {
      out.append("No retrieved logic source.\n\n");
    } else {
      for (var source : job.authenticationResult().sources())
        out.append("- `")
            .append(text(source.logicId()))
            .append("` ")
            .append(text(source.category()))
            .append(" score=")
            .append(source.score())
            .append("\n  ")
            .append(text(source.sourceUrl()))
            .append("\n");
      out.append("\n");
    }
    out.append("## Recommendations\n\n");
    out.append(authenticationRecommendations(bug)).append("\n\n");
    out.append("## CWE and CVSS rationale\n\n");
    if (run != null && run.result() != null) {
      out.append("- Finding: `").append(text(run.result().cwe())).append("`\n");
      out.append("- Base vector: `").append(text(run.result().cvssVector())).append("`\n");
      out.append(
          "- The score is a reference baseline for the demonstrated loopback bypass. "
              + "Re-score against the real deployment after confirming reachability, "
              + "privileges, and business impact.\n");
      out.append("- CWE reference: ").append(cweUrl(run.result().cwe())).append("\n\n");
    } else {
      out.append(
          "No verified active result was recorded, so no CWE or CVSS score is assigned.\n\n");
    }
    out.append("Request excerpt:\n\n```\n").append(excerpt(job.requestText())).append("\n```\n\n");
    out.append("Response excerpt:\n\n```\n").append(excerpt(job.responseText())).append("\n```\n");
    return out.toString();
  }

  private static String authenticationRequestText(AuthenticationActiveEvidence.Request request) {
    StringBuilder out = new StringBuilder();
    out.append(text(request.method()))
        .append(" ")
        .append(text(httpTarget(request.url())))
        .append(" HTTP/1.1\n");
    if (request.relevantHeaders() != null)
      for (String header : request.relevantHeaders()) out.append(text(header)).append("\n");
    out.append("\n").append(request.body() == null ? "" : request.body());
    return out.toString();
  }

  private static String authenticationResponseText(AuthenticationActiveEvidence.Response response) {
    StringBuilder out = new StringBuilder();
    out.append("HTTP/1.1 ")
        .append(response.statusCode())
        .append(" ")
        .append(httpStatusText(response.statusCode()))
        .append("\n");
    if (response.relevantHeaders() != null)
      for (String header : response.relevantHeaders()) out.append(text(header)).append("\n");
    out.append("\n").append(response.body() == null ? "" : response.body());
    return out.toString();
  }

  private static String httpTarget(String url) {
    try {
      var uri = java.net.URI.create(url);
      String path = uri.getRawPath() == null ? "/" : uri.getRawPath();
      return uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
    } catch (IllegalArgumentException ignored) {
      return url;
    }
  }

  private static String httpStatusText(int statusCode) {
    return switch (statusCode) {
      case 200 -> "OK";
      case 201 -> "Created";
      case 202 -> "Accepted";
      case 204 -> "No Content";
      case 301 -> "Moved Permanently";
      case 302 -> "Found";
      case 304 -> "Not Modified";
      case 400 -> "Bad Request";
      case 401 -> "Unauthorized";
      case 403 -> "Forbidden";
      case 404 -> "Not Found";
      case 405 -> "Method Not Allowed";
      case 409 -> "Conflict";
      case 422 -> "Unprocessable Content";
      case 429 -> "Too Many Requests";
      case 500 -> "Internal Server Error";
      case 502 -> "Bad Gateway";
      case 503 -> "Service Unavailable";
      default -> "Status";
    };
  }

  private static String authenticationChangeText(model.AuthenticationActiveChange change) {
    StringBuilder out = new StringBuilder();
    out.append(change.target())
        .append(" `")
        .append(text(change.location()))
        .append("` was ")
        .append(text(change.operation()));
    if (change.before() != null) out.append(". Original value: ").append(text(change.before()));
    if (change.after() != null) out.append(". New value: ").append(text(change.after()));
    out.append(". ").append(text(change.description()));
    return out.toString();
  }

  private static String authenticationCoverageMarkdown(
      AuthenticationActiveRunResult result,
      AuthenticationActiveCandidate candidate,
      AuthenticationActivePlan plan) {
    StringBuilder out = new StringBuilder("### Scenario coverage\n\n");
    if (candidate == null || candidate.variants() == null) {
      return out.append("No scenario variants were reported.\n").toString();
    }
    for (var variant : candidate.variants()) {
      String status;
      if (variant.variantId().equals(result.winningVariantId())) {
        status = "confirmed_bypass";
      } else if (result.testedVariantIds() != null
          && result.testedVariantIds().contains(variant.variantId())) {
        status = "tested_failed";
      } else if (plan == null
          || plan.selectedVariantIds() == null
          || !plan.selectedVariantIds().contains(variant.variantId())) {
        status = "not_selected";
      } else if (result.winningVariantId() != null) {
        status = "skipped_after_success";
      } else {
        status = "skipped_by_budget";
      }
      out.append("- `")
          .append(text(variant.variantId()))
          .append("` ")
          .append(status)
          .append(": ")
          .append(text(variant.label()))
          .append("\n");
    }
    if (candidate.sourceLogicIds() != null && !candidate.sourceLogicIds().isEmpty()) {
      out.append("\nScenario logic citations: ");
      out.append(String.join(", ", candidate.sourceLogicIds()));
      out.append("\n");
    }
    if (result.replannedVariantIds() != null && !result.replannedVariantIds().isEmpty()) {
      out.append("Replanned after the first round: ");
      out.append(String.join(", ", result.replannedVariantIds()));
      out.append("\n");
    }
    return out.toString();
  }

  private static String authenticationExcerpt(String value, int limit) {
    if (value == null || value.isBlank()) return "not provided";
    String normalized = value.replaceAll("\\s+", " ").trim();
    return normalized.length() <= limit
        ? normalized
        : normalized.substring(0, limit).stripTrailing() + "...";
  }

  private static String authenticationImpact(String bugType) {
    return switch (bugType == null ? "" : bugType) {
      case "missing_field_loose_comparison", "loose_equality_coercion" ->
          "Impact: omitted or type-confused credentials can satisfy an authentication check, "
              + "so an unauthenticated caller may receive a session or access token. The exact "
              + "impact depends on the privileges attached to the resulting identity.";
      case "scalar_type_coercion" ->
          "Impact: a scalar with the wrong JSON type can bypass validation in one layer and be "
              + "stored or approved by another layer. This is a state-integrity and business-"
              + "logic bypass, not merely malformed input handling.";
      case "missing_boolean_zero_value" ->
          "Impact: an omitted security flag can be interpreted as its zero value, which may "
              + "silently disable re-authentication or another required guard.";
      case "nullable_default_fail_open" ->
          "Impact: a missing nullable property can select a fail-open default, exposing data or "
              + "actions that should remain protected.";
      case "form_collection_truthiness" ->
          "Impact: a collection-shaped form parameter can be treated as a true boolean, even "
              + "when its only element is false or otherwise not a valid boolean value.";
      default ->
          "Impact: the mutated HTTP exchange changed an authentication or authorization guard. "
              + "Confirm the resulting identity, accessible data, and state-changing operations "
              + "before assigning deployment-specific impact.";
    };
  }

  private static String authenticationRecommendations(String bugType) {
    String common =
        "Validate presence and type at the HTTP boundary before authorization, reject "
            + "collection shapes for scalar fields, and fail closed when a required guard is "
            + "missing. Use one canonical parsed representation for both validation and business "
            + "logic.";
    return switch (bugType == null ? "" : bugType) {
      case "missing_field_loose_comparison", "loose_equality_coercion" ->
          common
              + " Require an explicit credential field, reject null/empty values according to "
              + "the credential policy, and use a type-safe credential comparison.";
      case "scalar_type_coercion" ->
          common
              + " Keep the original JSON token type through validation, use strict scalar "
              + "binding, and add domain checks such as a positive amount when required.";
      case "missing_boolean_zero_value", "nullable_default_fail_open" ->
          common
              + " Make security-sensitive booleans required and non-null, and default every "
              + "missing guard to the least-privileged state.";
      case "form_collection_truthiness" ->
          common
              + " Accept exactly one scalar form value, reject array syntax for boolean fields, "
              + "and parse booleans from an explicit allowlist of strings.";
      default -> common;
    };
  }

  private static String cweUrl(String cwe) {
    if (cwe == null) return "not available";
    java.util.regex.Matcher match = java.util.regex.Pattern.compile("CWE-(\\d+)").matcher(cwe);
    return match.find()
        ? "https://cwe.mitre.org/data/definitions/" + match.group(1) + ".html"
        : "not available";
  }

  private static byte[] authenticationPdf(AnalysisJob job) {
    var active = job.authenticationActive();
    var confirmation = active == null ? null : active.confirmation();
    var run = active == null ? null : active.run();
    boolean jwt = jwtOauth(job);
    boolean ctx = contextAccess(job);
    String bug =
        confirmation == null
            ? (ctx ? "context_access_control" : jwt ? "jwt_oauth" : "authentication_logic")
            : confirmation.bugType();
    var doc = new PdfDoc();
    doc.title(
        (ctx
                ? "Context-Dependent Access Control — "
                : jwt ? "JWT & OAuth Review — " : "Authentication Logic — ")
            + bug);
    doc.heading("Summary");
    doc.note(
        "Status: " + (confirmation == null ? "needs verification" : confirmation.classification()));
    doc.note("Target: " + text(job.method()) + " " + text(job.url()));
    if (run != null && run.result() != null) {
      doc.note("Severity: " + text(run.result().severity()));
      doc.note("CWE: " + text(run.result().cwe()));
      doc.note("CVSS: " + run.result().cvssScore() + " " + text(run.result().cvssVector()));
    } else {
      doc.note("CWE and CVSS: not assigned until active confirmation.");
    }
    doc.heading("Root cause and impact");
    if (confirmation != null) doc.paragraph(confirmation.explanation());
    doc.paragraph(authenticationImpact(bug));
    doc.heading("Reproduction");
    doc.paragraph(
        "1. Capture the original request and response from the normal authentication path.\n"
            + "2. Retrieve mechanism notes and let the LLM select one scenario with cited "
            + "logic and one to three allowed variants.\n"
            + "3. Run the variants in order, resetting the lab between variants and stopping "
            + "on the first confirmed bypass.\n"
            + "4. Compare each tested exchange and record planned variants skipped after "
            + "success.\n"
            + "5. Replay the winning variant independently during Confirm Execution.");
    doc.heading("LLM decision and RAG provenance");
    if (active != null && active.plan() != null) {
      doc.note("LLM selected candidate: " + text(active.plan().selectedCandidateId()));
      doc.note("LLM selected variants: " + String.join(", ", active.plan().selectedVariantIds()));
      doc.paragraph("LLM hypothesis: " + text(active.plan().hypothesis()));
      doc.paragraph(text(active.plan().decisionReason()));
      if (active.plan().retrievedSources() != null && !active.plan().retrievedSources().isEmpty()) {
        doc.heading("RAG retrieved notes");
        for (var source : active.plan().retrievedSources()) {
          doc.note(source.logicId() + " | " + source.category() + " | score=" + source.score());
          doc.paragraph(authenticationExcerpt(source.mechanism(), 500));
          doc.note("Source: " + source.sourceUrl());
        }
        doc.heading("RAG notes used by the LLM");
        doc.paragraph(String.join(", ", active.plan().usedLogicIds()));
      }
    }
    if (run != null && run.selectedCandidate() != null) {
      List<String[]> rows = new ArrayList<>();
      for (var variant : run.selectedCandidate().variants()) {
        rows.add(
            new String[] {
              variant.variantId(),
              variant.label(),
              variant.contentType() + "\n" + bodyPreview(variant.bodyPreview())
            });
      }
      doc.heading("Scenario coverage");
      doc.table(new String[] {"Variant", "Scenario", "Request shape"}, rows);
      if (run.result() != null) {
        doc.paragraph(
            "Win: "
                + text(run.result().winningVariantId())
                + "\nTested: "
                + String.join(", ", run.result().testedVariantIds())
                + "\nNot tested: "
                + String.join(", ", run.result().untestedVariantIds()));
      }
      if (run.result() != null && run.result().evidence() != null) {
        var winningEvidence =
            run.result().winningVariantId() == null
                ? null
                : run.result().evidence().stream()
                    .filter(
                        item ->
                            item.description()
                                .contains("'" + run.result().winningVariantId() + "'"))
                    .findFirst()
                    .orElse(null);
        if (winningEvidence != null) {
          doc.heading("Winning variant HTTP evidence");
          var evidence = winningEvidence;
          doc.paragraph(text(evidence.description()));
          doc.heading("Original request");
          doc.paragraph(authenticationRequestText(evidence.originalRequest()));
          doc.heading("Original response");
          doc.paragraph(authenticationResponseText(evidence.originalResponse()));
          doc.heading("Mutated request");
          doc.paragraph(authenticationRequestText(evidence.request()));
          doc.heading("Mutated response");
          doc.paragraph(authenticationResponseText(evidence.response()));
          doc.heading("Request/response changes");
          for (var change : evidence.changes()) {
            doc.paragraph(authenticationChangeText(change));
          }
          doc.paragraph("Observed signals: " + String.join(", ", evidence.observedSignals()));
        }
      }
    } else {
      doc.note("No active mutation was run.");
    }
    if (confirmation != null
        && confirmation.evidence() != null
        && !confirmation.evidence().isEmpty()) {
      doc.heading("Confirmation replay");
      for (var evidence : confirmation.evidence()) {
        doc.heading("Confirmation request");
        doc.paragraph(authenticationRequestText(evidence.request()));
        doc.heading("Confirmation response");
        doc.paragraph(authenticationResponseText(evidence.response()));
        doc.paragraph("Observed signals: " + String.join(", ", evidence.observedSignals()));
      }
    }
    doc.heading("Recommendations");
    doc.paragraph(authenticationRecommendations(bug));
    doc.heading("CWE and CVSS rationale");
    if (run != null && run.result() != null) {
      doc.paragraph(
          "The recorded score is a reference baseline for the demonstrated loopback bypass. "
              + "Re-score against the real deployment after verifying reachability, privileges, "
              + "and business impact.");
      doc.note("CWE reference: " + cweUrl(run.result().cwe()));
    } else {
      doc.paragraph("No verified active result was recorded, so no score was assigned.");
    }
    return doc.bytes();
  }

  private static String classification(AnalysisJob job) {
    if (job.activeRun() == null || job.activeRun().result() == null) return "not_run";
    return job.activeRun().result().finalClassification()
        + " ("
        + job.activeRun().result().observationConfidence()
        + ")";
  }

  private static String verification(AnalysisJob job) {
    if (job.activeRun() == null || job.activeRun().evidenceSummary() == null) return "not_run";
    return job.activeRun().evidenceSummary().verificationStatus();
  }

  private static String bypassVerdict(AnalysisJob job) {
    if (job.bypassRun() == null) return "not_run";
    return text(job.bypassRun().verdict()) + " / " + text(job.bypassRun().state());
  }

  private static String confirmVerdict(AnalysisJob job) {
    if (job.browserVerification() == null) return "not_run";
    return text(job.browserVerification().verdict());
  }

  private static List<String[]> probeRows(AnalysisJob job) {
    List<String[]> rows = new ArrayList<>();
    if (job.activeRun() == null || job.activeRun().steps() == null) {
      rows.add(new String[] {"-", "-", "No probe was recorded."});
      return rows;
    }
    for (var step : job.activeRun().steps())
      rows.add(
          new String[] {
            Integer.toString(step.requestNumber()),
            text(step.action()) + " " + text(step.payloadId()),
            text(step.observation())
          });
    if (rows.isEmpty()) rows.add(new String[] {"-", "-", "No probe was recorded."});
    return rows;
  }

  private static String payloadType(model.BrowserPayloadAttempt attempt) {
    String source = attempt.payloadSource();
    String id = attempt.payloadId() == null ? "" : attempt.payloadId();
    if ("lab_sheet".equals(source) && id.startsWith("lab_sheet_")) {
      return labPayloadType(id.substring("lab_sheet_".length()));
    }
    return text(source);
  }

  private static String labPayloadType(String labId) {
    return switch (labId) {
      case "dom_select_storeid" -> "html_select_breakout";
      case "reflected_html", "stored_html", "dom_document_write", "dom_innerhtml" -> "html";
      case "stored_dom" -> "html_tag";
      case "attribute_angle" -> "html_attribute";
      case "stored_href", "jquery_href" -> "javascript_url";
      case "js_string_angle",
          "js_string_escaped_quote",
          "js_string_encoded_break",
          "reflected_dom" ->
          "javascript_string";
      case "template_literal" -> "javascript_template";
      case "angular_expression" -> "javascript_expression";
      default -> labId.isBlank() ? "lab_sheet" : labId;
    };
  }

  private static List<String[]> payloadRows(AnalysisJob job) {
    List<String[]> rows = new ArrayList<>();
    if (job.bypassRun() != null && job.bypassRun().payloadAttempts() != null) {
      for (var attempt : job.bypassRun().payloadAttempts())
        rows.add(
            new String[] {
              Integer.toString(attempt.attemptNumber()),
              payloadType(attempt),
              text(attempt.payloadTemplatePreview())
            });
    }
    if (job.browserVerification() != null && job.browserVerification().payloadAttempts() != null) {
      for (var attempt : job.browserVerification().payloadAttempts())
        rows.add(
            new String[] {
              "C" + attempt.attemptNumber(),
              payloadType(attempt),
              text(attempt.payloadTemplatePreview())
            });
    }
    if (rows.isEmpty()) rows.add(new String[] {"-", "-", "No payload was sent."});
    return rows;
  }

  private static boolean ssti(AnalysisJob job) {
    if ("ssti".equals(job.selectionSource())) return true;
    if (job.browserVerification() != null
        && "confirmed_ssti".equals(job.browserVerification().verdict())) return true;
    if (job.activeRun() != null
        && job.activeRun().result() != null
        && isSstiClassification(job.activeRun().result().finalClassification())) return true;
    if (job.result() == null || job.result().findings() == null) return false;
    for (Finding finding : job.result().findings()) if (sstiFinding(finding)) return true;
    return false;
  }

  private static boolean isSstiClassification(String classification) {
    return "template_evaluated".equals(classification)
        || "reflected_not_evaluated".equals(classification)
        || "no_template_signal".equals(classification);
  }

  static boolean sstiFinding(Finding finding) {
    if (finding == null) return false;
    if ("CWE-1336".equals(finding.cwe())) return true;
    return finding.weakness() != null && finding.weakness().contains("Template Injection");
  }

  private static boolean sstiConfirmed(AnalysisJob job) {
    return job.browserVerification() != null
        && "confirmed_ssti".equals(job.browserVerification().verdict());
  }

  private static String sstiEngine(AnalysisJob job) {
    if (job.activeRun() == null || job.activeRun().result() == null) return "unknown";
    String explanation = text(job.activeRun().result().explanation());
    for (String engine :
        List.of("Jinja2", "Twig", "FreeMarker", "ERB", "Smarty", "Tornado", "Django"))
      if (explanation.contains(engine)) return engine;
    return "unknown";
  }

  private static String sstiProbe(AnalysisJob job) {
    if (job.browserVerification() != null && job.browserVerification().payloadAttempts() != null) {
      for (var attempt : job.browserVerification().payloadAttempts())
        if (attempt.payloadTemplatePreview() != null && !attempt.payloadTemplatePreview().isBlank())
          return attempt.payloadTemplatePreview();
    }
    if (job.activeRun() != null && job.activeRun().steps() != null) {
      String last = "the arithmetic probe";
      for (var step : job.activeRun().steps())
        if (step.payloadId() != null && !step.payloadId().isBlank()) last = step.payloadId();
      return last;
    }
    return "the arithmetic probe";
  }

  private static String sstiMarkdown(AnalysisJob job) {
    boolean bug = sstiConfirmed(job);
    String parameter = testedParameter(job);
    String probe = sstiProbe(job);
    String engine = sstiEngine(job);
    StringBuilder out = new StringBuilder();
    out.append("# ").append(sstiTitle(job, bug, parameter, engine)).append("\n\n");
    out.append("Report `SSTI-").append(shortId(job)).append("`\n\n");
    out.append("## Description and impact\n\n");
    out.append(EvidenceText.sentences(sstiDescription(job, bug, parameter, probe, engine)))
        .append("\n\n");
    out.append("## Root cause\n\n");
    out.append(EvidenceText.sentences(sstiRootCause(job, parameter))).append("\n\n");
    out.append("## Steps to reproduce\n\n");
    out.append(sstiSteps(job, bug, parameter, probe)).append("\n\n");
    out.append("## Attachments\n\n");
    out.append("Request:\n\n```\n").append(excerpt(job.requestText())).append("\n```\n\n");
    out.append("Response excerpt:\n\n```\n")
        .append(excerpt(job.responseText()))
        .append("\n```\n\n");
    out.append("Probe: `").append(probe.replace("`", "'")).append("`\n\n");
    out.append("## Recommendations\n\n");
    out.append(EvidenceText.sentences(sstiRecommendations(bug, parameter))).append("\n\n");
    String stored = storedNote(job);
    if (!stored.isBlank()) out.append(stored).append("\n\n");
    out.append("## References\n\n");
    out.append(sstiReferenceMarkdown(bug));
    out.append("## Collected evidence\n\n");
    if (job.result() == null
        || job.result().findings() == null
        || job.result().findings().isEmpty()) out.append("No analysis finding was recorded.\n\n");
    else for (Finding finding : job.result().findings()) appendFinding(out, finding, job);
    out.append("## Active test\n\n");
    appendActive(out, job);
    out.append("## Confirm execution\n\n");
    if (job.browserVerification() == null) out.append("Confirm Execution was not run.\n\n");
    else {
      out.append("- Verdict: ").append(text(job.browserVerification().verdict())).append("\n");
      out.append("- Confidence: ").append(job.browserVerification().confidence()).append("\n\n");
      String rendered = renderedHtml(job);
      if (!rendered.isBlank())
        out.append("Rendered HTML:\n\n```\n").append(rendered).append("\n```\n\n");
    }
    return out.toString();
  }

  private static byte[] sstiPdf(AnalysisJob job) {
    boolean bug = sstiConfirmed(job);
    String parameter = testedParameter(job);
    String probe = sstiProbe(job);
    String engine = sstiEngine(job);
    var doc = new PdfDoc();
    doc.title(sstiTitle(job, bug, parameter, engine));
    doc.note("Report SSTI-" + shortId(job));
    doc.heading("Summary");
    doc.table(
        new String[] {"Field", "Value"},
        List.of(
            new String[] {"Target", text(job.method()) + " " + text(job.url())},
            new String[] {"Parameter", parameter},
            new String[] {"Weakness", "Server-Side Template Injection"},
            new String[] {"CWE", "CWE-1336"},
            new String[] {"Engine", engine},
            new String[] {"OWASP", "A03:2021 Injection"},
            new String[] {"WSTG", "WSTG-INPV-18"},
            new String[] {"CVSS", sstiCvss(bug)},
            new String[] {"Active result", classification(job)},
            new String[] {"Confirm", confirmVerdict(job)}));
    doc.heading("Description and impact");
    doc.paragraph(sstiDescription(job, bug, parameter, probe, engine));
    doc.heading("Root cause");
    doc.paragraph(sstiRootCause(job, parameter));
    doc.heading("Steps to reproduce");
    doc.paragraph(sstiSteps(job, bug, parameter, probe));
    doc.heading("Probe steps");
    doc.table(new String[] {"#", "Action", "Observation"}, probeRows(job));
    doc.heading("Recommendations");
    doc.paragraph(sstiRecommendations(bug, parameter));
    String rendered = renderedHtml(job);
    if (!rendered.isBlank()) {
      doc.heading("Rendered evidence");
      for (String line : rendered.split("\n", -1)) doc.note(line);
    }
    String stored = storedNote(job);
    if (!stored.isBlank()) doc.note(stored);
    doc.heading("References");
    for (String line : sstiReferenceNotes(bug)) doc.note(line);
    return doc.bytes();
  }

  private static String storedNote(AnalysisJob job) {
    if (job.activeRun() == null || job.activeRun().result() == null) return "";
    String explanation = job.activeRun().result().explanation();
    if (explanation == null) return "";
    for (String line : explanation.split("\n", -1)) if (line.startsWith("Note:")) return line;
    return "";
  }

  private static String renderedHtml(AnalysisJob job) {
    if (job.browserVerification() == null || job.browserVerification().evidence() == null)
      return "";
    for (var evidence : job.browserVerification().evidence()) {
      String details = evidence.details();
      if (details == null) continue;
      int at = details.indexOf("Rendered HTML:");
      if (at < 0) continue;
      return details.substring(at + "Rendered HTML:".length()).trim();
    }
    return "";
  }

  private static String sstiCvss(boolean bug) {
    if (!bug) return "not scored until Confirm Execution";
    return "6.5 Medium (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)";
  }

  private static String sstiReferenceMarkdown(boolean bug) {
    return "- [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html): "
        + "Improper Neutralization of Special Elements Used in a Template Engine\n"
        + "- [OWASP Top 10 A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)\n"
        + "- [OWASP WSTG-INPV-18](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection): "
        + "Testing for Server-side Template Injection\n"
        + "- CVSS: "
        + sstiCvss(bug)
        + "\n"
        + "- Class vector if evaluation is confirmed: "
        + "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (6.5 Medium). "
        + "This score is for template evaluation, not command execution.\n\n";
  }

  private static List<String> sstiReferenceNotes(boolean bug) {
    return List.of(
        "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
        "OWASP Top 10 A03:2021 Injection",
        "OWASP WSTG-INPV-18 Testing for Server-side Template Injection",
        "CVSS: " + sstiCvss(bug),
        "Class vector if confirmed: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (6.5 Medium)",
        "The score covers template evaluation, not command execution.");
  }

  private static String shortId(AnalysisJob job) {
    String id = job.id() == null ? "ssti" : job.id();
    return id.substring(0, Math.min(8, id.length()));
  }

  private static String sstiTitle(AnalysisJob job, boolean bug, String parameter, String engine) {
    String where = text(job.method()) + " `" + text(job.url()) + "`";
    if (bug) return engine + " SSTI in `" + parameter + "` on " + where;
    return "SSTI not confirmed for `" + parameter + "` on " + where;
  }

  private static String sstiDescription(
      AnalysisJob job, boolean bug, String parameter, String probe, String engine) {
    if (bug) {
      return "This is an SSTI bug. `"
          + text(job.method())
          + " "
          + text(job.url())
          + "` puts `"
          + parameter
          + "` into a "
          + engine
          + " template. The probe `"
          + probe.replace("`", "'")
          + "` was evaluated on the attack page and the original value did not produce that result. An attacker who controls the template source can change what the server renders.";
    }
    String classification =
        job.activeRun() != null && job.activeRun().result() != null
            ? job.activeRun().result().finalClassification()
            : "not_run";
    return "This is not a confirmed SSTI bug. The test probed `"
        + parameter
        + "` on `"
        + text(job.url())
        + "`. Active result: `"
        + classification
        + "`. Engine hint: `"
        + engine
        + "`. Arithmetic in the response is not a bug until Confirm Execution sees that result only on the attack page.";
  }

  private static String sstiRootCause(AnalysisJob job, String parameter) {
    String explanation =
        job.activeRun() != null && job.activeRun().result() != null
            ? job.activeRun().result().explanation()
            : "No active explanation was recorded.";
    return "The value of `" + parameter + "` is placed in the template source. " + explanation;
  }

  private static String sstiSteps(AnalysisJob job, boolean bug, String parameter, String probe) {
    if (!bug) {
      return String.join(
          "\n\n",
          "1. Send " + text(job.method()) + " " + text(job.url()) + ".",
          "2. Probe " + parameter + " with the delimiter polyglot, then one arithmetic expression.",
          "3. Compare the response with the probe steps below.",
          "4. Do not call it SSTI unless Confirm Execution shows the computed result only on the attack page.");
    }
    return String.join(
        "\n\n",
        "1. Open " + text(job.url()) + ".",
        "2. Set " + parameter + " to " + probe.replace("`", "'") + ".",
        "3. Load the attack page.",
        "4. Observe the computed result and not the raw probe.",
        "5. Repeat with the original value and observe that result is absent.");
  }

  private static String sstiRecommendations(boolean bug, String parameter) {
    if (!bug) {
      return "No code change is required from this test. Keep `"
          + parameter
          + "` out of the template source until a confirm shows evaluation.";
    }
    return "Pass `"
        + parameter
        + "` in as template data. Do not concatenate it into the template source. Use the engine sandbox and do not expose dangerous built-ins.";
  }

  private static void appendActive(StringBuilder out, AnalysisJob job) {
    if (job.activeRun() == null) {
      out.append("No active run was started.\n\n");
      return;
    }
    var run = job.activeRun();
    out.append("- Run: ").append(run.runId()).append("\n");
    out.append("- State: ").append(run.state()).append(" / ").append(run.stage()).append("\n");
    if (run.selectedCandidate() != null)
      out.append("- Tested input: ").append(run.selectedCandidate().label()).append("\n");
    if (run.result() != null) {
      out.append("- Active result: ").append(run.result().finalClassification()).append("\n");
      out.append("- Confidence: ").append(run.result().observationConfidence()).append("\n\n");
      out.append(text(run.result().explanation())).append("\n\n");
    }
    out.append("### Probe steps\n\n");
    if (run.steps() != null) {
      for (var step : run.steps())
        out.append("- #")
            .append(step.requestNumber())
            .append(" ")
            .append(step.action())
            .append(" ")
            .append(step.payloadId())
            .append(": ")
            .append(text(step.observation()))
            .append("\n");
    }
    out.append("\n");
  }

  private static final class PdfDoc {
    private static final int LEFT = 48;
    private static final int RIGHT = 564;
    private static final int BOTTOM = 56;
    private final List<String> pages = new ArrayList<>();
    private final StringBuilder content = new StringBuilder();
    private int y = 760;

    void title(String value) {
      List<String> lines = wrap(ascii(value), 64);
      ensure(lines.size() * 18 + 8);
      for (String line : lines) {
        draw(line, "F2", 13, LEFT, y);
        y -= 18;
      }
      y -= 4;
    }

    void heading(String value) {
      ensure(28);
      y -= 10;
      content
          .append("0.75 0.75 0.75 RG\n")
          .append(LEFT)
          .append(" ")
          .append(y - 6)
          .append(" m ")
          .append(RIGHT)
          .append(" ")
          .append(y - 6)
          .append(" l S\n0 0 0 RG\n");
      draw(value, "F2", 12, LEFT, y);
      y -= 20;
    }

    void note(String value) {
      for (String line : wrap(ascii(value), 92)) {
        ensure(15);
        draw(line.isEmpty() ? " " : line, "F1", 10, LEFT, y);
        y -= 14;
      }
    }

    void mono(String value) {
      for (String line : wrap(ascii(value), 86)) {
        ensure(13);
        draw(line.isEmpty() ? " " : line, "F3", 8, LEFT, y);
        y -= 11;
      }
      y -= 4;
    }

    void paragraph(String value) {
      List<String> lines = wrap(ascii(value), 92);
      for (int index = 0; index < lines.size(); index++) {
        String line = lines.get(index);
        ensure(15);
        draw(line.isEmpty() ? " " : line, "F1", 10, LEFT, y);
        y -= line.isEmpty() ? 8 : 14;
      }
      y -= 4;
    }

    void table(String[] headers, List<String[]> rows) {
      int columns = headers.length;
      int width = (RIGHT - LEFT) / columns;
      paintRow(headers, width, true);
      for (String[] row : rows) paintRow(fit(row, columns), width, false);
      y -= 6;
    }

    private void paintRow(String[] cells, int width, boolean header) {
      int columns = cells.length;
      List<List<String>> wrapped = new ArrayList<>();
      int lines = 1;
      int chars = Math.max(10, (width - 10) / 5);
      for (int column = 0; column < columns; column++) {
        List<String> parts = wrap(ascii(cells[column]), chars);
        if (parts.isEmpty()) parts = List.of("");
        wrapped.add(parts);
        lines = Math.max(lines, parts.size());
      }
      int rowHeight = 8 + lines * 11;
      ensure(rowHeight + 2);
      int top = y - rowHeight;
      if (header) {
        content
            .append("0.93 g\n")
            .append(LEFT)
            .append(" ")
            .append(top)
            .append(" ")
            .append(RIGHT - LEFT)
            .append(" ")
            .append(rowHeight)
            .append(" re f\n0 g\n");
      }
      content
          .append("0.75 0.75 0.75 RG\n")
          .append(LEFT)
          .append(" ")
          .append(top)
          .append(" ")
          .append(RIGHT - LEFT)
          .append(" ")
          .append(rowHeight)
          .append(" re S\n0 0 0 RG\n");
      for (int column = 0; column < columns; column++) {
        int lineY = y - 14;
        for (String line : wrapped.get(column)) {
          draw(line, header ? "F2" : "F3", 8, LEFT + 4 + column * width, lineY);
          lineY -= 11;
        }
      }
      y -= rowHeight;
    }

    private static String[] fit(String[] row, int columns) {
      String[] cells = new String[columns];
      for (int index = 0; index < columns; index++)
        cells[index] = index < row.length ? row[index] : "";
      return cells;
    }

    private void draw(String value, String font, int size, int x, int baseline) {
      content
          .append("BT\n/")
          .append(font)
          .append(" ")
          .append(size)
          .append(" Tf\n1 0 0 1 ")
          .append(x)
          .append(" ")
          .append(baseline)
          .append(" Tm\n(")
          .append(escape(ascii(value)))
          .append(") Tj\nET\n");
    }

    private void ensure(int needed) {
      if (y - needed >= BOTTOM) return;
      pages.add(content.toString());
      content.setLength(0);
      y = 760;
    }

    byte[] bytes() {
      pages.add(content.toString());
      int pageCount = pages.size();
      int fontId = 3 + pageCount * 2;
      String[] objects = new String[fontId + 3];
      StringBuilder kids = new StringBuilder();
      for (int page = 0; page < pageCount; page++) {
        int pageId = 3 + page * 2;
        int contentId = pageId + 1;
        kids.append(pageId).append(" 0 R ");
        String stream = pages.get(page);
        byte[] data = stream.getBytes(StandardCharsets.US_ASCII);
        objects[pageId] =
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 "
                + fontId
                + " 0 R /F2 "
                + (fontId + 1)
                + " 0 R /F3 "
                + (fontId + 2)
                + " 0 R >> >> /Contents "
                + contentId
                + " 0 R >>";
        objects[contentId] = "<< /Length " + data.length + " >>\nstream\n" + stream + "endstream";
      }
      objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
      objects[2] =
          "<< /Type /Pages /Kids [" + kids.toString().trim() + "] /Count " + pageCount + " >>";
      objects[fontId] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
      objects[fontId + 1] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>";
      objects[fontId + 2] = "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>";
      StringBuilder pdf = new StringBuilder();
      pdf.append("%PDF-1.4\n");
      int[] offsets = new int[objects.length];
      for (int id = 1; id < objects.length; id++) {
        offsets[id] = pdf.toString().getBytes(StandardCharsets.US_ASCII).length;
        pdf.append(id).append(" 0 obj\n").append(objects[id]).append("\nendobj\n");
      }
      int xref = pdf.toString().getBytes(StandardCharsets.US_ASCII).length;
      pdf.append("xref\n0 ").append(objects.length).append("\n");
      pdf.append("0000000000 65535 f \n");
      for (int id = 1; id < objects.length; id++)
        pdf.append(String.format("%010d 00000 n \n", offsets[id]));
      pdf.append("trailer << /Size ")
          .append(objects.length)
          .append(" /Root 1 0 R >>\nstartxref\n")
          .append(xref)
          .append("\n%%EOF\n");
      return pdf.toString().getBytes(StandardCharsets.US_ASCII);
    }
  }

  private static void appendSearchScript(StringBuilder out, AnalysisJob job) {
    String script = EvidenceText.searchScript(job.requestText(), job.responseText());
    if (script == null || out.indexOf(script) >= 0) return;
    out.append("Script source and sink:\n\n").append(script).append("\n\n");
  }

  private static void appendPdfEvidence(PdfDoc doc, AnalysisJob job) {
    doc.heading("Evidence");
    if (job.result() == null
        || job.result().findings() == null
        || job.result().findings().isEmpty()) {
      doc.note("No analysis finding was recorded.");
    } else {
      String script = EvidenceText.searchScript(job.requestText(), job.responseText());
      boolean scriptShown = false;
      for (Finding finding : job.result().findings()) {
        doc.note(text(finding.weakness()) + " | " + text(finding.severity()));
        if (finding.evidence() != null) {
          for (var evidence : finding.evidence()) {
            String shown = EvidenceText.present(evidence.description(), job.responseText());
            if (script != null && shown.contains(script)) scriptShown = true;
            if (evidence.location() != null && evidence.location().startsWith("script:")) {
              doc.note("DOM script " + evidence.location().substring("script:".length()));
              doc.mono(text(evidence.description()));
              continue;
            }
            doc.mono(text(evidence.location()));
            doc.mono(shown);
          }
        }
        doc.paragraph(EvidenceText.sentences(text(finding.explanation())));
        doc.paragraph(EvidenceText.sentences(text(finding.recommendation())));
      }
      if (script != null && !scriptShown) {
        doc.note("Script source and sink");
        doc.mono(script);
      }
    }
  }

  private static void appendFinding(StringBuilder out, Finding finding, AnalysisJob job) {
    out.append("### ").append(text(finding.weakness())).append("\n\n");
    out.append("- Severity: ").append(text(finding.severity())).append("\n");
    out.append("- Confidence: ").append(finding.confidence()).append("\n");
    out.append("- CWE: ").append(finding.cwe() == null ? "none" : finding.cwe()).append("\n");
    if (sstiFinding(finding)) {
      out.append("- OWASP: A03:2021 Injection\n");
      out.append("- WSTG: WSTG-INPV-18 Testing for Server-side Template Injection\n");
      out.append("- CVSS 3.1: 6.5 Medium if evaluation is confirmed\n");
      out.append("- Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N\n");
    }
    if (finding.evidence() == null || finding.evidence().isEmpty()) {
      out.append("- Evidence: none\n");
    } else {
      for (var evidence : finding.evidence()) {
        if (evidence.location() != null && evidence.location().startsWith("script:")) {
          out.append("- DOM script: ")
              .append(text(evidence.location().substring("script:".length())))
              .append("\n");
          out.append(text(evidence.description()).strip()).append("\n");
          continue;
        }
        out.append("- Evidence location: ").append(text(evidence.location())).append("\n");
        out.append("  ")
            .append(
                EvidenceText.present(evidence.description(), job.responseText())
                    .replace("\n", "\n  "))
            .append("\n");
      }
    }
    out.append("\n").append(EvidenceText.sentences(text(finding.explanation()))).append("\n\n");
    out.append(EvidenceText.sentences(text(finding.recommendation()))).append("\n\n");
  }

  private static void appendBrowser(StringBuilder out, AnalysisJob job) {
    if (job.browserVerificationError() != null)
      out.append("Error: ").append(job.browserVerificationError()).append("\n\n");
    var verification = job.browserVerification();
    if (verification == null) {
      out.append("Browser verification was not run.\n\n");
      return;
    }
    out.append("- Verdict: ").append(text(verification.verdict())).append("\n");
    out.append("- Confidence: ").append(verification.confidence()).append("\n");
    out.append("- Target parameter: ").append(text(verification.targetParameter())).append("\n");
    if (verification.payloadAttempts() != null) {
      for (var attempt : verification.payloadAttempts()) {
        out.append("- Payload: ")
            .append(text(attempt.payloadTemplatePreview()))
            .append(" (")
            .append(text(attempt.payloadId()))
            .append(", ")
            .append(payloadType(attempt))
            .append(")\n");
      }
    }
    out.append("- Baseline dialog: ").append(dialog(verification.baselineSignals())).append("\n");
    out.append("- Attack dialog: ").append(dialog(verification.attackSignals())).append("\n");
    if (verification.limitations() != null && !verification.limitations().isEmpty())
      out.append("- Limitations: ")
          .append(String.join(", ", verification.limitations()))
          .append("\n");
    out.append("\n");
  }

  private static void appendBypass(StringBuilder out, AnalysisJob job) {
    if (job.bypassError() != null) out.append("Error: ").append(job.bypassError()).append("\n\n");
    var run = job.bypassRun();
    if (run == null) {
      out.append("Bypass was not run.\n\n");
      return;
    }
    out.append("- Verdict: ").append(text(run.verdict())).append("\n");
    out.append("- Confidence: ").append(run.confidence()).append("\n");
    out.append("- Target parameter: ").append(text(run.targetParameter())).append("\n");
    out.append("- Confirmed by: ").append(text(run.confirmedBy())).append("\n");
    if (run.payloadAttempts() != null) {
      for (var attempt : run.payloadAttempts())
        out.append("- Payload: ")
            .append(text(attempt.payloadTemplatePreview()))
            .append(" (")
            .append(text(attempt.payloadId()))
            .append(")\n");
    }
    out.append("- Baseline dialog: ").append(dialog(run.baselineSignals())).append("\n");
    out.append("- Attack dialog: ").append(dialog(run.attackSignals())).append("\n\n");
  }

  private static boolean confirmed(AnalysisJob job) {
    return (job.browserVerification() != null
            && "confirmed_xss".equals(job.browserVerification().verdict()))
        || (job.bypassRun() != null && "confirmed_xss".equals(job.bypassRun().verdict()));
  }

  private static String reportId(AnalysisJob job) {
    String id = job.id() == null ? "xss" : job.id();
    return "XSS-" + id.substring(0, Math.min(8, id.length()));
  }

  private static String testedParameter(AnalysisJob job) {
    if (job.activeRun() != null && job.activeRun().selectedCandidate() != null)
      return job.activeRun().selectedCandidate().name();
    return "the selected input";
  }

  private static String confirmedPayload(AnalysisJob job) {
    if (!confirmed(job)) return "none";
    boolean browser =
        job.browserVerification() != null
            && "confirmed_xss".equals(job.browserVerification().verdict());
    return firstPayload(job, browser);
  }

  private static String title(AnalysisJob job, boolean bug, String parameter) {
    String where = text(job.method()) + " `" + text(job.url()) + "`";
    if (bug) return "XSS in `" + parameter + "` on " + where;
    return "XSS not confirmed for `" + parameter + "` on " + where;
  }

  private static String description(
      AnalysisJob job, boolean bug, String parameter, String payload) {
    if (bug) {
      return "This is an XSS bug. `"
          + text(job.method())
          + " "
          + text(job.url())
          + "` writes `"
          + parameter
          + "` into the page. The payload `"
          + payload.replace("`", "'")
          + "` raised a dialog on the attack page and did not raise one on the baseline. An attacker can run script as the victim in that page.";
    }
    String classification =
        job.activeRun() != null && job.activeRun().result() != null
            ? job.activeRun().result().finalClassification()
            : "not_run";
    String reflection = evidenceField(job, true);
    String transformation = evidenceField(job, false);
    return "This is not a confirmed XSS bug. The test sent a marker in `"
        + parameter
        + "` on `"
        + text(job.url())
        + "`. Active result: `"
        + classification
        + "`. Reflection: `"
        + reflection
        + "`. Transformation: `"
        + transformation
        + "`. A missing marker can still be written later by the browser. An encoded marker is a transformed reflection, not script execution. Neither is a bug until the attack page shows a dialog and the baseline does not.";
  }

  private static String rootCause(AnalysisJob job, boolean bug, String parameter) {
    String explanation =
        job.activeRun() != null && job.activeRun().result() != null
            ? job.activeRun().result().explanation()
            : "No active explanation was recorded.";
    if (bug) {
      return "The value of `"
          + parameter
          + "` reaches a browser sink without the encoding that context needs. "
          + explanation;
    }
    return "The check stopped on the evidence above. " + explanation;
  }

  private static String steps(AnalysisJob job, boolean bug, String parameter, String payload) {
    if (!bug) {
      return String.join(
          "\n\n",
          "1. Send " + text(job.method()) + " " + text(job.url()) + ".",
          "2. Probe " + parameter + " with the inert marker.",
          "3. Compare the response with the evidence below.",
          "4. Do not treat the result as XSS unless a later browser check shows a dialog only on the attack page.");
    }
    return String.join(
        "\n\n",
        "1. Open " + text(job.url()) + ".",
        "2. Set " + parameter + " to " + payload.replace("`", "'") + ".",
        "3. Load the attack page in a browser.",
        "4. Observe the dialog.",
        "5. Repeat without the payload and observe no dialog.");
  }

  private static String recommendations(boolean bug, String parameter) {
    if (!bug) {
      return "No code change is required from this test. Keep context-specific encoding on `"
          + parameter
          + "`. Confirm execution in a browser before calling a reflection a bug.";
    }
    return "Encode `"
        + parameter
        + "` for the context that writes it: HTML text, attribute, JavaScript string, or URL. Do not write that value with `innerHTML`, `document.write`, or an HTML-parsing sink. Add a restrictive Content-Security-Policy as a second control.";
  }

  private static String evidenceField(AnalysisJob job, boolean reflection) {
    if (job.activeRun() == null || job.activeRun().evidenceSummary() == null) return "not_run";
    var summary = job.activeRun().evidenceSummary();
    return reflection ? summary.reflectionStatus() : summary.transformationStatus();
  }

  private static String firstPayload(AnalysisJob job, boolean browser) {
    var attempts =
        browser && job.browserVerification() != null
            ? job.browserVerification().payloadAttempts()
            : job.bypassRun() == null ? null : job.bypassRun().payloadAttempts();
    if (attempts == null || attempts.isEmpty() || attempts.get(0).payloadTemplatePreview() == null)
      return "not recorded";
    return attempts.get(0).payloadTemplatePreview();
  }

  private static boolean dialog(List<BrowserVerificationSignal> signals) {
    if (signals == null) return false;
    return signals.stream()
        .anyMatch(signal -> "dialog_marker".equals(signal.signalType()) && signal.observed());
  }

  private static String text(String value) {
    return value == null || value.isBlank() ? "none" : value;
  }

  private static String bodyPreview(String value) {
    return value == null || value.isEmpty() ? "(empty)" : value;
  }

  private static String excerpt(String value) {
    if (value == null || value.isBlank()) return "(empty)";
    String trimmed = value.length() > 2000 ? value.substring(0, 2000) + "\n... truncated" : value;
    return trimmed.replace("```", "'''");
  }

  private static List<String> wrap(String text, int width) {
    List<String> lines = new ArrayList<>();
    for (String raw : text.split("\n", -1)) {
      String line = ascii(raw);
      if (line.isEmpty()) {
        lines.add("");
        continue;
      }
      while (line.length() > width) {
        int cut = line.lastIndexOf(' ', width);
        if (cut < width / 2) cut = width;
        lines.add(line.substring(0, cut));
        line = line.substring(cut).strip();
      }
      lines.add(line);
    }
    return lines;
  }

  private static String ascii(String value) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < value.length(); i++) {
      char character = value.charAt(i);
      out.append(character == '\n' || (character >= 32 && character <= 126) ? character : '?');
    }
    return out.toString();
  }

  private static String escape(String value) {
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
  }
}

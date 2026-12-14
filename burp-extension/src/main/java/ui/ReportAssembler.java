package ui;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import model.AnalysisJob;
import model.AuthenticationActiveEvidence;
import model.AuthenticationSource;
import model.AuthorizationEvidence;
import model.AuthorizationHttpEvidence;
import model.BrowserPayloadAttempt;
import model.BrowserVerificationResponse;
import model.BrowserVerificationSignal;
import model.Finding;
import ui.JobSummary.Severity;
import ui.JobSummary.Verification;
import ui.ReportModel.Evidence;
import ui.ReportModel.Knowledge;
import ui.ReportModel.Mode;
import ui.ReportModel.Reference;
import ui.ReportModel.Report;
import ui.ReportModel.Source;
import ui.ReportModel.Technical;

/**
 * Maps a job snapshot into the shared report model, for every vulnerability family. It only
 * restates what the job carries: captured messages, backend findings, recorded runs and
 * confirmations. It never adds a request, a response, a score or a verification result.
 */
final class ReportAssembler {
  private ReportAssembler() {}

  private static final int BRIEF_CAPTURE_LIMIT = 6_000;
  private static final int FULL_CAPTURE_LIMIT = 40_000;

  /** True when the job carries anything a report can be built from. */
  static boolean reportable(AnalysisJob job) {
    return job != null && !items(job).isEmpty();
  }

  /** Selectable report subjects of a job: its findings or hypotheses, or its active test. */
  static List<String> items(AnalysisJob job) {
    List<String> out = new ArrayList<>();
    if (job == null) return out;
    if (commandInjection(job)) {
      var active = job.commandInjectionActive();
      if (active != null && active.run() != null) out.add("Command Injection active test");
      return out;
    }
    if (activeInjection(job)) out.add("Active test result");
    for (var row : FindingPresenter.rows(job)) {
      if (row.status() == Verification.NONE
          && row.severity() == Severity.INFO
          && row.cwe().isEmpty()) continue; // placeholder row such as "No supported mechanism"
      out.add(row.title());
    }
    if (out.isEmpty() && hasActiveResult(job)) out.add("Active test result");
    return out;
  }

  /**
   * True for an XSS or SSTI job that went through the active test. Its active result is listed as
   * a subject of its own, ahead of the passive findings, so a report about the tested input never
   * borrows the severity or remediation of an unrelated passive finding.
   */
  private static boolean activeInjection(AnalysisJob job) {
    return !commandInjection(job)
        && !authenticationFamily(job)
        && !"authorization_logic".equals(job.selectionSource())
        && !"xxe".equals(job.selectionSource())
        && !passiveFamily(job, resolveFamily(job, null))
        && hasActiveResult(job);
  }

  private static boolean hasActiveResult(AnalysisJob job) {
    return (job.activeRun() != null && job.activeRun().result() != null)
        || job.browserVerification() != null
        || job.bypassRun() != null
        || (job.authenticationActive() != null && job.authenticationActive().run() != null)
        || (job.authorizationActive() != null && job.authorizationActive().run() != null);
  }

  private static boolean commandInjection(AnalysisJob job) {
    return "os_command_injection".equals(job.selectionSource());
  }

  private static boolean authenticationFamily(AnalysisJob job) {
    String source = job.selectionSource();
    return "authentication_logic".equals(source)
        || "jwt_oauth".equals(source)
        || "context_access_control".equals(source);
  }

  /** The passive analyzers return plain findings; the older report templates do not cover them. */
  static boolean passiveFamily(AnalysisJob job, String familyKey) {
    if (job != null && "SEQUENCE".equals(job.method())) return true;
    return familyKey != null
        && switch (familyKey) {
          case "sql_injection",
              "nosql_injection",
              "mfa",
              "password_reset",
              "vertical_access_control" ->
              true;
          default -> false;
        };
  }

  static String resolveFamily(AnalysisJob job, String familyKey) {
    String key = familyKey != null ? familyKey : JobSummary.familyKey(job, null);
    if (key == null && job != null && (job.activePlan() != null || job.activeRun() != null))
      key = ActiveTestPanel.isSstiJob(job) ? "ssti" : "xss";
    return key;
  }

  /** Builds the document for one subject of the job in the requested mode. */
  static ReportDocument document(
      AnalysisJob job, String familyKey, int index, ReportModel.Options options) {
    ReportModel.Options chosen = options == null ? ReportModel.Options.defaults() : options;
    if (!reportable(job)) {
      var empty = new ReportDocument("", chosen.mode().label());
      empty.add(new ReportDocument.Title("No report available"));
      empty.add(
          new ReportDocument.Paragraph(
              job == null
                  ? "Select a transaction to build its report."
                  : "This transaction has no finding, hypothesis or active test result yet."));
      return empty;
    }
    String family = resolveFamily(job, familyKey);
    Report report = assemble(job, family, index, chosen.mode()).withOverrides(chosen.overrides());
    ReportDocument document = layout(report, chosen, job, family);
    return chosen.redact() ? redacted(document) : document;
  }

  // ---------------------------------------------------------------------------------------------
  // Model assembly
  // ---------------------------------------------------------------------------------------------

  static Report assemble(AnalysisJob job, String familyKey, int index, Mode mode) {
    String family = resolveFamily(job, familyKey);
    if (commandInjection(job)) return commandInjectionReport(job, mode);
    if ("authorization_logic".equals(job.selectionSource()))
      return authorizationReport(job, Math.max(0, index), mode);
    if (authenticationFamily(job)) return authenticationReport(job, Math.max(0, index), mode);
    if (activeInjection(job)) {
      if (index <= 0) return activeInjectionReport(job, family, null, mode);
      return findingReport(job, family, findingAt(job, index - 1), mode);
    }
    Finding finding = findingAt(job, index);
    if ("xxe".equals(job.selectionSource())) return xxeReport(job, finding, mode);
    if (!passiveFamily(job, family) && hasActiveResult(job))
      return activeInjectionReport(job, family, finding, mode);
    return findingReport(job, family, finding, mode);
  }

  private static Finding findingAt(AnalysisJob job, int index) {
    if (job.result() == null || job.result().findings() == null) return null;
    var findings = job.result().findings();
    if (findings.isEmpty()) return null;
    return findings.get(Math.max(0, Math.min(index, findings.size() - 1)));
  }

  private static Report findingReport(AnalysisJob job, String family, Finding finding, Mode mode) {
    var guide = ReportGuidance.of(family);
    Verification status =
        finding == null
            ? JobSummary.verification(job)
            : JobSummary.findingVerification(job, finding);
    String name = finding == null || blank(finding.weakness()) ? guide.name() : finding.weakness();
    String parameter = finding == null ? null : parameterFrom(finding);
    boolean sequence = "SEQUENCE".equals(job.method());
    // A finding from a specialised probe run carries the requests the tool sent as evidence.
    boolean probed = JobSummary.probeVerification(finding) != null;
    String control = null;
    List<String> steps = new ArrayList<>();
    steps.add(
        sequence
            ? "Replay the captured transactions in the order shown under Evidence."
            : (probed ? "Start from the captured request: " : "Send the captured request: ")
                + job.method()
                + " "
                + job.url());
    if (finding != null && finding.evidence() != null)
      for (var evidence : finding.evidence()) {
        if (blank(evidence.description())) continue;
        String location = text(evidence.location());
        if (location.equals("probe.request"))
          steps.add("Send the probe request. " + oneLine(evidence.description()));
        else if (location.equals("probe.confirmation") || location.equals("probe.control")) {
          control = oneLine(evidence.description());
          steps.add("Run the control check. " + control);
        } else
          steps.add(
              "Observe at "
                  + (blank(location) ? "the response" : location)
                  + ": "
                  + oneLine(evidence.description()));
      }
    String backendMode = JobSummary.backendMode(job);
    var probe = job.result() == null ? null : job.result().probe();
    List<Knowledge> knowledge = new ArrayList<>();
    addKnowledge(knowledge, job.result() == null ? null : job.result().knowledge(), null);
    var technical =
        new Technical(
            probed
                ? "Active probing of the selected inputs: the tool changed one input at a time"
                    + " and applied the "
                    + guide.name()
                    + " analyzer to each response"
                    + (probe == null
                        ? "."
                        : " (requests used: "
                            + probe.requestsUsed()
                            + " of "
                            + probe.requestBudget()
                            + ").")
                : "Passive analysis of the captured "
                    + (sequence ? "transaction sequence" : "transaction")
                    + " by the "
                    + guide.name()
                    + " analyzer"
                    + (backendMode == null ? "" : " (backend analyzer mode: " + backendMode + ")")
                    + ". The tool sent no request to the target for this finding.",
            probed
                ? "A control check after the probe: the error must follow quote parity, a true"
                    + " condition must return the baseline page while a false one does not, or"
                    + " an injected delay must slow the response while a zero delay does not."
                    + (control == null ? "" : " Recorded outcome: " + control)
                : "None. The finding is an indicator from captured traffic and has not been"
                    + " verified by an active test.",
            finding == null ? null : confidence(finding.confidence()),
            evidenceStrength(status),
            backendMode == null
                ? null
                : "rule".equals(backendMode)
                    ? knowledge.isEmpty()
                        ? "None for this result: the backend ran in rule mode."
                        : "No model call for this result: the backend ran in rule mode. The"
                            + " knowledge references below were retrieved for the reported"
                            + " weakness; they explain the finding and do not decide it."
                    : "The backend ran in "
                        + backendMode
                        + " mode; the finding text may include"
                        + " model output and should be reviewed.",
            knowledge,
            scopeLimitations(job));
    List<Evidence> evidence = captures(job, mode);
    if (probed && probe != null && probe.exchanges() != null && !probe.exchanges().isEmpty())
      evidence.add(
          new Evidence(
              "Probe requests sent by the tool",
              Source.BACKEND_RECORD,
              null,
              exchangeRecord(probe.exchanges())));
    return new Report(
        reportId(guide, job),
        guide.name(),
        title(name, status, parameter, job),
        status,
        probed
            ? status == Verification.CONFIRMED
                ? "Confirmed by the control check of the active probe run."
                : "Active probes produced this indicator, but no control check passed. Verify"
                    + " it before reporting."
            : statusNote(status, null),
        finding == null || Severity.parse(finding.severity()) == null
            ? ReportModel.PENDING
            : Severity.parse(finding.severity()).label(),
        ReportModel.PENDING,
        cwe(finding == null ? null : finding.cwe(), guide),
        asset(job),
        endpoint(job),
        parameter,
        finding == null ? null : finding.explanation(),
        steps,
        probed
            ? "The probe and control requests were sent by the tool and are listed under"
                + " Evidence. Reproduce them yourself before submitting."
            : "These steps restate the captured exchange. Confirm the behaviour before"
                + " submitting.",
        evidence,
        guide.impact(),
        true,
        finding == null || blank(finding.recommendation())
            ? guide.remediation()
            : finding.recommendation(),
        finding == null || blank(finding.recommendation()),
        references(finding == null ? null : finding.cwe(), guide),
        technical);
  }

  private static Report xxeReport(AnalysisJob job, Finding finding, Mode mode) {
    var guide = ReportGuidance.of("xxe");
    Verification status =
        finding == null
            ? JobSummary.verification(job)
            : JobSummary.findingVerification(job, finding);
    String parameter = null;
    var state = job.xxeActive();
    if (state != null && state.plan() != null && state.plan().candidates() != null)
      for (var candidate : state.plan().candidates())
        if (candidate.candidateId() != null
            && candidate.candidateId().equals(state.selectedCandidateId()))
          parameter = candidate.path();
    List<String> steps = new ArrayList<>();
    steps.add("Start from the captured XML request: " + job.method() + " " + job.url());
    List<Evidence> evidence = captures(job, mode);
    if (finding != null && finding.evidence() != null && !finding.evidence().isEmpty()) {
      StringBuilder record = new StringBuilder();
      for (var item : finding.evidence()) {
        steps.add(text(item.location()) + ": " + oneLine(item.description()));
        record.append(text(item.location())).append(": ").append(text(item.description()));
        record.append('\n');
      }
      evidence.add(
          new Evidence(
              "Exchanges of the XXE check", Source.BACKEND_RECORD, null, record.toString()));
    }
    String planner =
        state == null || state.plan() == null
            ? null
            : "Planner: "
                + text(state.plan().plannerSource())
                + ". "
                + text(state.plan().plannerReason());
    String name = finding == null || blank(finding.weakness()) ? guide.name() : finding.weakness();
    var technical =
        new Technical(
            "Bounded active check on the selected XML text location: one fresh baseline, one"
                + " internal-entity control and two external-entity probes with unique loopback"
                + " callbacks"
                + (state == null || state.plan() == null
                    ? "."
                    : " (request budget " + state.plan().requestBudgetTotal() + ")."),
            "External entity resolution is confirmed only when both independent callback tokens"
                + " are requested. One callback is an unconfirmed signal.",
            finding == null ? null : confidence(finding.confidence()),
            evidenceStrength(status),
            planner,
            List.of(),
            List.of(
                "The check is restricted to loopback targets and performs no file read, arbitrary"
                    + " URL fetch or command execution.",
                "Missing callbacks do not prove that the parser is safe."));
    return new Report(
        reportId(guide, job),
        guide.name(),
        name + " on " + job.method() + " " + path(job),
        status,
        statusNote(status, "Both independent callback tokens were requested."),
        finding == null || Severity.parse(finding.severity()) == null
            ? ReportModel.PENDING
            : Severity.parse(finding.severity()).label(),
        ReportModel.PENDING,
        cwe(finding == null ? null : finding.cwe(), guide),
        asset(job),
        endpoint(job),
        parameter,
        finding == null ? "No XXE active-test result was recorded." : finding.explanation(),
        steps,
        "Steps after the first are the exchanges the backend recorded for this run.",
        evidence,
        guide.impact(),
        true,
        finding == null || blank(finding.recommendation())
            ? guide.remediation()
            : finding.recommendation(),
        finding == null || blank(finding.recommendation()),
        references(finding == null ? null : finding.cwe(), guide),
        technical);
  }

  private static Report commandInjectionReport(AnalysisJob job, Mode mode) {
    var guide = ReportGuidance.of("os_command_injection");
    var active = job.commandInjectionActive();
    var plan = active == null ? null : active.plan();
    var run = active == null ? null : active.run();
    var result = run == null ? null : run.result();
    Verification status = JobSummary.verification(job);
    String parameter =
        run != null && run.selectedCandidate() != null
            ? run.selectedCandidate().name()
                + " ("
                + text(run.selectedCandidate().source()).toLowerCase(Locale.ROOT)
                + ")"
            : null;
    List<String> steps = new ArrayList<>();
    List<Evidence> evidence = captures(job, mode);
    if (run != null && run.exchanges() != null) {
      for (var exchange : run.exchanges()) {
        StringBuilder step = new StringBuilder();
        step.append(
            switch (text(exchange.kind())) {
              case "baseline" -> "Send the baseline request";
              case "probe", "verification" -> "Send output probe " + text(exchange.probeId());
              case "control" -> "Send timing control " + text(exchange.probeId());
              case "timing_probe" -> "Send timing probe " + text(exchange.probeId());
              default -> "Send request " + text(exchange.kind());
            });
        step.append(": ").append(text(exchange.method())).append(' ').append(text(exchange.url()));
        if (!blank(exchange.mutatedInputValue()))
          step.append(" with the input set to ").append(exchange.mutatedInputValue());
        step.append(". Response status ").append(exchange.responseStatusCode());
        if (!"baseline".equals(exchange.kind()) && !"control".equals(exchange.kind()))
          step.append(exchange.markerObserved() ? "; marker observed" : "; marker not observed")
              .append(
                  exchange.markerObserved()
                      ? (exchange.markerIsNewVsBaseline()
                          ? " and absent from the baseline"
                          : " but also present in the baseline")
                      : "");
        if (exchange.elapsedMs() != null)
          step.append("; ").append(exchange.elapsedMs()).append(" ms");
        step.append('.');
        steps.add(step.toString());
        StringBuilder record = new StringBuilder();
        record.append("Request: ").append(text(exchange.method())).append(' ');
        record.append(text(exchange.url())).append('\n');
        if (!blank(exchange.mutatedInputValue()))
          record.append("Input value: ").append(exchange.mutatedInputValue()).append('\n');
        if (!blank(exchange.requestBody()))
          record.append("Request body: ").append(exchange.requestBody()).append('\n');
        record.append("Response status: ").append(exchange.responseStatusCode()).append('\n');
        if (exchange.elapsedMs() != null)
          record.append("Elapsed: ").append(exchange.elapsedMs()).append(" ms\n");
        record.append("Marker observed: ").append(exchange.markerObserved());
        record.append("; new versus baseline: ").append(exchange.markerIsNewVsBaseline());
        if (!blank(exchange.errorCode()))
          record.append("\nRequest error: ").append(exchange.errorCode());
        record.append("\nResponse body excerpt:\n").append(text(exchange.responseBodyExcerpt()));
        evidence.add(
            new Evidence(
                "Request #" + exchange.requestNumber() + " (" + text(exchange.kind()) + ")",
                Source.BACKEND_RECORD,
                null,
                record.toString()));
      }
    }
    String summary =
        result == null
            ? "An active plan exists but no run result was recorded."
            : join(" ", result.explanation(), result.evidenceSummary());
    var technical =
        new Technical(
            "Bounded active check on one selected input: a fresh baseline and two independent"
                + " benign output probes; if output does not confirm, up to "
                + (plan == null ? "three" : Integer.toString(plan.timingPairs()))
                + " interleaved timing/control pairs."
                + (run == null
                    ? ""
                    : " Requests used: "
                        + run.requestBudgetUsed()
                        + " of "
                        + run.requestBudgetTotal()
                        + "."),
            "An output verdict needs two independent markers that are absent from the baseline."
                + " A time-based verdict needs consistent delays across the interleaved pairs.",
            result == null ? null : confidence(result.confidence()),
            evidenceStrength(status),
            plan == null
                ? null
                : "Planner: " + text(plan.plannerSource()) + ". " + text(plan.plannerReason()),
            List.of(),
            result == null || result.limitations() == null ? List.of() : result.limitations());
    String verdict = result == null ? null : result.verdict();
    return new Report(
        reportId(guide, job),
        guide.name(),
        title(guide.name(), status, parameter, job),
        status,
        statusNote(
            status,
            verdict == null ? null : "The active run returned the verdict " + verdict + "."),
        ReportModel.PENDING,
        ReportModel.PENDING,
        guide.cwe() + " (class reference)",
        asset(job),
        endpoint(job),
        parameter,
        summary,
        steps,
        "These are the requests the backend sent during the recorded run.",
        evidence,
        guide.impact(),
        true,
        guide.remediation(),
        true,
        guide.references(),
        technical);
  }

  private static Report activeInjectionReport(
      AnalysisJob job, String family, Finding finding, Mode mode) {
    boolean ssti = "ssti".equals(family);
    var guide = ReportGuidance.of(ssti ? "ssti" : "xss");
    var run = job.activeRun();
    var verification = job.browserVerification();
    var bypass = job.bypassRun();
    Verification status =
        finding == null
            ? JobSummary.verification(job)
            : JobSummary.findingVerification(job, finding);
    String parameter = null;
    if (verification != null && !blank(verification.targetParameter()))
      parameter = verification.targetParameter();
    else if (run != null && run.selectedCandidate() != null)
      parameter =
          run.selectedCandidate().name() + " (" + text(run.selectedCandidate().source()) + ")";
    else if (finding != null) parameter = parameterFrom(finding);

    List<String> steps = new ArrayList<>();
    String stepsNote;
    BrowserPayloadAttempt winning = winningAttempt(verification, bypass);
    if (status == Verification.CONFIRMED && winning != null) {
      String payload =
          !blank(winning.encodedPayloadPreview())
              ? winning.encodedPayloadPreview()
              : winning.payloadTemplatePreview();
      String poc = ssti ? null : proofUrl(job, verification, winning);
      if (poc != null) steps.add("Open the proof-of-concept URL in a browser: " + poc);
      else {
        steps.add("Open " + job.url() + ".");
        steps.add(
            "Set "
                + (parameter == null ? "the tested input" : parameter)
                + " to the recorded payload"
                + (blank(payload) ? "." : ": " + payload));
        steps.add("Load the resulting page in a browser.");
      }
      steps.add(
          ssti
              ? "Observe the computed result on the attack page; the baseline page does not show"
                  + " it."
              : "Observe the execution signal ("
                  + text(winning.expectedSignal())
                  + ") on the"
                  + " attack page; the baseline page does not raise it.");
      stepsNote =
          poc != null
              ? "The URL is built from the payload recorded by the browser verification. Check it"
                  + " in a browser before submitting."
              : "The payload is the preview recorded by the browser verification.";
    } else {
      steps.add("Send the captured request: " + job.method() + " " + job.url());
      if (run != null && run.steps() != null)
        for (var step : run.steps())
          steps.add(
              "The tool sent probe #"
                  + step.requestNumber()
                  + " ("
                  + text(step.payloadId()).replace('_', ' ')
                  + ")"
                  + (blank(parameter) ? "" : " in " + parameter)
                  + ". "
                  + oneLine(step.observation()));
      if (finding != null && finding.evidence() != null && (run == null || run.steps() == null))
        for (var evidence : finding.evidence())
          if (!blank(evidence.description()) && !text(evidence.location()).startsWith("script:"))
            steps.add(
                "Observe at " + text(evidence.location()) + ": " + oneLine(evidence.description()));
      stepsNote =
          "These steps restate the captured exchange and the recorded probes. Execution in a"
              + " browser has not been confirmed.";
    }

    List<Evidence> evidence = captures(job, mode);
    if (run != null && run.evidence() != null && !run.evidence().isEmpty()) {
      StringBuilder record = new StringBuilder();
      for (var item : run.evidence()) {
        record.append('#').append(item.requestNumber()).append(' ').append(text(item.payloadId()));
        record.append(": reflection=").append(text(item.reflectionStatus()));
        record.append(", transformation=").append(text(item.transformationStatus()));
        record.append(", structural=").append(text(item.structuralStatus()));
        if (!blank(item.context())) record.append(", context=").append(item.context());
        if (item.responseStatusCode() != null)
          record.append(", status=").append(item.responseStatusCode());
        record.append('\n');
        if (!blank(item.excerpt())) record.append(item.excerpt().strip()).append("\n\n");
      }
      evidence.add(
          new Evidence(
              "Active probe observations", Source.BACKEND_RECORD, null, record.toString()));
    }
    if (verification != null)
      evidence.add(
          new Evidence(
              ssti ? "Confirm Execution record" : "Browser verification record",
              Source.BACKEND_RECORD,
              null,
              browserRecord(verification)));

    StringBuilder summary = new StringBuilder();
    if (status == Verification.CONFIRMED && verification != null)
      summary
          .append(
              ssti
                  ? "Confirm Execution saw the computed result on the attack page and not on the"
                      + " baseline"
                  : "Browser verification recorded an execution signal on the attack page and"
                      + " none on the baseline")
          .append(" (verdict ")
          .append(text(verification.verdict()))
          .append("). ");
    if (run != null && run.result() != null && !blank(run.result().explanation()))
      summary.append(run.result().explanation()).append(' ');
    else if (finding != null && !blank(finding.explanation()))
      summary.append(finding.explanation());

    List<String> limitations = new ArrayList<>();
    if (run != null && run.result() != null && run.result().limitations() != null)
      limitations.addAll(run.result().limitations());
    if (verification != null && verification.limitations() != null)
      limitations.addAll(verification.limitations());
    limitations.addAll(scopeLimitations(job));
    String ai = null;
    if (run != null)
      ai =
          "Model decisions used: "
              + run.modelDecisionsUsed()
              + " of "
              + run.modelDecisionsTotal()
              + "."
              + (bypass == null
                  ? ""
                  : " Bypass payload confirmed by: " + text(bypass.confirmedBy()) + ".");
    Double confidence =
        verification != null
            ? Double.valueOf(verification.confidence())
            : run != null && run.result() != null
                ? Double.valueOf(run.result().observationConfidence())
                : finding != null ? Double.valueOf(finding.confidence()) : null;
    var technical =
        new Technical(
            "Passive reflection analysis of the captured response"
                + (run == null
                    ? "."
                    : ", then bounded active probes on one input (requests used: "
                        + run.requestBudgetUsed()
                        + " of "
                        + run.requestBudgetTotal()
                        + ")."),
            ssti
                ? "Template evaluation is confirmed only when the computed result appears on the"
                    + " attack page and not on the baseline page."
                : "Execution is confirmed only when the browser records a dialog, console or"
                    + " window marker on the attack page and not on the baseline page.",
            confidence == null ? null : confidence(confidence),
            evidenceStrength(status),
            ai,
            List.of(),
            limitations);
    String findingCwe = finding == null ? null : finding.cwe();
    return new Report(
        reportId(guide, job),
        guide.name(),
        title(guide.name(), status, parameter, job),
        status,
        statusNote(
            status,
            verification == null
                ? null
                : "The browser check returned the verdict " + text(verification.verdict()) + "."),
        finding == null || Severity.parse(finding.severity()) == null
            ? ReportModel.PENDING
            : Severity.parse(finding.severity()).label(),
        ReportModel.PENDING,
        cwe(findingCwe, guide),
        asset(job),
        endpoint(job),
        parameter,
        summary.toString().strip(),
        steps,
        stepsNote,
        evidence,
        guide.impact(),
        true,
        finding == null || blank(finding.recommendation())
            ? guide.remediation()
            : finding.recommendation(),
        finding == null || blank(finding.recommendation()),
        references(findingCwe, guide),
        technical);
  }

  private static BrowserPayloadAttempt winningAttempt(
      BrowserVerificationResponse verification, model.XssBypassRun bypass) {
    List<BrowserPayloadAttempt> attempts = new ArrayList<>();
    if (verification != null && verification.payloadAttempts() != null)
      attempts.addAll(verification.payloadAttempts());
    if (bypass != null && bypass.payloadAttempts() != null)
      attempts.addAll(bypass.payloadAttempts());
    for (var attempt : attempts) if (attempt.executed()) return attempt;
    return null;
  }

  /**
   * A direct URL for a confirmed, query-based XSS, built only from the recorded payload. Returns
   * null when the payload may be incomplete or the target is not a GET query parameter.
   */
  private static String proofUrl(
      AnalysisJob job, BrowserVerificationResponse verification, BrowserPayloadAttempt attempt) {
    if (verification == null || !"confirmed_xss".equals(verification.verdict())) return null;
    if (!"GET".equalsIgnoreCase(job.method()) || job.url() == null) return null;
    String payload = attempt.encodedPayloadPreview();
    String parameter = verification.targetParameter();
    if (blank(payload) || blank(parameter)) return null;
    if (payload.endsWith("...") || payload.endsWith("…") || payload.contains("__TOKEN__"))
      return null;
    int query = job.url().indexOf('?');
    if (query < 0) return null;
    String base = job.url().substring(0, query);
    String rest = job.url().substring(query + 1);
    int hash = rest.indexOf('#');
    if (hash >= 0) rest = rest.substring(0, hash);
    StringBuilder rebuilt = new StringBuilder(base).append('?');
    boolean replaced = false;
    boolean first = true;
    for (String pair : rest.split("&")) {
      if (!first) rebuilt.append('&');
      first = false;
      int eq = pair.indexOf('=');
      String name = eq < 0 ? pair : pair.substring(0, eq);
      if (name.equals(parameter)) {
        rebuilt
            .append(name)
            .append('=')
            .append(java.net.URLEncoder.encode(payload, java.nio.charset.StandardCharsets.UTF_8));
        replaced = true;
      } else rebuilt.append(pair);
    }
    return replaced ? rebuilt.toString() : null;
  }

  private static String browserRecord(BrowserVerificationResponse verification) {
    StringBuilder out = new StringBuilder();
    out.append("State: ").append(text(verification.state())).append('\n');
    out.append("Mode: ").append(text(verification.mode())).append('\n');
    out.append("Target parameter: ").append(text(verification.targetParameter())).append('\n');
    out.append("Verdict: ").append(text(verification.verdict()));
    out.append(" (confidence ").append(verification.confidence()).append(")\n");
    if (verification.payloadAttempts() != null)
      for (var attempt : verification.payloadAttempts()) {
        out.append("Attempt #").append(attempt.attemptNumber()).append(' ');
        out.append(text(attempt.payloadId()))
            .append(": source=")
            .append(text(attempt.payloadSource()));
        out.append(", policy=").append(text(attempt.policyStatus()));
        out.append(", executed=").append(attempt.executed()).append('\n');
        if (!blank(attempt.encodedPayloadPreview()))
          out.append("  payload: ").append(attempt.encodedPayloadPreview()).append('\n');
        else if (!blank(attempt.payloadTemplatePreview()))
          out.append("  payload template: ").append(attempt.payloadTemplatePreview()).append('\n');
      }
    appendSignals(out, "Baseline", verification.baselineSignals());
    appendSignals(out, "Attack", verification.attackSignals());
    if (verification.evidence() != null)
      for (var item : verification.evidence())
        out.append(text(item.summary())).append('\n').append(text(item.details())).append('\n');
    if (!blank(verification.error())) out.append("Error: ").append(verification.error());
    return out.toString();
  }

  private static void appendSignals(
      StringBuilder out, String phase, List<BrowserVerificationSignal> signals) {
    if (signals == null) return;
    for (var signal : signals)
      out.append(phase)
          .append(" signal ")
          .append(text(signal.signalType()))
          .append(": observed=")
          .append(signal.observed())
          .append('\n');
  }

  private static Report authenticationReport(AnalysisJob job, int index, Mode mode) {
    String family = job.selectionSource();
    var guide = ReportGuidance.of(family);
    var review = job.authenticationResult();
    var active = job.authenticationActive();
    var plan = active == null ? null : active.plan();
    var run = active == null ? null : active.run();
    var result = run == null ? null : run.result();
    var confirmation = active == null ? null : active.confirmation();
    var hypotheses = review == null ? null : review.hypotheses();
    var hypothesis =
        hypotheses == null || hypotheses.isEmpty()
            ? null
            : hypotheses.get(Math.min(index, hypotheses.size() - 1));
    Verification status = JobSummary.verification(job);
    String bugType =
        confirmation != null && !blank(confirmation.bugType())
            ? confirmation.bugType()
            : result != null && !blank(result.bugType())
                ? result.bugType()
                : hypothesis == null ? null : hypothesis.type();
    var reference = JobSummary.referenceFor(bugType);

    String severity = ReportModel.PENDING;
    String cvss = ReportModel.PENDING;
    String cwe = null;
    if (confirmation != null) {
      severity = severityLabel(confirmation.severity());
      cvss = cvss(confirmation.cvssScore(), confirmation.cvssVector());
      cwe = confirmation.cwe();
    } else if (result != null) {
      severity = severityLabel(result.severity());
      cvss = cvss(result.cvssScore(), result.cvssVector());
      cwe = result.cwe();
    }
    if (blank(cwe))
      cwe =
          "—".equals(reference.cwe())
              ? guide.cwe() + " (class reference)"
              : reference.cwe() + " (reference for this hypothesis type)";

    AuthenticationActiveEvidence winning = null;
    if (result != null && result.evidence() != null && !result.evidence().isEmpty()) {
      if (result.winningVariantId() != null)
        for (var item : result.evidence())
          if (item.description() != null
              && item.description().contains("'" + result.winningVariantId() + "'")) winning = item;
    }
    if (winning == null
        && confirmation != null
        && confirmation.evidence() != null
        && !confirmation.evidence().isEmpty()) winning = confirmation.evidence().get(0);

    List<String> steps = new ArrayList<>();
    List<Evidence> evidence = captures(job, mode);
    String parameter = null;
    String stepsNote;
    if (winning != null) {
      var changed = new LinkedHashSet<String>();
      if (winning.originalRequest() != null)
        steps.add(
            "Send the original request: "
                + text(winning.originalRequest().method())
                + " "
                + text(winning.originalRequest().url())
                + (winning.originalResponse() == null
                    ? "."
                    : ". Response status " + winning.originalResponse().statusCode() + "."));
      if (winning.changes() != null)
        for (var change : winning.changes()) {
          if (!"request".equals(change.target())) continue;
          changed.add(text(change.location()));
          steps.add(
              "Change the request: "
                  + text(change.operation())
                  + " "
                  + text(change.location())
                  + (blank(change.description())
                      ? "."
                      : " (" + oneLine(change.description()) + ")"));
        }
      if (winning.request() != null)
        steps.add(
            "Send the changed request: "
                + text(winning.request().method())
                + " "
                + text(winning.request().url())
                + (winning.response() == null
                    ? "."
                    : ". Response status " + winning.response().statusCode() + "."));
      if (winning.observedSignals() != null && !winning.observedSignals().isEmpty())
        steps.add("Observed signals: " + String.join(", ", winning.observedSignals()) + ".");
      if (confirmation != null)
        steps.add(
            "Confirm Execution replayed the changed request independently: "
                + (confirmation.confirmed() ? "the bypass reproduced." : "it did not reproduce."));
      if (!changed.isEmpty()) parameter = String.join(", ", changed);
      addAuthenticationEvidence(
          evidence, "Original", winning.originalRequest(), winning.originalResponse());
      addAuthenticationEvidence(evidence, "Changed", winning.request(), winning.response());
      stepsNote = "These are the exchanges the backend recorded for the selected scenario.";
    } else if (result != null) {
      steps.add("Send the captured request: " + job.method() + " " + job.url());
      if (result.evidence() != null)
        for (var item : result.evidence())
          if (!blank(item.description()))
            steps.add("Recorded scenario: " + oneLine(item.description()));
      steps.add(
          "Run result: "
              + text(result.finalClassification())
              + ". No scenario variant was selected as a bypass.");
      stepsNote = "These are the scenario variants the backend recorded for the active run.";
    } else {
      steps.add("Send the captured request: " + job.method() + " " + job.url());
      if (hypothesis != null && hypothesis.recommendedChecks() != null)
        for (String check : hypothesis.recommendedChecks())
          steps.add("Recommended check (not performed): " + oneLine(check));
      stepsNote =
          "No active scenario has been run. The checks listed are suggestions from the review,"
              + " not results.";
    }

    String summary =
        confirmation != null && !blank(confirmation.explanation())
            ? confirmation.explanation()
            : result != null && !blank(result.explanation())
                ? result.explanation()
                : hypothesis != null
                    ? join(" ", hypothesis.reason(), review == null ? null : review.observed())
                    : review == null ? null : review.observed();

    List<Knowledge> knowledge = new ArrayList<>();
    addKnowledge(knowledge, review == null ? null : review.sources(), null);
    if (plan != null)
      addKnowledge(
          knowledge,
          plan.retrievedSources(),
          plan.usedLogicIds() == null ? List.of() : plan.usedLogicIds());
    String ai =
        plan == null
            ? (review == null
                ? null
                : "The hypothesis was written by the model from the captured transaction and the"
                    + " retrieved notes.")
            : join(
                " ",
                blank(plan.hypothesis()) ? null : "Model hypothesis: " + plan.hypothesis(),
                blank(plan.decisionReason()) ? null : "Model decision: " + plan.decisionReason());
    List<String> limitations = new ArrayList<>();
    if (hypothesis != null && hypothesis.missingInformation() != null)
      for (String missing : hypothesis.missingInformation())
        limitations.add("Missing information: " + oneLine(missing));
    var technical =
        new Technical(
            "Retrieval-assisted review of the captured transaction"
                + (run == null
                    ? "."
                    : ", then a bounded set of scenario variants selected from the plan and sent"
                        + " to the target."),
            confirmation == null
                ? "A scenario result counts as confirmed only after Confirm Execution replays"
                    + " the winning request independently."
                : "Confirm Execution replayed the winning request independently of the run.",
            null,
            evidenceStrength(status),
            ai,
            knowledge,
            limitations);

    String name = guide.name() + (blank(bugType) ? "" : ": " + bugType);
    String impact = XssReport.authenticationImpact(bugType);
    if (impact.startsWith("Impact: ")) impact = impact.substring("Impact: ".length());
    impact = impact.substring(0, 1).toUpperCase(Locale.ROOT) + impact.substring(1);
    return new Report(
        reportId(guide, job),
        guide.name(),
        title(name, status, parameter, job),
        status,
        statusNote(
            status,
            confirmation == null
                ? null
                : "Confirm Execution returned confirmed = " + confirmation.confirmed() + "."),
        severity,
        cvss,
        cwe,
        asset(job),
        endpoint(job),
        parameter,
        summary,
        steps,
        stepsNote,
        evidence,
        impact,
        true,
        XssReport.authenticationRecommendations(bugType),
        true,
        references(cwe, guide),
        technical);
  }

  private static void addAuthenticationEvidence(
      List<Evidence> evidence,
      String label,
      AuthenticationActiveEvidence.Request request,
      AuthenticationActiveEvidence.Response response) {
    if (request != null) {
      StringBuilder out = new StringBuilder();
      out.append(text(request.method())).append(' ').append(text(request.url())).append('\n');
      if (request.relevantHeaders() != null)
        for (String header : request.relevantHeaders()) out.append(header).append('\n');
      out.append('\n').append(text(request.body()));
      evidence.add(
          new Evidence(
              label + " request", Source.BACKEND_RECORD, "relevant headers only", out.toString()));
    }
    if (response != null) {
      StringBuilder out = new StringBuilder();
      out.append("Status: ").append(response.statusCode()).append('\n');
      if (response.relevantHeaders() != null)
        for (String header : response.relevantHeaders()) out.append(header).append('\n');
      out.append('\n').append(text(response.body()));
      evidence.add(
          new Evidence(
              label + " response", Source.BACKEND_RECORD, "relevant headers only", out.toString()));
    }
  }

  private static Report authorizationReport(AnalysisJob job, int index, Mode mode) {
    var guide = ReportGuidance.of("authorization_logic");
    var review = job.authorizationResult();
    var active = job.authorizationActive();
    var plan = active == null ? null : active.plan();
    var run = active == null ? null : active.run();
    var result = run == null ? null : run.result();
    var confirmation = active == null ? null : active.confirmation();
    var hypotheses = review == null ? null : review.hypotheses();
    var hypothesis =
        hypotheses == null || hypotheses.isEmpty()
            ? null
            : hypotheses.get(Math.min(index, hypotheses.size() - 1));
    Verification status = JobSummary.verification(job);

    String severity = ReportModel.PENDING;
    String cvss = ReportModel.PENDING;
    String cwe = null;
    if (confirmation != null) {
      severity = severityLabel(confirmation.severity());
      cvss = cvss(confirmation.cvssScore(), confirmation.cvssVector());
      cwe = confirmation.cwe();
    } else if (result != null) {
      severity = severityLabel(result.severity());
      cvss = cvss(result.cvssScore(), result.cvssVector());
      cwe = result.cwe();
    }
    if (blank(cwe)) cwe = guide.cwe() + " (class reference)";

    List<String> steps = new ArrayList<>();
    List<Evidence> evidence = captures(job, mode);
    String parameter = null;
    String stepsNote;
    if (result != null && result.evidence() != null && !result.evidence().isEmpty()) {
      steps.add("Send the captured request as the session user: " + job.method() + " " + job.url());
      var tested = result.testedVariantIds();
      for (int at = 0; at < result.evidence().size(); at++) {
        var item = result.evidence().get(at);
        String variant =
            tested != null && at < tested.size() ? tested.get(at) : "attempt " + (at + 1);
        boolean selected = variant.equals(result.winningVariantId());
        if (item.request() != null)
          steps.add(
              "Send the changed request ("
                  + variant
                  + "): "
                  + text(item.request().method())
                  + " "
                  + text(item.request().url())
                  + ". Response status "
                  + (item.response() == null ? "not recorded" : item.response().statusCode())
                  + (blank(item.owner()) ? "" : "; object owner " + item.owner())
                  + (selected ? "; selected by the run." : "."));
        if (selected || result.evidence().size() == 1)
          addAuthorizationEvidence(evidence, "Changed request " + variant, item);
      }
      if (result.mutations() != null) {
        var locations = new LinkedHashSet<String>();
        for (var mutation : result.mutations())
          if (mutation != null
              && (result.winningVariantId() == null
                  || result.winningVariantId().equals(mutation.variantId()))
              && !blank(mutation.location())) locations.add(mutation.location());
        if (!locations.isEmpty()) parameter = String.join(", ", locations);
      }
      if (confirmation != null) {
        steps.add(
            "Confirm Execution replayed the selected request: "
                + (confirmation.confirmed()
                    ? "the model judged the replay a horizontal IDOR."
                    : "the model did not judge the replay a horizontal IDOR."));
        if (confirmation.evidence() != null)
          for (var item : confirmation.evidence())
            addAuthorizationEvidence(evidence, "Confirmation replay", item);
      }
      stepsNote = "These are the requests the backend recorded for the active run.";
    } else {
      steps.add("Send the captured request: " + job.method() + " " + job.url());
      if (hypothesis != null && hypothesis.recommendedChecks() != null)
        for (String check : hypothesis.recommendedChecks())
          steps.add("Recommended check (not performed): " + oneLine(check));
      stepsNote =
          "No active run has been recorded. The checks listed are suggestions from the review,"
              + " not results.";
    }

    String summary =
        confirmation != null && !blank(confirmation.explanation())
            ? confirmation.explanation()
            : result != null && !blank(result.explanation())
                ? result.explanation()
                : hypothesis != null
                    ? join(" ", hypothesis.reason(), review == null ? null : review.observed())
                    : review == null ? null : review.observed();

    List<Knowledge> knowledge = new ArrayList<>();
    addKnowledge(knowledge, review == null ? null : review.sources(), null);
    if (plan != null)
      addKnowledge(
          knowledge,
          plan.retrievedSources(),
          plan.usedLogicIds() == null ? List.of() : plan.usedLogicIds());
    String ai =
        plan == null
            ? "The hypothesis was written by the model from the captured transaction and the"
                + " retrieved notes."
            : join(
                " ",
                blank(plan.hypothesis()) ? null : "Model hypothesis: " + plan.hypothesis(),
                blank(plan.decisionReason()) ? null : "Model decision: " + plan.decisionReason());
    List<String> limitations = new ArrayList<>();
    if (hypothesis != null && hypothesis.missingInformation() != null)
      for (String missing : hypothesis.missingInformation())
        limitations.add("Missing information: " + oneLine(missing));
    limitations.add("An HTTP 200 on a changed reference is not by itself proof of an IDOR.");
    var technical =
        new Technical(
            "Retrieval-assisted review of the captured transaction"
                + (run == null
                    ? "."
                    : ", then allow-listed object-reference changes sent by the active run."),
            confirmation == null
                ? "The result counts as confirmed only after Confirm Execution replays the"
                    + " selected request and the model judges the replayed response."
                : "Confirm Execution replayed the selected request and the model judged the"
                    + " response.",
            null,
            evidenceStrength(status),
            ai,
            knowledge,
            limitations);
    String name =
        hypothesis == null || blank(hypothesis.type())
            ? guide.name()
            : guide.name() + ": " + hypothesis.type();
    return new Report(
        reportId(guide, job),
        guide.name(),
        title(name, status, parameter, job),
        status,
        statusNote(
            status,
            confirmation == null
                ? null
                : "Confirm Execution returned confirmed = " + confirmation.confirmed() + "."),
        severity,
        cvss,
        cwe,
        asset(job),
        endpoint(job),
        parameter,
        summary,
        steps,
        stepsNote,
        evidence,
        guide.impact(),
        true,
        guide.remediation(),
        true,
        references(cwe, guide),
        technical);
  }

  private static void addAuthorizationEvidence(
      List<Evidence> evidence, String label, AuthorizationEvidence item) {
    StringBuilder out = new StringBuilder();
    appendRecorded(out, "Request", item.request());
    if (item.response() != null) {
      out.append("Response status: ").append(item.response().statusCode()).append('\n');
      if (!blank(item.owner())) out.append("Object owner: ").append(item.owner()).append('\n');
      if (!blank(item.marker())) out.append("Marker: ").append(item.marker()).append('\n');
      if (!blank(item.response().body()))
        out.append("Response body:\n").append(item.response().body().strip()).append('\n');
    }
    if (out.length() > 0)
      evidence.add(
          new Evidence(label, Source.BACKEND_RECORD, "relevant headers only", out.toString()));
  }

  private static void appendRecorded(
      StringBuilder out, String label, AuthorizationHttpEvidence http) {
    if (http == null) return;
    out.append(label).append(": ").append(text(http.method())).append(' ');
    out.append(text(http.url())).append('\n');
    if (http.relevantHeaders() != null)
      for (String header : http.relevantHeaders())
        out.append("Header: ").append(header).append('\n');
    if (!blank(http.body())) out.append("Body: ").append(http.body()).append('\n');
  }

  private static void addKnowledge(
      List<Knowledge> out, List<AuthenticationSource> sources, List<String> cited) {
    if (sources == null) return;
    for (var source : sources) {
      if (source == null || blank(source.logicId())) continue;
      Boolean used = cited == null ? null : cited.contains(source.logicId());
      int existing = -1;
      for (int at = 0; at < out.size(); at++)
        if (out.get(at).id().equals(source.logicId())) existing = at;
      var note =
          new Knowledge(
              source.logicId(), source.category(), source.score(), source.sourceUrl(), used);
      if (existing < 0) out.add(note);
      else if (used != null) out.set(existing, note);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Layout
  // ---------------------------------------------------------------------------------------------

  private static ReportDocument layout(
      Report report, ReportModel.Options options, AnalysisJob job, String family) {
    Mode mode = options.mode();
    var document = new ReportDocument(report.reportId(), mode.label());
    if (mode == Mode.EXECUTION_LOG) {
      document.add(new ReportDocument.Title("Execution log: " + report.title()));
      document.add(
          new ReportDocument.Meta(
              "Report " + report.reportId() + " · " + mode.label() + " · Infinite Monkey"));
      document.add(
          new ReportDocument.Note(
              "Diagnostic record of what the tool did. It is not a vulnerability report."));
      appendExecutionLog(document, job, family, 0);
      return document;
    }
    document.add(new ReportDocument.Title(report.title()));
    document.add(
        new ReportDocument.Meta(
            "Report " + report.reportId() + " · " + mode.label() + " · Infinite Monkey"));
    document.add(new ReportDocument.Badges(report.severity(), report.status().label()));
    if (report.status() != Verification.CONFIRMED)
      document.add(
          new ReportDocument.Note(
              "Draft. This result is not confirmed; verify it before submitting it as a"
                  + " vulnerability report."));
    List<String[]> facts = new ArrayList<>();
    facts.add(new String[] {"Severity", report.severity()});
    facts.add(new String[] {"CVSS 3.1", report.cvss()});
    if (!blank(report.cwe())) facts.add(new String[] {"CWE", report.cwe()});
    facts.add(
        new String[] {
          "Status",
          report.status().label() + (blank(report.statusNote()) ? "" : ". " + report.statusNote())
        });
    if (!blank(report.asset())) facts.add(new String[] {"Affected asset", report.asset()});
    if (!blank(report.endpoint())) facts.add(new String[] {"Endpoint", report.endpoint()});
    if (!blank(report.parameter()))
      facts.add(new String[] {"Vulnerable parameter", report.parameter()});
    facts.add(new String[] {"Vulnerability class", report.family()});
    document.add(new ReportDocument.KeyValues(facts));

    if (!blank(report.summary())) {
      document.add(new ReportDocument.Heading(2, "Summary"));
      document.add(new ReportDocument.Paragraph(report.summary().strip()));
    }
    if (report.steps() != null && !report.steps().isEmpty()) {
      document.add(new ReportDocument.Heading(2, "Steps to reproduce"));
      document.add(new ReportDocument.Steps(report.steps()));
      if (!blank(report.stepsNote())) document.add(new ReportDocument.Note(report.stepsNote()));
    }
    document.add(new ReportDocument.Heading(2, "Request/response evidence"));
    if (report.evidence() == null || report.evidence().isEmpty())
      document.add(
          new ReportDocument.Paragraph(
              "No request or response was captured for this transaction."));
    else
      for (Evidence item : report.evidence())
        document.add(
            new ReportDocument.Code(
                item.label(),
                item.source().caption() + (blank(item.note()) ? "" : "; " + item.note()),
                item.text()));
    if (!blank(report.impact())) {
      document.add(new ReportDocument.Heading(2, "Impact"));
      document.add(new ReportDocument.Paragraph(report.impact().strip()));
      if (report.impactIsGuidance())
        document.add(
            new ReportDocument.Note(
                "General guidance for this vulnerability class, not an assessment of this"
                    + " target. Replace it with the impact you verified."));
    }
    if (!blank(report.remediation())) {
      document.add(new ReportDocument.Heading(2, "Remediation"));
      document.add(new ReportDocument.Paragraph(report.remediation().strip()));
      if (report.remediationIsGuidance())
        document.add(new ReportDocument.Note("General guidance for this vulnerability class."));
    }
    if (mode == Mode.TECHNICAL && report.technical() != null) appendTechnical(document, report);
    if (mode == Mode.TECHNICAL) appendObservationHistory(document, job, 0);
    if (report.references() != null && !report.references().isEmpty()) {
      document.add(new ReportDocument.Heading(2, "References"));
      document.add(new ReportDocument.Links(report.references()));
    }
    if (options.includeDiagnostics()) {
      document.add(new ReportDocument.Heading(2, "Technical diagnostics"));
      document.add(
          new ReportDocument.Note(
              "Diagnostic record of what the tool did, kept apart from the report above."));
      appendExecutionLog(document, job, family, 1);
    }
    return document;
  }

  private static void appendTechnical(ReportDocument document, Report report) {
    Technical technical = report.technical();
    if (!blank(technical.methodology())) {
      document.add(new ReportDocument.Heading(2, "Analysis methodology"));
      document.add(new ReportDocument.Paragraph(technical.methodology()));
    }
    if (!blank(technical.verificationMethod())) {
      document.add(new ReportDocument.Heading(2, "Verification method"));
      document.add(new ReportDocument.Paragraph(technical.verificationMethod()));
    }
    List<String[]> strength = new ArrayList<>();
    if (!blank(technical.confidence()))
      strength.add(new String[] {"Assessment confidence", technical.confidence()});
    if (!blank(technical.evidenceStrength()))
      strength.add(new String[] {"Evidence strength", technical.evidenceStrength()});
    if (!strength.isEmpty()) {
      document.add(new ReportDocument.Heading(2, "Confidence and evidence strength"));
      document.add(new ReportDocument.KeyValues(strength));
    }
    if (!blank(technical.aiContribution())) {
      document.add(new ReportDocument.Heading(2, "AI/RAG contribution"));
      document.add(new ReportDocument.Paragraph(technical.aiContribution()));
    }
    if (technical.knowledge() != null && !technical.knowledge().isEmpty()) {
      document.add(new ReportDocument.Heading(2, "Knowledge references"));
      List<String> notes = new ArrayList<>();
      for (Knowledge note : technical.knowledge())
        notes.add(
            note.id()
                + " ("
                + text(note.category())
                + "), retrieval score "
                + note.score()
                + (note.cited() == null
                    ? ""
                    : note.cited() ? ", cited by the model" : ", not cited by the model")
                + (blank(note.url()) ? "" : ", source: " + note.url()));
      document.add(new ReportDocument.Bullets(notes));
    }
    if (technical.limitations() != null && !technical.limitations().isEmpty()) {
      document.add(new ReportDocument.Heading(2, "Limitations"));
      document.add(new ReportDocument.Bullets(technical.limitations()));
    }
  }

  /**
   * The diagnostic record: run summary from the job, then the detailed log. Families covered by the
   * older per-family templates reuse that text; the passive families get a plain log.
   */
  private static void appendExecutionLog(
      ReportDocument document, AnalysisJob job, String family, int headingShift) {
    document.add(new ReportDocument.Heading(2 + headingShift, "Run summary"));
    List<String[]> rows = new ArrayList<>();
    rows.add(new String[] {"Job status", JobSummary.statusLabel(job.status())});
    rows.add(new String[] {"Verification", JobSummary.verification(job).label()});
    String backendMode = JobSummary.backendMode(job);
    if (backendMode != null) rows.add(new String[] {"Backend analyzer mode", backendMode});
    Integer count = JobSummary.findingCount(job);
    if (count != null) rows.add(new String[] {"Findings or hypotheses", count.toString()});
    budgetRows(rows, job);
    if (job.result() != null && job.result().analysisScope() != null) {
      var scope = job.result().analysisScope();
      rows.add(
          new String[] {
            "Analysis coverage",
            scope.analyzedCandidates()
                + " of "
                + scope.eligibleCandidates()
                + " candidates analyzed; "
                + scope.omittedCandidates()
                + " omitted"
                + (blank(scope.reason()) ? "" : " (" + scope.reason() + ")")
          });
    }
    if (job.transaction() != null
        && job.transaction().response() != null
        && job.transaction().response().responseTimeMs() != null)
      rows.add(
          new String[] {
            "Captured response time", job.transaction().response().responseTimeMs() + " ms"
          });
    String error = JobSummary.firstError(job);
    if (error != null) rows.add(new String[] {"Recorded error", error});
    document.add(new ReportDocument.KeyValues(rows));

    appendObservationHistory(document, job, headingShift);
    document.add(new ReportDocument.Heading(2 + headingShift, "Recorded details"));
    if (!passiveFamily(job, family)) {
      try {
        ReportDocument.appendMarkdown(document, XssReport.markdown(job), 1 + headingShift);
        return;
      } catch (RuntimeException e) {
        document.add(
            new ReportDocument.Note(
                "The detailed log template could not be built for this job ("
                    + e.getClass().getSimpleName()
                    + "); the plain record follows."));
      }
    }
    appendPlainLog(document, job);
  }

  /**
   * What the preliminary test observed, for the technical record. Observations are behaviour, not
   * findings, so they stay out of the report body.
   */
  private static void appendObservationHistory(
      ReportDocument document, AnalysisJob job, int headingShift) {
    var state = job.preliminary();
    if (state == null || state.run() == null) return;
    var run = state.run();
    document.add(new ReportDocument.Heading(2 + headingShift, "Preliminary test"));
    List<String[]> rows = new ArrayList<>();
    rows.add(new String[] {"Run state", PreliminaryPanel.stateLabel(run.state())});
    rows.add(
        new String[] {
          "Requests sent", run.requestBudgetUsed() + " of " + run.requestBudgetTotal()
        });
    var baseline = run.baseline();
    if (baseline != null && baseline.statusCode() != null)
      rows.add(
          new String[] {
            "Baseline",
            "HTTP "
                + baseline.statusCode()
                + (baseline.length() == null ? "" : ", " + baseline.length() + " bytes")
                + (baseline.stable() ? ", stable" : ", not stable")
          });
    document.add(new ReportDocument.KeyValues(rows));
    if (run.observations() != null && !run.observations().isEmpty()) {
      List<String> lines = new ArrayList<>();
      for (var item : run.observations())
        lines.add(
            text(item.observationId())
                + " · "
                + PreliminaryPanel.inputLabel(state.surface(), item.inputId())
                + " · "
                + BehaviorPanel.kindLabel(item.kind())
                + " ("
                + text(item.strength())
                + "): "
                + oneLine(item.summary()));
      document.add(new ReportDocument.Bullets(lines));
      document.add(
          new ReportDocument.Note(
              "Observations record how the endpoint behaved. They are not findings."));
    }
    if (run.recommendations() != null) {
      List<String> ranked = new ArrayList<>();
      for (var item : run.recommendations())
        if ("recommended".equals(item.priority()) || "low_priority".equals(item.priority()))
          ranked.add(
              SecurityTestDialog.familyLabel(item.family())
                  + " — "
                  + BehaviorPanel.priorityLabel(item.priority())
                  + ": "
                  + oneLine(item.reason()));
      if (!ranked.isEmpty()) document.add(new ReportDocument.Bullets(ranked));
    }
    if (run.exchanges() != null && !run.exchanges().isEmpty())
      document.add(
          new ReportDocument.Code(
              "Preliminary requests",
              Source.BACKEND_RECORD.caption(),
              exchangeRecord(run.exchanges())));
  }

  /** One line per request the tool sent: number, request line, status, length and note. */
  private static String exchangeRecord(List<model.ProbeExchange> exchanges) {
    StringBuilder out = new StringBuilder();
    for (var exchange : exchanges) {
      out.append('#').append(exchange.number()).append("  ");
      out.append(blank(exchange.requestLine()) ? text(exchange.probeId()) : exchange.requestLine());
      out.append("\n    -> ");
      out.append(exchange.statusCode() == null ? "no response" : "HTTP " + exchange.statusCode());
      if (exchange.length() != null) out.append(", ").append(exchange.length()).append(" bytes");
      if (!blank(exchange.observation())) out.append("; ").append(oneLine(exchange.observation()));
      out.append('\n');
    }
    return out.toString();
  }

  private static void budgetRows(List<String[]> rows, AnalysisJob job) {
    if (job.activeRun() != null) {
      var run = job.activeRun();
      rows.add(new String[] {"Active run state", text(run.state()) + " / " + text(run.stage())});
      rows.add(
          new String[] {
            "Request budget", run.requestBudgetUsed() + " of " + run.requestBudgetTotal() + " used"
          });
      rows.add(
          new String[] {
            "Model decisions",
            run.modelDecisionsUsed() + " of " + run.modelDecisionsTotal() + " used"
          });
    }
    var command = job.commandInjectionActive();
    if (command != null && command.run() != null) {
      var run = command.run();
      rows.add(new String[] {"Active run state", text(run.state()) + " / " + text(run.stage())});
      rows.add(
          new String[] {
            "Request budget", run.requestBudgetUsed() + " of " + run.requestBudgetTotal() + " used"
          });
    } else if (command != null && command.plan() != null)
      rows.add(
          new String[] {
            "Request budget", "up to " + command.plan().requestBudgetTotal() + " requests"
          });
    if (job.xxeActive() != null && job.xxeActive().plan() != null)
      rows.add(
          new String[] {
            "Request budget", "up to " + job.xxeActive().plan().requestBudgetTotal() + " requests"
          });
    if (job.authenticationActive() != null && job.authenticationActive().run() != null)
      rows.add(new String[] {"Active run state", text(job.authenticationActive().run().state())});
    if (job.authorizationActive() != null && job.authorizationActive().run() != null)
      rows.add(new String[] {"Active run state", text(job.authorizationActive().run().state())});
  }

  private static void appendPlainLog(ReportDocument document, AnalysisJob job) {
    var findings = job.result() == null ? null : job.result().findings();
    if (findings == null || findings.isEmpty()) {
      document.add(new ReportDocument.Paragraph("No analysis finding was recorded."));
      return;
    }
    int number = 1;
    for (Finding finding : findings) {
      document.add(
          new ReportDocument.Heading(3, "Finding " + number++ + ": " + text(finding.weakness())));
      List<String[]> rows = new ArrayList<>();
      rows.add(new String[] {"Severity (backend)", text(finding.severity())});
      rows.add(
          new String[] {"CWE (backend)", blank(finding.cwe()) ? "not reported" : finding.cwe()});
      rows.add(new String[] {"Confidence (backend)", Double.toString(finding.confidence())});
      document.add(new ReportDocument.KeyValues(rows));
      List<String> evidence = new ArrayList<>();
      if (finding.evidence() != null)
        for (var item : finding.evidence())
          evidence.add(text(item.location()) + ": " + oneLine(item.description()));
      if (!evidence.isEmpty()) document.add(new ReportDocument.Bullets(evidence));
      if (!blank(finding.explanation()))
        document.add(new ReportDocument.Paragraph(finding.explanation()));
    }
  }

  /**
   * A copy of the document with credentials and personal data masked in every block. A value that
   * is masked in one place, such as a session cookie, is also masked where it appears elsewhere
   * without its field name.
   */
  private static ReportDocument redacted(ReportDocument source) {
    java.util.Set<String> secrets =
        new java.util.TreeSet<>(
            java.util.Comparator.comparingInt(String::length)
                .reversed()
                .thenComparing(value -> value));
    for (String text : source.texts()) ReportRedactor.redact(text, secrets);
    java.util.function.UnaryOperator<String> mask =
        text -> ReportRedactor.redact(ReportRedactor.maskValues(text, secrets));
    var out = new ReportDocument(source.reportId(), source.footer());
    for (ReportDocument.Block block : source.blocks()) {
      out.add(
          switch (block) {
            case ReportDocument.Title b -> new ReportDocument.Title(mask.apply(b.text()));
            case ReportDocument.Meta b -> b;
            case ReportDocument.Badges b -> b;
            case ReportDocument.Heading b ->
                new ReportDocument.Heading(b.level(), mask.apply(b.text()));
            case ReportDocument.Paragraph b -> new ReportDocument.Paragraph(mask.apply(b.text()));
            case ReportDocument.Note b -> b;
            case ReportDocument.KeyValues b -> {
              List<String[]> rows = new ArrayList<>();
              for (String[] row : b.rows()) rows.add(new String[] {row[0], mask.apply(row[1])});
              yield new ReportDocument.KeyValues(rows);
            }
            case ReportDocument.Steps b ->
                new ReportDocument.Steps(b.items().stream().map(mask).toList());
            case ReportDocument.Bullets b ->
                new ReportDocument.Bullets(b.items().stream().map(mask).toList());
            case ReportDocument.Links b -> b;
            case ReportDocument.Code b ->
                new ReportDocument.Code(b.label(), b.caption(), mask.apply(b.text()));
          });
    }
    out.add(
        new ReportDocument.Note(
            "Cookies, authorization headers, tokens, password-like fields and e-mail local parts"
                + " are masked as "
                + ReportRedactor.MASK
                + " in this export. The captured data itself is unchanged."));
    return out;
  }

  // ---------------------------------------------------------------------------------------------
  // Shared helpers
  // ---------------------------------------------------------------------------------------------

  /** The raw messages Burp captured, shortened only when long and then labelled as an excerpt. */
  private static List<Evidence> captures(AnalysisJob job, Mode mode) {
    List<Evidence> out = new ArrayList<>();
    int limit = mode == Mode.BUG_BOUNTY ? BRIEF_CAPTURE_LIMIT : FULL_CAPTURE_LIMIT;
    boolean sequence = "SEQUENCE".equals(job.method());
    addCapture(out, sequence ? "Captured requests" : "Captured request", job.requestText(), limit);
    addCapture(
        out, sequence ? "Captured responses" : "Captured response", job.responseText(), limit);
    return out;
  }

  private static void addCapture(List<Evidence> out, String label, String raw, int limit) {
    if (blank(raw)) return;
    String text = raw.replace("\r\n", "\n");
    if (text.length() <= limit) {
      out.add(new Evidence(label, Source.FULL_CAPTURE, null, text));
      return;
    }
    out.add(
        new Evidence(
            label,
            Source.CAPTURE_EXCERPT,
            "first " + limit + " of " + text.length() + " characters",
            text.substring(0, limit)));
  }

  private static String reportId(ReportGuidance.Family guide, AnalysisJob job) {
    String id = job.id() == null ? "" : job.id().replace("-", "");
    return "IM-"
        + guide.code()
        + "-"
        + id.substring(0, Math.min(8, id.length())).toUpperCase(Locale.ROOT);
  }

  private static String asset(AnalysisJob job) {
    if (job.url() == null) return null;
    int scheme = job.url().indexOf("://");
    String host = JobSummary.host(job.url());
    if (scheme <= 0 || host.isEmpty()) return null;
    return job.url().substring(0, scheme) + "://" + host;
  }

  private static String endpoint(AnalysisJob job) {
    if ("SEQUENCE".equals(job.method())) return job.url();
    return job.method() + " " + JobSummary.endpoint(job.url());
  }

  private static String path(AnalysisJob job) {
    String endpoint = JobSummary.endpoint(job.url());
    int query = endpoint.indexOf('?');
    return query < 0 ? endpoint : endpoint.substring(0, query);
  }

  /** Title in the usual bug-report form; unconfirmed results say so in the title itself. */
  private static String title(String name, Verification status, String parameter, AnalysisJob job) {
    String where =
        "SEQUENCE".equals(job.method())
            ? " in the captured sequence"
            : " on " + job.method() + " " + path(job);
    // A long parameter list stays in the fact table; the title keeps to the essentials.
    String in = blank(parameter) || parameter.length() > 40 ? "" : " in " + parameter;
    String lower = name.toLowerCase(Locale.ROOT);
    boolean selfDescribing =
        lower.startsWith("potential")
            || lower.contains("not confirmed")
            || lower.contains("confirmed");
    return switch (status) {
      case CONFIRMED -> name + in + where;
      case NOT_CONFIRMED ->
          selfDescribing ? name + in + where : name + " not confirmed" + in + where;
      case INFORMATIONAL, NONE, FAILED, CANCELLED -> name + in + where;
      default -> (selfDescribing ? name : "Potential " + name) + in + where;
    };
  }

  private static String statusNote(Verification status, String confirmedBy) {
    return switch (status) {
      case CONFIRMED ->
          blank(confirmedBy) ? "Confirmed by a recorded verification step." : confirmedBy;
      case NOT_CONFIRMED ->
          blank(confirmedBy)
              ? "A verification step ran and did not confirm the issue."
              : confirmedBy + " The issue is not confirmed.";
      case NEEDS_VERIFICATION ->
          "The result has not been confirmed. Run the verification step before reporting it.";
      case POTENTIAL ->
          "Indicator from passive analysis of captured traffic. It has not been actively"
              + " verified.";
      case INFORMATIONAL -> "Informational observation, not a vulnerability by itself.";
      case CANCELLED -> "The active test was cancelled before it finished.";
      case FAILED -> "The analysis failed; see the recorded error.";
      case NONE -> "No finding or verification result is recorded.";
    };
  }

  private static String evidenceStrength(Verification status) {
    return switch (status) {
      case CONFIRMED -> "Confirmed by a recorded verification step.";
      case NOT_CONFIRMED -> "A verification step ran and did not confirm the issue.";
      case NEEDS_VERIFICATION -> "Model hypothesis or unconfirmed active result.";
      case POTENTIAL -> "Passive indicator only.";
      case INFORMATIONAL -> "Informational observation.";
      default -> "No supporting evidence recorded.";
    };
  }

  private static List<String> scopeLimitations(AnalysisJob job) {
    List<String> out = new ArrayList<>();
    if (job.result() != null
        && job.result().analysisScope() != null
        && job.result().analysisScope().truncated())
      out.add(
          job.result().analysisScope().omittedCandidates()
              + " candidates were not analyzed because of the model-call budget.");
    return out;
  }

  private static String severityLabel(String backend) {
    Severity parsed = Severity.parse(backend);
    return parsed == null ? ReportModel.PENDING : parsed.label();
  }

  /** A score and vector only when the backend supplied both for this result. */
  private static String cvss(double score, String vector) {
    if (score <= 0 || blank(vector)) return ReportModel.PENDING;
    return String.format(Locale.ROOT, "%.1f", score) + " (" + vector.strip() + ")";
  }

  private static String cwe(String backend, ReportGuidance.Family guide) {
    if (!blank(backend)) return backend;
    return guide.cwe() == null ? null : guide.cwe() + " (class reference)";
  }

  private static List<Reference> references(String cwe, ReportGuidance.Family guide) {
    Map<String, Reference> out = new LinkedHashMap<>();
    Reference fromBackend = ReportGuidance.cweReference(cwe);
    for (Reference reference : guide.references()) out.put(reference.url(), reference);
    if (fromBackend != null) out.putIfAbsent(fromBackend.url(), fromBackend);
    return new ArrayList<>(out.values());
  }

  /** Parameter names from evidence locations such as "query.productId". */
  private static String parameterFrom(Finding finding) {
    if (finding.evidence() == null) return null;
    var names = new LinkedHashSet<String>();
    for (var evidence : finding.evidence()) {
      String location = evidence.location();
      if (location == null) continue;
      var match =
          java.util.regex.Pattern.compile(
                  "^(query|body|form|json|cookie|header|path|param)[.:](.+)$")
              .matcher(location);
      if (match.matches()) names.add(match.group(2) + " (" + match.group(1) + ")");
    }
    return names.isEmpty() ? null : String.join(", ", names);
  }

  private static String confidence(double value) {
    return String.format(Locale.ROOT, "%.2f", value)
        + " (assessment confidence, not exploit probability)";
  }

  private static String join(String separator, String... parts) {
    StringBuilder out = new StringBuilder();
    for (String part : parts) {
      if (blank(part)) continue;
      if (out.length() > 0) out.append(separator);
      out.append(part.strip());
    }
    return out.length() == 0 ? null : out.toString();
  }

  private static String oneLine(String value) {
    return value == null ? "" : value.replace("\r", "").replace('\n', ' ').strip();
  }

  private static String text(Object value) {
    return value == null ? "" : value.toString();
  }

  private static boolean blank(String value) {
    return value == null || value.isBlank();
  }
}

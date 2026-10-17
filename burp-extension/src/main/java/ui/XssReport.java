package ui;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import model.AnalysisJob;
import model.BrowserVerificationSignal;
import model.Finding;

/** Markdown and plain-text PDF export of one analysis job. */
final class XssReport {
  private XssReport() {}

  static String markdown(AnalysisJob job) {
    boolean bug = confirmed(job);
    String parameter = testedParameter(job);
    String payload = confirmedPayload(job);
    StringBuilder out = new StringBuilder();
    out.append("# ").append(title(job, bug, parameter)).append("\n\n");
    out.append("Report `").append(reportId(job)).append("`\n\n");
    out.append("## Description and impact\n\n");
    out.append(description(job, bug, parameter, payload)).append("\n\n");
    out.append("## Root cause\n\n");
    out.append(rootCause(job, bug, parameter)).append("\n\n");
    out.append("## Steps to reproduce\n\n");
    out.append(steps(job, bug, parameter, payload)).append("\n\n");
    out.append("## Attachments\n\n");
    out.append("Request:\n\n```\n").append(excerpt(job.requestText())).append("\n```\n\n");
    out.append("Response excerpt:\n\n```\n")
        .append(excerpt(job.responseText()))
        .append("\n```\n\n");
    if (!payload.equals("none"))
      out.append("Payload: `").append(payload.replace("`", "'")).append("`\n\n");
    out.append("## Recommendations\n\n");
    out.append(recommendations(bug, parameter)).append("\n\n");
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
      for (Finding finding : job.result().findings()) appendFinding(out, finding);
    }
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
    doc.paragraph(description(job, bug, parameter, payload));
    doc.heading("Root cause");
    doc.paragraph(rootCause(job, bug, parameter));
    doc.heading("Steps to reproduce");
    doc.paragraph(steps(job, bug, parameter, payload));
    doc.heading("Probe steps");
    doc.table(new String[] {"#", "Action", "Observation"}, probeRows(job));
    doc.heading("Payloads");
    doc.table(new String[] {"#", "Source", "Payload"}, payloadRows(job));
    doc.heading("Recommendations");
    doc.paragraph(recommendations(bug, parameter));
    doc.heading("References");
    doc.note("CWE-79: Improper Neutralization of Input During Web Page Generation");
    doc.note("OWASP Cross Site Scripting Prevention Cheat Sheet");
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

  private static List<String[]> payloadRows(AnalysisJob job) {
    List<String[]> rows = new ArrayList<>();
    if (job.bypassRun() != null && job.bypassRun().payloadAttempts() != null) {
      for (var attempt : job.bypassRun().payloadAttempts())
        rows.add(
            new String[] {
              Integer.toString(attempt.attemptNumber()),
              text(attempt.payloadSource()),
              text(attempt.payloadTemplatePreview())
            });
    }
    if (job.browserVerification() != null && job.browserVerification().payloadAttempts() != null) {
      for (var attempt : job.browserVerification().payloadAttempts())
        rows.add(
            new String[] {
              "C" + attempt.attemptNumber(),
              text(attempt.payloadSource()),
              text(attempt.payloadTemplatePreview())
            });
    }
    if (rows.isEmpty()) rows.add(new String[] {"-", "-", "No payload was sent."});
    return rows;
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

  private static void appendFinding(StringBuilder out, Finding finding) {
    out.append("### ").append(text(finding.weakness())).append("\n\n");
    out.append("- Severity: ").append(text(finding.severity())).append("\n");
    out.append("- Confidence: ").append(finding.confidence()).append("\n");
    out.append("- CWE: ").append(finding.cwe() == null ? "none" : finding.cwe()).append("\n");
    if (finding.evidence() == null || finding.evidence().isEmpty()) {
      out.append("- Evidence: none\n");
    } else {
      for (var evidence : finding.evidence()) {
        out.append("- Evidence location: ").append(text(evidence.location())).append("\n");
        out.append("  ").append(text(evidence.description()).replace("\n", "\n  ")).append("\n");
      }
    }
    out.append("\n").append(text(finding.explanation())).append("\n\n");
    out.append(text(finding.recommendation())).append("\n\n");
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
            .append(text(attempt.payloadSource()))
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

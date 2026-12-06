package ui;

import java.util.List;

/**
 * Shared data model of one vulnerability report. Every vulnerability family is mapped into this
 * shape by {@link ReportAssembler}; the renderers never look at job objects.
 */
final class ReportModel {
  private ReportModel() {}

  /** Shown wherever the backend did not supply a severity or CVSS value for the result. */
  static final String PENDING = "Pending Assessment";

  enum Mode {
    BUG_BOUNTY("Bug Bounty Report"),
    TECHNICAL("Technical Report"),
    EXECUTION_LOG("Execution Log");

    private final String label;

    Mode(String label) {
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

  /** Where an evidence block comes from. The caption is printed next to every block. */
  enum Source {
    FULL_CAPTURE("full capture from Burp"),
    CAPTURE_EXCERPT("excerpt of the Burp capture"),
    BACKEND_RECORD("recorded by the backend during the test, not a raw capture");

    private final String caption;

    Source(String caption) {
      this.caption = caption;
    }

    String caption() {
      return caption;
    }
  }

  /** Manual edits made in the Report tab. A null field keeps the derived value. */
  record Overrides(String title, String severity, String cvss, String impact, String remediation) {
    static final Overrides NONE = new Overrides(null, null, null, null, null);

    boolean isEmpty() {
      return title == null
          && severity == null
          && cvss == null
          && impact == null
          && remediation == null;
    }
  }

  record Options(Mode mode, boolean redact, boolean includeDiagnostics, Overrides overrides) {
    static Options defaults() {
      return new Options(Mode.BUG_BOUNTY, true, false, Overrides.NONE);
    }

    Options withMode(Mode next) {
      return new Options(next, redact, includeDiagnostics, overrides);
    }

    Options withRedact(boolean next) {
      return new Options(mode, next, includeDiagnostics, overrides);
    }

    Options withDiagnostics(boolean next) {
      return new Options(mode, redact, next, overrides);
    }

    Options withOverrides(Overrides next) {
      return new Options(mode, redact, includeDiagnostics, next == null ? Overrides.NONE : next);
    }
  }

  record Evidence(String label, Source source, String note, String text) {}

  record Reference(String label, String url) {}

  /** One retrieved knowledge note; cited is null when the stage does not report citations. */
  record Knowledge(String id, String category, double score, String url, Boolean cited) {}

  /** Extra sections of the technical report. Blank fields are omitted. */
  record Technical(
      String methodology,
      String verificationMethod,
      String confidence,
      String evidenceStrength,
      String aiContribution,
      List<Knowledge> knowledge,
      List<String> limitations) {}

  /**
   * One finding in report form. Text fields hold plain text, never markup. A null or blank field is
   * left out of the rendered report.
   */
  record Report(
      String reportId,
      String family,
      String title,
      JobSummary.Verification status,
      String statusNote,
      String severity,
      String cvss,
      String cwe,
      String asset,
      String endpoint,
      String parameter,
      String summary,
      List<String> steps,
      String stepsNote,
      List<Evidence> evidence,
      String impact,
      boolean impactIsGuidance,
      String remediation,
      boolean remediationIsGuidance,
      List<Reference> references,
      Technical technical) {

    Report withOverrides(Overrides edits) {
      if (edits == null || edits.isEmpty()) return this;
      return new Report(
          reportId,
          family,
          edits.title() == null ? title : edits.title(),
          status,
          statusNote,
          edits.severity() == null ? severity : edits.severity(),
          edits.cvss() == null ? cvss : edits.cvss(),
          cwe,
          asset,
          endpoint,
          parameter,
          summary,
          steps,
          stepsNote,
          evidence,
          edits.impact() == null ? impact : edits.impact(),
          edits.impact() == null && impactIsGuidance,
          edits.remediation() == null ? remediation : edits.remediation(),
          edits.remediation() == null && remediationIsGuidance,
          references,
          technical);
    }
  }
}

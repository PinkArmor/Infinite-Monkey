package ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import model.AnalysisJob;
import model.AnalysisStatus;
import model.ReviewHint;

/** Presents backend triage as review guidance; detection rules remain in the backend. */
public final class BugBoundaryPanel extends JPanel {
  private final ThemedTextPane content = new ThemedTextPane();
  private final JButton retryTriage = new JButton("Retry Triage");
  private final JButton retryXss = new JButton("Retry XSS");
  private final JButton retryAuthentication = new JButton("Retry Authentication Logic");
  private Consumer<JobAction> listener = ignored -> {};
  private final JPanel actions;
  private String summary = "";

  public BugBoundaryPanel() {
    super(new BorderLayout(9, 9));
    add(new JScrollPane(content), BorderLayout.CENTER);
    var actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
    for (var button : List.of(retryTriage, retryXss, retryAuthentication)) actions.add(button);
    retryTriage.addActionListener(ignored -> listener.accept(JobAction.RETRY_TRIAGE));
    retryXss.addActionListener(ignored -> listener.accept(JobAction.RETRY_XSS));
    retryAuthentication.addActionListener(
        ignored -> listener.accept(JobAction.RETRY_AUTHENTICATION_LOGIC));
    this.actions = actions;
    add(actions, BorderLayout.SOUTH);
    showJob(null);
  }

  public void setActionListener(Consumer<JobAction> listener) {
    this.listener = listener;
  }

  /** The chooser is offered once triage has finished or failed and a test can start. */
  static boolean canChooseTest(AnalysisJob job) {
    return job != null
        && (job.status() == AnalysisStatus.WAITING_CONFIRMATION
            || job.status() == AnalysisStatus.TRIAGE_FAILED)
        && SecurityTestDialog.isSecurityTestRunnable(job);
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    content.applyAppearance(palette, fonts);
  }

  String summaryText() {
    return summary;
  }

  public void showJob(AnalysisJob job) {
    FindingTableModel.requireEdt();
    var triage = job == null ? null : job.triage();
    var boundary = triage == null ? null : triage.bugBoundary();
    boolean hasResponse =
        job != null && job.transaction() != null && job.transaction().response() != null;
    boolean triageFailed = job != null && job.status() == AnalysisStatus.TRIAGE_FAILED;
    retryTriage.setVisible(triageFailed);
    retryTriage.setEnabled(triageFailed && job.transaction() != null);
    retryXss.setVisible(job != null && job.status() == AnalysisStatus.XSS_FAILED);
    retryXss.setEnabled(job != null && job.status() == AnalysisStatus.XSS_FAILED && hasResponse);
    boolean authFailed = job != null && job.status() == AnalysisStatus.AUTHENTICATION_FAILED;
    retryAuthentication.setVisible(authFailed);
    retryAuthentication.setEnabled(authFailed && hasResponse);
    actions.setVisible(
        retryTriage.isVisible() || retryXss.isVisible() || retryAuthentication.isVisible());
    if (job == null) {
      summary = "Select a transaction to view the Security Test Planner.";
      content.showHtmlIfChanged("empty", BugBoundaryPanel::renderEmpty);
      return;
    }
    String mode = triage == null ? "unknown" : triage.backendCapabilities().analyzerMode();
    String primary = boundary == null ? null : boundary.suggestedFamily();
    String suggestedFamily =
        primary == null ? "No strong suggestion" : SecurityTestDialog.familyLabel(primary);
    summary = "Backend analyzer mode: " + mode + "; suggested: " + suggestedFamily;
    // Everything the page is built from; a polling update that changes none of it is skipped.
    var shown =
        new Shown(
            job.status(),
            triage,
            job.triageError(),
            job.authenticationError(),
            job.xssError(),
            hasResponse);
    content.showHtmlIfChanged(
        shown, palette -> renderJob(job, mode, suggestedFamily, hasResponse, palette));
  }

  private record Shown(
      AnalysisStatus status,
      model.TriageResponse triage,
      String triageError,
      String authenticationError,
      String xssError,
      boolean hasResponse) {}

  private static String renderJob(
      AnalysisJob job,
      String mode,
      String suggestedFamily,
      boolean hasResponse,
      UiPalette palette) {
    var triage = job.triage();
    var boundary = triage == null ? null : triage.bugBoundary();
    var accent = palette.accent();
    var ink = palette.text();
    var danger = palette.danger();
    StringBuilder out =
        new StringBuilder("<html><body bgcolor='")
            .append(UiPalette.hex(palette.surface()))
            .append("' text='")
            .append(UiPalette.hex(ink))
            .append("'>")
            .append("<p>")
            .append(bold(accent, "Backend analyzer mode:"))
            .append(' ')
            .append(bold(ink, escape(mode)))
            .append("<br>")
            .append(bold(accent, "Status:"))
            .append(' ')
            .append(bold(ink, escape(job.status().toString().replace('_', ' '))));
    if (job.status() == AnalysisStatus.WAITING_CONFIRMATION)
      out.append("<br>")
          .append(
              colored(
                  palette.success(),
                  "Triage finished. Choose a test with Run Security Test... in the toolbar."));
    out.append("<br>")
        .append(bold(accent, "Primary suggestion:"))
        .append(' ')
        .append(bold(palette.warning(), escape(suggestedFamily)))
        .append("</p>");
    if (!hasResponse)
      out.append("<p>")
          .append(bold(danger, "Response missing."))
          .append(" Capture a response before XSS analysis.</p>");
    if (job.triageError() != null)
      out.append("<p>")
          .append(bold(danger, "Triage failed:"))
          .append(' ')
          .append(escape(job.triageError()))
          .append("</p>");
    if (job.authenticationError() != null)
      out.append("<p>")
          .append(bold(danger, "Authentication failed:"))
          .append(' ')
          .append(escape(job.authenticationError()))
          .append("</p>");

    out.append("<h3>")
        .append(colored(accent, "Available tests and planned reviews"))
        .append("</h3>");
    if (triage == null) out.append("<p>Family catalog will appear after triage.</p>");
    else {
      for (String domain : List.of("injection", "authentication", "authorization")) {
        out.append(domainTable(domain, label(domain), palette)).append("<br>");
        for (var family : triage.familyCatalog()) {
          if (domain.equals(family.domain())) {
            out.append(bold(ink, escape(SecurityTestDialog.familyLabel(family.family()))))
                .append("&nbsp;&nbsp;")
                .append(statusChip(family.supportStatus(), palette))
                .append("<br>");
          }
        }
        out.append("</td></tr></table><br>");
      }
    }

    out.append("<h3>").append(colored(accent, "Review hints")).append("</h3>");
    if (boundary == null || boundary.reviewHints().isEmpty())
      out.append("<p>No review hint from the captured data.</p>");
    else
      for (ReviewHint hint : boundary.reviewHints()) {
        String title =
            label(hint.domain()) + " / " + escape(SecurityTestDialog.familyLabel(hint.family()));
        out.append(domainTable(hint.domain(), title, palette))
            .append("&nbsp;&nbsp;")
            .append(statusChip(hint.supportStatus(), palette))
            .append("<br>")
            .append(bold(ink, "Confidence:"))
            .append(' ')
            .append(confidenceChip(hint.confidence(), palette))
            .append("<br>")
            .append(bold(ink, "Reason:"))
            .append(' ')
            .append(colored(ink, escape(hint.reason())));
        if (!hint.evidenceIds().isEmpty())
          out.append("<br>")
              .append(bold(palette.evidence(), "Evidence:"))
              .append(' ')
              .append(escape(String.join(", ", hint.evidenceIds())));
        out.append("</td></tr></table><br>");
      }
    if (boundary != null) {
      out.append("<h3>").append(colored(palette.evidence(), "Evidence")).append("</h3>");
      if (boundary.evidence().isEmpty()) out.append("<p>No evidence reference.</p>");
      for (var item : boundary.evidence())
        out.append("<p>")
            .append(bold(palette.evidence(), escape(item.id())))
            .append(colored(ink, " — " + escape(item.description())))
            .append("</p>");
    }
    if (job.xssError() != null)
      out.append("<p>")
          .append(bold(danger, "XSS analysis failed:"))
          .append(' ')
          .append(escape(job.xssError()))
          .append("</p>");
    return out.append("<p>")
        .append(bold(palette.muted(), "Review hints are not confirmed vulnerabilities."))
        .append("</p></body></html>")
        .toString();
  }

  private static String renderEmpty(UiPalette palette) {
    return "<html><body bgcolor='"
        + UiPalette.hex(palette.surface())
        + "' text='"
        + UiPalette.hex(palette.muted())
        + "'><p>Select a transaction to see its triage result: suggested family, available"
        + " tests and review hints.</p></body></html>";
  }

  private static String domainTable(String domain, String title, UiPalette palette) {
    Color ink =
        switch (domain == null ? "" : domain) {
          case "authentication" -> palette.rag();
          case "authorization" -> palette.evidence();
          default -> palette.accent();
        };
    return "<table cellpadding='7' cellspacing='0' width='100%' bgcolor='"
        + UiPalette.hex(palette.tint(ink))
        + "'><tr><td>"
        + bold(ink, title);
  }

  private static String statusChip(String status, UiPalette palette) {
    Color ink =
        switch (status == null ? "" : status) {
          case "supported_now" -> palette.success();
          case "triage_only" -> palette.warning();
          default -> palette.muted();
        };
    return bold(ink, "[" + escape(SecurityTestDialog.statusLabel(status)) + "]");
  }

  private static String confidenceChip(String confidence, UiPalette palette) {
    String plain = confidence == null ? "" : confidence.toLowerCase(java.util.Locale.ROOT);
    Color ink =
        plain.contains("high")
            ? palette.success()
            : plain.contains("medium") ? palette.warning() : palette.muted();
    return bold(ink, label(confidence));
  }

  private static String colored(Color color, String html) {
    return "<font color='" + UiPalette.hex(color) + "'>" + html + "</font>";
  }

  private static String bold(Color color, String html) {
    return "<b>" + colored(color, html) + "</b>";
  }

  private static String label(String value) {
    if (value == null || value.isEmpty()) return "Unknown";
    String plain = value.replace('_', ' ').toLowerCase(java.util.Locale.ROOT);
    return escape(plain.substring(0, 1).toUpperCase(java.util.Locale.ROOT) + plain.substring(1));
  }

  private static String escape(String value) {
    if (value == null) return "";
    return value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }
}

package ui;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;
import model.AnalysisJob;
import model.AnalysisStatus;
import model.ReviewHint;

/** Presents backend triage as review guidance; detection rules remain in the backend. */
public final class BugBoundaryPanel extends JPanel {
  private final JTextPane content = new JTextPane();
  private final JButton retryTriage = new JButton("Retry Triage");
  private final JButton chooseTest = new JButton("Run Security Test...");
  private final JButton retryXss = new JButton("Retry XSS");
  private final JButton retryAuthentication = new JButton("Retry Authentication Logic");
  private Consumer<JobAction> listener = ignored -> {};
  private Runnable chooseTestListener = () -> {};
  private String summary = "";

  public BugBoundaryPanel() {
    super(new BorderLayout(8, 8));
    content.setContentType("text/html");
    content.setEditable(false);
    content.setOpaque(true);
    content.setBackground(UiPalette.SURFACE);
    content.setForeground(UiPalette.TEXT);
    content.setMargin(new java.awt.Insets(10, 12, 10, 12));
    add(new JScrollPane(content), BorderLayout.CENTER);
    var actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
    for (var button : List.of(retryTriage, chooseTest, retryXss, retryAuthentication))
      actions.add(button);
    retryTriage.addActionListener(ignored -> listener.accept(JobAction.RETRY_TRIAGE));
    chooseTest.addActionListener(ignored -> chooseTestListener.run());
    retryXss.addActionListener(ignored -> listener.accept(JobAction.RETRY_XSS));
    retryAuthentication.addActionListener(
        ignored -> listener.accept(JobAction.RETRY_AUTHENTICATION_LOGIC));
    add(actions, BorderLayout.SOUTH);
    showJob(null);
  }

  public void setActionListener(Consumer<JobAction> listener) {
    this.listener = listener;
  }

  public void setChooseTestListener(Runnable listener) {
    chooseTestListener = listener;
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
    String suggestedFamily =
        boundary == null || boundary.suggestedFamily() == null
            ? "No strong suggestion"
            : SecurityTestDialog.familyLabel(boundary.suggestedFamily());
    boolean mayChoose =
        job != null
            && (job.status() == AnalysisStatus.WAITING_CONFIRMATION
                || job.status() == AnalysisStatus.TRIAGE_FAILED);
    retryTriage.setEnabled(
        job != null && job.status() == AnalysisStatus.TRIAGE_FAILED && job.transaction() != null);
    chooseTest.setEnabled(mayChoose && SecurityTestDialog.isSecurityTestRunnable(job));
    chooseTest.setToolTipText(
        hasResponse
            ? "Choose an available security test"
            : "Capture a response before XSS analysis");
    retryXss.setVisible(job != null && job.status() == AnalysisStatus.XSS_FAILED);
    retryXss.setEnabled(job != null && job.status() == AnalysisStatus.XSS_FAILED && hasResponse);
    boolean authFailed = job != null && job.status() == AnalysisStatus.AUTHENTICATION_FAILED;
    retryAuthentication.setVisible(authFailed);
    retryAuthentication.setEnabled(authFailed && hasResponse);

    if (job == null) {
      summary = "Select an analysis job to view Security Test Planner. Mockup preview is active.";
      content.setText(WorkspacePreview.PLANNER);
      content.setCaretPosition(0);
      retryTriage.setVisible(false);
      retryXss.setVisible(false);
      retryAuthentication.setVisible(false);
      chooseTest.setVisible(true);
      chooseTest.setEnabled(true);
      return;
    }
    String mode = triage == null ? "unknown" : triage.backendCapabilities().analyzerMode();
    StringBuilder out =
        new StringBuilder(
            "<html><body style='font-family:sans-serif;padding:8px;background:#20252d;color:#d7dde7'>");
    out.append("<h2><font color='#8fb6d9'>Security Test Planner</font></h2>");
    out.append("<p><b><font color='#8fb6d9'>Backend analyzer mode:</font></b> ")
        .append("<font color='#d7dde7'><b>")
        .append(escape(mode))
        .append("</b></font>");
    out.append("<br><b><font color='#8fb6d9'>Status:</font></b> ")
        .append("<font color='#d7dde7'><b>")
        .append(escape(job.status().toString().replace('_', ' ')))
        .append("</b></font>");
    if (job.status() == AnalysisStatus.WAITING_CONFIRMATION)
      out.append("<br><font color='#8fbf9f'>Triage finished. Choose a security test.</font>");
    out.append("<br><b><font color='#8fb6d9'>Primary suggestion:</font></b> ")
        .append("<font color='#d1b27a'><b>")
        .append(escape(suggestedFamily))
        .append("</b></font></p>");
    if (!hasResponse)
      out.append(
          "<p><b><font color='#dc9999'>Response missing.</font></b> Capture a response before XSS analysis.</p>");
    if (job.triageError() != null)
      out.append("<p><b><font color='#dc9999'>Triage failed:</font></b> ")
          .append(escape(job.triageError()))
          .append("</p>");
    if (job.authenticationError() != null)
      out.append("<p><b><font color='#dc9999'>Authentication failed:</font></b> ")
          .append(escape(job.authenticationError()))
          .append("</p>");

    out.append("<h3><font color='#8fb6d9'>Available tests and planned reviews</font></h3>");
    if (triage == null) out.append("<p>Family catalog will appear after triage.</p>");
    else {
      for (String domain : List.of("injection", "authentication", "authorization")) {
        out.append("<table cellpadding='8' cellspacing='0' width='100%' bgcolor='")
            .append(domainColor(domain))
            .append("'><tr><td><b><font color='")
            .append(domainInk(domain))
            .append("'>")
            .append(label(domain))
            .append("</font></b><br>");
        for (var family : triage.familyCatalog()) {
          if (domain.equals(family.domain())) {
            out.append("<font color='#d7dde7'><b>")
                .append(escape(SecurityTestDialog.familyLabel(family.family())))
                .append("</b></font>&nbsp;&nbsp;")
                .append(statusChip(family.supportStatus()))
                .append("<br>");
          }
        }
        out.append("</td></tr></table><br>");
      }
    }

    out.append("<h3><font color='#8fb6d9'>Review hints</font></h3>");
    if (boundary == null || boundary.reviewHints().isEmpty())
      out.append("<p>No review hint from the captured data.</p>");
    else
      for (ReviewHint hint : boundary.reviewHints()) {
        out.append("<table cellpadding='8' cellspacing='0' width='100%' bgcolor='")
            .append(domainColor(hint.domain()))
            .append("'><tr><td><b><font color='")
            .append(domainInk(hint.domain()))
            .append("'>")
            .append(label(hint.domain()))
            .append(" / ")
            .append(escape(SecurityTestDialog.familyLabel(hint.family())))
            .append("</font></b>&nbsp;&nbsp;")
            .append(statusChip(hint.supportStatus()))
            .append("<br><font color='#d7dde7'><b>Confidence:</b></font> ")
            .append(confidenceChip(hint.confidence()))
            .append("<br><font color='#d7dde7'><b>Reason:</b> ")
            .append(escape(hint.reason()))
            .append("</font>");
        if (!hint.evidenceIds().isEmpty())
          out.append("<br><b><font color='#7fc4c9'>Evidence:</font></b> ")
              .append(escape(String.join(", ", hint.evidenceIds())));
        out.append("</td></tr></table><br>");
      }
    if (boundary != null) {
      out.append("<h3><font color='#7fc4c9'>Evidence</font></h3>");
      if (boundary.evidence().isEmpty()) out.append("<p>No evidence reference.</p>");
      for (var item : boundary.evidence())
        out.append("<p><b><font color='#7fc4c9'>")
            .append(escape(item.id()))
            .append("</font></b> <font color='#d7dde7'>— ")
            .append(escape(item.description()))
            .append("</font></p>");
    }
    if (job.xssError() != null)
      out.append("<p><b><font color='#dc9999'>XSS analysis failed:</font></b> ")
          .append(escape(job.xssError()))
          .append("</p>");
    out.append(
        "<p><b><font color='#98a2b3'>Review hints are not confirmed vulnerabilities.</font></b></p></body></html>");
    summary = "Backend analyzer mode: " + mode + "; suggested: " + suggestedFamily;
    content.setText(out.toString());
    content.setCaretPosition(0);
  }

  void showMockSelection(String family) {
    summary = "Mockup selection: " + family;
    WorkspacePreview.showPlannerMessage(
        content,
        "Security test selected",
        family + " chosen from the preview Security Test dialog.");
  }

  private static String domainColor(String domain) {
    return switch (domain == null ? "" : domain) {
      case "authentication" -> "#2e2939";
      case "authorization" -> "#223331";
      default -> "#243347";
    };
  }

  private static String domainInk(String domain) {
    return switch (domain == null ? "" : domain) {
      case "authentication" -> "#b6a4cf";
      case "authorization" -> "#8fc7c2";
      default -> "#9ec0df";
    };
  }

  private static String statusChip(String status) {
    String color =
        switch (status == null ? "" : status) {
          case "supported_now" -> "#8fbf9f";
          case "triage_only" -> "#d1b27a";
          case "future" -> "#98a2b3";
          default -> "#98a2b3";
        };
    return "<font color='"
        + color
        + "'><b>["
        + escape(SecurityTestDialog.statusLabel(status))
        + "]</b></font>";
  }

  private static String confidenceChip(String confidence) {
    String plain = confidence == null ? "" : confidence.toLowerCase(java.util.Locale.ROOT);
    String color =
        plain.contains("high") ? "#8fbf9f" : plain.contains("medium") ? "#d1b27a" : "#98a2b3";
    return "<font color='" + color + "'><b>" + label(confidence) + "</b></font>";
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

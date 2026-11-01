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
  private Consumer<JobAction> listener = ignored -> {};
  private Runnable chooseTestListener = () -> {};
  private String summary = "";

  public BugBoundaryPanel() {
    super(new BorderLayout(8, 8));
    content.setContentType("text/html");
    content.setEditable(false);
    add(new JScrollPane(content), BorderLayout.CENTER);
    var actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
    for (var button : List.of(retryTriage, chooseTest, retryXss)) actions.add(button);
    retryTriage.addActionListener(ignored -> listener.accept(JobAction.RETRY_TRIAGE));
    chooseTest.addActionListener(ignored -> chooseTestListener.run());
    retryXss.addActionListener(ignored -> listener.accept(JobAction.RETRY_XSS));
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
    boolean suggested = boundary != null && boundary.actions().runXssAnalysis().enabled();
    boolean mayChoose =
        job != null
            && (job.status() == AnalysisStatus.WAITING_CONFIRMATION
                || job.status() == AnalysisStatus.TRIAGE_FAILED);
    retryTriage.setEnabled(
        job != null && job.status() == AnalysisStatus.TRIAGE_FAILED && job.transaction() != null);
    chooseTest.setEnabled(mayChoose && SecurityTestDialog.hasRunnableTest(job));
    chooseTest.setToolTipText(
        hasResponse
            ? "Choose an available security test"
            : "Capture a response before XSS analysis");
    retryXss.setVisible(job != null && job.status() == AnalysisStatus.XSS_FAILED);
    retryXss.setEnabled(job != null && job.status() == AnalysisStatus.XSS_FAILED && hasResponse);

    if (job == null) {
      summary = "Select an analysis job to view Security Test Planner.";
      content.setText(
          "<html><body style='font-family:sans-serif;padding:8px'>" + summary + "</body></html>");
      return;
    }
    String mode = triage == null ? "unknown" : triage.backendCapabilities().analyzerMode();
    StringBuilder out =
        new StringBuilder("<html><body style='font-family:sans-serif;padding:8px'>");
    out.append("<h2>Security Test Planner</h2><p><b>Backend analyzer mode:</b> ")
        .append(escape(mode));
    out.append("<br><b>Status:</b> ").append(escape(job.status().toString().replace('_', ' ')));
    out.append("<br><b>Primary suggestion:</b> ")
        .append(suggested ? "XSS" : "No strong XSS suggestion")
        .append("</p>");
    if (!hasResponse)
      out.append("<p><b>Response missing.</b> Capture a response before XSS analysis.</p>");
    if (job.triageError() != null)
      out.append("<p><b>Triage failed:</b> ").append(escape(job.triageError())).append("</p>");

    out.append("<h3>Available tests and planned reviews</h3>");
    if (triage == null) out.append("<p>Family catalog will appear after triage.</p>");
    else {
      for (String domain : List.of("injection", "authentication", "authorization")) {
        out.append("<p><b>").append(label(domain)).append("</b><br>");
        for (var family : triage.familyCatalog()) {
          if (domain.equals(family.domain())) {
            out.append(escape(SecurityTestDialog.familyLabel(family.family())))
                .append(" &nbsp; [")
                .append(escape(SecurityTestDialog.statusLabel(family.supportStatus())))
                .append("]<br>");
          }
        }
        out.append("</p>");
      }
    }

    out.append("<h3>Review hints</h3>");
    if (boundary == null || boundary.reviewHints().isEmpty())
      out.append("<p>No review hint from the captured data.</p>");
    else
      for (ReviewHint hint : boundary.reviewHints()) {
        out.append("<div style='border:1px solid #aaa;padding:7px;margin:5px 0'>")
            .append("<b>")
            .append(label(hint.domain()))
            .append(" / ")
            .append(escape(SecurityTestDialog.familyLabel(hint.family())))
            .append("</b> &nbsp; [")
            .append(escape(SecurityTestDialog.statusLabel(hint.supportStatus())))
            .append("]")
            .append("<br>Confidence: ")
            .append(label(hint.confidence()))
            .append("<br>Reason: ")
            .append(escape(hint.reason()));
        if (!hint.evidenceIds().isEmpty())
          out.append("<br>Evidence: ").append(escape(String.join(", ", hint.evidenceIds())));
        out.append("</div>");
      }
    if (boundary != null) {
      out.append("<h3>Evidence</h3>");
      if (boundary.evidence().isEmpty()) out.append("<p>No evidence reference.</p>");
      for (var item : boundary.evidence())
        out.append("<p><b>")
            .append(escape(item.id()))
            .append("</b> — ")
            .append(escape(item.description()))
            .append("</p>");
    }
    if (job.xssError() != null)
      out.append("<p><b>XSS analysis failed:</b> ").append(escape(job.xssError())).append("</p>");
    out.append("<p><i>Review hints are not confirmed vulnerabilities.</i></p></body></html>");
    summary = "Backend analyzer mode: " + mode + "; XSS suggested: " + suggested;
    content.setText(out.toString());
    content.setCaretPosition(0);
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

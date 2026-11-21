package ui;

import java.awt.BorderLayout;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;

/** Styled text keeps captured evidence from being interpreted as HTML. */
public final class FindingDetailPanel extends JPanel {
  private final JTextPane text =
      new JTextPane() {
        @Override
        public boolean getScrollableTracksViewportWidth() {
          return true;
        }
      };

  public FindingDetailPanel() {
    super(new BorderLayout());
    text.setEditable(false);
    add(new JScrollPane(text), BorderLayout.CENTER);
    showFinding(null);
  }

  public void showFinding(FindingTableModel.Row row) {
    showFinding(row, null, null);
  }

  public void showFinding(FindingTableModel.Row row, String request, String response) {
    FindingTableModel.requireEdt();
    if (row == null) {
      WorkspacePreview.showAnalysis(text);
      return;
    }
    var finding = row.finding();
    StringBuilder detail =
        new StringBuilder()
            .append("Method: ")
            .append(row.method())
            .append("\nURL: ")
            .append(row.url())
            .append("\n\nWeakness: ")
            .append(finding.weakness())
            .append("\nSeverity: ")
            .append(finding.severity())
            .append("\nAssessment confidence (not exploit probability): ")
            .append(finding.confidence())
            .append("\nCWE: ")
            .append(finding.cwe() == null ? "—" : finding.cwe())
            .append("\n\nEvidence:\n");
    if (finding.evidence().isEmpty()) detail.append("No evidence provided.\n");
    for (var evidence : finding.evidence()) {
      detail
          .append(evidence.location())
          .append("\n")
          .append(EvidenceText.present(evidence.description(), response))
          .append("\n\n");
    }
    String script = EvidenceText.searchScript(request, response);
    if (script != null && !detail.toString().contains(script)) {
      detail.append("Script source and sink:\n").append(script).append("\n\n");
    }
    detail
        .append("\nExplanation:\n")
        .append(EvidenceText.sentences(finding.explanation()))
        .append("\n\nRecommendation:\n")
        .append(EvidenceText.sentences(finding.recommendation()));
    ColoredText.show(text, detail.toString());
  }

  String detailText() {
    return text.getText();
  }

  public void showMessage(String message) {
    FindingTableModel.requireEdt();
    ColoredText.show(text, message);
  }
}

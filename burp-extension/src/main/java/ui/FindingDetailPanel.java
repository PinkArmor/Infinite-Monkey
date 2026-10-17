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
    FindingTableModel.requireEdt();
    if (row == null) {
      ColoredText.show(text, "Select a finding to view evidence and details.");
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
      detail.append(evidence.location()).append("\n").append(evidence.description()).append("\n\n");
    }
    detail
        .append("\nExplanation:\n")
        .append(finding.explanation())
        .append("\n\nRecommendation:\n")
        .append(finding.recommendation());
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

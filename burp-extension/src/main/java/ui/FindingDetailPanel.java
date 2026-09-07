package ui;

import java.awt.BorderLayout;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;

/** Plain text rendering keeps captured evidence from being interpreted as HTML. */
public final class FindingDetailPanel extends JPanel {
  private final JTextArea text = new JTextArea();

  public FindingDetailPanel() {
    super(new BorderLayout());
    text.setEditable(false);
    text.setLineWrap(true);
    text.setWrapStyleWord(true);
    add(new JScrollPane(text), BorderLayout.CENTER);
    showFinding(null);
  }

  public void showFinding(FindingTableModel.Row row) {
    FindingTableModel.requireEdt();
    if (row == null) {
      text.setText("Select a finding to view evidence and details.");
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
            .append("\nConfidence: ")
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
    text.setText(detail.toString());
    text.setCaretPosition(0);
  }

  String detailText() {
    return text.getText();
  }

  public void showMessage(String message) {
    FindingTableModel.requireEdt();
    text.setText(message);
    text.setCaretPosition(0);
  }
}

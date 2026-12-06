package ui;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;

/**
 * One finding: title, badges and facts on top, evidence and guidance below. The body is styled
 * plain text so captured evidence is never interpreted as HTML.
 */
public final class FindingDetailPanel extends JPanel {
  private final JLabel title = new JLabel();
  private final Chip severityChip = new Chip();
  private final Chip statusChip = new Chip();
  private final FactGrid facts = new FactGrid(2);
  private final JPanel header = new JPanel(new BorderLayout(0, 6));
  private final ThemedTextPane text = new ThemedTextPane();
  private UiPalette palette = UiPalette.LIGHT;
  private FindingPresenter.Detail detail;

  public FindingDetailPanel() {
    super(new BorderLayout());
    title.putClientProperty("html.disable", true);
    var chips = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
    chips.setOpaque(false);
    chips.add(severityChip);
    chips.add(statusChip);
    var heading = new JPanel(new BorderLayout(0, 6));
    heading.setOpaque(false);
    heading.add(title, BorderLayout.NORTH);
    heading.add(chips, BorderLayout.CENTER);
    header.add(heading, BorderLayout.NORTH);
    header.add(facts, BorderLayout.CENTER);
    header.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));
    add(header, BorderLayout.NORTH);
    add(new JScrollPane(text), BorderLayout.CENTER);
    showMessage("Select a transaction to see its analysis.");
  }

  void showDetail(FindingPresenter.Detail detail) {
    FindingTableModel.requireEdt();
    if (detail == null) {
      showMessage("Select a finding to see its details.");
      return;
    }
    if (detail.equals(this.detail)) return;
    this.detail = detail;
    header.setVisible(true);
    renderHeader();
    ColoredText.show(text, detail.body());
  }

  public void showMessage(String message) {
    FindingTableModel.requireEdt();
    detail = null;
    header.setVisible(false);
    ColoredText.show(text, message);
  }

  private void renderHeader() {
    if (detail == null) return;
    title.setText(detail.title());
    title.setToolTipText(JobCells.tip(detail.title()));
    severityChip.showText(
        detail.severity() == null ? null : detail.severity().label() + " severity",
        Tones.severity(palette, detail.severity()),
        palette);
    statusChip.showText(
        detail.status() == null || detail.status() == JobSummary.Verification.NONE
            ? null
            : detail.status().label(),
        Tones.verification(palette, detail.status()),
        palette);
    List<FactGrid.Fact> rows = new ArrayList<>();
    for (var fact : detail.facts()) {
      java.awt.Color ink =
          fact.severity() != null
              ? Tones.severity(palette, fact.severity())
              : fact.verification() != null
                  ? Tones.verification(palette, fact.verification())
                  : null;
      boolean wide = fact.value() != null && fact.value().length() > 48;
      rows.add(new FactGrid.Fact(fact.label(), fact.value(), ink, wide));
    }
    facts.show(rows);
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    this.palette = palette;
    Font display = fonts.display();
    title.setFont(display.deriveFont(Font.BOLD, display.getSize2D() + 1f));
    title.setForeground(palette.text());
    severityChip.setFont(display);
    statusChip.setFont(display);
    header.setBackground(palette.surface());
    facts.applyAppearance(palette, fonts);
    text.applyAppearance(palette, fonts);
    renderHeader();
  }

  /** Title, facts and body as plain text. */
  String detailText() {
    if (detail == null) return text.getText();
    return "Weakness: " + detail.title() + "\n" + facts.text() + "\n" + text.getText();
  }
}

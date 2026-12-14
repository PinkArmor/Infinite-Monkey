package ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.util.List;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import model.TechnologyHint;

/**
 * Technology fingerprints from triage as a table, with the plain HTTP metadata lines below. The
 * backend sends bounded summaries only, never captured header or body values.
 */
final class TechnologyPanel extends JPanel {
  private static final String[] COLUMNS = {
    "Technology", "Category", "Version", "Confidence", "Source", "Version evidence"
  };

  private static final class Model extends AbstractTableModel {
    private List<TechnologyHint> rows = List.of();

    private void show(List<TechnologyHint> next) {
      rows = next;
      fireTableDataChanged();
    }

    @Override
    public int getRowCount() {
      return rows.size();
    }

    @Override
    public int getColumnCount() {
      return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
      return COLUMNS[column];
    }

    @Override
    public Object getValueAt(int row, int column) {
      var item = rows.get(row);
      return switch (column) {
        case 0 -> item.technology();
        case 1 -> item.category();
        case 2 -> version(item);
        case 3 -> item.confidence();
        case 4 -> item.source();
        case 5 ->
            item.versionEvidenceRuleIds() == null
                ? ""
                : String.join(", ", item.versionEvidenceRuleIds());
        default -> throw new IndexOutOfBoundsException(column);
      };
    }
  }

  private final Model model = new Model();
  private final EmptyStateTable table = new EmptyStateTable(model);
  private final JLabel caution =
      new JLabel("Observed HTTP metadata; versions do not prove vulnerable software.");
  private final ThemedTextPane metadata = new ThemedTextPane();
  private final JPanel top = new JPanel(new BorderLayout());
  private List<TechnologyHint> shown;

  TechnologyPanel() {
    super(new BorderLayout());
    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    table.setAutoCreateRowSorter(true);
    table.setFillsViewportHeight(true);
    table.setShowGrid(false);
    table.setIntercellSpacing(new Dimension(0, 0));
    table.setDefaultRenderer(Object.class, new JobCells.Text());
    int[] widths = {220, 180, 110, 110, 110, 320};
    for (int column = 0; column < widths.length; column++)
      table.getColumnModel().getColumn(column).setPreferredWidth(widths[column]);
    caution.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
    top.add(caution, BorderLayout.NORTH);
    top.add(new JScrollPane(table), BorderLayout.CENTER);
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, new JScrollPane(metadata));
    split.setResizeWeight(0.45);
    split.setDividerLocation(200);
    split.setContinuousLayout(true);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);
    showNotice("Select a transaction to view its technology signals.");
  }

  private static String version(TechnologyHint item) {
    if (item.version() != null) return item.version();
    return item.versionState() == null ? "" : item.versionState().toLowerCase(Locale.ROOT);
  }

  /** Empty state with no fingerprints and one explanatory line. */
  void showNotice(String message) {
    FindingTableModel.requireEdt();
    shown = null;
    caution.setVisible(false);
    table.setEmptyState(message, "");
    model.show(List.of());
    ColoredText.show(metadata, "");
  }

  /** A null list means triage has not reported yet; an empty one means nothing was observed. */
  void showTechnologies(List<TechnologyHint> technologies) {
    FindingTableModel.requireEdt();
    if (technologies != null && technologies.equals(shown)) return;
    shown = technologies;
    if (technologies == null) {
      showNotice("Technology fingerprints will appear after triage.");
      return;
    }
    if (technologies.isEmpty()) {
      showNotice("No technology fingerprints observed in this captured transaction.");
      return;
    }
    var fingerprints =
        technologies.stream().filter(item -> !"HTTP_METADATA".equals(item.source())).toList();
    var lines =
        technologies.stream().filter(item -> "HTTP_METADATA".equals(item.source())).toList();
    caution.setVisible(!fingerprints.isEmpty());
    table.setEmptyState("No technology fingerprint identified", "");
    model.show(fingerprints);
    StringBuilder text = new StringBuilder();
    if (!lines.isEmpty()) {
      text.append("HTTP request/response metadata\n\n");
      for (var item : lines) {
        if ("HTTP_SUMMARY_METADATA".equals(item.category()))
          text.append(item.technology()).append("\n\n");
        else text.append("- ").append(item.technology()).append("\n");
      }
    }
    ColoredText.show(metadata, text.toString());
  }

  /** Table rows and metadata lines as plain text, for copying and for tests. */
  String text() {
    StringBuilder out = new StringBuilder();
    if (model.getRowCount() == 0) out.append(table.emptyTitle()).append("\n");
    for (var item : model.rows) {
      out.append(item.technology())
          .append(" | ")
          .append(item.category())
          .append(" | version: ")
          .append(version(item))
          .append(" | fingerprint confidence: ")
          .append(item.confidence())
          .append(" | source: ")
          .append(item.source());
      if (item.versionEvidenceRuleIds() != null && !item.versionEvidenceRuleIds().isEmpty())
        out.append("\nVersion evidence: ").append(String.join(", ", item.versionEvidenceRuleIds()));
      out.append("\n");
    }
    return out.append(metadata.getText()).toString();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    var display = fonts.display();
    table.applyPalette(palette);
    JobCells.styleHeader(table, display);
    table.setRowHeight(getFontMetrics(display).getHeight() + 8);
    top.setBackground(palette.surface());
    caution.setForeground(palette.muted());
    metadata.applyAppearance(palette, fonts);
  }
}

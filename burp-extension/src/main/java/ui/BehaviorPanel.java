package ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;
import model.BehaviorObservation;
import model.InputSurface;
import model.PreliminaryRun;
import model.ProbeExchange;
import model.TestRecommendation;

/**
 * What the preliminary test observed and which security tests follow from it. Observations are
 * behaviour the endpoint showed, each tied to the requests that produced it; they are not findings.
 * The recommendation list ranks every test family and gives the reason, and the user can still run
 * any test regardless of its rank.
 */
final class BehaviorPanel extends JPanel {
  private static final String[] OBSERVATION_COLUMNS = {
    "ID", "Input", "Behavior", "Strength", "Points to", "Summary"
  };
  private static final String[] RECOMMENDATION_COLUMNS = {
    "Security test", "Priority", "Reason", "Still needed"
  };

  private final class ObservationModel extends AbstractTableModel {
    private List<BehaviorObservation> rows = List.of();

    @Override
    public int getRowCount() {
      return rows.size();
    }

    @Override
    public int getColumnCount() {
      return OBSERVATION_COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
      return OBSERVATION_COLUMNS[column];
    }

    @Override
    public Object getValueAt(int row, int column) {
      var item = rows.get(row);
      return switch (column) {
        case 0 -> item.observationId();
        case 1 -> PreliminaryPanel.inputLabel(surface, item.inputId());
        case 2 -> kindLabel(item.kind());
        case 3 -> strengthLabel(item.strength());
        case 4 -> families(item.possibleFamilies());
        case 5 -> item.summary() == null ? "" : item.summary();
        default -> throw new IndexOutOfBoundsException(column);
      };
    }
  }

  private final class RecommendationModel extends AbstractTableModel {
    private List<TestRecommendation> rows = List.of();

    @Override
    public int getRowCount() {
      return rows.size();
    }

    @Override
    public int getColumnCount() {
      return RECOMMENDATION_COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
      return RECOMMENDATION_COLUMNS[column];
    }

    @Override
    public Object getValueAt(int row, int column) {
      var item = rows.get(row);
      return switch (column) {
        case 0 -> SecurityTestDialog.familyLabel(item.family());
        case 1 -> priorityLabel(item.priority());
        case 2 -> item.reason() == null ? "" : item.reason();
        case 3 ->
            item.requiredContext() == null || item.requiredContext().isEmpty()
                ? ""
                : String.join("; ", item.requiredContext());
        default -> throw new IndexOutOfBoundsException(column);
      };
    }
  }

  private final ObservationModel observationModel = new ObservationModel();
  private final EmptyStateTable observationTable = new EmptyStateTable(observationModel);
  private final RecommendationModel recommendationModel = new RecommendationModel();
  private final EmptyStateTable recommendationTable = new EmptyStateTable(recommendationModel);
  private final ThemedTextPane detail = new ThemedTextPane();
  private final JLabel observationTitle = new JLabel("Observations");
  private final JLabel recommendationTitle = new JLabel("Recommended Security Tests");
  private final JLabel note = new JLabel(" ");
  private final JButton chooseButton = new JButton("Run Recommended Tests...");
  private final JPanel observationHeader = new JPanel(new BorderLayout());
  private final JPanel recommendationHeader = new JPanel(new BorderLayout(10, 0));
  private final JobCells.Toned strengthCell =
      new JobCells.Toned("") {
        @Override
        protected Color ink(UiPalette palette, JTable table, Object value, int row) {
          var item = observationModel.rows.get(table.convertRowIndexToModel(row));
          return strengthInk(palette, item.strength());
        }
      };
  private final JobCells.Toned priorityCell =
      new JobCells.Toned("") {
        @Override
        protected Color ink(UiPalette palette, JTable table, Object value, int row) {
          var item = recommendationModel.rows.get(table.convertRowIndexToModel(row));
          return priorityInk(palette, item.priority());
        }
      };
  private Runnable chooseListener = () -> {};
  private InputSurface surface;
  private PreliminaryRun run;
  private String shownJobId;

  BehaviorPanel() {
    super(new BorderLayout());
    for (EmptyStateTable table : List.of(observationTable, recommendationTable)) {
      table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
      table.setFillsViewportHeight(true);
      table.setShowGrid(false);
      table.setIntercellSpacing(new Dimension(0, 0));
      table.setDefaultRenderer(Object.class, new JobCells.Text());
    }
    observationTable.getColumnModel().getColumn(3).setCellRenderer(strengthCell);
    recommendationTable.getColumnModel().getColumn(1).setCellRenderer(priorityCell);
    int[] observationWidths = {58, 140, 140, 84, 130, 420};
    int[] observationMinimums = {52, 110, 124, 78, 100, 120};
    for (int column = 0; column < observationWidths.length; column++) {
      var item = observationTable.getColumnModel().getColumn(column);
      item.setPreferredWidth(observationWidths[column]);
      item.setMinWidth(observationMinimums[column]);
    }
    int[] recommendationWidths = {230, 150, 560, 320};
    for (int column = 0; column < recommendationWidths.length; column++)
      recommendationTable
          .getColumnModel()
          .getColumn(column)
          .setPreferredWidth(recommendationWidths[column]);
    observationTable
        .getSelectionModel()
        .addListSelectionListener(
            event -> {
              if (!event.getValueIsAdjusting()) showSelected();
            });
    chooseButton.setToolTipText(
        "Opens the test chooser with the recommended tests ticked; nothing runs before you"
            + " confirm there");
    chooseButton.addActionListener(ignored -> chooseListener.run());

    observationHeader.setBorder(BorderFactory.createEmptyBorder(8, 12, 4, 12));
    observationHeader.add(observationTitle, BorderLayout.WEST);
    observationHeader.add(note, BorderLayout.SOUTH);
    var observations = new JPanel(new BorderLayout());
    observations.add(observationHeader, BorderLayout.NORTH);
    var observationSplit =
        new JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            new JScrollPane(observationTable),
            new JScrollPane(detail));
    observationSplit.setResizeWeight(0.66);
    observationSplit.setContinuousLayout(true);
    observationSplit.setBorder(null);
    observations.add(observationSplit, BorderLayout.CENTER);

    recommendationHeader.setBorder(BorderFactory.createEmptyBorder(6, 12, 4, 12));
    recommendationHeader.add(recommendationTitle, BorderLayout.WEST);
    var buttonHolder = new JPanel(new BorderLayout());
    buttonHolder.setOpaque(false);
    buttonHolder.add(chooseButton, BorderLayout.EAST);
    recommendationHeader.add(buttonHolder, BorderLayout.CENTER);
    var recommendations = new JPanel(new BorderLayout());
    recommendations.add(recommendationHeader, BorderLayout.NORTH);
    recommendations.add(new JScrollPane(recommendationTable), BorderLayout.CENTER);

    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, observations, recommendations);
    split.setResizeWeight(0.5);
    split.setDividerLocation(230);
    split.setContinuousLayout(true);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);
    showJob(null);
  }

  void setChooseListener(Runnable listener) {
    chooseListener = listener;
  }

  void showJob(AnalysisJob job) {
    FindingTableModel.requireEdt();
    var state = job == null ? null : job.preliminary();
    surface = state == null ? null : state.surface();
    run = state == null ? null : state.run();
    boolean finished = run != null && run.terminal();
    List<BehaviorObservation> observations =
        finished && run.observations() != null ? run.observations() : List.of();
    List<TestRecommendation> recommendations =
        finished && run.recommendations() != null ? run.recommendations() : List.of();
    String empty =
        job == null
            ? "No transaction selected"
            : run == null
                ? "No preliminary test has run for this transaction"
                : finished ? "The preliminary test recorded no observation" : "The test is running";
    String hint =
        job == null
            ? ""
            : run == null
                ? "Run it from the Preliminary Test tab, or go straight to Run Security Test..."
                : finished
                    ? "Nothing the endpoint did differed from its baseline."
                    : "Observations appear when the run finishes.";
    observationTable.setEmptyState(empty, hint);
    recommendationTable.setEmptyState(
        job == null ? "No transaction selected" : "No recommendation yet",
        job == null ? "" : "Recommendations are derived from the observations of a finished run.");
    note.setText(
        finished
            ? "An observation records behaviour, not a vulnerability. "
                + observations.size()
                + (observations.size() == 1 ? " observation" : " observations")
                + " from "
                + run.requestBudgetUsed()
                + " requests."
            : " ");
    chooseButton.setEnabled(job != null && SecurityTestDialog.isSecurityTestRunnable(job));
    boolean sameJob = job != null && job.id().equals(shownJobId);
    int keep = sameJob ? observationTable.getSelectedRow() : -1;
    shownJobId = job == null ? null : job.id();
    if (!recommendations.equals(recommendationModel.rows)) {
      recommendationModel.rows = List.copyOf(recommendations);
      recommendationModel.fireTableDataChanged();
    }
    if (sameJob && observations.equals(observationModel.rows)) return;
    observationModel.rows = List.copyOf(observations);
    observationModel.fireTableDataChanged();
    if (observations.isEmpty()) {
      ColoredText.show(detail, "");
      return;
    }
    int select = keep >= 0 && keep < observations.size() ? keep : 0;
    observationTable.setRowSelectionInterval(select, select);
  }

  private void showSelected() {
    int view = observationTable.getSelectedRow();
    if (view < 0 || view >= observationModel.rows.size()) return;
    var item = observationModel.rows.get(observationTable.convertRowIndexToModel(view));
    StringBuilder out = new StringBuilder();
    out.append("Observation: ").append(text(item.observationId())).append('\n');
    out.append("Input: ").append(PreliminaryPanel.inputLabel(surface, item.inputId())).append('\n');
    out.append("Behavior: ").append(kindLabel(item.kind())).append('\n');
    out.append("Evidence strength: ").append(strengthLabel(item.strength())).append('\n');
    out.append("Points to: ").append(families(item.possibleFamilies())).append("\n\n");
    if (item.summary() != null && !item.summary().isBlank())
      out.append(item.summary().strip()).append('\n');
    if (item.detail() != null && !item.detail().isBlank())
      out.append(item.detail().strip()).append('\n');
    List<ProbeExchange> exchanges = referenced(item);
    if (!exchanges.isEmpty()) {
      out.append("\nRequests:\n");
      for (var exchange : exchanges)
        out.append("#")
            .append(exchange.number())
            .append("  ")
            .append(text(exchange.requestLine()))
            .append("  ->  ")
            .append(exchange.statusCode() == null ? "no response" : "HTTP " + exchange.statusCode())
            .append('\n');
    }
    if (item.evidenceExcerpt() != null && !item.evidenceExcerpt().isBlank())
      out.append("\nEvidence:\n").append(item.evidenceExcerpt().strip()).append('\n');
    if (item.limitations() != null && !item.limitations().isEmpty()) {
      out.append("\nLimitations:\n");
      for (String limitation : item.limitations()) out.append("- ").append(limitation).append('\n');
    }
    ColoredText.show(detail, out.toString());
  }

  private List<ProbeExchange> referenced(BehaviorObservation item) {
    List<ProbeExchange> out = new ArrayList<>();
    if (run == null || run.exchanges() == null || item.exchangeNumbers() == null) return out;
    for (var exchange : run.exchanges())
      if (item.exchangeNumbers().contains(exchange.number())) out.add(exchange);
    return out;
  }

  private static String text(String value) {
    return value == null ? "" : value;
  }

  private static String families(List<String> keys) {
    if (keys == null || keys.isEmpty()) return "—";
    List<String> labels = new ArrayList<>();
    for (String key : keys) labels.add(SecurityTestDialog.familyLabel(key));
    return String.join(", ", labels);
  }

  static String kindLabel(String kind) {
    if (kind == null) return "";
    return switch (kind) {
      case "reflection" -> "Reflection";
      case "transformation" -> "Transformation";
      case "error_signature" -> "Error signature";
      case "status_differential" -> "Status differential";
      case "content_differential" -> "Content differential";
      case "timing_differential" -> "Timing differential";
      case "state_differential" -> "State differential";
      case "type_validation" -> "Type validation";
      case "boundary" -> "Input boundary";
      case "expression_evaluated" -> "Expression evaluated";
      case "no_reaction" -> "No reaction";
      default -> kind.replace('_', ' ');
    };
  }

  static String strengthLabel(String strength) {
    if (strength == null || strength.isBlank()) return "";
    return Character.toUpperCase(strength.charAt(0))
        + strength.substring(1).toLowerCase(Locale.ROOT);
  }

  static String priorityLabel(String priority) {
    if (priority == null) return "";
    return switch (priority) {
      case "recommended" -> "Recommended";
      case "low_priority" -> "Low priority";
      case "insufficient_evidence" -> "Insufficient evidence";
      case "context_required" -> "Context required";
      case "unsupported" -> "Unsupported";
      default -> priority.replace('_', ' ');
    };
  }

  private static Color strengthInk(UiPalette palette, String strength) {
    if ("strong".equals(strength)) return palette.danger();
    if ("moderate".equals(strength)) return palette.warning();
    return palette.muted();
  }

  private static Color priorityInk(UiPalette palette, String priority) {
    if ("recommended".equals(priority)) return palette.warning();
    if ("low_priority".equals(priority)) return palette.accent();
    return palette.muted();
  }

  int observationCount() {
    return observationModel.getRowCount();
  }

  String recommendationsText() {
    StringBuilder out = new StringBuilder();
    for (int row = 0; row < recommendationModel.getRowCount(); row++) {
      for (int column = 0; column < recommendationModel.getColumnCount(); column++)
        out.append(column == 0 ? "" : " | ").append(recommendationModel.getValueAt(row, column));
      out.append('\n');
    }
    return out.toString();
  }

  String detailText() {
    return detail.getText();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    Font display = fonts.display();
    for (EmptyStateTable table : List.of(observationTable, recommendationTable)) {
      table.applyPalette(palette);
      JobCells.styleHeader(table, display);
      table.setRowHeight(getFontMetrics(display).getHeight() + 8);
    }
    strengthCell.applyPalette(palette);
    priorityCell.applyPalette(palette);
    observationTitle.setFont(display.deriveFont(Font.BOLD));
    recommendationTitle.setFont(display.deriveFont(Font.BOLD));
    note.setForeground(palette.muted());
    observationHeader.setBackground(palette.background());
    recommendationHeader.setBackground(palette.background());
    detail.applyAppearance(palette, fonts);
  }
}

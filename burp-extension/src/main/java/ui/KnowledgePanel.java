package ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;
import model.AuthenticationSource;

/**
 * Knowledge notes the backend retrieved for the selected transaction and, once an active plan
 * exists, which of them the model cited. Scores are shown exactly as the backend returned them.
 */
final class KnowledgePanel extends JPanel {
  private static final String[] COLUMNS = {
    "Rank", "Note ID", "Category", "Score", "Stage", "Cited by model", "Source"
  };

  private record Note(
      int rank, AuthenticationSource source, String stage, String cited, String citedDetail) {}

  private final class Model extends AbstractTableModel {
    private List<Note> notes = List.of();

    private void show(List<Note> next) {
      notes = next;
      fireTableDataChanged();
    }

    @Override
    public int getRowCount() {
      return notes.size();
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
    public Class<?> getColumnClass(int column) {
      return column == 0 ? Integer.class : column == 3 ? Double.class : String.class;
    }

    @Override
    public Object getValueAt(int row, int column) {
      var note = notes.get(row);
      return switch (column) {
        case 0 -> note.rank();
        case 1 -> note.source().logicId();
        case 2 -> note.source().category();
        case 3 -> note.source().score();
        case 4 -> note.stage();
        case 5 -> note.cited();
        case 6 -> note.source().sourceUrl() == null ? "" : note.source().sourceUrl();
        default -> throw new IndexOutOfBoundsException(column);
      };
    }
  }

  private final Model model = new Model();
  private final EmptyStateTable table = new EmptyStateTable(model);
  private final FactGrid decision = new FactGrid(1);
  private final JPanel decisionPanel = new JPanel(new BorderLayout());
  private final ThemedTextPane detail = new ThemedTextPane();
  private String shownJobId;

  KnowledgePanel() {
    super(new BorderLayout());
    table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    table.setAutoCreateRowSorter(true);
    table.setFillsViewportHeight(true);
    table.setShowGrid(false);
    table.setIntercellSpacing(new Dimension(0, 0));
    table.setDefaultRenderer(Object.class, new JobCells.Text());
    table.setDefaultRenderer(String.class, new JobCells.Text());
    table.setDefaultRenderer(Integer.class, new JobCells.Number(""));
    table.setDefaultRenderer(
        Double.class,
        new JobCells.Number("") {
          @Override
          protected String textFor(Object value) {
            return value instanceof Double score ? String.format(Locale.ROOT, "%.4f", score) : "";
          }
        });
    int[] widths = {50, 160, 220, 70, 130, 110, 420};
    for (int column = 0; column < widths.length; column++)
      table.getColumnModel().getColumn(column).setPreferredWidth(widths[column]);
    table
        .getSelectionModel()
        .addListSelectionListener(
            event -> {
              if (!event.getValueIsAdjusting()) showSelected();
            });
    decisionPanel.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));
    decisionPanel.add(decision, BorderLayout.CENTER);
    var top = new JPanel(new BorderLayout());
    top.add(decisionPanel, BorderLayout.NORTH);
    top.add(new JScrollPane(table), BorderLayout.CENTER);
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, new JScrollPane(detail));
    split.setResizeWeight(0.6);
    split.setDividerLocation(260);
    split.setContinuousLayout(true);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);
    showJob(null);
  }

  void showJob(AnalysisJob job) {
    FindingTableModel.requireEdt();
    List<Note> notes = new ArrayList<>();
    List<FactGrid.Fact> facts = new ArrayList<>();
    String familyRetriever = null;
    if (job != null) {
      var result = job.result();
      if (result != null && result.knowledge() != null && !result.knowledge().isEmpty()) {
        addNotes(
            notes, result.knowledge(), result.probe() == null ? "Analysis" : "Active probe", null);
        familyRetriever = result.knowledgeRetriever();
      }
      if (job.authenticationResult() != null)
        addNotes(notes, job.authenticationResult().sources(), "Passive review", null);
      if (job.authorizationResult() != null)
        addNotes(notes, job.authorizationResult().sources(), "Passive review", null);
      var authentication = job.authenticationActive();
      if (authentication != null && authentication.plan() != null) {
        var plan = authentication.plan();
        addNotes(notes, plan.retrievedSources(), "Active plan", orEmpty(plan.usedLogicIds()));
        addDecision(facts, plan.hypothesis(), plan.decisionReason(), plan.usedLogicIds());
      }
      var authorization = job.authorizationActive();
      if (authorization != null && authorization.plan() != null) {
        var plan = authorization.plan();
        addNotes(notes, plan.retrievedSources(), "Active plan", orEmpty(plan.usedLogicIds()));
        addDecision(facts, plan.hypothesis(), plan.decisionReason(), plan.usedLogicIds());
      }
    }
    if (familyRetriever != null)
      facts.add(
          0,
          FactGrid.Fact.of(
              "Retrieval",
              "The backend looked up the reported weaknesses in the notes of this family ("
                  + familyRetriever
                  + " ranking). No model was involved: the notes explain a finding and name its"
                  + " confirmation step, they do not decide it."));
    else if (!notes.isEmpty())
      facts.add(
          0,
          FactGrid.Fact.of(
              "Retrieval",
              "The backend's FAISS index selected these notes. The model reads them but does"
                  + " not search the index."));
    decision.show(facts);
    decisionPanel.setVisible(!facts.isEmpty());
    table.setEmptyState(
        job == null ? "No transaction selected" : "No retrieved knowledge for this transaction",
        job == null
            ? ""
            : "The backend returns knowledge notes with the family analyzers, the SQL and NoSQL"
                + " probes, sequence analysis, and Authentication and Access Control reviews.");
    boolean sameJob = job != null && job.id().equals(shownJobId);
    int keep = sameJob ? table.getSelectedRow() : -1;
    shownJobId = job == null ? null : job.id();
    if (sameJob && notes.equals(model.notes)) return;
    model.show(notes);
    if (notes.isEmpty()) {
      ColoredText.show(detail, "");
      return;
    }
    int select = keep >= 0 && keep < notes.size() ? keep : 0;
    table.setRowSelectionInterval(select, select);
  }

  private static List<String> orEmpty(List<String> ids) {
    return ids == null ? List.of() : ids;
  }

  /**
   * Adds the notes of one retrieval stage. A note already listed by an earlier stage keeps its row
   * and gains the later stage and the citation flag, so a note is not shown twice.
   */
  private static void addNotes(
      List<Note> notes, List<AuthenticationSource> sources, String stage, List<String> usedIds) {
    if (sources == null) return;
    int rank = 1;
    for (var source : sources) {
      if (source == null) continue;
      boolean used = usedIds != null && usedIds.contains(source.logicId());
      String cited = usedIds == null ? "—" : used ? "Yes" : "No";
      String citedDetail =
          usedIds == null
              ? "Not reported at this stage."
              : used
                  ? "The model cited this note for the active plan."
                  : "Retrieved, but the model did not cite it for the active plan.";
      int existing = -1;
      for (int index = 0; index < notes.size(); index++)
        if (java.util.Objects.equals(notes.get(index).source().logicId(), source.logicId()))
          existing = index;
      if (existing < 0) {
        notes.add(new Note(rank, source, stage, cited, citedDetail));
      } else {
        var first = notes.get(existing);
        notes.set(
            existing,
            new Note(
                first.rank(),
                first.source().mechanism() == null || first.source().mechanism().isBlank()
                    ? source
                    : first.source(),
                first.stage().equalsIgnoreCase(stage)
                    ? first.stage()
                    : first.stage() + ", " + stage.toLowerCase(Locale.ROOT),
                usedIds == null ? first.cited() : cited,
                usedIds == null ? first.citedDetail() : citedDetail));
      }
      rank++;
    }
  }

  private static void addDecision(
      List<FactGrid.Fact> facts, String hypothesis, String reason, List<String> usedIds) {
    if (hypothesis != null && !hypothesis.isBlank())
      facts.add(FactGrid.Fact.of("Model hypothesis", hypothesis));
    if (reason != null && !reason.isBlank()) facts.add(FactGrid.Fact.of("Model decision", reason));
    facts.add(
        FactGrid.Fact.of(
            "Notes cited by the model",
            usedIds == null || usedIds.isEmpty() ? "None reported" : String.join(", ", usedIds)));
  }

  private void showSelected() {
    int view = table.getSelectedRow();
    if (view < 0) return;
    var note = model.notes.get(table.convertRowIndexToModel(view));
    var source = note.source();
    StringBuilder out = new StringBuilder();
    out.append("Note ID: ").append(source.logicId()).append("\n");
    out.append("Category: ").append(source.category()).append("\n");
    out.append("Retrieval rank: ").append(note.rank()).append("\n");
    out.append("Retrieved for: ").append(note.stage());
    out.append("\nRetrieval score: ").append(source.score()).append("\n");
    out.append("Cited by model: ").append(note.citedDetail()).append("\n");
    out.append("Source: ")
        .append(
            source.sourceUrl() == null || source.sourceUrl().isBlank()
                ? "not provided"
                : source.sourceUrl())
        // A family note is one section of a note file; a logic note is its mechanism.
        .append(
            source.logicId() != null && source.logicId().contains("#")
                ? "\n\nNote text:\n"
                : "\n\nMechanism:\n")
        .append(
            source.mechanism() == null || source.mechanism().isBlank()
                ? "Not provided by the backend for this note."
                : source.mechanism().strip())
        .append("\n");
    ColoredText.show(detail, out.toString());
  }

  int noteCount() {
    return model.getRowCount();
  }

  String detailText() {
    return detail.getText();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    Font display = fonts.display();
    table.applyPalette(palette);
    JobCells.styleHeader(table, display);
    table.setRowHeight(getFontMetrics(display).getHeight() + 8);
    decisionPanel.setBackground(palette.surface());
    decision.applyAppearance(palette, fonts);
    detail.applyAppearance(palette, fonts);
  }
}

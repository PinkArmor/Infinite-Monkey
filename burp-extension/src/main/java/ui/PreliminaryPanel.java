package ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Predicate;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SpinnerNumberModel;
import javax.swing.table.AbstractTableModel;
import model.AnalysisJob;
import model.AnalysisStatus;
import model.InputSurface;
import model.PreliminaryInput;
import model.PreliminaryRun;
import model.PreliminarySelection;
import model.ProbeExchange;
import model.ProbeProfile;

/**
 * Input surface and test configuration of the selected transaction: which inputs to survey, with
 * which probe groups and custom strings, under which request budget; below it, every request a run
 * sent. Mapping the inputs sends nothing. A run starts only from the button here and only after the
 * confirmation dialog, and it never starts from selecting a row or switching tabs.
 */
final class PreliminaryPanel extends JPanel {
  private static final String[] INPUT_COLUMNS = {
    "", "Parameter", "Location", "Value", "Type", "Note"
  };
  private static final String[] LOG_COLUMNS = {
    "#", "Input", "Probe", "Sent value", "Status", "Length", "Time", "Observation"
  };
  private static final int MAX_CUSTOM = 5;
  private static final int MAX_CUSTOM_LENGTH = 200;

  /** What the user set up for one job; kept while the job stays in the table. */
  private static final class Choice {
    private final Set<String> inputs = new LinkedHashSet<>();
    private final Set<String> profiles = new LinkedHashSet<>();
    private String custom = "";
    private int mode;
    private int budget;
  }

  private final class InputModel extends AbstractTableModel {
    private List<PreliminaryInput> rows = List.of();

    @Override
    public int getRowCount() {
      return rows.size();
    }

    @Override
    public int getColumnCount() {
      return INPUT_COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
      return INPUT_COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
      return column == 0 ? Boolean.class : String.class;
    }

    @Override
    public boolean isCellEditable(int row, int column) {
      return column == 0 && rows.get(row).testable() && editable;
    }

    @Override
    public Object getValueAt(int row, int column) {
      var input = rows.get(row);
      return switch (column) {
        case 0 -> choice != null && choice.inputs.contains(input.inputId());
        case 1 -> input.name();
        case 2 -> locationLabel(input.location());
        case 3 -> input.valuePreview() == null ? "" : input.valuePreview();
        case 4 -> typeLabel(input.dataType());
        case 5 ->
            input.note() != null && !input.note().isBlank()
                ? input.note()
                : input.testable() ? "" : "Listed only; its value cannot be changed yet";
        default -> throw new IndexOutOfBoundsException(column);
      };
    }

    @Override
    public void setValueAt(Object value, int row, int column) {
      if (column != 0 || choice == null) return;
      String id = rows.get(row).inputId();
      if (Boolean.TRUE.equals(value)) choice.inputs.add(id);
      else choice.inputs.remove(id);
      fireTableCellUpdated(row, column);
      refreshEstimate();
    }
  }

  private final class LogModel extends AbstractTableModel {
    private List<ProbeExchange> rows = List.of();

    @Override
    public int getRowCount() {
      return rows.size();
    }

    @Override
    public int getColumnCount() {
      return LOG_COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
      return LOG_COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
      return column == 0 || column == 4 || column == 5 ? Integer.class : String.class;
    }

    @Override
    public Object getValueAt(int row, int column) {
      var exchange = rows.get(row);
      return switch (column) {
        case 0 -> exchange.number();
        case 1 -> inputLabel(surface, exchange.inputId());
        case 2 -> probeLabel(exchange);
        case 3 -> exchange.sentValue() == null ? "" : exchange.sentValue();
        case 4 -> exchange.statusCode();
        case 5 -> exchange.length();
        case 6 -> exchange.responseTimeMs() == null ? "" : exchange.responseTimeMs() + " ms";
        case 7 -> exchange.observation() == null ? "" : exchange.observation();
        default -> throw new IndexOutOfBoundsException(column);
      };
    }
  }

  private final JLabel endpoint = new JLabel(" ");
  private final InputModel inputModel = new InputModel();
  private final EmptyStateTable inputTable = new EmptyStateTable(inputModel);
  private final JPanel profilePanel = new JPanel();
  private final List<JCheckBox> profileBoxes = new ArrayList<>();
  private final JTextArea custom = new JTextArea(2, 24);
  private final JComboBox<String> customMode =
      new JComboBox<>(new String[] {"Append to the original value", "Replace the original value"});
  private final JSpinner budget = new JSpinner(new SpinnerNumberModel(12, 3, 40, 1));
  private final JLabel estimate = new JLabel(" ");
  private final JLabel scope = new JLabel(" ");
  private final JButton runButton = new JButton("Run Preliminary Test");
  private final JButton cancelButton = new JButton("Cancel");
  private final JLabel message = new JLabel(" ");
  private final FactGrid runFacts = new FactGrid(3);
  private final LogModel logModel = new LogModel();
  private final EmptyStateTable logTable = new EmptyStateTable(logModel);
  private final JPanel config = new JPanel(new GridBagLayout());
  private final JPanel header = new JPanel(new BorderLayout());
  private final JLabel inputsTitle = new JLabel("Input Surface & Test Configuration");
  private final JLabel logTitle = new JLabel("Requests sent by the preliminary test");
  private final Map<String, Choice> choices = new HashMap<>();
  private BiConsumer<String, PreliminarySelection> runListener = (id, selection) -> {};
  private Runnable cancelListener = () -> {};
  private volatile Predicate<String> confirmation;
  private UiPalette palette = UiPalette.LIGHT;
  private AnalysisJob job;
  private InputSurface surface;
  private Choice choice;
  private boolean editable;
  private boolean loading;

  PreliminaryPanel() {
    super(new BorderLayout());
    for (EmptyStateTable table : List.of(inputTable, logTable)) {
      table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
      table.setFillsViewportHeight(true);
      table.setShowGrid(false);
      table.setIntercellSpacing(new Dimension(0, 0));
      table.setDefaultRenderer(Object.class, new JobCells.Text());
      table.setDefaultRenderer(String.class, new JobCells.Text());
      table.setDefaultRenderer(Integer.class, new JobCells.Number(""));
    }
    int[] inputWidths = {28, 170, 80, 260, 80, 320};
    for (int column = 0; column < inputWidths.length; column++)
      inputTable.getColumnModel().getColumn(column).setPreferredWidth(inputWidths[column]);
    inputTable.getColumnModel().getColumn(0).setMaxWidth(34);
    int[] logWidths = {36, 150, 190, 240, 56, 64, 64, 520};
    for (int column = 0; column < logWidths.length; column++)
      logTable.getColumnModel().getColumn(column).setPreferredWidth(logWidths[column]);
    logTable.getColumnModel().getColumn(0).setMaxWidth(50);

    profilePanel.setLayout(new BoxLayout(profilePanel, BoxLayout.Y_AXIS));
    profilePanel.setOpaque(false);
    custom.setLineWrap(false);
    custom.putClientProperty("html.disable", true);
    custom.setToolTipText(
        "One test string per line, at most "
            + MAX_CUSTOM
            + " lines. They are sent exactly as typed.");
    custom
        .getDocument()
        .addDocumentListener(
            new javax.swing.event.DocumentListener() {
              @Override
              public void insertUpdate(javax.swing.event.DocumentEvent event) {
                customEdited();
              }

              @Override
              public void removeUpdate(javax.swing.event.DocumentEvent event) {
                customEdited();
              }

              @Override
              public void changedUpdate(javax.swing.event.DocumentEvent event) {
                customEdited();
              }
            });
    customMode.addActionListener(
        ignored -> {
          if (!loading && choice != null) choice.mode = customMode.getSelectedIndex();
        });
    budget.addChangeListener(
        ignored -> {
          if (!loading && choice != null) choice.budget = (Integer) budget.getValue();
          refreshEstimate();
        });
    runButton.setToolTipText(
        "Sends the baseline and the selected probes after a confirmation dialog");
    cancelButton.setToolTipText("Stops the run before its next request");
    runButton.addActionListener(ignored -> run());
    cancelButton.addActionListener(ignored -> cancelListener.run());

    var budgetRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
    budgetRow.setOpaque(false);
    budgetRow.add(budget);
    budgetRow.add(javax.swing.Box.createHorizontalStrut(8));
    budgetRow.add(estimate);
    var customScroll = new JScrollPane(custom);
    customScroll.setPreferredSize(new Dimension(300, 46));
    // The budget comes first so it stays in view when the tab is short; custom input is last.
    var c = new GridBagConstraints();
    c.gridy = 0;
    c.anchor = GridBagConstraints.NORTHWEST;
    c.insets = new Insets(0, 0, 4, 10);
    Object[][] rows = {
      {"Request budget", budgetRow}, {"Probe groups", profilePanel}, {"Custom input", customScroll}
    };
    for (Object[] row : rows) {
      c.gridx = 0;
      c.weightx = 0;
      c.fill = GridBagConstraints.NONE;
      config.add(sectionLabel((String) row[0]), c);
      c.gridx = 1;
      c.weightx = 1;
      c.fill = GridBagConstraints.HORIZONTAL;
      config.add((java.awt.Component) row[1], c);
      c.gridy++;
    }
    config.add(customMode, c);
    c.gridy++;
    c.gridx = 0;
    c.gridwidth = 2;
    c.weighty = 1;
    config.add(message, c);
    config.setBorder(BorderFactory.createEmptyBorder(6, 12, 4, 12));

    // The run buttons sit in the header so they stay visible however the splits are dragged.
    var buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
    buttons.setOpaque(false);
    buttons.add(runButton);
    buttons.add(cancelButton);
    var titles = new JPanel(new BorderLayout());
    titles.setOpaque(false);
    titles.add(inputsTitle, BorderLayout.NORTH);
    titles.add(endpoint, BorderLayout.CENTER);
    titles.add(scope, BorderLayout.SOUTH);
    header.setBorder(BorderFactory.createEmptyBorder(8, 12, 6, 12));
    header.add(titles, BorderLayout.CENTER);
    header.add(buttons, BorderLayout.EAST);
    endpoint.putClientProperty("html.disable", true);
    var configScroll = new JScrollPane(config);
    configScroll.setBorder(null);
    var body =
        new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(inputTable), configScroll);
    body.setResizeWeight(0.55);
    body.setContinuousLayout(true);
    body.setBorder(null);
    var top = new JPanel(new BorderLayout());
    top.add(header, BorderLayout.NORTH);
    top.add(body, BorderLayout.CENTER);

    var logHeader = new JPanel(new BorderLayout());
    logHeader.setBorder(BorderFactory.createEmptyBorder(6, 12, 4, 12));
    logHeader.add(logTitle, BorderLayout.NORTH);
    logHeader.add(runFacts, BorderLayout.CENTER);
    var bottom = new JPanel(new BorderLayout());
    bottom.add(logHeader, BorderLayout.NORTH);
    bottom.add(new JScrollPane(logTable), BorderLayout.CENTER);
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, bottom);
    split.setResizeWeight(0.5);
    split.setDividerLocation(268);
    split.setContinuousLayout(true);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);
    showJob(null);
  }

  private static JLabel sectionLabel(String text) {
    var label = new JLabel(text);
    label.putClientProperty("section", true);
    return label;
  }

  void setRunListener(BiConsumer<String, PreliminarySelection> listener) {
    runListener = listener;
  }

  void setCancelListener(Runnable listener) {
    cancelListener = listener;
  }

  /** Replaces the confirmation dialog; the argument is the text the dialog would show. */
  void setConfirmation(Predicate<String> confirmation) {
    this.confirmation = confirmation;
  }

  /** Drops the stored choices of jobs that left the table. */
  void forget(List<String> jobIds) {
    for (String id : jobIds) choices.remove(id);
  }

  boolean cancelEnabled() {
    return cancelButton.isEnabled();
  }

  void cancel() {
    cancelButton.doClick();
  }

  void showJob(AnalysisJob next) {
    FindingTableModel.requireEdt();
    boolean sameJob = job != null && next != null && job.id().equals(next.id());
    job = next;
    var state = next == null ? null : next.preliminary();
    InputSurface nextSurface = state == null ? null : state.surface();
    boolean surfaceChanged = !Objects.equals(surface, nextSurface) || !sameJob;
    surface = nextSurface;
    if (next == null) {
      choice = null;
    } else {
      Choice stored = choices.get(next.id());
      if (stored == null && surface != null) {
        stored = defaults(surface);
        choices.put(next.id(), stored);
      }
      // Until the inputs are mapped there is nothing to choose; nothing is stored for the job.
      choice = stored != null ? stored : defaults(null);
    }
    boolean running = next != null && next.status() == AnalysisStatus.PRELIMINARY_RUNNING;
    editable =
        next != null
            && surface != null
            && (next.status() == AnalysisStatus.WAITING_CONFIRMATION
                || next.status() == AnalysisStatus.TRIAGE_FAILED);

    endpoint.setText(next == null ? " " : next.method() + " " + next.url());
    endpoint.setToolTipText(next == null ? null : JobCells.tip(next.url()));
    if (surfaceChanged) {
      inputModel.rows =
          surface == null || surface.inputs() == null ? List.of() : List.copyOf(surface.inputs());
      inputModel.fireTableDataChanged();
      rebuildProfiles();
      loadChoice();
    } else {
      inputModel.fireTableRowsUpdated(0, Math.max(0, inputModel.getRowCount() - 1));
    }
    inputTable.setEmptyState(
        next == null
            ? "No transaction selected"
            : surface == null ? "Inputs are not mapped yet" : "This request has no input to test",
        next == null
            ? ""
            : surface == null
                ? state != null && state.error() != null
                    ? state.error()
                    : "The inputs are listed when triage finishes."
                : "No query, form, JSON, path, cookie or header value was found.");
    for (JCheckBox box : profileBoxes) box.setEnabled(editable);
    custom.setEnabled(editable);
    customMode.setEnabled(editable);
    budget.setEnabled(editable);
    boolean hasTestable =
        surface != null
            && surface.inputs() != null
            && surface.inputs().stream().anyMatch(PreliminaryInput::testable);
    runButton.setEnabled(editable && hasTestable);
    cancelButton.setEnabled(running);
    scope.setText(
        next == null
            ? " "
            : "Baseline required · Manual authorization · Target: " + JobSummary.host(next.url()));
    refreshEstimate();
    showRun(state == null ? null : state.run(), state == null ? null : state.error(), running);
  }

  private static Choice defaults(InputSurface surface) {
    var choice = new Choice();
    choice.budget = 12;
    if (surface == null) return choice;
    if (surface.requestBudgetDefault() > 0) choice.budget = surface.requestBudgetDefault();
    if (surface.inputs() != null)
      for (var input : surface.inputs())
        if (input.testable() && input.suggested()) choice.inputs.add(input.inputId());
    if (surface.profiles() != null)
      for (var profile : surface.profiles())
        if (profile.enabledByDefault()) choice.profiles.add(profile.profileId());
    return choice;
  }

  private void rebuildProfiles() {
    profilePanel.removeAll();
    profileBoxes.clear();
    if (surface != null && surface.profiles() != null)
      for (ProbeProfile profile : surface.profiles()) {
        var box =
            new JCheckBox(
                profile.label()
                    + "  (up to "
                    + profile.maxRequestsPerInput()
                    + (profile.maxRequestsPerInput() == 1 ? " request" : " requests")
                    + " per input)");
        box.putClientProperty("html.disable", true);
        box.putClientProperty("profileId", profile.profileId());
        box.setToolTipText(JobCells.tip(profile.purpose()));
        box.setOpaque(false);
        box.setFont(getFont());
        box.addItemListener(
            ignored -> {
              if (loading || choice == null) return;
              if (box.isSelected()) choice.profiles.add(profile.profileId());
              else choice.profiles.remove(profile.profileId());
              refreshEstimate();
            });
        profileBoxes.add(box);
        profilePanel.add(box);
      }
    profilePanel.revalidate();
    profilePanel.repaint();
  }

  /** Puts the stored choice of the current job into the controls without echoing it back. */
  private void loadChoice() {
    loading = true;
    try {
      for (JCheckBox box : profileBoxes)
        box.setSelected(
            choice != null
                && choice.profiles.contains((String) box.getClientProperty("profileId")));
      if (!custom.getText().equals(choice == null ? "" : choice.custom))
        custom.setText(choice == null ? "" : choice.custom);
      customMode.setSelectedIndex(choice == null ? 0 : choice.mode);
      int min = surface == null || surface.requestBudgetMin() <= 0 ? 3 : surface.requestBudgetMin();
      int max =
          surface == null || surface.requestBudgetMax() < min ? 40 : surface.requestBudgetMax();
      int value = choice == null ? 12 : Math.max(min, Math.min(max, choice.budget));
      budget.setModel(new SpinnerNumberModel(value, min, max, 1));
    } finally {
      loading = false;
    }
  }

  private void customEdited() {
    if (loading || choice == null) return;
    choice.custom = custom.getText();
    refreshEstimate();
  }

  private List<String> customPayloads() {
    var out = new ArrayList<String>();
    if (choice == null) return out;
    for (String line : choice.custom.split("\\R")) if (!line.isEmpty()) out.add(line);
    return out;
  }

  /** Upper bound of requests for the current selection: two baselines plus every probe. */
  int estimatedRequests() {
    if (choice == null || surface == null) return 0;
    int perInput = customPayloads().size();
    if (surface.profiles() != null)
      for (var profile : surface.profiles())
        if (choice.profiles.contains(profile.profileId()))
          perInput += profile.maxRequestsPerInput();
    int inputs = 0;
    if (surface.inputs() != null)
      for (var input : surface.inputs())
        if (input.testable() && choice.inputs.contains(input.inputId())) inputs++;
    return inputs == 0 || perInput == 0 ? 0 : 2 + inputs * perInput;
  }

  private void refreshEstimate() {
    int upTo = estimatedRequests();
    int cap = (Integer) budget.getValue();
    estimate.setText(
        upTo == 0
            ? "Select at least one input and one probe group or custom input"
            : upTo <= cap
                ? "This selection sends up to " + upTo + " requests"
                : "This selection could send " + upTo + "; the budget stops it at " + cap);
  }

  private void run() {
    FindingTableModel.requireEdt();
    if (job == null || choice == null || surface == null || !editable) return;
    var inputs = new ArrayList<String>();
    for (var input : inputModel.rows)
      if (input.testable() && choice.inputs.contains(input.inputId())) inputs.add(input.inputId());
    var profiles = new ArrayList<String>();
    if (surface.profiles() != null)
      for (var profile : surface.profiles())
        if (choice.profiles.contains(profile.profileId())) profiles.add(profile.profileId());
    List<String> payloads = customPayloads();
    if (inputs.isEmpty()) {
      showMessage("Tick at least one input to survey.", true);
      return;
    }
    if (profiles.isEmpty() && payloads.isEmpty()) {
      showMessage("Tick at least one probe group or type a custom input.", true);
      return;
    }
    if (payloads.size() > MAX_CUSTOM) {
      showMessage("At most " + MAX_CUSTOM + " custom inputs per run.", true);
      return;
    }
    for (String payload : payloads)
      if (payload.length() > MAX_CUSTOM_LENGTH) {
        showMessage("A custom input may be at most " + MAX_CUSTOM_LENGTH + " characters.", true);
        return;
      }
    int cap = (Integer) budget.getValue();
    String question =
        "Run the preliminary test against this target?\n\n"
            + "Target: "
            + job.method()
            + " "
            + job.url()
            + "\nInputs: "
            + inputs.size()
            + "\nRequests: up to "
            + Math.min(cap, estimatedRequests())
            + " (budget "
            + cap
            + "), including two unchanged baseline requests"
            + "\n\nThe probes are inert strings: special characters, a harmless marker tag and an"
            + " arithmetic expression. Replayed requests can still change data on the target, for"
            + " example when the request submits a form. Continue only for labs or targets you"
            + " are allowed to test.";
    Predicate<String> confirm = confirmation;
    boolean confirmed =
        confirm != null
            ? confirm.test(question)
            : JOptionPane.showConfirmDialog(
                    this,
                    question,
                    "Confirm preliminary test",
                    JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.WARNING_MESSAGE)
                == JOptionPane.OK_OPTION;
    if (!confirmed) return;
    showMessage(" ", false);
    runListener.accept(
        job.id(),
        new PreliminarySelection(
            List.copyOf(inputs),
            List.copyOf(profiles),
            List.copyOf(payloads),
            customMode.getSelectedIndex() == 1 ? "replace" : "append",
            cap));
  }

  private void showMessage(String text, boolean problem) {
    message.setText(text);
    message.setForeground(problem ? palette.danger() : palette.muted());
  }

  private void showRun(PreliminaryRun run, String error, boolean running) {
    List<FactGrid.Fact> facts = new ArrayList<>();
    if (run != null) {
      facts.add(FactGrid.Fact.of("Run state", stateLabel(run.state())));
      facts.add(
          FactGrid.Fact.of(
              "Requests sent", run.requestBudgetUsed() + " of " + run.requestBudgetTotal()));
      var baseline = run.baseline();
      if (baseline != null && baseline.statusCode() != null)
        facts.add(
            FactGrid.Fact.of(
                "Baseline",
                "HTTP "
                    + baseline.statusCode()
                    + (baseline.length() == null ? "" : " · " + baseline.length() + " bytes")
                    + (baseline.contentType() == null || baseline.contentType().isBlank()
                        ? ""
                        : " · " + baseline.contentType())
                    + (baseline.responseTimeMs() == null
                        ? ""
                        : " · " + baseline.responseTimeMs() + " ms")
                    + (baseline.stable() ? " · stable" : " · not stable")));
      if (baseline != null && baseline.note() != null && !baseline.note().isBlank())
        facts.add(FactGrid.Fact.wide("Baseline note", baseline.note()));
      if (run.limitations() != null && !run.limitations().isEmpty())
        facts.add(FactGrid.Fact.wide("Limitations", String.join(" ", run.limitations())));
      if (run.error() != null && !run.error().isBlank())
        facts.add(new FactGrid.Fact("Error", run.error(), palette.danger(), true));
    } else if (running) {
      facts.add(FactGrid.Fact.of("Run state", "Starting"));
    }
    if (error != null && !error.isBlank())
      facts.add(new FactGrid.Fact("Error", error, palette.danger(), true));
    runFacts.show(facts);
    runFacts.setVisible(!facts.isEmpty());
    List<ProbeExchange> exchanges =
        run == null || run.exchanges() == null ? List.of() : run.exchanges();
    logTable.setEmptyState(
        job == null ? "No transaction selected" : "No preliminary test has run yet",
        job == null
            ? ""
            : "Choose inputs and probe groups above, then Run Preliminary Test. Nothing is sent"
                + " before you confirm.");
    if (!exchanges.equals(logModel.rows)) {
      int before = logModel.rows.size();
      boolean grew =
          exchanges.size() >= before && exchanges.subList(0, before).equals(logModel.rows);
      logModel.rows = List.copyOf(exchanges);
      if (grew && before > 0) logModel.fireTableRowsInserted(before, exchanges.size() - 1);
      else logModel.fireTableDataChanged();
    }
  }

  static String stateLabel(String state) {
    if (state == null) return "—";
    return switch (state) {
      case "QUEUED" -> "Queued";
      case "RUNNING" -> "Running";
      case "COMPLETED" -> "Completed";
      case "FAILED" -> "Failed";
      case "CANCELLED" -> "Cancelled";
      case "STOPPED_BY_LIMIT" -> "Stopped at the request budget";
      default -> state;
    };
  }

  static String locationLabel(String location) {
    if (location == null) return "";
    return switch (location) {
      case "query" -> "Query";
      case "form" -> "Form";
      case "json" -> "JSON";
      case "path" -> "Path";
      case "cookie" -> "Cookie";
      case "header" -> "Header";
      case "xml" -> "XML";
      default -> location;
    };
  }

  static String typeLabel(String type) {
    if (type == null || type.isBlank()) return "";
    return switch (type) {
      case "uuid" -> "UUID";
      case "url" -> "URL";
      case "jwt" -> "JWT";
      case "json" -> "JSON";
      default -> Character.toUpperCase(type.charAt(0)) + type.substring(1);
    };
  }

  /** "name (Location)" for a mapped input; the raw id when the input is not in the surface. */
  static String inputLabel(InputSurface surface, String inputId) {
    if (inputId == null || inputId.isBlank()) return "—";
    if (surface != null && surface.inputs() != null)
      for (var input : surface.inputs())
        if (inputId.equals(input.inputId()))
          return input.name() + " (" + locationLabel(input.location()) + ")";
    return inputId;
  }

  private String probeLabel(ProbeExchange exchange) {
    String profile = exchange.profileId() == null ? "" : exchange.profileId();
    String label = profile;
    if (surface != null && surface.profiles() != null)
      for (var item : surface.profiles())
        if (profile.equals(item.profileId())) label = item.label();
    if ("baseline".equals(profile)) label = "Baseline";
    if ("custom".equals(profile)) label = "Custom input";
    String probe = exchange.probeId();
    return probe == null || probe.isBlank() || probe.equals(profile)
        ? label
        : label + " · " + probe.replace('_', ' ');
  }

  String inputsText() {
    StringBuilder out = new StringBuilder();
    for (int row = 0; row < inputModel.getRowCount(); row++) {
      for (int column = 0; column < inputModel.getColumnCount(); column++)
        out.append(column == 0 ? "" : " | ").append(inputModel.getValueAt(row, column));
      out.append('\n');
    }
    return out.toString();
  }

  String runText() {
    return runFacts.text();
  }

  String messageText() {
    return message.getText();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    this.palette = palette;
    Font display = fonts.display();
    for (EmptyStateTable table : List.of(inputTable, logTable)) {
      table.applyPalette(palette);
      JobCells.styleHeader(table, display);
      table.setRowHeight(getFontMetrics(display).getHeight() + 8);
    }
    inputsTitle.setFont(display.deriveFont(Font.BOLD));
    logTitle.setFont(display.deriveFont(Font.BOLD));
    logTitle.setForeground(palette.muted());
    endpoint.setForeground(palette.muted());
    estimate.setForeground(palette.muted());
    scope.setForeground(palette.muted());
    message.setForeground(palette.danger());
    for (var component : config.getComponents())
      if (component instanceof JLabel label
          && Boolean.TRUE.equals(label.getClientProperty("section")))
        label.setForeground(palette.muted());
    config.setBackground(palette.background());
    header.setBackground(palette.background());
    custom.setFont(fonts.editor());
    runFacts.applyAppearance(palette, fonts);
  }
}

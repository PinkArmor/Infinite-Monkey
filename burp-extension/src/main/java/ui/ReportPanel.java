package ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.HierarchyEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.Scrollable;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.text.JTextComponent;
import model.AnalysisJob;
import ui.ReportModel.Mode;
import ui.ReportModel.Options;
import ui.ReportModel.Overrides;
import ui.ReportModel.Report;

/**
 * Report workspace of the selected transaction: choose the finding and the report mode, adjust the
 * fields a reviewer owns (title, severity, CVSS, impact, remediation), preview the Markdown, then
 * copy or export it. Edits are kept beside the job; captured evidence and verification results are
 * never changed.
 */
final class ReportPanel extends JPanel {
  private static final List<String> SEVERITIES =
      List.of(ReportModel.PENDING, "Info", "Low", "Medium", "High", "Critical");

  private final JComboBox<String> findingChooser = new JComboBox<>();
  private final JComboBox<Mode> modeChooser = new JComboBox<>(Mode.values());
  private final JCheckBox redact = new JCheckBox("Redact sensitive data", true);
  private final JCheckBox diagnostics = new JCheckBox("Include technical diagnostics", false);
  private final JTextField titleField = new JTextField();
  private final JComboBox<String> severityChooser =
      new JComboBox<>(SEVERITIES.toArray(new String[0]));
  private final JTextField cvssField = new JTextField();
  private final JTextArea impactArea = new JTextArea(4, 20);
  private final JTextArea remediationArea = new JTextArea(4, 20);
  private final JButton resetButton = new JButton("Reset Edits");
  private final JButton copyButton = new JButton("Copy Markdown");
  private final JButton exportMarkdownButton = new JButton("Export Markdown");
  private final JButton exportPdfButton = new JButton("Export PDF");
  private final JLabel hint = new JLabel();
  private final ThemedTextPane preview = new ThemedTextPane();
  private final JPanel form = new FormPanel();
  private final JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
  private final List<JLabel> labels = new java.util.ArrayList<>();
  private final Map<String, Overrides> edits = new HashMap<>();
  private final Timer debounce;
  private Consumer<String> statusListener = ignored -> {};
  private AnalysisJob job;
  private String familyKey;
  private Report derived;
  private String shownMarkdown;
  private boolean stale = true;
  private boolean loading;
  private boolean saving;

  /** The form follows the width of its scroll pane, so long values wrap or clip, not scroll. */
  private static final class FormPanel extends JPanel implements Scrollable {
    private FormPanel() {
      super(new GridBagLayout());
    }

    @Override
    public Dimension getPreferredScrollableViewportSize() {
      return getPreferredSize();
    }

    @Override
    public int getScrollableUnitIncrement(Rectangle visible, int orientation, int direction) {
      return 16;
    }

    @Override
    public int getScrollableBlockIncrement(Rectangle visible, int orientation, int direction) {
      return Math.max(16, visible.height - 16);
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
      return true;
    }

    @Override
    public boolean getScrollableTracksViewportHeight() {
      return false;
    }
  }

  ReportPanel() {
    super(new BorderLayout());
    findingChooser.setName("report.finding");
    modeChooser.setName("report.mode");
    redact.setName("report.redact");
    diagnostics.setName("report.diagnostics");
    titleField.setName("report.title");
    severityChooser.setName("report.severity");
    cvssField.setName("report.cvss");
    impactArea.setName("report.impact");
    remediationArea.setName("report.remediation");
    var plainRenderer =
        new DefaultListCellRenderer() {
          @Override
          public Component getListCellRendererComponent(
              JList<?> list, Object value, int index, boolean selected, boolean focus) {
            putClientProperty("html.disable", true);
            return super.getListCellRendererComponent(list, value, index, selected, focus);
          }
        };
    findingChooser.setRenderer(plainRenderer);
    for (JTextArea area : List.of(impactArea, remediationArea)) {
      area.setLineWrap(true);
      area.setWrapStyleWord(true);
    }
    // Long findings and titles must not dictate the width of the form.
    findingChooser.setPrototypeDisplayValue("Authentication Logic Review");
    titleField.setColumns(10);
    cvssField.setColumns(10);
    redact.setToolTipText(
        "Mask cookies, authorization headers, tokens, password fields and e-mail addresses in the"
            + " export. The captured data is not changed.");
    diagnostics.setToolTipText("Append the execution log as a separate section of the report");
    modeChooser.setToolTipText(
        "Bug Bounty Report: concise. Technical Report: adds method and knowledge. Execution Log:"
            + " diagnostics only.");
    resetButton.setToolTipText("Discard the manual edits for this finding");
    copyButton.setToolTipText("Copy the Markdown shown in the preview");
    exportMarkdownButton.setToolTipText("Save the report as a Markdown file");
    exportPdfButton.setToolTipText("Save the report as an A4 PDF");

    int row = 0;
    row = addRow(row, "Finding", findingChooser);
    row = addRow(row, "Mode", modeChooser);
    row = addWide(row, redact);
    row = addWide(row, diagnostics);
    row = addRow(row, "Title", titleField);
    row = addRow(row, "Severity", severityChooser);
    row = addRow(row, "CVSS 3.1", cvssField);
    row = addRow(row, "Impact", areaScroll(impactArea));
    row = addRow(row, "Remediation", areaScroll(remediationArea));
    var resetRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
    resetRow.setOpaque(false);
    resetRow.add(resetButton);
    row = addWide(row, resetRow);
    var filler = new GridBagConstraints();
    filler.gridy = row;
    filler.weighty = 1;
    form.add(new JLabel(), filler);
    form.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
    var formScroll = new JScrollPane(form);
    formScroll.setBorder(null);
    formScroll.setMinimumSize(new Dimension(260, 80));
    formScroll.setPreferredSize(new Dimension(360, 200));

    hint.putClientProperty("html.disable", true);
    bar.setBorder(BorderFactory.createEmptyBorder(6, 2, 6, 6));
    bar.add(copyButton);
    bar.add(exportMarkdownButton);
    bar.add(exportPdfButton);
    bar.add(hint);
    var right = new JPanel(new BorderLayout());
    right.add(bar, BorderLayout.NORTH);
    right.add(new JScrollPane(preview), BorderLayout.CENTER);
    var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, formScroll, right);
    split.setDividerLocation(360);
    split.setBorder(null);
    add(split, BorderLayout.CENTER);

    debounce = new Timer(250, ignored -> refresh());
    debounce.setRepeats(false);
    findingChooser.addActionListener(ignored -> optionChanged());
    modeChooser.addActionListener(ignored -> optionChanged());
    redact.addActionListener(ignored -> optionChanged());
    diagnostics.addActionListener(ignored -> optionChanged());
    severityChooser.addActionListener(ignored -> fieldEdited());
    for (JTextComponent field : List.of(titleField, cvssField, impactArea, remediationArea))
      field
          .getDocument()
          .addDocumentListener(
              new DocumentListener() {
                @Override
                public void insertUpdate(DocumentEvent event) {
                  fieldEdited();
                }

                @Override
                public void removeUpdate(DocumentEvent event) {
                  fieldEdited();
                }

                @Override
                public void changedUpdate(DocumentEvent event) {
                  fieldEdited();
                }
              });
    resetButton.addActionListener(
        ignored -> {
          edits.remove(editKey());
          refresh();
        });
    copyButton.addActionListener(ignored -> copyMarkdown());
    exportMarkdownButton.addActionListener(ignored -> chooseAndExport(false));
    exportPdfButton.addActionListener(ignored -> chooseAndExport(true));
    // The preview is built when the tab is looked at, not on every job update.
    addHierarchyListener(
        event -> {
          if ((event.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0
              && isShowing()
              && stale) refresh();
        });
    showJob(null, null);
  }

  /** A fixed-height scroll pane, so a narrow form does not squeeze the text area to one line. */
  private static JScrollPane areaScroll(JTextArea area) {
    var scroll = new JScrollPane(area);
    scroll.setPreferredSize(new Dimension(120, 78));
    scroll.setMinimumSize(new Dimension(60, 78));
    return scroll;
  }

  private int addRow(int row, String text, Component field) {
    var label = new JLabel(text);
    label.putClientProperty("html.disable", true);
    labels.add(label);
    var at = new GridBagConstraints();
    at.gridx = 0;
    at.gridy = row;
    at.anchor = GridBagConstraints.NORTHWEST;
    at.insets = new Insets(5, 0, 3, 8);
    form.add(label, at);
    at = new GridBagConstraints();
    at.gridx = 1;
    at.gridy = row;
    at.weightx = 1;
    at.fill = GridBagConstraints.HORIZONTAL;
    at.insets = new Insets(2, 0, 3, 0);
    form.add(field, at);
    return row + 1;
  }

  private int addWide(int row, Component component) {
    var at = new GridBagConstraints();
    at.gridx = 1;
    at.gridy = row;
    at.weightx = 1;
    at.anchor = GridBagConstraints.WEST;
    at.fill = GridBagConstraints.HORIZONTAL;
    at.insets = new Insets(1, 0, 2, 0);
    form.add(component, at);
    return row + 1;
  }

  void setStatusListener(Consumer<String> listener) {
    statusListener = listener;
  }

  /**
   * Called on every update of the selected job, so it only records the snapshot and the subject
   * list. The report itself is rebuilt when the tab is showing, after a short pause.
   */
  void showJob(AnalysisJob next, String familyKey) {
    FindingTableModel.requireEdt();
    boolean sameJob = job != null && next != null && job.id().equals(next.id());
    job = next;
    this.familyKey = familyKey;
    List<String> items = ReportAssembler.items(next);
    boolean sameItems = sameJob && items.size() == findingChooser.getItemCount();
    for (int index = 0; sameItems && index < items.size(); index++)
      sameItems = items.get(index).equals(findingChooser.getItemAt(index));
    if (!sameItems) {
      int keep = sameJob ? findingChooser.getSelectedIndex() : 0;
      loading = true;
      findingChooser.removeAllItems();
      for (String item : items) findingChooser.addItem(item);
      if (!items.isEmpty())
        findingChooser.setSelectedIndex(Math.max(0, Math.min(keep, items.size() - 1)));
      loading = false;
    }
    if (next == null) edits.clear();
    enableControls();
    stale = true;
    if (isShowing()) debounce.restart();
  }

  private void enableControls() {
    boolean ready = ReportAssembler.reportable(job);
    boolean log = modeChooser.getSelectedItem() == Mode.EXECUTION_LOG;
    for (Component control : List.of(findingChooser, modeChooser, redact, diagnostics))
      control.setEnabled(ready);
    for (Component control :
        List.of(titleField, severityChooser, cvssField, impactArea, remediationArea, resetButton))
      control.setEnabled(ready && !log);
    diagnostics.setEnabled(ready && !log);
    for (JButton button : List.of(copyButton, exportMarkdownButton, exportPdfButton))
      button.setEnabled(ready && !saving);
  }

  private String editKey() {
    return (job == null ? "" : job.id()) + "#" + Math.max(0, findingChooser.getSelectedIndex());
  }

  private Options options() {
    Mode mode = (Mode) modeChooser.getSelectedItem();
    return new Options(
        mode == null ? Mode.BUG_BOUNTY : mode,
        redact.isSelected(),
        diagnostics.isSelected(),
        edits.getOrDefault(editKey(), Overrides.NONE));
  }

  private void optionChanged() {
    if (loading) return;
    enableControls();
    refresh();
  }

  /** Stores what the user changed as an override; a value equal to the derived one is no edit. */
  private void fieldEdited() {
    if (loading || derived == null || job == null) return;
    Overrides next =
        new Overrides(
            changed(titleField.getText(), derived.title()),
            changed((String) severityChooser.getSelectedItem(), derived.severity()),
            changed(cvssField.getText(), derived.cvss()),
            changed(impactArea.getText(), derived.impact()),
            changed(remediationArea.getText(), derived.remediation()));
    if (next.isEmpty()) edits.remove(editKey());
    else edits.put(editKey(), next);
    stale = true;
    debounce.restart();
  }

  private static String changed(String value, String original) {
    String text = value == null ? "" : value.strip();
    if (text.isEmpty() || text.equals(original == null ? "" : original.strip())) return null;
    return text;
  }

  /** Rebuilds the form values and the Markdown preview from the current snapshot. */
  private void refresh() {
    FindingTableModel.requireEdt();
    debounce.stop();
    stale = false;
    if (!ReportAssembler.reportable(job)) {
      derived = null;
      loading = true;
      for (JTextComponent field : List.of(titleField, cvssField, impactArea, remediationArea))
        if (!field.getText().isEmpty()) field.setText("");
      severityChooser.setSelectedIndex(0);
      loading = false;
      hint.setText(job == null ? "" : "Not available yet");
      showPreview(
          job == null
              ? "Select a transaction to build its report."
              : "A report is available once this transaction has a finding, a hypothesis or an"
                  + " active test result.");
      return;
    }
    Options options = options();
    int index = Math.max(0, findingChooser.getSelectedIndex());
    String family = ReportAssembler.resolveFamily(job, familyKey);
    derived = ReportAssembler.assemble(job, family, index, options.mode());
    Report shown = derived.withOverrides(options.overrides());
    loading = true;
    setIfIdle(titleField, shown.title());
    setIfIdle(cvssField, shown.cvss());
    setIfIdle(impactArea, shown.impact());
    setIfIdle(remediationArea, shown.remediation());
    if (!SEVERITIES.contains(shown.severity())) severityChooser.addItem(shown.severity());
    if (!shown.severity().equals(severityChooser.getSelectedItem()))
      severityChooser.setSelectedItem(shown.severity());
    loading = false;
    hint.setText(
        options.overrides().isEmpty()
            ? "Review before submitting."
            : "Contains manual edits. Review before submitting.");
    showPreview(ReportMarkdown.render(ReportAssembler.document(job, familyKey, index, options)));
  }

  /** Leaves a field alone while the user is typing in it. */
  private static void setIfIdle(JTextComponent field, String value) {
    String text = value == null ? "" : value;
    if (field.isFocusOwner() || field.getText().strip().equals(text.strip())) return;
    field.setText(text);
    field.setCaretPosition(0);
  }

  private void showPreview(String markdown) {
    if (markdown.equals(shownMarkdown)) return;
    shownMarkdown = markdown;
    preview.show(
        ignored -> {
          preview.setContentType("text/plain");
          preview.setText(markdown);
        });
  }

  /** The Markdown of the current selection and options, rebuilt if anything changed. */
  String previewText() {
    if (stale) refresh();
    return shownMarkdown == null ? "" : shownMarkdown;
  }

  /** The document both exports render, for the current selection and options. */
  ReportDocument currentDocument() {
    return ReportAssembler.document(
        job, familyKey, Math.max(0, findingChooser.getSelectedIndex()), options());
  }

  private void copyMarkdown() {
    if (!ReportAssembler.reportable(job)) return;
    try {
      Toolkit.getDefaultToolkit()
          .getSystemClipboard()
          .setContents(new StringSelection(previewText()), null);
      statusListener.accept("Report Markdown copied to the clipboard.");
    } catch (RuntimeException | java.awt.AWTError e) {
      statusListener.accept("The clipboard is not available: " + e.getClass().getSimpleName());
    }
  }

  private void chooseAndExport(boolean pdf) {
    FindingTableModel.requireEdt();
    if (!ReportAssembler.reportable(job) || saving) return;
    Options options = options();
    String family = ReportAssembler.resolveFamily(job, familyKey);
    String stem =
        "infinite-monkey-"
            + (family == null ? "finding" : family.replace('_', '-'))
            + (options.mode() == Mode.EXECUTION_LOG
                ? "-execution-log"
                : options.mode() == Mode.TECHNICAL ? "-technical-report" : "-report");
    var chooser = new JFileChooser();
    chooser.setDialogTitle(pdf ? "Export report as PDF" : "Export report as Markdown");
    chooser.setSelectedFile(new File(stem + (pdf ? ".pdf" : ".md")));
    chooser.setFileFilter(
        pdf
            ? new FileNameExtensionFilter("PDF report (*.pdf)", "pdf")
            : new FileNameExtensionFilter("Markdown report (*.md)", "md"));
    if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
    File file = chooser.getSelectedFile();
    if (file == null) return;
    if (!file.getName().contains("."))
      file = new File(file.getParentFile(), file.getName() + (pdf ? ".pdf" : ".md"));
    export(file, pdf);
  }

  /** Builds and writes the report on a worker thread; the result arrives as a status message. */
  SwingWorker<String, Void> export(File target, boolean pdf) {
    FindingTableModel.requireEdt();
    AnalysisJob snapshot = job;
    String family = familyKey;
    int index = Math.max(0, findingChooser.getSelectedIndex());
    Options options = options();
    saving = true;
    enableControls();
    var worker =
        new SwingWorker<String, Void>() {
          @Override
          protected String doInBackground() {
            try {
              ReportDocument document = ReportAssembler.document(snapshot, family, index, options);
              if (pdf) Files.write(target.toPath(), ReportPdf.render(document));
              else
                Files.writeString(
                    target.toPath(), ReportMarkdown.render(document), StandardCharsets.UTF_8);
              return "Report saved: " + target.getAbsolutePath();
            } catch (Exception | LinkageError exception) {
              return "Report was not saved: "
                  + exception.getClass().getSimpleName()
                  + (exception.getMessage() == null ? "" : " " + exception.getMessage());
            }
          }

          @Override
          protected void done() {
            saving = false;
            enableControls();
            try {
              statusListener.accept(get());
            } catch (InterruptedException | java.util.concurrent.ExecutionException exception) {
              statusListener.accept("Report was not saved: " + exception.getMessage());
            }
          }
        };
    worker.execute();
    return worker;
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    Font display = fonts.display();
    form.setBackground(palette.background());
    bar.setBackground(palette.background());
    for (JLabel label : labels) {
      label.setForeground(palette.muted());
      label.setFont(display);
    }
    for (JCheckBox box : List.of(redact, diagnostics)) box.setOpaque(false);
    hint.setForeground(palette.muted());
    hint.setFont(display.deriveFont(Font.PLAIN));
    for (JTextArea area : List.of(impactArea, remediationArea)) area.setFont(display);
    preview.applyAppearance(palette, fonts);
  }
}

package ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.event.ActionEvent;
import java.util.List;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSeparator;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.SwingConstants;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

/** One compact row: identity, backend state, transaction filters and the job-level actions. */
final class WorkbenchToolbar extends JPanel {
  enum Backend {
    NOT_CONTACTED,
    CONNECTED,
    LAST_REQUEST_FAILED
  }

  static final List<String> FAMILY_KEYS =
      List.of(
          "xss",
          "sql_injection",
          "nosql_injection",
          "os_command_injection",
          "ssti",
          "xxe",
          "authentication_logic",
          "jwt_oauth",
          "mfa",
          "password_reset",
          "authorization_logic",
          "context_access_control",
          "vertical_access_control");

  private static final String ALL_FAMILIES = "All families";
  private static final String[] STATUS_FILTERS = {
    "All statuses", "In progress", "Needs action", "Completed", "Failed", "Cancelled"
  };

  /** Text field that shows a hint while it is empty. */
  private static final class SearchField extends JTextField {
    private final String hint;
    private Color hintColor = Color.GRAY;

    private SearchField(String hint) {
      super(20);
      this.hint = hint;
    }

    @Override
    protected void paintComponent(Graphics graphics) {
      super.paintComponent(graphics);
      if (!getText().isEmpty() || isFocusOwner()) return;
      Graphics2D canvas = (Graphics2D) graphics.create();
      canvas.setRenderingHint(
          RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
      canvas.setColor(hintColor);
      canvas.setFont(getFont());
      Insets insets = getInsets();
      var metrics = canvas.getFontMetrics();
      canvas.drawString(
          hint, insets.left + 2, (getHeight() - metrics.getHeight()) / 2 + metrics.getAscent());
      canvas.dispose();
    }
  }

  private final JLabel title = new JLabel("Infinite Monkey");
  private final JobCells.Dot backendDot = new JobCells.Dot();
  private final JLabel backend = new JLabel("Backend: not contacted");
  private final SearchField search = new SearchField("Host, endpoint, method, family or status");
  private final JComboBox<String> family = new JComboBox<>();
  private final JComboBox<String> status = new JComboBox<>(STATUS_FILTERS);
  private final JButton runTest = new JButton("Run Security Test...");
  private final JButton cancel = new JButton("Cancel");
  private final JButton clear = new JButton("Clear");
  private final JButton clearHistory = new JButton("Clear History");
  private final JButton settings = new JButton("Settings");
  private final JLabel filterLabel = new JLabel("Filter");
  private final JPanel actionRow = new JPanel(new GridBagLayout());
  private final JPanel filterRow = new JPanel(new GridBagLayout());
  private Backend backendState = Backend.NOT_CONTACTED;
  private UiPalette palette = UiPalette.LIGHT;
  private Runnable filterListener = () -> {};
  private final Timer filterDelay = new Timer(150, ignored -> filterListener.run());

  WorkbenchToolbar() {
    super(new BorderLayout());
    setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
    family.addItem(ALL_FAMILIES);
    for (String key : FAMILY_KEYS) family.addItem(SecurityTestDialog.familyLabel(key));
    family.setMaximumRowCount(14);
    backend.setIcon(backendDot);
    backend.setIconTextGap(6);
    backend.putClientProperty("html.disable", true);
    runTest.setToolTipText("Choose a security test for the selected transaction");
    cancel.setToolTipText("Cancel the active test that is running for the selected transaction");
    clear.setToolTipText("Remove the selected transaction and cancel its pending work");
    clearHistory.setToolTipText("Remove every transaction from this tab");
    settings.setToolTipText("Show the backend connection settings");
    search.setToolTipText("Show only transactions that contain this text; Esc clears it");
    family.setToolTipText("Show only transactions analyzed with this vulnerability family");
    status.setToolTipText("Show only transactions in this state");
    for (JButton button : List.of(runTest, cancel, clear)) button.setEnabled(false);
    clearHistory.setEnabled(false);
    // Typing filters after a short pause instead of once per keystroke.
    filterDelay.setRepeats(false);
    search
        .getDocument()
        .addDocumentListener(
            new DocumentListener() {
              @Override
              public void insertUpdate(DocumentEvent event) {
                filterDelay.restart();
              }

              @Override
              public void removeUpdate(DocumentEvent event) {
                filterDelay.restart();
              }

              @Override
              public void changedUpdate(DocumentEvent event) {
                filterDelay.restart();
              }
            });
    search.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke("ESCAPE"), "clear");
    search
        .getActionMap()
        .put(
            "clear",
            new AbstractAction() {
              @Override
              public void actionPerformed(ActionEvent event) {
                search.setText("");
                applyPendingFilter();
              }
            });
    family.addActionListener(ignored -> applyFilterNow());
    status.addActionListener(ignored -> applyFilterNow());

    // Identity and actions on the first row; the filter bar sits directly above the table.
    int x = 0;
    place(actionRow, title, x++, 0, new Insets(0, 6, 0, 12));
    place(actionRow, backend, x++, 0, new Insets(0, 0, 0, 16));
    var spacer = new JPanel();
    spacer.setOpaque(false);
    place(actionRow, spacer, x++, 1, new Insets(0, 0, 0, 0));
    place(actionRow, runTest, x++, 0, new Insets(0, 0, 0, 4));
    place(actionRow, cancel, x++, 0, new Insets(0, 0, 0, 8));
    var divider = new JSeparator(SwingConstants.VERTICAL);
    divider.setPreferredSize(new Dimension(2, 18));
    place(actionRow, divider, x++, 0, new Insets(0, 0, 0, 8));
    place(actionRow, clear, x++, 0, new Insets(0, 0, 0, 4));
    place(actionRow, clearHistory, x++, 0, new Insets(0, 0, 0, 4));
    place(actionRow, settings, x, 0, new Insets(0, 0, 0, 2));
    x = 0;
    place(filterRow, filterLabel, x++, 0, new Insets(0, 6, 0, 8));
    place(filterRow, search, x++, 1, new Insets(0, 0, 0, 6));
    place(filterRow, family, x++, 0, new Insets(0, 0, 0, 6));
    place(filterRow, status, x, 0, new Insets(0, 0, 0, 2));
    actionRow.setOpaque(false);
    filterRow.setOpaque(false);
    filterRow.setBorder(BorderFactory.createEmptyBorder(4, 0, 0, 0));
    add(actionRow, BorderLayout.NORTH);
    add(filterRow, BorderLayout.SOUTH);
  }

  private static void place(
      JPanel row, java.awt.Component component, int x, double weight, Insets insets) {
    var at = new GridBagConstraints();
    at.gridx = x;
    at.gridy = 0;
    at.weightx = weight;
    at.fill = weight > 0 ? GridBagConstraints.HORIZONTAL : GridBagConstraints.NONE;
    at.anchor = GridBagConstraints.WEST;
    at.insets = insets;
    row.add(component, at);
  }

  void setFilterListener(Runnable listener) {
    filterListener = listener;
  }

  private void applyFilterNow() {
    filterDelay.stop();
    filterListener.run();
  }

  /** Applies a text filter that is still waiting for the typing pause. */
  void applyPendingFilter() {
    if (filterDelay.isRunning()) applyFilterNow();
  }

  /** Stops the pending filter timer when the tab closes. */
  void close() {
    filterDelay.stop();
  }

  JButton runTestButton() {
    return runTest;
  }

  JButton cancelButton() {
    return cancel;
  }

  JButton clearButton() {
    return clear;
  }

  JButton clearHistoryButton() {
    return clearHistory;
  }

  JButton settingsButton() {
    return settings;
  }

  /** Lower-case search text; empty when no text filter is set. */
  String query() {
    return search.getText().trim().toLowerCase(java.util.Locale.ROOT);
  }

  /** Family label to keep, or null for all families. */
  String familyFilter() {
    Object value = family.getSelectedItem();
    return value == null || ALL_FAMILIES.equals(value) ? null : value.toString();
  }

  /** Status group to keep, or null for all statuses. */
  JobSummary.StatusKind statusFilter() {
    return switch (status.getSelectedIndex()) {
      case 1 -> JobSummary.StatusKind.BUSY;
      case 2 -> JobSummary.StatusKind.NEEDS_ACTION;
      case 3 -> JobSummary.StatusKind.DONE;
      case 4 -> JobSummary.StatusKind.FAILED;
      case 5 -> JobSummary.StatusKind.CANCELLED;
      default -> null;
    };
  }

  boolean filtering() {
    return !query().isEmpty() || familyFilter() != null || statusFilter() != null;
  }

  /**
   * Reflects the outcome of the most recent backend exchange seen by the tab. It is not a live
   * health check: the tab sends no request of its own.
   */
  void showBackend(Backend state, String analyzerMode, String backendUrl) {
    backendState = state;
    backend.setText(
        switch (state) {
          case NOT_CONTACTED -> "Backend: not contacted";
          case CONNECTED ->
              "Backend: connected"
                  + (analyzerMode == null || analyzerMode.isBlank()
                      ? ""
                      : " · " + analyzerMode + " mode");
          case LAST_REQUEST_FAILED -> "Backend: last request failed";
        });
    backend.setToolTipText(
        (backendUrl == null ? "" : backendUrl + " — ")
            + "State of the most recent backend exchange; no health check is sent.");
    paintBackend();
  }

  private void paintBackend() {
    backendDot.setColor(
        switch (backendState) {
          case CONNECTED -> palette.success();
          case LAST_REQUEST_FAILED -> palette.danger();
          case NOT_CONTACTED -> palette.muted();
        });
    backend.repaint();
  }

  void applyAppearance(UiPalette palette, UiFonts fonts) {
    this.palette = palette;
    Font display = fonts.display();
    setBackground(palette.background());
    title.setFont(display.deriveFont(Font.BOLD, display.getSize2D() + 1f));
    title.setForeground(palette.text());
    backend.setForeground(palette.muted());
    filterLabel.setForeground(palette.muted());
    search.hintColor = palette.muted();
    paintBackend();
  }
}

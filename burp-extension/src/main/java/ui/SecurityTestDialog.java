package ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.GridLayout;
import java.util.List;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import model.AnalysisJob;
import model.FamilyCapability;

/** UI-only chooser. Available families and support statuses come from backend triage. */
final class SecurityTestDialog {
  private SecurityTestDialog() {}

  static boolean choose(Component parent, AnalysisJob job) {
    if (!isXssRunnable(job)) return false;
    JOptionPane pane = createOptionPane(job);
    var dialog = pane.createDialog(parent, "Choose a Security Test");
    dialog.setVisible(true);
    dialog.dispose();
    JRadioButton xss = (JRadioButton) ((JPanel) pane.getMessage()).getClientProperty("xssOption");
    return pane.getValue() == pane.getOptions()[1]
        && xss != null
        && xss.isEnabled()
        && xss.isSelected();
  }

  static JOptionPane createOptionPane(AnalysisJob job) {
    JPanel panel = createPanel(job);
    JRadioButton xss = (JRadioButton) panel.getClientProperty("xssOption");
    var run = new JButton("Run Selected Test");
    run.setEnabled(xss != null && xss.isSelected());
    if (xss != null) xss.addActionListener(ignored -> run.setEnabled(xss.isSelected()));
    Object[] options = {"Cancel", run};
    var pane =
        new JOptionPane(
            panel,
            JOptionPane.PLAIN_MESSAGE,
            JOptionPane.DEFAULT_OPTION,
            null,
            options,
            options[0]);
    run.addActionListener(ignored -> pane.setValue(run));
    return pane;
  }

  static JPanel createPanel(AnalysisJob job) {
    var panel = new JPanel(new BorderLayout(8, 8));
    panel.add(
        new JLabel("Select a test based on the current Security Test Planner review."),
        BorderLayout.NORTH);
    var list = new JPanel();
    list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
    List<FamilyCapability> families =
        job.triage() == null
            ? List.of(new FamilyCapability("injection", "xss", "supported_now"))
            : job.triage().familyCatalog();
    boolean suggested = isXssSuggested(job);
    boolean hasResponse = job.transaction() != null && job.transaction().response() != null;
    boolean supported =
        job.triage() == null || job.triage().backendCapabilities().xssAnalysisSupported();
    for (String domain : List.of("injection", "authentication", "authorization")) {
      var group = new JPanel(new GridLayout(0, 1, 0, 3));
      group.setBorder(javax.swing.BorderFactory.createTitledBorder(domainLabel(domain)));
      boolean found = false;
      for (var family : families) {
        if (!domain.equals(family.domain())) continue;
        found = true;
        boolean runnable = family.family().equals("xss") && isXssRunnable(job);
        String title =
            familyLabel(family.family())
                + "  ["
                + statusLabel(family.supportStatus())
                + "]"
                + (runnable && suggested ? "  Suggested" : "");
        var option = new JRadioButton(title);
        option.setEnabled(runnable);
        option.setSelected(runnable && suggested);
        option.putClientProperty("html.disable", true);
        if (family.family().equals("xss")) panel.putClientProperty("xssOption", option);
        group.add(option);
      }
      if (found) list.add(group);
    }
    var scroll = new JScrollPane(list);
    scroll.setPreferredSize(new Dimension(470, 280));
    panel.add(scroll, BorderLayout.CENTER);
    String message =
        !hasResponse
            ? "Capture a response before running XSS analysis."
            : !supported
                ? "XSS analysis is not supported by this backend."
                : suggested
                    ? "XSS is suggested by Security Test Planner. Review hints do not confirm a vulnerability."
                    : "This test is not strongly suggested by Security Test Planner. Running it may produce low-confidence or no results.";
    panel.add(new JLabel(message), BorderLayout.SOUTH);
    return panel;
  }

  static boolean isXssSuggested(AnalysisJob job) {
    return job.triage() != null
        && job.triage().bugBoundary() != null
        && job.triage().bugBoundary().actions().runXssAnalysis().enabled();
  }

  static boolean isXssRunnable(AnalysisJob job) {
    if (job == null || job.transaction() == null || job.transaction().response() == null)
      return false;
    if (job.triage() == null) return true; // Triage failure retains the manual override path.
    return job.triage().backendCapabilities().xssAnalysisSupported()
        && job.triage().familyCatalog().stream()
            .anyMatch(f -> f.family().equals("xss") && f.supportStatus().equals("supported_now"));
  }

  private static String domainLabel(String domain) {
    return switch (domain) {
      case "injection" -> "Injection";
      case "authentication" -> "Authentication";
      case "authorization" -> "Authorization";
      default -> domain;
    };
  }

  static String familyLabel(String family) {
    return switch (family) {
      case "xss" -> "XSS";
      case "sqli" -> "SQL Injection";
      case "os_command_injection" -> "OS Command Injection";
      case "ssti" -> "SSTI";
      case "ssrf" -> "SSRF";
      case "login_flow" -> "Login flow review";
      case "object_access" -> "Object access review";
      default -> family.replace('_', ' ');
    };
  }

  static String statusLabel(String status) {
    return switch (status) {
      case "supported_now" -> "Supported now";
      case "triage_only" -> "Triage only";
      case "future" -> "Future";
      default -> status.replace('_', ' ');
    };
  }
}

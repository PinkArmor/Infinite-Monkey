package ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.GridLayout;
import java.util.List;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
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

  static JobAction choose(Component parent, AnalysisJob job) {
    if (!hasRunnableTest(job)) return null;
    JOptionPane pane = createOptionPane(job);
    var dialog = pane.createDialog(parent, "Choose a Security Test");
    dialog.setVisible(true);
    dialog.dispose();
    JPanel panel = (JPanel) pane.getMessage();
    return pane.getValue() == pane.getOptions()[1]
        ? (JobAction) panel.getClientProperty("selectedAction")
        : null;
  }

  static JOptionPane createOptionPane(AnalysisJob job) {
    JPanel panel = createPanel(job);
    var run = new JButton("Run Selected Test");
    run.setEnabled(panel.getClientProperty("selectedAction") != null);
    for (Component component : allComponents(panel)) {
      if (component instanceof JRadioButton option)
        option.addActionListener(
            ignored -> {
              if (option.isSelected())
                panel.putClientProperty("selectedAction", option.getClientProperty("jobAction"));
              run.setEnabled(panel.getClientProperty("selectedAction") != null);
            });
    }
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
    var choices = new ButtonGroup();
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
        boolean runnable = isRunnable(job, family);
        String title =
            familyLabel(family.family())
                + "  ["
                + statusLabel(family.supportStatus())
                + "]"
                + (runnable && suggested ? "  Suggested" : "");
        var option = new JRadioButton(title);
        option.setEnabled(runnable);
        option.setSelected(runnable && suggested);
        choices.add(option);
        JobAction action = actionFor(family.family(), suggested);
        option.putClientProperty("jobAction", action);
        option.addActionListener(
            ignored -> {
              if (option.isSelected()) panel.putClientProperty("selectedAction", action);
            });
        if (option.isSelected()) panel.putClientProperty("selectedAction", action);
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
            ? "Capture a response before running a security analysis."
            : !supported && families.stream().noneMatch(f -> !f.family().equals("xss"))
                ? "Security analysis is not supported by this backend."
                : "Choose one passive analyzer. Review hints do not confirm a vulnerability.";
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

  static boolean hasRunnableTest(AnalysisJob job) {
    if (job == null || job.transaction() == null || job.transaction().response() == null)
      return false;
    if (job.triage() == null) return isXssRunnable(job);
    return job.triage().familyCatalog().stream().anyMatch(family -> isRunnable(job, family));
  }

  private static boolean isRunnable(AnalysisJob job, FamilyCapability family) {
    if (job == null
        || job.transaction() == null
        || job.transaction().response() == null
        || !"supported_now".equals(family.supportStatus())
        || actionFor(family.family(), false) == null) return false;
    return !"xss".equals(family.family())
        || (job.triage() == null || job.triage().backendCapabilities().xssAnalysisSupported());
  }

  private static JobAction actionFor(String family, boolean xssSuggested) {
    return switch (family) {
      case "xss" -> xssSuggested ? JobAction.RUN_XSS : JobAction.ANALYZE_XSS_ANYWAY;
      case "sql_injection" -> JobAction.RUN_SQL_INJECTION;
      case "nosql_injection" -> JobAction.RUN_NOSQL_INJECTION;
      case "mfa" -> JobAction.RUN_MFA;
      case "password_reset" -> JobAction.RUN_PASSWORD_RESET;
      case "vertical_access_control" -> JobAction.RUN_VERTICAL_ACCESS_CONTROL;
      default -> null;
    };
  }

  private static List<Component> allComponents(Component root) {
    var result = new java.util.ArrayList<Component>();
    if (root instanceof java.awt.Container container) {
      for (Component child : container.getComponents()) {
        result.add(child);
        result.addAll(allComponents(child));
      }
    }
    return result;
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
      case "sqli", "sql_injection" -> "SQL Injection";
      case "nosql_injection" -> "NoSQL Injection";
      case "mfa" -> "MFA / 2FA";
      case "password_reset" -> "Password Reset";
      case "vertical_access_control" -> "Vertical Access Control";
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

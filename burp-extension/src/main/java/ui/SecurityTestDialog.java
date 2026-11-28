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

  private static String lastChoice;

  static JobAction choose(Component parent, AnalysisJob job) {
    if (!isSecurityTestRunnable(job)) return null;
    JOptionPane pane = createOptionPane(job);
    var dialog = pane.createDialog(parent, "Choose a Security Test");
    dialog.setVisible(true);
    dialog.dispose();
    JPanel panel = (JPanel) pane.getMessage();
    if (pane.getValue() != pane.getOptions()[1]) return null;
    lastChoice = (String) panel.getClientProperty("selectedFamily");
    return (JobAction) panel.getClientProperty("selectedAction");
  }

  /** Family key behind the last accepted choice; used for the planner preview label. */
  static String consumeChoice() {
    String value = lastChoice;
    lastChoice = null;
    return value;
  }

  static JOptionPane createOptionPane(AnalysisJob job) {
    JPanel panel = createPanel(job);
    var run = new JButton("Run Selected Test");
    run.setEnabled(panel.getClientProperty("selectedAction") != null);
    for (Component component : allComponents(panel)) {
      if (component instanceof JRadioButton option)
        option.addActionListener(
            ignored -> {
              if (option.isSelected()) {
                panel.putClientProperty("selectedAction", option.getClientProperty("jobAction"));
                panel.putClientProperty("selectedFamily", option.getClientProperty("jobFamily"));
              }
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
    List<FamilyCapability> families =
        job.triage() == null
            ? List.of(new FamilyCapability("injection", "xss", "supported_now"))
            : job.triage().familyCatalog();
    boolean hasResponse = job.transaction() != null && job.transaction().response() != null;
    boolean xssSuggested = isXssSuggested(job);
    boolean supported =
        job.triage() == null || job.triage().backendCapabilities().xssAnalysisSupported();
    String suggestedFamily =
        job.triage() == null || job.triage().bugBoundary() == null
            ? null
            : job.triage().bugBoundary().suggestedFamily();
    var group = new ButtonGroup();
    for (String domain : List.of("injection", "authentication", "authorization")) {
      var section = new JPanel(new GridLayout(0, 1, 0, 3));
      section.setBorder(javax.swing.BorderFactory.createTitledBorder(domainLabel(domain)));
      boolean found = false;
      for (var family : families) {
        if (!domain.equals(family.domain())) continue;
        found = true;
        boolean xssFamily = family.family().equals("xss");
        boolean runnable = isRunnable(job, family);
        boolean suggested =
            runnable
                && (family.family().equals(suggestedFamily)
                    || (suggestedFamily == null && xssFamily && xssSuggested));
        String title =
            familyLabel(family.family())
                + "  ["
                + statusLabel(family.supportStatus())
                + "]"
                + (suggested ? "  Suggested" : "");
        var option = new JRadioButton(title);
        option.setEnabled(runnable);
        option.setSelected(suggested);
        option.putClientProperty("html.disable", true);
        JobAction action = actionFor(family.family(), xssSuggested);
        option.putClientProperty("jobAction", action);
        option.putClientProperty("jobFamily", family.family());
        option.addActionListener(
            ignored -> {
              if (option.isSelected()) {
                panel.putClientProperty("selectedAction", action);
                panel.putClientProperty("selectedFamily", family.family());
              }
            });
        if (option.isSelected()) {
          panel.putClientProperty("selectedAction", action);
          panel.putClientProperty("selectedFamily", family.family());
        }
        if (xssFamily) panel.putClientProperty("xssOption", option);
        if (family.family().equals("ssti")) panel.putClientProperty("sstiOption", option);
        if (family.family().equals("authentication_logic"))
          panel.putClientProperty("authOption", option);
        if (family.family().equals("authorization_logic"))
          panel.putClientProperty("idorOption", option);
        if (runnable) group.add(option);
        section.add(option);
      }
      if (found) list.add(section);
    }
    var scroll = new JScrollPane(list);
    scroll.setPreferredSize(new Dimension(470, 280));
    panel.add(scroll, BorderLayout.CENTER);
    String message =
        !hasResponse
            ? "Capture a response before running a security test."
            : "authorization_logic".equals(suggestedFamily)
                ? "Horizontal IDOR Review is suggested for this request. Review hints do not confirm a vulnerability."
                : "authentication_logic".equals(suggestedFamily)
                    ? "Authentication Logic Review is suggested. Review hints do not confirm a vulnerability."
                    : !supported
                        ? "XSS analysis is not supported by this backend."
                        : "ssti".equals(suggestedFamily)
                            ? "SSTI is suggested. Review hints do not confirm a vulnerability."
                            : xssSuggested
                                ? "XSS is suggested by Security Test Planner. Review hints do not confirm a vulnerability."
                                : "Choose one analyzer. Review hints do not confirm a vulnerability.";
    panel.add(new JLabel(message), BorderLayout.SOUTH);
    return panel;
  }

  static boolean isXssSuggested(AnalysisJob job) {
    return job.triage() != null
        && job.triage().bugBoundary() != null
        && job.triage().bugBoundary().actions().runXssAnalysis().enabled();
  }

  static boolean isSstiRunnable(AnalysisJob job) {
    if (job == null || job.transaction() == null || job.transaction().response() == null)
      return false;
    if (job.triage() == null) return false;
    return job.triage().familyCatalog().stream()
        .anyMatch(f -> f.family().equals("ssti") && f.supportStatus().equals("supported_now"));
  }

  static boolean isAuthenticationLogicRunnable(AnalysisJob job) {
    if (job == null
        || job.transaction() == null
        || job.transaction().response() == null
        || job.triage() == null
        || job.status() != model.AnalysisStatus.WAITING_CONFIRMATION) return false;
    boolean supported =
        job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    family.family().equals("authentication_logic")
                        && family.supportStatus().equals("supported_now"));
    return supported && job.triage().backendCapabilities().authenticationAnalysisSupported();
  }

  static boolean isAuthorizationLogicRunnable(AnalysisJob job) {
    if (job == null
        || job.transaction() == null
        || job.transaction().response() == null
        || job.triage() == null
        || job.status() != model.AnalysisStatus.WAITING_CONFIRMATION) return false;
    boolean supported =
        job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    family.family().equals("authorization_logic")
                        && family.supportStatus().equals("supported_now"));
    return supported && job.triage().backendCapabilities().authorizationAnalysisSupported();
  }

  static boolean isSecurityTestRunnable(AnalysisJob job) {
    if (job == null || job.transaction() == null || job.transaction().response() == null)
      return false;
    if (job.triage() == null) return isXssRunnable(job);
    return job.triage().familyCatalog().stream().anyMatch(family -> isRunnable(job, family));
  }

  static boolean isXssRunnable(AnalysisJob job) {
    if (job == null || job.transaction() == null || job.transaction().response() == null)
      return false;
    if (job.triage() == null) return true; // Triage failure retains the manual override path.
    return job.triage().backendCapabilities().xssAnalysisSupported()
        && job.triage().familyCatalog().stream()
            .anyMatch(f -> f.family().equals("xss") && f.supportStatus().equals("supported_now"));
  }

  /** A family is runnable when the backend reports it ready and its own precondition holds. */
  private static boolean isRunnable(AnalysisJob job, FamilyCapability family) {
    if (job == null
        || job.transaction() == null
        || job.transaction().response() == null
        || !"supported_now".equals(family.supportStatus())
        || actionFor(family.family(), false) == null) return false;
    return switch (family.family()) {
      case "xss" -> isXssRunnable(job);
      case "ssti" -> isSstiRunnable(job);
      case "authentication_logic" -> isAuthenticationLogicRunnable(job);
      case "authorization_logic" -> isAuthorizationLogicRunnable(job);
      default -> true; // The passive family analyzers need only a captured response.
    };
  }

  private static JobAction actionFor(String family, boolean xssSuggested) {
    return switch (family) {
      case "xss" -> xssSuggested ? JobAction.RUN_XSS : JobAction.ANALYZE_XSS_ANYWAY;
      case "ssti" -> JobAction.RUN_SSTI;
      case "authentication_logic" -> JobAction.RUN_AUTHENTICATION_LOGIC;
      case "authorization_logic" -> JobAction.RUN_AUTHORIZATION_LOGIC;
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
      case "authentication_logic" -> "Authentication Logic Review";
      case "authorization_logic" -> "Horizontal IDOR Review";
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

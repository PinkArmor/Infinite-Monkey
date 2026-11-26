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

  static boolean choose(Component parent, AnalysisJob job) {
    if (!isSecurityTestRunnable(job)) return false;
    JOptionPane pane = createOptionPane(job);
    var dialog = pane.createDialog(parent, "Choose a Security Test");
    if (parent != null && parent.getFont() != null) {
      UiFonts.applyDisplayFont(dialog, parent.getFont());
      dialog.pack();
      dialog.setLocationRelativeTo(parent);
    }
    dialog.setVisible(true);
    dialog.dispose();
    JPanel panel = (JPanel) pane.getMessage();
    JRadioButton xss = (JRadioButton) panel.getClientProperty("xssOption");
    JRadioButton ssti = (JRadioButton) panel.getClientProperty("sstiOption");
    JRadioButton auth = (JRadioButton) panel.getClientProperty("authOption");
    JRadioButton idor = (JRadioButton) panel.getClientProperty("idorOption");
    boolean accepted = pane.getValue() == pane.getOptions()[1];
    if (!accepted) return false;
    if (idor != null && idor.isEnabled() && idor.isSelected()) {
      lastChoice = "authorization_logic";
      return true;
    }
    if (auth != null && auth.isEnabled() && auth.isSelected()) {
      lastChoice = "authentication_logic";
      return true;
    }
    if (ssti != null && ssti.isEnabled() && ssti.isSelected()) {
      lastChoice = "ssti";
      return true;
    }
    if (xss != null && xss.isEnabled() && xss.isSelected()) {
      lastChoice = "xss";
      return true;
    }
    return false;
  }

  static String consumeChoice() {
    String value = lastChoice;
    lastChoice = null;
    return value;
  }

  static JOptionPane createOptionPane(AnalysisJob job) {
    JPanel panel = createPanel(job);
    JRadioButton xss = (JRadioButton) panel.getClientProperty("xssOption");
    JRadioButton ssti = (JRadioButton) panel.getClientProperty("sstiOption");
    JRadioButton auth = (JRadioButton) panel.getClientProperty("authOption");
    JRadioButton idor = (JRadioButton) panel.getClientProperty("idorOption");
    var run = new JButton("Run Selected Test");
    Runnable refresh =
        () ->
            run.setEnabled(
                (xss != null && xss.isEnabled() && xss.isSelected())
                    || (ssti != null && ssti.isEnabled() && ssti.isSelected())
                    || (auth != null && auth.isEnabled() && auth.isSelected())
                    || (idor != null && idor.isEnabled() && idor.isSelected()));
    refresh.run();
    if (xss != null) xss.addActionListener(ignored -> refresh.run());
    if (ssti != null) ssti.addActionListener(ignored -> refresh.run());
    if (auth != null) auth.addActionListener(ignored -> refresh.run());
    if (idor != null) idor.addActionListener(ignored -> refresh.run());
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
    var panel = new JPanel(new BorderLayout(10, 10));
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
        boolean sstiFamily = family.family().equals("ssti");
        boolean authFamily = family.family().equals("authentication_logic");
        boolean idorFamily = family.family().equals("authorization_logic");
        boolean runnable =
            (xssFamily && isXssRunnable(job))
                || (sstiFamily && isSstiRunnable(job))
                || (authFamily && isAuthenticationLogicRunnable(job))
                || (idorFamily && isAuthorizationLogicRunnable(job));
        boolean suggested =
            runnable
                && (family.family().equals(suggestedFamily)
                    || (suggestedFamily == null && xssFamily && isXssSuggested(job)));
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
        if (xssFamily) panel.putClientProperty("xssOption", option);
        if (sstiFamily) panel.putClientProperty("sstiOption", option);
        if (authFamily) panel.putClientProperty("authOption", option);
        if (idorFamily) panel.putClientProperty("idorOption", option);
        if (runnable) group.add(option);
        section.add(option);
      }
      if (found) list.add(section);
    }
    var scroll = new JScrollPane(list);
    scroll.setPreferredSize(new Dimension(520, 310));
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
                                : "This test is not strongly suggested. Running it may produce low-confidence or no results.";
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
    return isXssRunnable(job)
        || isSstiRunnable(job)
        || isAuthenticationLogicRunnable(job)
        || isAuthorizationLogicRunnable(job);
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
      case "authentication_logic" -> "Authentication Logic Review";
      case "authorization_logic" -> "Horizontal IDOR Review";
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

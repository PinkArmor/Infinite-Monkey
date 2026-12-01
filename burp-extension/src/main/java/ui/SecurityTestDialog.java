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
    JRadioButton command = (JRadioButton) panel.getClientProperty("commandOption");
    JRadioButton xxe = (JRadioButton) panel.getClientProperty("xxeOption");
    JRadioButton ssti = (JRadioButton) panel.getClientProperty("sstiOption");
    JRadioButton auth = (JRadioButton) panel.getClientProperty("authOption");
    JRadioButton jwtOauth = (JRadioButton) panel.getClientProperty("jwtOauthOption");
    JRadioButton ctxAccess = (JRadioButton) panel.getClientProperty("ctxAccessOption");
    JRadioButton idor = (JRadioButton) panel.getClientProperty("idorOption");
    boolean accepted = pane.getValue() == pane.getOptions()[1];
    if (!accepted) return false;
    if (command != null && command.isEnabled() && command.isSelected()) {
      lastChoice = "os_command_injection";
      return true;
    }
    if (xxe != null && xxe.isEnabled() && xxe.isSelected()) {
      lastChoice = "xxe";
      return true;
    }
    if (ctxAccess != null && ctxAccess.isEnabled() && ctxAccess.isSelected()) {
      lastChoice = "context_access_control";
      return true;
    }
    if (idor != null && idor.isEnabled() && idor.isSelected()) {
      lastChoice = "authorization_logic";
      return true;
    }
    if (jwtOauth != null && jwtOauth.isEnabled() && jwtOauth.isSelected()) {
      lastChoice = "jwt_oauth";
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
    JRadioButton command = (JRadioButton) panel.getClientProperty("commandOption");
    JRadioButton xxe = (JRadioButton) panel.getClientProperty("xxeOption");
    JRadioButton ssti = (JRadioButton) panel.getClientProperty("sstiOption");
    JRadioButton auth = (JRadioButton) panel.getClientProperty("authOption");
    JRadioButton jwtOauth = (JRadioButton) panel.getClientProperty("jwtOauthOption");
    JRadioButton ctxAccess = (JRadioButton) panel.getClientProperty("ctxAccessOption");
    JRadioButton idor = (JRadioButton) panel.getClientProperty("idorOption");
    var run = new JButton("Run Selected Test");
    Runnable refresh =
        () -> {
          boolean selectedXxe = xxe != null && xxe.isEnabled() && xxe.isSelected();
          boolean selectedOther =
              (xss != null && xss.isEnabled() && xss.isSelected())
                  || (ssti != null && ssti.isEnabled() && ssti.isSelected())
                  || (auth != null && auth.isEnabled() && auth.isSelected())
                  || (jwtOauth != null && jwtOauth.isEnabled() && jwtOauth.isSelected())
                  || (ctxAccess != null && ctxAccess.isEnabled() && ctxAccess.isSelected())
                  || (idor != null && idor.isEnabled() && idor.isSelected())
                  || (command != null && command.isEnabled() && command.isSelected());
          run.setText(selectedXxe ? "Continue to Plan" : "Run Selected Test");
          run.setEnabled(selectedXxe || selectedOther);
        };
    if (xxe != null) xxe.addActionListener(ignored -> refresh.run());
    refresh.run();
    if (xss != null) xss.addActionListener(ignored -> refresh.run());
    if (ssti != null) ssti.addActionListener(ignored -> refresh.run());
    if (auth != null) auth.addActionListener(ignored -> refresh.run());
    if (jwtOauth != null) jwtOauth.addActionListener(ignored -> refresh.run());
    if (ctxAccess != null) ctxAccess.addActionListener(ignored -> refresh.run());
    if (idor != null) idor.addActionListener(ignored -> refresh.run());
    if (command != null) command.addActionListener(ignored -> refresh.run());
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
    var panel = new JPanel(new BorderLayout(9, 9));
    panel.add(
        new JLabel("Select a test based on the current Security Test Planner review."),
        BorderLayout.NORTH);
    var list = new JPanel();
    list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
    List<FamilyCapability> families =
        job.triage() == null
            ? List.of(
                new FamilyCapability("injection", "xss", "supported_now"),
                new FamilyCapability("injection", "os_command_injection", "supported_now"),
                new FamilyCapability("injection", "xxe", "supported_now"))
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
      var section = new JPanel(new GridLayout(0, 1, 0, 2));
      section.setBorder(javax.swing.BorderFactory.createTitledBorder(domainLabel(domain)));
      boolean found = false;
      for (var family : families) {
        if (!domain.equals(family.domain())) continue;
        found = true;
        boolean xssFamily = family.family().equals("xss");
        boolean commandFamily = family.family().equals("os_command_injection");
        boolean xxeFamily = family.family().equals("xxe");
        boolean sstiFamily = family.family().equals("ssti");
        boolean authFamily = family.family().equals("authentication_logic");
        boolean jwtOauthFamily = family.family().equals("jwt_oauth");
        boolean ctxAccessFamily = family.family().equals("context_access_control");
        boolean idorFamily = family.family().equals("authorization_logic");
        boolean runnable =
            (xssFamily && isXssRunnable(job))
                || (sstiFamily && isSstiRunnable(job))
                || (commandFamily && isCommandInjectionRunnable(job))
                || (xxeFamily && isXxeRunnable(job))
                || (authFamily && isAuthenticationLogicRunnable(job))
                || (jwtOauthFamily && isJwtOauthRunnable(job))
                || (ctxAccessFamily && isContextAccessRunnable(job))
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
        if (commandFamily) panel.putClientProperty("commandOption", option);
        if (xxeFamily) panel.putClientProperty("xxeOption", option);
        if (sstiFamily) panel.putClientProperty("sstiOption", option);
        if (authFamily) panel.putClientProperty("authOption", option);
        if (jwtOauthFamily) panel.putClientProperty("jwtOauthOption", option);
        if (ctxAccessFamily) panel.putClientProperty("ctxAccessOption", option);
        if (idorFamily) panel.putClientProperty("idorOption", option);
        if (runnable) group.add(option);
        section.add(option);
      }
      if (found) list.add(section);
    }
    var scroll = new JScrollPane(list);
    scroll.setPreferredSize(new Dimension(519, 309));
    panel.add(scroll, BorderLayout.CENTER);
    String message =
        !hasResponse && !isCommandInjectionRunnable(job) && !isXxeRunnable(job)
            ? "Capture a response before running a security test."
            : "context_access_control".equals(suggestedFamily)
                ? "Context-Dependent Access Control is suggested for this request. Review hints do not confirm a vulnerability."
                : "authorization_logic".equals(suggestedFamily)
                    ? "Horizontal IDOR Review is suggested for this request. Review hints do not confirm a vulnerability."
                : "jwt_oauth".equals(suggestedFamily)
                    ? "JWT & OAuth Review is suggested. Review hints do not confirm a vulnerability."
                    : "authentication_logic".equals(suggestedFamily)
                        ? "Authentication Logic Review is suggested. Review hints do not confirm a vulnerability."
                    : "xxe".equals(suggestedFamily)
                        ? "XXE is suggested for this XML request. Create a plan to review XML locations; a confirmed run sends at most four requests to a loopback target."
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

  static boolean isCommandInjectionRunnable(AnalysisJob job) {
    if (job == null
        || job.transaction() == null
        || job.transaction().request() == null
        || job.status() != model.AnalysisStatus.WAITING_CONFIRMATION
            && job.status() != model.AnalysisStatus.TRIAGE_FAILED) return false;
    if (job.triage() == null) return true;
    return job.triage().familyCatalog().stream()
        .anyMatch(
            family ->
                family.family().equals("os_command_injection")
                    && family.supportStatus().equals("supported_now"));
  }

  static boolean isXxeRunnable(AnalysisJob job) {
    if (job == null
        || job.transaction() == null
        || job.transaction().request() == null
        || job.status() != model.AnalysisStatus.WAITING_CONFIRMATION
            && job.status() != model.AnalysisStatus.TRIAGE_FAILED) return false;
    var request = job.transaction().request();
    String method = request.method() == null ? "" : request.method().toUpperCase();
    if (!List.of("POST", "PUT", "PATCH").contains(method)) return false;
    String body = request.body();
    if (body == null || body.isBlank()) return false;
    boolean xmlBody =
        body.matches(
            "(?is)^\\s*(?:<\\?xml\\b[^?]*\\?>\\s*)?<(?!html(?:\\s|>))[A-Za-z_][\\w.:-]*(?:\\s|>).*");
    boolean xmlType = false;
    if (request.headerEntries() != null) {
      xmlType =
          request.headerEntries().stream()
              .anyMatch(
                  header ->
                      header.name().equalsIgnoreCase("Content-Type")
                          && (header.value().toLowerCase().contains("+xml")
                              || List.of("application/xml", "text/xml")
                                  .contains(header.value().split(";", 2)[0].trim().toLowerCase())));
    } else if (request.headers() != null) {
      xmlType =
          request.headers().entrySet().stream()
              .anyMatch(
                  entry ->
                      entry.getKey().equalsIgnoreCase("Content-Type")
                          && (entry.getValue().toLowerCase().contains("+xml")
                              || List.of("application/xml", "text/xml")
                                  .contains(
                                      entry.getValue().split(";", 2)[0].trim().toLowerCase())));
    }
    if (!xmlBody && !xmlType) return false;
    if (job.triage() == null) return true;
    return job.triage().familyCatalog().stream()
        .anyMatch(f -> f.family().equals("xxe") && f.supportStatus().equals("supported_now"));
  }

  static boolean isAuthenticationLogicRunnable(AnalysisJob job) {
    return isAuthenticationFamilyRunnable(job, "authentication_logic");
  }

  static boolean isJwtOauthRunnable(AnalysisJob job) {
    return isAuthenticationFamilyRunnable(job, "jwt_oauth");
  }

  private static boolean isAuthenticationFamilyRunnable(AnalysisJob job, String familyName) {
    if (job == null
        || job.transaction() == null
        || job.transaction().response() == null
        || job.triage() == null
        || job.status() != model.AnalysisStatus.WAITING_CONFIRMATION) return false;
    boolean supported =
        job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    family.family().equals(familyName)
                        && family.supportStatus().equals("supported_now"));
    return supported && job.triage().backendCapabilities().authenticationAnalysisSupported();
  }

  static boolean isContextAccessRunnable(AnalysisJob job) {
    if (job == null
        || job.transaction() == null
        || job.transaction().response() == null
        || job.triage() == null
        || job.status() != model.AnalysisStatus.WAITING_CONFIRMATION) return false;
    boolean supported =
        job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    family.family().equals("context_access_control")
                        && family.supportStatus().equals("supported_now"));
    return supported && job.triage().backendCapabilities().authorizationAnalysisSupported();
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
        || isCommandInjectionRunnable(job)
        || isXxeRunnable(job)
        || isAuthenticationLogicRunnable(job)
        || isJwtOauthRunnable(job)
        || isContextAccessRunnable(job)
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
      case "xxe" -> "XML External Entity (XXE)";
      case "ssti" -> "SSTI";
      case "ssrf" -> "SSRF";
      case "authentication_logic" -> "Authentication Logic Review";
      case "jwt_oauth" -> "JWT & OAuth Review";
      case "context_access_control" -> "Context-Dependent Access Control";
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

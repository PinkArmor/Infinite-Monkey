package ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.GridLayout;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import model.AnalysisJob;
import model.FamilyCapability;

/** UI-only chooser. Available families and support statuses come from backend triage. */
final class SecurityTestDialog {
  private SecurityTestDialog() {}

  /** Request cap of one specialised SQL / NoSQL Injection probe run; the backend default. */
  static final int PROBE_BUDGET = 12;

  /** Tests picked in the dialog, in catalog order; empty when it was cancelled. */
  static List<JobAction> choose(Component parent, AnalysisJob job) {
    if (!isSecurityTestRunnable(job)) return List.of();
    JOptionPane pane = createOptionPane(job);
    var dialog = pane.createDialog(parent, "Choose Security Tests");
    if (parent != null && parent.getFont() != null) {
      UiFonts.applyDisplayFont(dialog, parent.getFont());
      dialog.pack();
      dialog.setLocationRelativeTo(parent);
    }
    dialog.setVisible(true);
    dialog.dispose();
    if (pane.getValue() != pane.getOptions()[1]) return List.of();
    return selectedActions((JPanel) pane.getMessage());
  }

  /** The ticked, runnable tests of a chooser panel, in the order the panel lists them. */
  static List<JobAction> selectedActions(JPanel panel) {
    var actions = new ArrayList<JobAction>();
    boolean probing = activeProbing(panel);
    for (JCheckBox option : options(panel))
      if (option.isSelected() && option.isEnabled()) {
        Object probe = option.getClientProperty("probeAction");
        actions.add(
            (JobAction) (probing && probe != null ? probe : option.getClientProperty("jobAction")));
      }
    return List.copyOf(actions);
  }

  /** True when the active-probing box of the panel is ticked. */
  static boolean activeProbing(JPanel panel) {
    return panel.getClientProperty("probeToggle") instanceof JCheckBox box
        && box.isSelected()
        && box.isEnabled();
  }

  /** Family keys behind {@link #selectedActions}, in the same order. */
  static List<String> selectedFamilies(JPanel panel) {
    var families = new ArrayList<String>();
    for (JCheckBox option : options(panel))
      if (option.isSelected() && option.isEnabled())
        families.add((String) option.getClientProperty("jobFamily"));
    return List.copyOf(families);
  }

  @SuppressWarnings("unchecked")
  private static List<JCheckBox> options(JPanel panel) {
    Object options = panel.getClientProperty("options");
    return options == null ? List.of() : (List<JCheckBox>) options;
  }

  static JOptionPane createOptionPane(AnalysisJob job) {
    JPanel panel = createPanel(job);
    var run = new JButton("Run Selected Test");
    Runnable refresh =
        () -> {
          List<JobAction> actions = selectedActions(panel);
          run.setText(
              actions.size() > 1
                  ? "Run " + actions.size() + " Selected Tests"
                  : actions.equals(List.of(JobAction.SELECT_XXE))
                      ? "Continue to Plan"
                      : "Run Selected Test");
          run.setEnabled(!actions.isEmpty());
        };
    refresh.run();
    for (JCheckBox option : options(panel)) option.addItemListener(ignored -> refresh.run());
    if (panel.getClientProperty("probeToggle") instanceof JCheckBox box)
      box.addItemListener(ignored -> refresh.run());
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
    var options = new ArrayList<JCheckBox>();
    var header = new JPanel(new BorderLayout(9, 0));
    header.add(
        new JLabel("Select one or more tests. Each selected test gets its own row."),
        BorderLayout.CENTER);
    var selectAll = new JButton("Select all");
    var clear = new JButton("Clear");
    selectAll.addActionListener(
        ignored -> {
          for (JCheckBox option : options) if (option.isEnabled()) option.setSelected(true);
        });
    clear.addActionListener(
        ignored -> {
          for (JCheckBox option : options) option.setSelected(false);
        });
    var bulk = new JPanel(new GridLayout(1, 2, 6, 0));
    bulk.add(selectAll);
    bulk.add(clear);
    header.add(bulk, BorderLayout.EAST);
    panel.add(header, BorderLayout.NORTH);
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
    // After a preliminary test its ranking replaces the passive triage suggestion.
    Map<String, String> priorities = recommendedPriorities(job);
    for (String domain : List.of("injection", "authentication", "authorization")) {
      var section = new JPanel(new GridLayout(0, 1, 0, 2));
      section.setBorder(javax.swing.BorderFactory.createTitledBorder(domainLabel(domain)));
      boolean found = false;
      for (var family : families) {
        if (!domain.equals(family.domain())) continue;
        found = true;
        boolean xssFamily = family.family().equals("xss");
        boolean runnable = isRunnable(job, family);
        String priority = priorities.get(family.family());
        boolean suggested =
            runnable
                && (priorities.isEmpty()
                    ? family.family().equals(suggestedFamily)
                        || (suggestedFamily == null && xssFamily && xssSuggested)
                    : "recommended".equals(priority));
        String title =
            familyLabel(family.family())
                + "  ["
                + statusLabel(family.supportStatus())
                + "]"
                + (priorities.isEmpty()
                    ? suggested ? "  Suggested" : ""
                    : priority == null ? "" : "  " + BehaviorPanel.priorityLabel(priority));
        var option = new JCheckBox(title);
        option.setEnabled(runnable);
        option.setSelected(suggested);
        option.putClientProperty("html.disable", true);
        option.putClientProperty("jobAction", actionFor(family.family(), xssSuggested));
        option.putClientProperty("probeAction", probeActionFor(family.family()));
        option.putClientProperty("jobFamily", family.family());
        options.add(option);
        section.add(option);
      }
      if (found) list.add(section);
    }
    panel.putClientProperty("options", List.copyOf(options));
    var scroll = new JScrollPane(list);
    scroll.setPreferredSize(
        new Dimension(560, Math.min(list.getPreferredSize().height + 8, 540)));
    panel.add(scroll, BorderLayout.CENTER);
    boolean canProbe =
        options.stream()
            .anyMatch(option -> option.isEnabled() && option.getClientProperty("probeAction") != null);
    var probe =
        new JCheckBox(
            "Active probing for SQL Injection and NoSQL Injection: the tool sends up to "
                + PROBE_BUDGET
                + " test requests per test");
    probe.putClientProperty("html.disable", true);
    probe.setEnabled(canProbe);
    // Ticked by default: a clean request gives these two tests nothing to read, and the probes are
    // still sent only after their own confirmation dialog.
    probe.setSelected(canProbe);
    probe.setToolTipText(
        "Unticked: these two tests only read the captured request and response. Ticked: they send"
            + " quote, true/false, operator and time-delay probes after a confirmation.");
    panel.putClientProperty("probeToggle", probe);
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
                                    : "No test is strongly suggested. Tests that are not suggested may produce low-confidence or no results.";
    if (!priorities.isEmpty())
      message =
          "Priorities come from the preliminary test. Any test can still be run; a low rank is"
              + " not proof that the test would find nothing.";
    var footer = new JPanel(new GridLayout(0, 1, 0, 4));
    footer.add(probe);
    footer.add(new JLabel(message));
    panel.add(footer, BorderLayout.SOUTH);
    return panel;
  }

  private static boolean preliminaryFinished(AnalysisJob job) {
    return job.preliminary() != null
        && job.preliminary().run() != null
        && job.preliminary().run().terminal();
  }

  /** Family key to recommendation priority from a finished preliminary run; empty when none. */
  static Map<String, String> recommendedPriorities(AnalysisJob job) {
    var out = new HashMap<String, String>();
    if (job == null || !preliminaryFinished(job)) return out;
    var recommendations = job.preliminary().run().recommendations();
    if (recommendations != null)
      for (var item : recommendations)
        if (item.family() != null && item.priority() != null)
          out.put(item.family(), item.priority());
    return out;
  }

  private static JobAction probeActionFor(String family) {
    return switch (family) {
      case "sql_injection" -> JobAction.PROBE_SQL_INJECTION;
      case "nosql_injection" -> JobAction.PROBE_NOSQL_INJECTION;
      default -> null;
    };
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
    if (job == null || job.transaction() == null) return false;
    if (job.triage() == null)
      return isXssRunnable(job) || isCommandInjectionRunnable(job) || isXxeRunnable(job);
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
        || !"supported_now".equals(family.supportStatus())
        || actionFor(family.family(), false) == null) return false;
    return switch (family.family()) {
      case "xss" -> isXssRunnable(job);
      case "ssti" -> isSstiRunnable(job);
      // The active checks take a fresh baseline, so a captured response is not required.
      case "os_command_injection" -> isCommandInjectionRunnable(job);
      case "xxe" -> isXxeRunnable(job);
      case "authentication_logic" -> isAuthenticationLogicRunnable(job);
      case "jwt_oauth" -> isJwtOauthRunnable(job);
      case "authorization_logic" -> isAuthorizationLogicRunnable(job);
      case "context_access_control" -> isContextAccessRunnable(job);
      // The passive family analyzers need only a captured response.
      default -> job.transaction().response() != null;
    };
  }

  private static JobAction actionFor(String family, boolean xssSuggested) {
    return switch (family) {
      case "xss" -> xssSuggested ? JobAction.RUN_XSS : JobAction.ANALYZE_XSS_ANYWAY;
      case "ssti" -> JobAction.RUN_SSTI;
      case "os_command_injection" -> JobAction.CREATE_COMMAND_INJECTION_ACTIVE_PLAN;
      case "xxe" -> JobAction.SELECT_XXE;
      case "authentication_logic" -> JobAction.RUN_AUTHENTICATION_LOGIC;
      case "jwt_oauth" -> JobAction.RUN_JWT_OAUTH;
      case "authorization_logic" -> JobAction.RUN_AUTHORIZATION_LOGIC;
      case "context_access_control" -> JobAction.RUN_CONTEXT_ACCESS;
      case "sql_injection" -> JobAction.RUN_SQL_INJECTION;
      case "nosql_injection" -> JobAction.RUN_NOSQL_INJECTION;
      case "mfa" -> JobAction.RUN_MFA;
      case "password_reset" -> JobAction.RUN_PASSWORD_RESET;
      case "vertical_access_control" -> JobAction.RUN_VERTICAL_ACCESS_CONTROL;
      default -> null;
    };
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
      case "xxe" -> "XML External Entity (XXE)";
      case "ssti" -> "SSTI";
      case "ssrf" -> "SSRF";
      case "authentication_logic" -> "Authentication Logic Review";
      case "jwt_oauth" -> "JWT & OAuth Review";
      case "context_access_control" -> "Context-Dependent Access Control";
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

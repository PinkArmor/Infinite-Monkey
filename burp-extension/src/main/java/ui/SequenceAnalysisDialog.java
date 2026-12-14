package ui;

import burp.api.montoya.http.message.HttpRequestResponse;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.GridLayout;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;

/** Labels an explicitly selected HTTP-history sequence; it never sends or replays traffic. */
public final class SequenceAnalysisDialog {
  /** {@code roles} is empty unless the relation compares roles. */
  public record Plan(String family, List<String> roles) {}

  /** One relation the backend looks for across the selected transactions. */
  private record Relation(String label, String family, boolean roles, String hint) {
    @Override
    public String toString() {
      return label;
    }
  }

  private static final Relation[] RELATIONS = {
    new Relation(
        "MFA / 2FA: session used before the code step",
        "mfa",
        false,
        "Select the password step, then the protected page, in the order they were sent."),
    new Relation(
        "Vertical Access Control: same request as two roles",
        "vertical_access_control",
        true,
        "Label the low-privileged and the high-privileged request to the same endpoint."),
    new Relation(
        "Vertical Access Control: refused, then accepted",
        "vertical_access_control",
        false,
        "Select the refused request and the accepted variant of one session (other method,"
            + " added Referer or a later step)."),
    new Relation(
        "SQL Injection: two injected variants or a delay",
        "sql_injection",
        false,
        "Select a TRUE and a FALSE variant, or a delayed request and the same request without"
            + " the delay."),
    new Relation(
        "NoSQL Injection: two injected variants or a delay",
        "nosql_injection",
        false,
        "Select a TRUE and a FALSE variant, or a delayed request and the same request without"
            + " the delay."),
  };

  private SequenceAnalysisDialog() {}

  public static Plan choose(Component parent, List<HttpRequestResponse> selected) {
    if (selected == null || selected.size() < 2 || selected.size() > 10) return null;
    var family = new JComboBox<>(RELATIONS);
    var roleBoxes = new ArrayList<JComboBox<String>>();
    var rows = new JPanel(new GridLayout(0, 2, 8, 4));
    for (int index = 0; index < selected.size(); index++) {
      HttpRequestResponse pair = selected.get(index);
      rows.add(new JLabel((index + 1) + ". " + safeRequestLabel(pair)));
      var role = new JComboBox<>(new String[] {"anonymous", "low", "high"});
      role.setSelectedItem(index == 0 ? "low" : index == 1 ? "high" : "anonymous");
      roleBoxes.add(role);
      rows.add(role);
    }
    var hint = new JLabel();
    Runnable updateRoles =
        () -> {
          var relation = (Relation) family.getSelectedItem();
          roleBoxes.forEach(box -> box.setEnabled(relation.roles()));
          hint.setText(relation.hint());
        };
    family.addActionListener(ignored -> updateRoles.run());
    updateRoles.run();

    var panel = new JPanel(new BorderLayout(8, 8));
    panel.add(family, BorderLayout.NORTH);
    panel.add(new JScrollPane(rows), BorderLayout.CENTER);
    panel.add(hint, BorderLayout.SOUTH);

    while (true) {
      int choice =
          JOptionPane.showConfirmDialog(
              parent,
              panel,
              "Analyze Selected Sequence",
              JOptionPane.OK_CANCEL_OPTION,
              JOptionPane.PLAIN_MESSAGE);
      if (choice != JOptionPane.OK_OPTION) return null;
      var relation = (Relation) family.getSelectedItem();
      if (!relation.roles()) return new Plan(relation.family(), List.of());
      List<String> roles = roleBoxes.stream().map(box -> (String) box.getSelectedItem()).toList();
      if (roles.contains("low") && roles.contains("high"))
        return new Plan(relation.family(), roles);
      JOptionPane.showMessageDialog(
          parent,
          "Comparing roles needs at least one low and one high role item.",
          "Missing role labels",
          JOptionPane.WARNING_MESSAGE);
    }
  }

  private static String safeRequestLabel(HttpRequestResponse pair) {
    if (pair == null || pair.request() == null) return "missing request";
    String url = pair.request().url();
    try {
      URI uri = URI.create(url);
      String path = uri.getRawPath();
      return pair.request().method() + " " + (path == null || path.isBlank() ? "/" : path);
    } catch (IllegalArgumentException ignored) {
      return pair.request().method() + " selected request";
    }
  }
}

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
  public record Plan(String family, List<String> roles) {}

  private SequenceAnalysisDialog() {}

  public static Plan choose(Component parent, List<HttpRequestResponse> selected) {
    if (selected == null || selected.size() < 2 || selected.size() > 10) return null;
    var family = new JComboBox<>(new String[] {"MFA / 2FA", "Vertical Access Control"});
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
    Runnable updateRoles =
        () -> {
          boolean vertical = family.getSelectedIndex() == 1;
          roleBoxes.forEach(box -> box.setEnabled(vertical));
        };
    family.addActionListener(ignored -> updateRoles.run());
    updateRoles.run();

    var panel = new JPanel(new BorderLayout(8, 8));
    panel.add(family, BorderLayout.NORTH);
    panel.add(new JScrollPane(rows), BorderLayout.CENTER);
    panel.add(
        new JLabel("MFA uses displayed order as step 1..N; Vertical AC uses role labels."),
        BorderLayout.SOUTH);

    while (true) {
      int choice =
          JOptionPane.showConfirmDialog(
              parent,
              panel,
              "Analyze Selected Sequence",
              JOptionPane.OK_CANCEL_OPTION,
              JOptionPane.PLAIN_MESSAGE);
      if (choice != JOptionPane.OK_OPTION) return null;
      if (family.getSelectedIndex() == 0) return new Plan("mfa", List.of());
      List<String> roles = roleBoxes.stream().map(box -> (String) box.getSelectedItem()).toList();
      if (roles.contains("low") && roles.contains("high"))
        return new Plan("vertical_access_control", roles);
      JOptionPane.showMessageDialog(
          parent,
          "Vertical Access Control needs at least one low and one high role item.",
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

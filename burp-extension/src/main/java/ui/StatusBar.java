package ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GridBagLayout;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;

/** Last status message on the left, session counters on the right. */
final class StatusBar extends JPanel {
  private final JLabel message = new JLabel();
  private final JLabel counters = new JLabel();
  private final JProgressBar running = new JProgressBar();

  StatusBar(String initialMessage) {
    super(new BorderLayout(12, 0));
    setBorder(BorderFactory.createEmptyBorder(3, 8, 3, 8));
    message.putClientProperty("html.disable", true);
    message.setText(initialMessage);
    add(message, BorderLayout.CENTER);
    // Shown only while at least one transaction is being processed; it reports no percentage.
    running.setIndeterminate(true);
    running.setPreferredSize(new Dimension(90, 6));
    running.setVisible(false);
    var holder = new JPanel(new GridBagLayout());
    holder.setOpaque(false);
    holder.add(running);
    var east = new JPanel(new BorderLayout(10, 0));
    east.setOpaque(false);
    east.add(holder, BorderLayout.WEST);
    east.add(counters, BorderLayout.CENTER);
    add(east, BorderLayout.EAST);
  }

  void setMessage(String text) {
    message.setText(text);
    message.setToolTipText(text);
  }

  String message() {
    return message.getText();
  }

  String counters() {
    return counters.getText();
  }

  void showCounters(int jobs, int running, int needAction, int findings) {
    this.running.setVisible(running > 0);
    counters.setText(
        jobs == 0
            ? ""
            : jobs
                + (jobs == 1 ? " transaction" : " transactions")
                + " · "
                + running
                + " running · "
                + needAction
                + " awaiting action · "
                + findings
                + (findings == 1 ? " finding" : " findings"));
  }

  void applyAppearance(UiPalette palette) {
    setBackground(palette.alternateSurface());
    message.setForeground(palette.muted());
    counters.setForeground(palette.muted());
  }
}

package ui;

import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.image.BufferedImage;
import java.io.File;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.imageio.ImageIO;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/**
 * Renders the tab outside Burp with fixture jobs and writes PNG files. Developer tool for layout
 * checks: it is not a Burp integration test, it sends no network traffic, and the durations it
 * shows come from short sleeps between fixture stages.
 *
 * <p>Usage: WorkbenchPreview &lt;out-dir&gt; &lt;light|dark&gt; &lt;width&gt; &lt;height&gt;
 * [scale]
 */
public final class WorkbenchPreview {
  private WorkbenchPreview() {}

  private record Scene(String name, int row, String tab) {}

  public static void main(String[] args) throws Exception {
    File out = new File(args.length > 0 ? args[0] : "target/ui-preview");
    boolean dark = args.length > 1 && "dark".equals(args[1]);
    int width = args.length > 2 ? Integer.parseInt(args[2]) : 1920;
    int height = args.length > 3 ? Integer.parseInt(args[3]) : 1080;
    double scale = args.length > 4 ? Double.parseDouble(args[4]) : 1.0;
    out.mkdirs();
    installLookAndFeel(dark);
    Font display = UIManager.getFont("Label.font");
    Font editor = new Font(Font.MONOSPACED, Font.PLAIN, display == null ? 13 : display.getSize());
    UserInterface burp =
        (UserInterface)
            Proxy.newProxyInstance(
                WorkbenchPreview.class.getClassLoader(),
                new Class<?>[] {UserInterface.class},
                (proxy, method, methodArgs) ->
                    switch (method.getName()) {
                      case "currentTheme" -> dark ? Theme.DARK : Theme.LIGHT;
                      case "currentDisplayFont" -> display;
                      case "currentEditorFont" -> editor;
                      default -> null;
                    });
    var scenes =
        List.of(
            new Scene("02-sqli-analysis", 0, "Analysis"),
            new Scene("03-sqli-overview", 0, "Overview"),
            new Scene("04-auth-analysis", 1, "Analysis"),
            new Scene("05-auth-knowledge", 1, "Knowledge / RAG"),
            new Scene("06-auth-active", 1, "Active Test"),
            new Scene("07-idor-analysis", 2, "Analysis"),
            new Scene("08-cmdi-active", 3, "Active Test"),
            new Scene("09-planner", 4, "Security Test Planner"),
            new Scene("10-request", 0, "Request"),
            new Scene("11-technology", 0, "Technology"),
            new Scene("12-failed", 6, "Overview"),
            new Scene("13-report", 1, "Report"),
            new Scene("14-running", 5, "Overview"),
            new Scene("16-preliminary-config", 11, "Preliminary Test"),
            new Scene("17-preliminary-log", 9, "Preliminary Test"),
            new Scene("18-behavior", 9, "Behavioral Analysis"),
            new Scene("19-probe-analysis", 8, "Analysis"),
            new Scene("20-probe-overview", 8, "Overview"),
            new Scene("21-probe-report", 8, "Report"),
            new Scene("22-preliminary-running", 10, "Preliminary Test"));
    String suffix = (dark ? "dark" : "light") + "-" + width + "x" + height;
    var tabRef = new AtomicReference<InfiniteMonkeyTab>();
    var hostRef = new AtomicReference<JPanel>();
    SwingUtilities.invokeAndWait(
        () -> {
          var tab = new InfiniteMonkeyTab();
          tab.followBurpTheme(burp);
          tab.setConnectionInfo(
              "http://127.0.0.1:8000/api/v1/analyze", java.time.Duration.ofSeconds(150), 100000);
          // A plain host panel keeps this usable on a headless JDK.
          var host = new JPanel(new BorderLayout());
          host.add(tab);
          host.setSize(new Dimension(width, height));
          host.addNotify();
          tabRef.set(tab);
          hostRef.set(host);
          shoot(host, new File(out, "01-empty-" + suffix + ".png"), scale);
        });
    var tab = tabRef.get();
    var host = hostRef.get();
    int row = 0;
    var scripts = new java.util.ArrayList<>(PreviewFixtures.scripts());
    scripts.addAll(PreviewFixtures.workflowScripts());
    SwingUtilities.invokeAndWait(() -> tab.setOverrideConfirmation(() -> true));
    for (var script : scripts) {
      int index = row++;
      var stages = script.stages();
      SwingUtilities.invokeAndWait(
          () -> {
            tab.addJob(stages.get(0));
            tab.updateJob(stages.get(0));
            if (script.choose() == null) return;
            tab.setSecurityTestChooser(job -> script.choose());
            find(tab, JTable.class).setRowSelectionInterval(index, index);
            findButton(tab, "Run Security Test...").doClick();
          });
      for (int stage = 1; stage < stages.size(); stage++) {
        var next = stages.get(stage);
        SwingUtilities.invokeAndWait(() -> tab.updateJob(next));
        Thread.sleep(140L * (index + 2));
      }
    }
    SwingUtilities.invokeAndWait(
        () -> {
          JTable table = find(tab, JTable.class);
          JTabbedPane tabs = find(tab, JTabbedPane.class);
          for (var scene : scenes) {
            int index = tabs.indexOfTab(scene.tab());
            if (index < 0) continue;
            table.setRowSelectionInterval(scene.row(), scene.row());
            tabs.setSelectedIndex(index);
            shoot(host, new File(out, scene.name() + "-" + suffix + ".png"), scale);
          }
          // The chooser dialog's content, laid out at its preferred size.
          var chooser = SecurityTestDialog.createOptionPane(PreviewFixtures.xmlWaitingForChoice());
          tickForPreview(chooser);
          var frame = new JPanel(new BorderLayout());
          frame.add(chooser);
          frame.setSize(chooser.getPreferredSize());
          frame.addNotify();
          shoot(frame, new File(out, "15-chooser-dialog-" + suffix + ".png"), scale);
          frame.removeNotify();
          var ranked = SecurityTestDialog.createOptionPane(PreviewFixtures.productSurveyed());
          var rankedFrame = new JPanel(new BorderLayout());
          rankedFrame.add(ranked);
          rankedFrame.setSize(ranked.getPreferredSize());
          rankedFrame.addNotify();
          shoot(rankedFrame, new File(out, "23-chooser-recommended-" + suffix + ".png"), scale);
          rankedFrame.removeNotify();
          tab.close();
          host.removeNotify();
        });
    System.exit(0);
  }

  private static void installLookAndFeel(boolean dark) {
    try {
      Class.forName(dark ? "com.formdev.flatlaf.FlatDarkLaf" : "com.formdev.flatlaf.FlatLightLaf")
          .getMethod("setup")
          .invoke(null);
    } catch (ReflectiveOperationException e) {
      System.err.println("FlatLaf is not on the classpath; using the default look and feel.");
    }
  }

  private static void shoot(JPanel content, File file, double scale) {
    try {
      content.validate();
      layoutAll(content);
      var image =
          new BufferedImage(
              (int) Math.round(content.getWidth() * scale),
              (int) Math.round(content.getHeight() * scale),
              BufferedImage.TYPE_INT_RGB);
      var graphics = image.createGraphics();
      graphics.scale(scale, scale);
      content.paint(graphics);
      graphics.dispose();
      ImageIO.write(image, "png", file);
      System.out.println(file.getPath());
    } catch (java.io.IOException e) {
      throw new java.io.UncheckedIOException(e);
    }
  }

  private static void layoutAll(Component component) {
    component.doLayout();
    if (component instanceof Container container)
      for (Component child : container.getComponents()) layoutAll(child);
  }

  private static JButton findButton(Container parent, String title) {
    for (Component child : parent.getComponents()) {
      if (child instanceof JButton button && title.equals(button.getText())) return button;
      if (child instanceof Container container) {
        JButton result = findButton(container, title);
        if (result != null) return result;
      }
    }
    return null;
  }

  /** Ticks three tests so the picture shows a multiple selection. */
  private static void tickForPreview(Container parent) {
    for (var child : parent.getComponents()) {
      if (child instanceof javax.swing.JCheckBox option
          && (option.getText().startsWith("XSS")
              || option.getText().startsWith("SQL Injection")
              || option.getText().startsWith("NoSQL Injection"))) option.setSelected(true);
      if (child instanceof Container container) tickForPreview(container);
    }
  }

  private static <T> T find(Container parent, Class<T> type) {
    for (Component child : parent.getComponents()) {
      if (type.isInstance(child)) return type.cast(child);
      if (child instanceof Container container) {
        T result = find(container, type);
        if (result != null) return result;
      }
    }
    return null;
  }
}

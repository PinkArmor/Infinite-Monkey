package ui;

import java.awt.Component;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.JButton;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import model.AnalysisJob;

/** Component lookups and fixture playback shared by the workbench tests. */
final class UiTestSupport {
  private UiTestSupport() {}

  static InfiniteMonkeyTab newTab() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    return ref.get();
  }

  static <T> T find(Container parent, Class<T> type) {
    for (Component child : parent.getComponents()) {
      if (type.isInstance(child)) return type.cast(child);
      if (child instanceof Container container) {
        T result = find(container, type);
        if (result != null) return result;
      }
    }
    return null;
  }

  static <T> List<T> findAll(Container parent, Class<T> type) {
    List<T> found = new ArrayList<>();
    for (Component child : parent.getComponents()) {
      if (type.isInstance(child)) found.add(type.cast(child));
      if (child instanceof Container container) found.addAll(findAll(container, type));
    }
    return found;
  }

  static JButton findButton(Container parent, String title) {
    for (JButton button : findAll(parent, JButton.class))
      if (title.equals(button.getText())) return button;
    return null;
  }

  static JTable jobTable(InfiniteMonkeyTab tab) {
    return find(tab, JTable.class);
  }

  static Container detailTab(InfiniteMonkeyTab tab, String title) {
    var tabs = find(tab, JTabbedPane.class);
    return (Container) tabs.getComponentAt(tabs.indexOfTab(title));
  }

  /** Adds one job the way the service does: first snapshot, then an update. EDT only. */
  static void show(InfiniteMonkeyTab tab, AnalysisJob job) {
    tab.addJob(job);
    tab.updateJob(job);
  }

  /** Plays a fixture script, picking its chooser action through the real toolbar button. */
  static void play(InfiniteMonkeyTab tab, PreviewFixtures.Script script, int row) {
    var stages = script.stages();
    show(tab, stages.get(0));
    if (script.choose() != null) {
      tab.setSecurityTestChooser(job -> script.choose());
      jobTable(tab).setRowSelectionInterval(row, row);
      findButton(tab, "Run Security Test...").doClick();
    }
    for (int stage = 1; stage < stages.size(); stage++) tab.updateJob(stages.get(stage));
  }
}

package ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Component;
import java.awt.Container;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.*;
import model.*;
import org.junit.jupiter.api.Test;

class InfiniteMonkeyTabTest {
  @Test
  void jobLifecycleSortedSelectionEmptyAndFailedResults() throws Exception {
    AtomicReference<InfiniteMonkeyTab> ref = new AtomicReference<>();
    SwingUtilities.invokeAndWait(() -> ref.set(new InfiniteMonkeyTab()));
    var tab = ref.get();
    var job = AnalysisJob.queued("GET", "/z");
    var other = AnalysisJob.queued("POST", "/a");
    tab.addJob(job);
    tab.addJob(other);
    SwingUtilities.invokeAndWait(
        () -> assertEquals("Queued", find(tab, JTable.class).getValueAt(0, 2)));
    tab.updateJob(job.analyzing());
    SwingUtilities.invokeAndWait(
        () -> assertEquals("Analyzing", find(tab, JTable.class).getValueAt(0, 2)));
    var finding =
        new Finding(
            "Reflection",
            null,
            "info",
            1.0,
            List.of(new Evidence("response.body", "<html>literal</html>")),
            "explanation",
            "recommendation");
    tab.updateJob(job.completed(new AnalysisResponse("success", List.of(finding, finding))));
    tab.updateJob(other.failed("Backend unavailable"));
    SwingUtilities.invokeAndWait(
        () -> {
          var table = find(tab, JTable.class);
          table.getRowSorter().toggleSortOrder(1);
          table.setRowSelectionInterval(0, 0);
          assertTrue(
              find(tab, FindingDetailPanel.class).detailText().contains("Backend unavailable"));
          table.setRowSelectionInterval(1, 1);
          assertEquals("2", table.getValueAt(1, 3));
          assertEquals(2, find(tab, JList.class).getModel().getSize());
          assertTrue(
              find(tab, FindingDetailPanel.class).detailText().contains("<html>literal</html>"));
        });
    tab.updateJob(job.completed(new AnalysisResponse("success", List.of())));
    SwingUtilities.invokeAndWait(
        () -> assertTrue(find(tab, FindingDetailPanel.class).detailText().contains("No findings")));
    tab.close();
    tab.addJob(AnalysisJob.queued("GET", "ignored"));
    SwingUtilities.invokeAndWait(() -> assertEquals(2, find(tab, JTable.class).getRowCount()));
  }

  @Test
  void modelRequiresEdtAndRepeatedUrlsHaveIndependentIds() throws Exception {
    var model = new AnalysisTableModel();
    var first = AnalysisJob.queued("GET", "/");
    var second = AnalysisJob.queued("GET", "/");
    assertThrows(IllegalStateException.class, () -> model.add(first));
    SwingUtilities.invokeAndWait(
        () -> {
          model.add(first);
          model.add(second);
          model.update(first.failed("error"));
          assertEquals("Failed", model.getValueAt(0, 2));
          assertEquals("Queued", model.getValueAt(1, 2));
        });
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

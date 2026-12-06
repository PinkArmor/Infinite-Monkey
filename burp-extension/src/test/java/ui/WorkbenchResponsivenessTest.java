package ui;

import static org.junit.jupiter.api.Assertions.*;
import static ui.UiTestSupport.*;

import java.awt.BorderLayout;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import model.AnalysisJob;
import model.CommandInjectionActiveRun;
import model.CommandInjectionCandidate;
import model.CommandInjectionDecisionTrace;
import model.CommandInjectionExchange;
import org.junit.jupiter.api.Test;

/** Behaviour that keeps the tab responsive: no work for no change, and no work for hidden views. */
class WorkbenchResponsivenessTest {
  private static CommandInjectionActiveRun run(int used, String state) {
    var candidate =
        new CommandInjectionCandidate(
            "ci-1", "FORM", "storeId", 1, "body.storeId", "item42", "high");
    List<CommandInjectionExchange> exchanges = new java.util.ArrayList<>();
    for (int number = 1; number <= used; number++)
      exchanges.add(
          new CommandInjectionExchange(
              number,
              "probe",
              "posix_echo_semicolon",
              "item42;echo im_" + number,
              "POST",
              "http://127.0.0.1:9003/vulnerable/form",
              "storeId=item42",
              200,
              6,
              "im_" + number,
              true,
              true,
              null));
    return new CommandInjectionActiveRun(
        "success",
        "run-1",
        "plan-9c1e",
        state,
        "OUTPUT_PROBE",
        used,
        9,
        candidate,
        exchanges,
        List.of(new CommandInjectionDecisionTrace("rule", "OUTPUT_PROBE", "Probing output.")),
        null,
        null);
  }

  @Test
  void aPollWithoutNewsTouchesNeitherTheTableNorTheDetail() throws Exception {
    var tab = newTab();
    AnalysisJob base = PreviewFixtures.commandInjectionPlanReady();
    var events = new AtomicInteger();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(base);
          tab.updateJob(base.commandInjectionRunUpdated(run(2, "RUNNING")));
          jobTable(tab).setRowSelectionInterval(0, 0);
          var log = find(find(tab, ActiveTestPanel.class), JTextPane.class);
          String before = log.getText();
          var document = log.getDocument();
          jobTable(tab).getModel().addTableModelListener(event -> events.incrementAndGet());
          for (int poll = 0; poll < 50; poll++)
            tab.updateJob(base.commandInjectionRunUpdated(run(2, "RUNNING")));
          assertEquals(0, events.get(), "an equal snapshot fires no table event");
          assertSame(document, log.getDocument(), "the log is not rebuilt");
          assertEquals(before, log.getText());
          tab.updateJob(base.commandInjectionRunUpdated(run(3, "RUNNING")));
          assertEquals(1, events.get(), "a changed snapshot updates exactly its row");
          assertTrue(log.getText().contains("Requests used: 3 / 9"));
          assertEquals(0, jobTable(tab).getSelectedRow());
        });
    tab.close();
  }

  @Test
  void aBurstFromTheWorkerThreadCollapsesToTheNewestSnapshot() throws Exception {
    var tab = newTab();
    AnalysisJob base = PreviewFixtures.commandInjectionPlanReady();
    var events = new AtomicInteger();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(base);
          jobTable(tab).setRowSelectionInterval(0, 0);
          jobTable(tab).getModel().addTableModelListener(event -> events.incrementAndGet());
        });
    // Hold the event thread so the whole burst is queued before any of it is applied.
    var release = new CountDownLatch(1);
    SwingUtilities.invokeLater(
        () -> {
          try {
            release.await(5, TimeUnit.SECONDS);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        });
    for (int poll = 1; poll <= 200; poll++)
      tab.updateJob(base.commandInjectionRunUpdated(run(1 + poll % 8, "RUNNING")));
    tab.updateJob(base.commandInjectionRunUpdated(run(9, "RUNNING")));
    release.countDown();
    SwingUtilities.invokeAndWait(
        () -> {
          assertEquals(1, events.get(), "201 queued snapshots become one table update");
          String summary = find(tab, ActiveTestPanel.class).summaryText();
          assertTrue(summary.contains("Requests sent: 9 of 9"), summary);
          assertEquals(0, jobTable(tab).getSelectedRow());
        });
    tab.close();
  }

  @Test
  void hiddenTextViewsAreBuiltOnlyWhenTheyBecomeVisible() throws Exception {
    var tab = newTab();
    var host = new JPanel(new BorderLayout());
    SwingUtilities.invokeAndWait(
        () -> {
          host.add(tab);
          host.setSize(1280, 720);
          host.addNotify();
          host.validate();
          assertTrue(tab.isShowing());
          show(tab, PreviewFixtures.commandInjectionConfirmed());
          jobTable(tab).setRowSelectionInterval(0, 0);
          var tabs = find(tab, JTabbedPane.class);
          assertEquals("Overview", tabs.getTitleAt(tabs.getSelectedIndex()));
          var log = find(find(tab, ActiveTestPanel.class), JTextPane.class);
          assertEquals(0, log.getDocument().getLength(), "the hidden log is not rendered yet");
          tabs.setSelectedIndex(tabs.indexOfTab("Active Test"));
          host.validate();
          assertTrue(log.getDocument().getLength() > 0, "showing the tab renders it");
          tab.close();
          host.removeNotify();
        });
  }

  @Test
  @SuppressWarnings("unchecked")
  void pollingKeepsTheTargetInputTheUserPicked() throws Exception {
    var tab = newTab();
    AnalysisJob base = PreviewFixtures.commandInjectionPlanReady();
    SwingUtilities.invokeAndWait(
        () -> {
          show(tab, base);
          jobTable(tab).setRowSelectionInterval(0, 0);
          JComboBox<Object> chooser = find(find(tab, ActiveTestPanel.class), JComboBox.class);
          var model = chooser.getModel();
          chooser.setSelectedIndex(1);
          tab.updateJob(base.commandInjectionRunUpdated(run(1, "RUNNING")));
          tab.updateJob(base.commandInjectionRunUpdated(run(2, "RUNNING")));
          assertSame(model, chooser.getModel(), "the same plan does not rebuild the list");
          assertEquals(1, chooser.getSelectedIndex(), "the user's pick survives polling");
        });
    tab.close();
  }

  @Test
  void aNewTransactionIsSelectedOnlyWhenNoRowIs() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(PreviewFixtures.waitingForChoice());
          assertEquals(0, jobTable(tab).getSelectedRow(), "the first arrival is selected");
          tab.addJob(PreviewFixtures.sqlInjectionCompleted());
          assertEquals(0, jobTable(tab).getSelectedRow(), "a later arrival does not take over");
          findButton(tab, "Clear").doClick();
          assertEquals(-1, jobTable(tab).getSelectedRow(), "deleting leaves nothing selected");
        });
    tab.close();
  }

  @Test
  void theSelectedTransactionFollowsItsNextStepFromTheLaunchTabsOnly() throws Exception {
    var tab = newTab();
    AnalysisJob ready = PreviewFixtures.commandInjectionPlanReady();
    AnalysisJob waiting = ready.waiting(PreviewFixtures.triage(null, List.of()));
    SwingUtilities.invokeAndWait(
        () -> {
          var tabs = find(tab, JTabbedPane.class);
          tab.addJob(waiting);
          tab.updateJob(waiting.commandInjectionPlanning());
          tab.updateJob(ready);
          assertEquals("Active Test", tabs.getTitleAt(tabs.getSelectedIndex()));

          // From any other tab the user stays where they are.
          tabs.setSelectedIndex(tabs.indexOfTab("Request"));
          tab.updateJob(ready.commandInjectionPlanning());
          tab.updateJob(ready.commandInjectionRunUpdated(run(1, "RUNNING")));
          tab.updateJob(ready.commandInjectionRunUpdated(run(9, "COMPLETED")));
          assertEquals("Request", tabs.getTitleAt(tabs.getSelectedIndex()));
        });
    tab.close();
  }

  @Test
  void deleteAndEnterActOnTheSelectedTransaction() throws Exception {
    var tab = newTab();
    var deleted = new java.util.ArrayList<String>();
    var chosen = new java.util.ArrayList<AnalysisJob>();
    tab.setJobDeletionListener(deleted::addAll);
    tab.setSecurityTestChooser(
        job -> {
          chosen.add(job);
          return null;
        });
    AnalysisJob job = PreviewFixtures.waitingForChoice();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(job);
          var table = jobTable(tab);
          var event = new java.awt.event.ActionEvent(table, 0, "key");
          table.getActionMap().get("runTest").actionPerformed(event);
          assertEquals(1, chosen.size(), "Enter opens the chooser for a runnable transaction");
          table.getActionMap().get("delete").actionPerformed(event);
          assertEquals(List.of(job.id()), deleted);
          assertEquals(0, table.getRowCount());
        });
    tab.close();
  }

  @Test
  void typingFiltersAfterAPauseAndEscapeClearsIt() throws Exception {
    var tab = newTab();
    SwingUtilities.invokeAndWait(
        () -> {
          int row = 0;
          for (var script : PreviewFixtures.scripts()) play(tab, script, row++);
          var search = find(find(tab, WorkbenchToolbar.class), JTextField.class);
          search.setText("9003");
          assertEquals(8, jobTable(tab).getRowCount(), "no filtering per keystroke");
        });
    Thread.sleep(400);
    SwingUtilities.invokeAndWait(
        () -> {
          assertEquals(1, jobTable(tab).getRowCount(), "the pause applies the filter");
          var search = find(find(tab, WorkbenchToolbar.class), JTextField.class);
          search.getActionMap().get("clear").actionPerformed(null);
          assertEquals("", search.getText());
          assertEquals(8, jobTable(tab).getRowCount());
        });
    tab.close();
  }

  @Test
  void tooltipsAreWorkedOutOnHoverAndStayLiteral() throws Exception {
    assertNull(JobCells.tip(null));
    assertNull(JobCells.tip(" "));
    assertEquals("/plain", JobCells.tip("/plain"));
    assertEquals(" <html><b>x</b>", JobCells.tip("<html><b>x</b>"));
    assertEquals(" <HTML>x", JobCells.tip("<HTML>x"));
    var tab = newTab();
    String longPath = "/" + "segment/".repeat(60);
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(AnalysisJob.queued("GET", "http://127.0.0.1:9000" + longPath));
          var table = jobTable(tab);
          table.setSize(900, 200);
          table.doLayout();
          var cell = table.getCellRect(0, AnalysisTableModel.ENDPOINT, false);
          var hover =
              new MouseEvent(table, MouseEvent.MOUSE_MOVED, 0, 0, cell.x + 5, cell.y + 5, 0, false);
          assertEquals(longPath, table.getToolTipText(hover), "a clipped cell shows its full text");
          var method = table.getCellRect(0, AnalysisTableModel.METHOD, false);
          var short1 =
              new MouseEvent(
                  table, MouseEvent.MOUSE_MOVED, 0, 0, method.x + 5, method.y + 5, 0, false);
          assertNull(table.getToolTipText(short1), "a cell that fits has no tooltip");
        });
    tab.close();
  }

  @Test
  void factGridKeepsItsComponentsWhenTheFactsChange() throws Exception {
    SwingUtilities.invokeAndWait(
        () -> {
          var grid = new FactGrid(2);
          grid.show(List.of(FactGrid.Fact.of("Host", "a"), FactGrid.Fact.of("Method", "GET")));
          var first = List.of(grid.getComponents());
          grid.show(List.of(FactGrid.Fact.of("Host", "b"), FactGrid.Fact.wide("Endpoint", "/x")));
          assertEquals(first, List.of(grid.getComponents()), "components are reused, not replaced");
          assertEquals("Host: b\nEndpoint: /x\n", grid.text());
          grid.show(List.of(FactGrid.Fact.of("Host", "b")));
          assertEquals(first, List.of(grid.getComponents()));
          assertEquals(
              2, java.util.Arrays.stream(grid.getComponents()).filter(c -> c.isVisible()).count());
        });
  }
}

package ui;

import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import java.awt.AWTEvent;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.EventQueue;
import java.awt.Font;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.image.BufferedImage;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import model.AnalysisJob;
import model.AnalysisResponse;
import model.CommandInjectionActiveRun;
import model.CommandInjectionCandidate;
import model.CommandInjectionDecisionTrace;
import model.CommandInjectionExchange;
import model.CommandInjectionRunResult;
import model.Evidence;
import model.Finding;

/**
 * Measures how long the tab keeps the event dispatch thread busy in typical situations. It times
 * every dispatched event with a wrapping event queue, so the numbers cover model updates, layout,
 * timers and painting into an off-screen image. Runs outside Burp on fixture jobs; no network.
 *
 * <p>Usage: UiBenchmark [label]
 */
public final class UiBenchmark {
  private UiBenchmark() {}

  /** Records the duration of each event dispatched on the EDT. */
  private static final class TimingQueue extends EventQueue {
    private final List<Long> nanos = new ArrayList<>();

    @Override
    protected void dispatchEvent(AWTEvent event) {
      long start = System.nanoTime();
      try {
        super.dispatchEvent(event);
      } finally {
        synchronized (nanos) {
          nanos.add(System.nanoTime() - start);
        }
      }
    }

    private void reset() {
      synchronized (nanos) {
        nanos.clear();
      }
    }

    private double[] snapshot() {
      synchronized (nanos) {
        return nanos.stream().mapToDouble(value -> value / 1_000_000.0).toArray();
      }
    }
  }

  private record Result(
      String scenario, int actions, double totalMs, double perActionMs, double maxEventMs) {}

  private static final TimingQueue QUEUE = new TimingQueue();
  private static final List<Result> RESULTS = new ArrayList<>();

  public static void main(String[] args) throws Exception {
    String label = args.length > 0 ? args[0] : "run";
    try {
      Class.forName("com.formdev.flatlaf.FlatLightLaf").getMethod("setup").invoke(null);
    } catch (ReflectiveOperationException e) {
      System.err.println("FlatLaf is not on the classpath; using the default look and feel.");
    }
    Font display = UIManager.getFont("Label.font");
    Font editor = new Font(Font.MONOSPACED, Font.PLAIN, 13);
    UserInterface burp =
        (UserInterface)
            Proxy.newProxyInstance(
                UiBenchmark.class.getClassLoader(),
                new Class<?>[] {UserInterface.class},
                (proxy, method, methodArgs) ->
                    switch (method.getName()) {
                      case "currentTheme" -> Theme.LIGHT;
                      case "currentDisplayFont" -> display;
                      case "currentEditorFont" -> editor;
                      default -> null;
                    });
    Toolkit.getDefaultToolkit().getSystemEventQueue().push(QUEUE);
    var tabRef = new AtomicReference<InfiniteMonkeyTab>();
    var hostRef = new AtomicReference<JPanel>();
    SwingUtilities.invokeAndWait(
        () -> {
          var tab = new InfiniteMonkeyTab();
          tab.followBurpTheme(burp);
          var host = new JPanel(new BorderLayout());
          host.add(tab);
          host.setSize(new Dimension(1920, 1080));
          host.addNotify();
          host.validate();
          tabRef.set(tab);
          hostRef.set(host);
        });
    var tab = tabRef.get();
    var host = hostRef.get();
    var image = new BufferedImage(1920, 1080, BufferedImage.TYPE_INT_RGB);
    Runnable paint =
        () -> {
          host.validate();
          var graphics = image.createGraphics();
          host.paint(graphics);
          graphics.dispose();
        };

    // Warm up the JIT on the same code paths before measuring.
    for (int round = 0; round < 3; round++) {
      int warm = round;
      SwingUtilities.invokeAndWait(
          () -> {
            for (var script : PreviewFixtures.scripts()) tab.addJob(script.last());
            JTable table = find(tab, JTable.class);
            JTabbedPane tabs = find(tab, JTabbedPane.class);
            for (int row = 0; row < table.getRowCount(); row++) {
              table.setRowSelectionInterval(row, row);
              tabs.setSelectedIndex((row + warm) % tabs.getTabCount());
              paint.run();
            }
            table.clearSelection();
          });
    }
    settle();

    // 1. Selecting another transaction: the detail refresh for each visible tab, then a repaint.
    for (String showing : List.of("Overview", "Analysis", "Active Test", "Request")) {
      List<Runnable> selections = new ArrayList<>();
      for (int round = 0; round < 10; round++)
        for (int row = 0; row < 8; row++) {
          int index = row;
          selections.add(
              () -> {
                find(tab, JTable.class).setRowSelectionInterval(index, index);
                host.validate();
              });
        }
      SwingUtilities.invokeAndWait(
          () -> {
            JTabbedPane tabs = find(tab, JTabbedPane.class);
            tabs.setSelectedIndex(tabs.indexOfTab(showing));
          });
      measure("Select another transaction, " + showing + " tab showing", selections);
    }
    List<Runnable> repaints = new ArrayList<>();
    for (int count = 0; count < 40; count++) repaints.add(paint);
    measure("Repaint the whole tab, 1920x1080, software rendering", repaints);

    // 2. Switching detail tabs for one transaction.
    List<Runnable> switches = new ArrayList<>();
    SwingUtilities.invokeAndWait(() -> find(tab, JTable.class).setRowSelectionInterval(1, 1));
    for (int round = 0; round < 10; round++)
      for (int index = 0; index < 9; index++) {
        int target = index;
        switches.add(
            () -> {
              find(tab, JTabbedPane.class).setSelectedIndex(target);
              host.validate();
            });
      }
    measure("Switch detail tab", switches);

    // 3. Polling: the service publishes a snapshot every cycle while a run is active.
    AnalysisJob base = PreviewFixtures.commandInjectionPlanReady();
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(base);
          JTable table = find(tab, JTable.class);
          int last = table.getRowCount() - 1;
          table.setRowSelectionInterval(last, last);
          JTabbedPane tabs = find(tab, JTabbedPane.class);
          tabs.setSelectedIndex(tabs.indexOfTab("Active Test"));
        });
    settle();
    List<Runnable> unchanged = new ArrayList<>();
    for (int poll = 0; poll < 200; poll++)
      unchanged.add(() -> tab.updateJob(base.commandInjectionRunUpdated(run(4, "RUNNING"))));
    measureFromWorker("Poll with an unchanged run snapshot", unchanged, paint);
    List<Runnable> changing = new ArrayList<>();
    for (int poll = 0; poll < 200; poll++) {
      int used = 1 + poll % 9;
      changing.add(() -> tab.updateJob(base.commandInjectionRunUpdated(run(used, "RUNNING"))));
    }
    measureFromWorker("Poll with a changed run snapshot", changing, paint);

    // 4. A long history: add, update, filter, scroll.
    List<AnalysisJob> many = new ArrayList<>();
    for (int index = 0; index < 1000; index++) many.add(bulkJob(index));
    List<Runnable> adds = new ArrayList<>();
    for (AnalysisJob job : many) adds.add(() -> tab.addJob(job));
    measure("Add a transaction (1,000 added)", adds);
    List<Runnable> rowUpdates = new ArrayList<>();
    for (int index = 0; index < 1000; index++) {
      AnalysisJob job = many.get(index);
      rowUpdates.add(() -> tab.updateJob(job.analyzing()));
    }
    measureFromWorker("Update a non-selected row (1,000 rows)", rowUpdates, paint);
    List<Runnable> keys = new ArrayList<>();
    String query = "bulk/12";
    for (int length = 1; length <= query.length(); length++) {
      String text = query.substring(0, length);
      keys.add(() -> find(find(tab, WorkbenchToolbar.class), JTextField.class).setText(text));
    }
    measure("Type one filter character (1,000 rows)", keys);
    SwingUtilities.invokeAndWait(
        () -> find(find(tab, WorkbenchToolbar.class), JTextField.class).setText(""));
    settle();
    List<Runnable> scrolls = new ArrayList<>();
    for (int step = 0; step < 60; step++) {
      int row = (step * 17) % 1000;
      scrolls.add(
          () -> {
            JTable table = find(tab, JTable.class);
            Rectangle cell = table.getCellRect(row, 0, true);
            table.scrollRectToVisible(cell);
            paint.run();
          });
    }
    measure("Scroll and repaint the table (1,000 rows)", scrolls);

    // 5. A large captured message in the text view.
    StringBuilder body = new StringBuilder("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
    while (body.length() < 100_000) body.append("<div class=\"row\">lorem ipsum dolor</div>\n");
    AnalysisJob large =
        AnalysisJob.queued("GET", "http://127.0.0.1:9000/large")
            .withCapturedMessages(
                "GET /large HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n", body.toString());
    SwingUtilities.invokeAndWait(
        () -> {
          tab.addJob(large);
          JTabbedPane tabs = find(tab, JTabbedPane.class);
          tabs.setSelectedIndex(tabs.indexOfTab("Response"));
        });
    measure(
        "Open a 100 KB response (text view)",
        List.of(
            () -> {
              JTable table = find(tab, JTable.class);
              int last = table.getRowCount() - 1;
              table.setRowSelectionInterval(last, last);
              paint.run();
            }));

    // 6. Memory after a long polling session on one transaction.
    System.gc();
    Thread.sleep(200);
    long before = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    for (int poll = 0; poll < 3000; poll++) {
      int used = 1 + poll % 9;
      tab.updateJob(base.commandInjectionRunUpdated(run(used, "RUNNING")));
      if (poll % 50 == 0) Thread.sleep(5);
    }
    settle();
    System.gc();
    Thread.sleep(200);
    long after = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();

    System.out.println("## " + label);
    System.out.println();
    System.out.println(
        "| Scenario | Actions | EDT total (ms) | EDT per action (ms) | Longest event (ms) |");
    System.out.println("|---|---:|---:|---:|---:|");
    for (Result result : RESULTS)
      System.out.printf(
          Locale.ROOT,
          "| %s | %d | %.1f | %.2f | %.1f |%n",
          result.scenario(),
          result.actions(),
          result.totalMs(),
          result.perActionMs(),
          result.maxEventMs());
    System.out.printf(
        Locale.ROOT,
        "%nHeap after 3,000 further polls: %+.1f MB (%.1f MB before, %.1f MB after, both after"
            + " GC)%n",
        (after - before) / 1_048_576.0,
        before / 1_048_576.0,
        after / 1_048_576.0);
    SwingUtilities.invokeAndWait(tab::close);
    System.exit(0);
  }

  /** Runs each action as its own EDT event and records the EDT time of the whole scenario. */
  private static void measure(String scenario, List<Runnable> actions) throws Exception {
    settle();
    QUEUE.reset();
    for (Runnable action : actions) SwingUtilities.invokeAndWait(action);
    settle();
    record(scenario, actions.size());
  }

  /**
   * Calls the actions from a worker thread, 5 ms apart, the way the service publishes snapshots,
   * and repaints once at the end, so the figure is the model and refresh work alone.
   */
  private static void measureFromWorker(String scenario, List<Runnable> actions, Runnable paint)
      throws Exception {
    settle();
    QUEUE.reset();
    var worker =
        new Thread(
            () -> {
              try {
                for (Runnable action : actions) {
                  action.run();
                  Thread.sleep(5);
                }
              } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            });
    worker.start();
    worker.join();
    settle();
    SwingUtilities.invokeAndWait(paint);
    record(scenario, actions.size());
  }

  private static void record(String scenario, int actions) {
    double[] events = QUEUE.snapshot();
    double total = Arrays.stream(events).sum();
    double max = Arrays.stream(events).max().orElse(0);
    RESULTS.add(new Result(scenario, actions, total, total / actions, max));
  }

  /** Lets queued events and short timers finish. */
  private static void settle() throws Exception {
    for (int round = 0; round < 3; round++) {
      SwingUtilities.invokeAndWait(() -> {});
      Thread.sleep(120);
    }
    SwingUtilities.invokeAndWait(() -> {});
  }

  private static AnalysisJob bulkJob(int index) {
    var finding =
        new Finding(
            "Reflected input " + index,
            "CWE-79",
            index % 3 == 0 ? "high" : "medium",
            0.6,
            List.of(new Evidence("query.q", "value reflected in the response body")),
            "The value appears unencoded in the response.",
            "Encode output for its context.");
    return AnalysisJob.queued("GET", "http://127.0.0.1:9000/bulk/" + index + "?q=" + index)
        .withCapturedMessages(
            "GET /bulk/" + index + "?q=" + index + " HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>" + index + "</p>")
        .completed(new AnalysisResponse("success", List.of(finding)));
  }

  private static CommandInjectionActiveRun run(int used, String state) {
    var candidate =
        new CommandInjectionCandidate(
            "ci-1", "FORM", "storeId", 1, "body.storeId", "item42", "high");
    List<CommandInjectionExchange> exchanges = new ArrayList<>();
    for (int number = 1; number <= used; number++)
      exchanges.add(
          new CommandInjectionExchange(
              number,
              number == 1 ? "baseline" : "probe",
              number == 1 ? null : "posix_echo_semicolon",
              "item42;echo im_" + number,
              "POST",
              "http://127.0.0.1:9003/vulnerable/form",
              "storeId=item42%3Becho+im_" + number,
              200,
              6 + number,
              "42 units\nim_" + number,
              number > 1,
              number > 1,
              null));
    return new CommandInjectionActiveRun(
        "success",
        "run-41aa",
        "plan-9c1e",
        state,
        "OUTPUT_PROBE",
        used,
        9,
        candidate,
        exchanges,
        List.of(new CommandInjectionDecisionTrace("rule", "OUTPUT_PROBE", "Probing output.")),
        "COMPLETED".equals(state)
            ? new CommandInjectionRunResult("confirmed_output", 0.95, "ok", "2 of 2", List.of())
            : null,
        null);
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

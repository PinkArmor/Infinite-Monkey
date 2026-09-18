package service;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;
import http.AiHttpClient;
import http.BackendAnalysisException;
import http.HttpTransactionExtractor;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import model.AnalysisJob;
import ui.InfiniteMonkeyTab;

/** Extraction and backend I/O run on a bounded worker, never on the Swing event thread. */
public final class AnalysisSubmissionService implements AutoCloseable {
  private final HttpTransactionExtractor extractor;
  private final AiHttpClient client;
  private final InfiniteMonkeyTab tab;
  private final Logging logging;
  private final ThreadPoolExecutor worker;

  public AnalysisSubmissionService(
      HttpTransactionExtractor extractor,
      AiHttpClient client,
      InfiniteMonkeyTab tab,
      Logging logging) {
    this.extractor = extractor;
    this.client = client;
    this.tab = tab;
    this.logging = logging;
    worker =
        new ThreadPoolExecutor(
            1,
            1,
            0,
            TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(20),
            runnable -> {
              Thread thread = new Thread(runnable, "infinite-monkey-analysis");
              thread.setDaemon(true);
              return thread;
            },
            new ThreadPoolExecutor.AbortPolicy());
  }

  public void submit(List<HttpRequestResponse> selected) {
    int accepted = 0;
    int rejected = 0;
    for (HttpRequestResponse pair : selected) {
      var request = pair.request();
      var job =
          AnalysisJob.queued(
              request == null ? "?" : request.method(), request == null ? "?" : request.url());
      tab.addJob(job);
      try {
        worker.execute(() -> analyze(pair, job));
        accepted++;
      } catch (RejectedExecutionException e) {
        tab.updateJob(job.failed("Queue full or extension unloaded; send again later."));
        rejected++;
      }
    }
    String summary =
        "Submission: " + accepted + " queued, " + rejected + " rejected (queue full or unloaded).";
    tab.showStatus(summary);
    logging.logToOutput("[Infinite Monkey] " + summary);
  }

  private void analyze(HttpRequestResponse pair, AnalysisJob job) {
    tab.updateJob(job.analyzing());
    try {
      var transaction = extractor.extract(pair.request(), pair.response());
      if (transaction.isEmpty()) {
        tab.updateJob(job.failed("Missing request/response or body over size limit."));
        report("Skipped selection: missing request/response or body over size limit.");
        return;
      }
      tab.showStatus("Analyzing selected transaction...");
      var result = client.analyze(transaction.get(), job.id());
      tab.updateJob(job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] Analysis completed; findings=" + result.findings().size());
      for (var finding : result.findings()) {
        logging.logToOutput(
            "[Infinite Monkey] Weakness: "
                + finding.weakness().replaceAll("[\\p{Cntrl}]", " ")
                + " | Severity: "
                + finding.severity()
                + " | Confidence: "
                + finding.confidence());
      }
    } catch (InterruptedException e) {
      tab.updateJob(job.failed("Analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      tab.updateJob(job.failed(e.userMessage()));
      report("Backend analysis failed; job_id=" + job.id() + " error_code=" + e.code());
    } catch (IOException e) {
      tab.updateJob(
          job.failed(
              "Backend unavailable, timed out, or returned an invalid response ("
                  + e.getClass().getSimpleName()
                  + ")."));
      report(
          "Backend request failed ("
              + e.getClass().getSimpleName()
              + "). Check backend availability and response contract.");
    } catch (RuntimeException e) {
      tab.updateJob(job.failed("Analysis failed: " + e.getClass().getSimpleName()));
      report("Analysis failed: " + e.getClass().getSimpleName());
    }
  }

  private void report(String message) {
    tab.showStatus(message);
    logging.logToError("[Infinite Monkey] " + message);
  }

  @Override
  public void close() {
    worker.shutdownNow();
    client.close();
  }
}

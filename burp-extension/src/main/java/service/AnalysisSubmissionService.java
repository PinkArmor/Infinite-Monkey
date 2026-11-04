package service;

import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import http.AiHttpClient;
import http.BackendAnalysisException;
import http.HttpTransactionExtractor;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.StringJoiner;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import model.AnalysisJob;
import model.AnalysisStatus;
import model.SequenceAnalysisRequest;
import model.SequenceItem;
import ui.InfiniteMonkeyTab;
import ui.JobAction;
import ui.SequenceAnalysisDialog;

/** One bounded worker owns extraction, triage and analysis; Swing remains on the EDT. */
public final class AnalysisSubmissionService implements AutoCloseable {
  private final HttpTransactionExtractor extractor;
  private final AiHttpClient client;
  private final InfiniteMonkeyTab tab;
  private final Logging logging;
  private final Function<HttpRequest, HttpRequestResponse> timingProbe;
  private final ThreadPoolExecutor worker;
  private final Map<String, FutureTask<Void>> tasks = new ConcurrentHashMap<>();
  private final Map<String, AnalysisJob> states = new ConcurrentHashMap<>();

  public AnalysisSubmissionService(
      HttpTransactionExtractor extractor,
      AiHttpClient client,
      InfiniteMonkeyTab tab,
      Logging logging) {
    this(extractor, client, tab, logging, null);
  }

  public AnalysisSubmissionService(
      HttpTransactionExtractor extractor,
      AiHttpClient client,
      InfiniteMonkeyTab tab,
      Logging logging,
      Function<HttpRequest, HttpRequestResponse> timingProbe) {
    this.extractor = extractor;
    this.client = client;
    this.tab = tab;
    this.logging = logging;
    this.timingProbe = timingProbe;
    tab.setJobDeletionListener(this::cancelJobs);
    tab.setJobActionListener(this::handleAction);
    tab.setActiveRunListener(this::runActiveAgent);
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
    if (selected.size() != 1) {
      logging.logToOutput("[Infinite Monkey] Select exactly one HTTP history item.");
      return;
    }
    HttpRequestResponse pair = selected.get(0);
    var request = pair.request();
    AnalysisJob job =
        AnalysisJob.queued(
            request == null ? "?" : request.method(), request == null ? "?" : request.url());
    states.put(job.id(), job);
    tab.addJob(job);
    if (!enqueue(job.id(), () -> triage(job.id(), pair))) {
      publish(job.triageFailed("Queue full or extension unloaded; send again later."));
      logging.logToOutput(
          "[Infinite Monkey] Submission: 0 queued, 1 rejected (queue full or unloaded).");
      return;
    }
    tab.showStatus("Triage queued for selected transaction.");
    logging.logToOutput("[Infinite Monkey] Submission: 1 queued, 0 rejected.");
  }

  public void submitSequence(List<HttpRequestResponse> selected) {
    var plan = SequenceAnalysisDialog.choose(tab, selected);
    if (plan != null) submitSequence(selected, plan);
  }

  void submitSequence(List<HttpRequestResponse> selected, SequenceAnalysisDialog.Plan plan) {
    if (selected == null
        || selected.size() < 2
        || selected.size() > 10
        || plan == null
        || !("mfa".equals(plan.family()) || "vertical_access_control".equals(plan.family()))
        || ("vertical_access_control".equals(plan.family())
            && (plan.roles() == null || plan.roles().size() != selected.size()))) {
      logging.logToOutput("[Infinite Monkey] Invalid sequence selection or labels.");
      return;
    }
    AnalysisJob job =
        AnalysisJob.queued("SEQUENCE", plan.family() + " (" + selected.size() + " transactions)");
    states.put(job.id(), job);
    tab.addJob(job);
    List<HttpRequestResponse> snapshot = List.copyOf(selected);
    if (!enqueue(job.id(), () -> analyzeSequence(job.id(), snapshot, plan))) {
      publish(job.failed("Queue full or extension unloaded; send again later."));
      logging.logToOutput(
          "[Infinite Monkey] Sequence submission rejected (queue full or unloaded).");
      return;
    }
    tab.showStatus("Sequence analysis queued for " + selected.size() + " transactions.");
    logging.logToOutput(
        "[Infinite Monkey] Sequence submission queued; family="
            + plan.family()
            + " items="
            + selected.size());
  }

  private void analyzeSequence(
      String id, List<HttpRequestResponse> selected, SequenceAnalysisDialog.Plan plan) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var items = new java.util.ArrayList<SequenceItem>();
      var requests = new StringJoiner("\n\n");
      var responses = new StringJoiner("\n\n");
      for (int index = 0; index < selected.size(); index++) {
        HttpRequestResponse pair = selected.get(index);
        var transaction = extractor.extractForTriage(pair);
        if (transaction.isEmpty() || transaction.get().response() == null) {
          publish(job.failed("Every sequence item must include a response and fit size limits."));
          return;
        }
        if (index == 0) job = job.withTransaction(transaction.get());
        String role =
            "vertical_access_control".equals(plan.family()) ? plan.roles().get(index) : null;
        Integer step = "mfa".equals(plan.family()) ? index + 1 : null;
        items.add(new SequenceItem(transaction.get(), role, step));
        requests.add(
            "--- Item "
                + (index + 1)
                + " request ---\n"
                + (pair.request() == null ? "" : pair.request().toString()));
        responses.add(
            "--- Item "
                + (index + 1)
                + " response ---\n"
                + (pair.response() == null ? "" : pair.response().toString()));
      }
      job = job.withCapturedMessages(requests.toString(), responses.toString());
      publish(job.analyzing());
      var result = client.analyzeSequence(new SequenceAnalysisRequest(plan.family(), items), id);
      publish(job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] Sequence analysis completed; job_id="
              + id
              + " family="
              + plan.family()
              + " findings="
              + result.findings().size());
    } catch (InterruptedException e) {
      publish(job.failed("Sequence analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.failed(e.userMessage()));
      report("Sequence analysis failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(job.failed("Backend unavailable, timed out, or returned an invalid response."));
      report(
          "Sequence analysis failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.failed("Sequence analysis failed: " + e.getClass().getSimpleName()));
      report(
          "Sequence analysis failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private boolean enqueue(String id, Runnable operation) {
    FutureTask<Void> task =
        new FutureTask<>(
            () -> {
              try {
                operation.run();
              } finally {
                tasks.remove(id);
              }
              return null;
            });
    tasks.put(id, task);
    try {
      worker.execute(task);
      return true;
    } catch (RejectedExecutionException e) {
      tasks.remove(id);
      return false;
    }
  }

  private void triage(String id, HttpRequestResponse pair) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      if (pair != null) {
        var request = pair.request();
        var response = pair.response();
        job =
            job.withCapturedMessages(
                request == null ? "" : request.toString(),
                response == null ? "" : response.toString());
        var replayTimingData = replayTimingData(pair);
        var transaction =
            replayTimingData.isPresent()
                ? extractor.extractForTriage(pair, replayTimingData)
                : extractor.extractForTriage(pair);
        if (transaction.isEmpty()) {
          publish(job.triageFailed("Missing request or body over size limit."));
          return;
        }
        job = job.withTransaction(transaction.get());
      }
      publish(job.triageRunning());
      var result = client.triage(job.transaction(), id);
      publish(job.waiting(result));
      logging.logToOutput(
          "[Infinite Monkey] Triage completed; job_id="
              + id
              + " hints="
              + result.bugBoundary().reviewHints().size());
    } catch (InterruptedException e) {
      publish(job.triageFailed("Triage interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.triageFailed(e.userMessage()));
      report("Triage failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.triageFailed(
              "Backend unavailable, timed out, or returned an invalid triage response."));
      report("Triage request failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.triageFailed("Triage failed: " + e.getClass().getSimpleName()));
      report("Triage failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private Optional<TimingData> replayTimingData(HttpRequestResponse pair) {
    if (timingProbe == null || pair == null || timingData(pair).isPresent()) {
      return Optional.empty();
    }
    HttpRequest request = pair.request();
    if (!canReplayForTiming(request)) return Optional.empty();
    try {
      HttpRequestResponse replayed = timingProbe.apply(request);
      Optional<TimingData> timing = timingData(replayed);
      if (timing.isPresent()) {
        logging.logToOutput(
            "[Infinite Monkey] Response timing measured with a GET/HEAD replay probe.");
      }
      return timing;
    } catch (RuntimeException error) {
      logging.logToError(
          "[Infinite Monkey] Response timing replay probe failed: "
              + error.getClass().getSimpleName());
      return Optional.empty();
    }
  }

  private boolean canReplayForTiming(HttpRequest request) {
    if (request == null || request.method() == null) return false;
    String method = request.method();
    return "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method);
  }

  private Optional<TimingData> timingData(HttpRequestResponse pair) {
    if (pair == null) return Optional.empty();
    Optional<TimingData> timing = pair.timingData();
    return timing == null ? Optional.empty() : timing;
  }

  private void handleAction(String id, JobAction action) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    if (action == JobAction.RETRY_TRIAGE) {
      if (job.status() != AnalysisStatus.TRIAGE_FAILED || job.transaction() == null) return;
      publish(job.triageRunning());
      if (!enqueue(id, () -> triage(id, null)))
        publish(job.triageFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CREATE_ACTIVE_PLAN) {
      if (job.transaction() == null) return;
      publish(job.activePlanning());
      if (!enqueue(id, () -> createActivePlan(id)))
        publish(job.activeFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CANCEL_ACTIVE) {
      cancelActiveRun(job);
      publish(job.activeFailed("Active run cancellation requested."));
      return;
    }
    if (action == JobAction.VERIFY_IN_BROWSER) {
      if (!isBrowserVerificationEligible(job)) return;
      publish(job.browserVerificationStarting());
      if (!enqueue(id, () -> verifyInBrowser(id)))
        publish(job.browserVerificationFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.RUN_BYPASS_LOOP) {
      if (!isBypassEligible(job)) return;
      publish(job.bypassStarting());
      if (!enqueue(id, () -> runBypassLoop(id)))
        publish(job.bypassFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (job.transaction() == null || job.transaction().response() == null) return;
    String family = familyFor(action);
    if (family != null) {
      if (job.status() != AnalysisStatus.WAITING_CONFIRMATION
          || job.triage() == null
          || job.triage().familyCatalog().stream()
              .noneMatch(
                  item ->
                      family.equals(item.family()) && "supported_now".equals(item.supportStatus())))
        return;
      submitFamily(job, family);
      return;
    }
    if (action == JobAction.RETRY_XSS) {
      if (job.status() != AnalysisStatus.XSS_FAILED) return;
      submitXss(job, job.selectionSource() == null ? "manual_override" : job.selectionSource());
      return;
    }
    if (job.status() != AnalysisStatus.WAITING_CONFIRMATION
        && job.status() != AnalysisStatus.TRIAGE_FAILED) return;
    if (action == JobAction.RUN_XSS) {
      if (job.status() != AnalysisStatus.WAITING_CONFIRMATION
          || job.triage() == null
          || !job.triage().bugBoundary().actions().runXssAnalysis().enabled()) return;
      submitXss(job, "triage_confirmed");
    } else if (action == JobAction.ANALYZE_XSS_ANYWAY) {
      if (job.triage() != null && job.triage().bugBoundary().actions().runXssAnalysis().enabled())
        return;
      submitXss(job, "manual_override");
    }
  }

  private void createActivePlan(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var plan = client.createXssActivePlan(job.transaction(), id);
      publish(job.activeReady(plan));
      logging.logToOutput(
          "[Infinite Monkey] Active XSS plan created; job_id="
              + id
              + " candidates="
              + plan.candidates().size());
    } catch (InterruptedException e) {
      publish(job.activeFailed("Active plan creation interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.activeFailed(e.userMessage()));
      report("Active plan failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(job.activeFailed("Backend unavailable or returned an invalid active plan."));
      report("Active plan failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.activeFailed("Active plan failed: " + e.getClass().getSimpleName()));
      report("Active plan failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void runActiveAgent(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null || job.activePlan() == null || candidateId == null) return;
    if (!enqueue(id, () -> runActive(id, candidateId)))
      publish(job.activeFailed("Queue full or extension unloaded; retry later."));
  }

  private void runActive(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null || job.activePlan() == null) return;
    try {
      var run = client.startXssActiveRun(job.activePlan().planId(), candidateId, id);
      publish(job.activeRunning(run));
      while (!run.terminal()) {
        Thread.sleep(1000);
        if (!states.containsKey(id)) {
          cancelRunId(run.runId());
          return;
        }
        run = client.getXssActiveRun(run.runId());
        job = states.get(id);
        if (job == null) return;
        publish(job.activeUpdated(run));
      }
      job = states.get(id);
      if (job != null) publish(job.activeUpdated(run));
      logging.logToOutput(
          "[Infinite Monkey] Active XSS run finished; job_id=" + id + " state=" + run.state());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) {
        var active = job.activeRun();
        if (active != null) cancelRunId(active.runId());
        publish(job.activeFailed("Active run interrupted."));
      }
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.activeFailed(e.userMessage()));
      report("Active run failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(job.activeFailed("Backend unavailable or returned an invalid active run response."));
      report("Active run failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.activeFailed("Active run failed: " + e.getClass().getSimpleName()));
      report("Active run failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private boolean isBrowserVerificationEligible(AnalysisJob job) {
    if (job.activeRun() == null
        || job.activeRun().selectedCandidate() == null
        || job.activeRun().result() == null) return false;
    var result = job.activeRun().result();
    var summary =
        result.evidenceSummary() != null
            ? result.evidenceSummary()
            : job.activeRun().evidenceSummary();
    boolean direct =
        "COMPLETED".equals(job.activeRun().state())
            && "possible_xss_needs_browser_verify".equals(result.finalClassification())
            && summary != null
            && "passed".equals(summary.verificationStatus());
    return direct || bypassSentPayload(job);
  }

  private boolean directBrowserConfirm(AnalysisJob job) {
    if (job.activeRun() == null || job.activeRun().result() == null) return false;
    var result = job.activeRun().result();
    var summary =
        result.evidenceSummary() != null
            ? result.evidenceSummary()
            : job.activeRun().evidenceSummary();
    return "COMPLETED".equals(job.activeRun().state())
        && "possible_xss_needs_browser_verify".equals(result.finalClassification())
        && summary != null
        && "passed".equals(summary.verificationStatus());
  }

  private boolean bypassSentPayload(AnalysisJob job) {
    var bypass = job.bypassRun();
    if (bypass == null || !"completed".equals(bypass.state()) || bypass.payloadAttempts() == null)
      return false;
    return bypass.payloadAttempts().stream().anyMatch(attempt -> attempt.executed());
  }

  private boolean isBypassEligible(AnalysisJob job) {
    if (job.activeRun() == null
        || job.activeRun().selectedCandidate() == null
        || job.activeRun().result() == null) return false;
    var run = job.activeRun();
    if (!"COMPLETED".equals(run.state())) return false;
    if (!java.util.Set.of("query", "form").contains(run.selectedCandidate().source())) return false;
    var summary =
        run.result().evidenceSummary() != null
            ? run.result().evidenceSummary()
            : run.evidenceSummary();
    boolean encoded =
        "harmless_encoded_reflection".equals(run.result().finalClassification())
            && summary != null
            && "passed".equals(summary.verificationStatus());
    boolean requested =
        run.decisionTrace() != null
            && run.decisionTrace().stream()
                .anyMatch(
                    entry ->
                        "REQUEST_BYPASS".equals(entry.proposedAction())
                            && "accepted".equals(entry.policyResult()));
    return encoded || requested;
  }

  private void verifyInBrowser(String id) {
    AnalysisJob job = states.get(id);
    if (job == null || !isBrowserVerificationEligible(job)) return;
    try {
      var run = job.activeRun();
      var candidate = run.selectedCandidate();
      var verification =
          bypassSentPayload(job) && !directBrowserConfirm(job)
              ? client.startXssBrowserVerification(
                  run.runId(), candidate.candidateId(), id, job.bypassRun().bypassRunId())
              : client.startXssBrowserVerification(run.runId(), candidate.candidateId(), id);
      publish(job.browserVerificationUpdated(verification));
      while (!verification.terminal()) {
        Thread.sleep(1000);
        if (!states.containsKey(id)) return;
        verification = client.getXssBrowserVerification(verification.verificationId());
        job = states.get(id);
        if (job == null) return;
        publish(job.browserVerificationUpdated(verification));
      }
      logging.logToOutput(
          "[Infinite Monkey] Browser verification finished; job_id="
              + id
              + " state="
              + verification.state()
              + " verdict="
              + verification.verdict());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.browserVerificationFailed("Browser verification interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.browserVerificationFailed(e.userMessage()));
      report("Browser verification failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.browserVerificationFailed(
                "Backend unavailable, timed out, or returned an invalid browser verification response."));
      report(
          "Browser verification failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.browserVerificationFailed(
                "Browser verification failed: " + e.getClass().getSimpleName()));
      report(
          "Browser verification failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  private void runBypassLoop(String id) {
    AnalysisJob job = states.get(id);
    if (job == null || !isBypassEligible(job)) return;
    try {
      var run = job.activeRun();
      var candidate = run.selectedCandidate();
      var bypass = client.startXssBypassRun(run.runId(), candidate.candidateId(), id);
      publish(job.bypassUpdated(bypass));
      int pollFailures = 0;
      while (!bypass.terminal()) {
        Thread.sleep(1000);
        if (!states.containsKey(id)) return;
        try {
          bypass = client.getXssBypassRun(bypass.bypassRunId());
          pollFailures = 0;
        } catch (IOException e) {
          pollFailures++;
          if (pollFailures >= 4) throw e;
          continue;
        }
        job = states.get(id);
        if (job == null) return;
        publish(job.bypassUpdated(bypass));
      }
      logging.logToOutput(
          "[Infinite Monkey] XSS bypass loop finished; job_id="
              + id
              + " state="
              + bypass.state()
              + " verdict="
              + bypass.verdict()
              + " confirmed_by="
              + bypass.confirmedBy());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.bypassFailed("Bypass loop interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.bypassFailed(e.userMessage()));
      report("Bypass loop failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.bypassFailed(
                "Backend unavailable, timed out, or returned an invalid bypass response."));
      report("Bypass loop failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(job.bypassFailed("Bypass loop failed: " + e.getClass().getSimpleName()));
      report("Bypass loop failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void submitXss(AnalysisJob job, String source) {
    publish(job.xssAnalyzing(source));
    if (!enqueue(job.id(), () -> analyzeXss(job.id())))
      publish(job.xssFailed("Queue full or extension unloaded; retry later."));
  }

  private void submitFamily(AnalysisJob job, String family) {
    publish(job.analyzing());
    if (!enqueue(job.id(), () -> analyzeFamily(job.id(), family)))
      publish(job.failed("Queue full or extension unloaded; retry later."));
  }

  private void analyzeFamily(String id, String family) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var result = client.analyzeFamily(job.transaction(), id, family);
      publish(job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] Family analysis completed; job_id="
              + id
              + " family="
              + family
              + " findings="
              + result.findings().size());
    } catch (InterruptedException e) {
      publish(job.failed("Family analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.failed(e.userMessage()));
      report(
          "Family analysis failed; job_id=" + id + " family=" + family + " error_code=" + e.code());
    } catch (IOException e) {
      publish(job.failed("Backend unavailable, timed out, or returned an invalid response."));
      report(
          "Family analysis failed; job_id="
              + id
              + " family="
              + family
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.failed("Family analysis failed: " + e.getClass().getSimpleName()));
      report(
          "Family analysis failed; job_id="
              + id
              + " family="
              + family
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  private String familyFor(JobAction action) {
    return switch (action) {
      case RUN_SQL_INJECTION -> "sql_injection";
      case RUN_NOSQL_INJECTION -> "nosql_injection";
      case RUN_MFA -> "mfa";
      case RUN_PASSWORD_RESET -> "password_reset";
      case RUN_VERTICAL_ACCESS_CONTROL -> "vertical_access_control";
      default -> null;
    };
  }

  private void analyzeXss(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var result = client.analyze(job.transaction(), id);
      publish(job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] XSS analysis completed; job_id="
              + id
              + " findings="
              + result.findings().size());
    } catch (InterruptedException e) {
      publish(job.xssFailed("XSS analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.xssFailed(e.userMessage()));
      report("XSS analysis failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(job.xssFailed("Backend unavailable, timed out, or returned an invalid response."));
      report("XSS request failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.xssFailed("XSS analysis failed: " + e.getClass().getSimpleName()));
      report("XSS analysis failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void publish(AnalysisJob job) {
    if (states.computeIfPresent(job.id(), (id, previous) -> job) != null) tab.updateJob(job);
  }

  private void cancelJobs(List<String> ids) {
    for (String id : ids) {
      AnalysisJob job = states.get(id);
      states.remove(id);
      FutureTask<Void> task = tasks.remove(id);
      if (task != null) {
        task.cancel(true);
        worker.remove(task);
      }
      if (job != null) cancelActiveRun(job);
    }
  }

  private void cancelActiveRun(AnalysisJob job) {
    if (job.activeRun() == null || job.activeRun().terminal()) return;
    cancelRunId(job.activeRun().runId());
  }

  private void cancelRunId(String runId) {
    Thread thread =
        new Thread(
            () -> {
              try {
                client.cancelXssActiveRun(runId);
              } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
              } catch (IOException | RuntimeException ignored) {
                // Best-effort cancellation; the UI row is already gone.
              }
            },
            "infinite-monkey-active-cancel");
    thread.setDaemon(true);
    thread.start();
  }

  private void report(String message) {
    tab.showStatus(message);
    logging.logToError("[Infinite Monkey] " + message);
  }

  @Override
  public void close() {
    cancelJobs(List.copyOf(states.keySet()));
    worker.shutdownNow();
    client.close();
  }
}

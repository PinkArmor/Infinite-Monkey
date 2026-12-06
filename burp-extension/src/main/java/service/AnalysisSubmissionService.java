package service;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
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
import model.InputSurface;
import model.PreliminarySelection;
import model.PreliminaryStartRequest;
import model.PreliminaryState;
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
  private final ThreadPoolExecutor ragReviewWorker;
  private final Map<String, FutureTask<Void>> tasks = new ConcurrentHashMap<>();
  private final Map<String, FutureTask<Void>> ragTasks = new ConcurrentHashMap<>();
  private final Map<String, AnalysisJob> states = new ConcurrentHashMap<>();
  // The Burp item each job was sent from, kept so a confirmed job can be highlighted in Burp.
  private final Map<String, HttpRequestResponse> sources = new ConcurrentHashMap<>();
  private final java.util.Set<String> highlighted = ConcurrentHashMap.newKeySet();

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
    tab.setJobDuplicator(this::duplicate);
    tab.setPreliminaryListener(this::runPreliminary);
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
    ragReviewWorker =
        new ThreadPoolExecutor(
            1,
            1,
            0,
            TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(20),
            runnable -> {
              Thread thread = new Thread(runnable, "infinite-monkey-authentication");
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
    sources.put(job.id(), pair);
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

  /**
   * Adds a second row for the same captured exchange, so another test can run next to the first.
   * Only a job that is still waiting for a test choice can be copied.
   */
  private String duplicate(String id) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.transaction() == null
        || job.status() != AnalysisStatus.WAITING_CONFIRMATION
            && job.status() != AnalysisStatus.TRIAGE_FAILED) return null;
    AnalysisJob copy = job.duplicate();
    states.put(copy.id(), copy);
    HttpRequestResponse source = sources.get(id);
    if (source != null) sources.put(copy.id(), source);
    tab.addJob(copy);
    return copy.id();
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
      publish(job.waiting(result).withPreliminary(mapInputs(job, id)));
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

  /**
   * Asks the backend which inputs of the request can be tested. Nothing is sent to the target, and
   * a failure here only leaves the Preliminary Test tab without inputs; triage still stands.
   */
  private PreliminaryState mapInputs(AnalysisJob job, String id) throws InterruptedException {
    try {
      InputSurface surface = client.inputSurface(job.transaction(), id);
      return surface == null ? null : new PreliminaryState(surface, null, null);
    } catch (BackendAnalysisException e) {
      report("Input mapping failed; job_id=" + id + " error_code=" + e.code());
      return new PreliminaryState(null, null, e.userMessage());
    } catch (IOException | RuntimeException e) {
      report("Input mapping failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
      return new PreliminaryState(
          null, null, "The backend could not map the inputs of this request.");
    }
  }

  /** Starts the preliminary test the user configured and confirmed on the tab. */
  private void runPreliminary(String id, PreliminarySelection selection) {
    AnalysisJob job = states.get(id);
    if (job == null
        || selection == null
        || job.transaction() == null
        || job.transaction().request() == null
        || job.status() != AnalysisStatus.WAITING_CONFIRMATION
            && job.status() != AnalysisStatus.TRIAGE_FAILED) return;
    PreliminaryState before =
        job.preliminary() == null ? new PreliminaryState(null, null, null) : job.preliminary();
    publish(job.preliminaryRunning(before.withRun(null)));
    if (!enqueue(id, () -> preliminaryRun(id, selection))) {
      AnalysisJob current = states.get(id);
      if (current != null)
        publish(
            current.preliminaryFinished(
                before.withError("Queue full or extension unloaded; retry later.")));
    }
  }

  private void preliminaryRun(String id, PreliminarySelection selection) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    PreliminaryState state = job.preliminary();
    String runId = null;
    try {
      var run =
          client.startPreliminaryRun(
              new PreliminaryStartRequest(
                  job.transaction(),
                  selection.inputIds(),
                  selection.profiles(),
                  selection.customPayloads(),
                  selection.customMode(),
                  selection.requestBudget(),
                  true),
              id);
      runId = run.runId();
      state = state.withRun(run);
      publish(job.preliminaryRunning(state));
      while (!run.terminal()) {
        Thread.sleep(400);
        job = states.get(id);
        if (job == null) {
          cancelPreliminaryRunId(runId);
          return;
        }
        run = client.getPreliminaryRun(runId);
        state = state.withRun(run);
        publish(run.terminal() ? job.preliminaryFinished(state) : job.preliminaryRunning(state));
      }
      job = states.get(id);
      if (job != null && job.status() == AnalysisStatus.PRELIMINARY_RUNNING)
        publish(job.preliminaryFinished(state));
      logging.logToOutput(
          "[Infinite Monkey] Preliminary test finished; job_id="
              + id
              + " state="
              + run.state()
              + " requests="
              + run.requestBudgetUsed()
              + "/"
              + run.requestBudgetTotal());
    } catch (InterruptedException e) {
      if (runId != null) cancelPreliminaryRunId(runId);
      finishPreliminary(id, state, "Preliminary test interrupted.");
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      finishPreliminary(id, state, e.userMessage());
      report("Preliminary test failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      finishPreliminary(
          id, state, "Backend unavailable, timed out, or returned an invalid preliminary run.");
      report(
          "Preliminary test failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      finishPreliminary(id, state, "Preliminary test failed: " + e.getClass().getSimpleName());
      report(
          "Preliminary test failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void finishPreliminary(String id, PreliminaryState state, String error) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    PreliminaryState base = state == null ? new PreliminaryState(null, null, null) : state;
    publish(job.preliminaryFinished(base.withError(error)));
  }

  private void cancelPreliminary(AnalysisJob job) {
    var state = job.preliminary();
    if (state == null || state.run() == null || state.run().terminal()) return;
    cancelPreliminaryRunId(state.run().runId());
  }

  private void cancelPreliminaryRunId(String runId) {
    Thread thread =
        new Thread(
            () -> {
              try {
                client.cancelPreliminaryRun(runId);
              } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
              } catch (IOException | RuntimeException ignored) {
                // Best-effort cancellation; the run stops at its budget anyway.
              }
            },
            "infinite-monkey-preliminary-cancel");
    thread.setDaemon(true);
    thread.start();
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
    if (action == JobAction.RUN_AUTHORIZATION_LOGIC) {
      if (!canRunAuthorization(job)) return;
      submitAuthorization(job);
      return;
    }
    if (action == JobAction.RETRY_AUTHORIZATION_LOGIC) {
      if (job.status() != AnalysisStatus.AUTHORIZATION_FAILED
          || job.transaction() == null
          || job.transaction().response() == null) return;
      submitAuthorization(job);
      return;
    }
    if (action == JobAction.CREATE_AUTHORIZATION_ACTIVE_PLAN) {
      if (!"authorization_logic".equals(job.selectionSource())
          || job.authorizationResult() == null
          || job.transaction() == null) return;
      publish(job.authorizationActivePlanning());
      if (!enqueueRag(job.id(), () -> createAuthorizationActivePlan(job.id())))
        publish(job.authorizationActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CONFIRM_AUTHORIZATION_ACTIVE) {
      var active = job.authorizationActive();
      if (active == null || active.plan() == null) return;
      if (!enqueueRag(job.id(), () -> confirmAuthorizationActive(job.id())))
        publish(job.authorizationActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.RUN_AUTHENTICATION_LOGIC) {
      if (!canRunAuthentication(job)) return;
      submitAuthentication(job);
      return;
    }
    if (action == JobAction.RUN_JWT_OAUTH) {
      if (!canRunJwtOauth(job)) return;
      submitJwtOauth(job);
      return;
    }
    if (action == JobAction.RUN_CONTEXT_ACCESS) {
      if (!canRunContextAccess(job)) return;
      submitContextAccess(job);
      return;
    }
    if (action == JobAction.RETRY_AUTHENTICATION_LOGIC
        || action == JobAction.RETRY_JWT_OAUTH
        || action == JobAction.RETRY_CONTEXT_ACCESS) {
      if (job.status() != AnalysisStatus.AUTHENTICATION_FAILED
          || job.transaction() == null
          || job.transaction().response() == null) return;
      if (isContextAccess(job) || action == JobAction.RETRY_CONTEXT_ACCESS)
        submitContextAccess(job);
      else if (isJwtOauth(job) || action == JobAction.RETRY_JWT_OAUTH) submitJwtOauth(job);
      else submitAuthentication(job);
      return;
    }
    if (action == JobAction.CREATE_AUTHENTICATION_ACTIVE_PLAN
        || action == JobAction.CREATE_JWT_OAUTH_ACTIVE_PLAN
        || action == JobAction.CREATE_CONTEXT_ACCESS_ACTIVE_PLAN) {
      if (!isAuthenticationFamily(job.selectionSource())
          || job.authenticationResult() == null
          || job.transaction() == null) return;
      publish(job.authenticationActivePlanning());
      if (!enqueueRag(job.id(), () -> createAuthenticationActivePlan(job.id())))
        publish(job.authenticationActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CONFIRM_AUTHENTICATION_ACTIVE
        || action == JobAction.CONFIRM_JWT_OAUTH_ACTIVE
        || action == JobAction.CONFIRM_CONTEXT_ACCESS_ACTIVE) {
      var active = job.authenticationActive();
      if (active == null
          || active.run() == null
          || job.status() != AnalysisStatus.AUTHENTICATION_ACTIVE_COMPLETED) return;
      if (!enqueueRag(job.id(), () -> confirmAuthenticationActive(job.id())))
        publish(job.authenticationActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CANCEL_PRELIMINARY) {
      if (job.status() == AnalysisStatus.PRELIMINARY_RUNNING) cancelPreliminary(job);
      return;
    }
    if (action == JobAction.PROBE_SQL_INJECTION || action == JobAction.PROBE_NOSQL_INJECTION) {
      if (job.transaction() == null
          || job.transaction().request() == null
          || job.status() != AnalysisStatus.WAITING_CONFIRMATION) return;
      String family =
          action == JobAction.PROBE_SQL_INJECTION ? "sql_injection" : "nosql_injection";
      publish(job.analyzing());
      if (!enqueue(id, () -> probeFamily(id, family)))
        publish(job.failed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.RETRY_TRIAGE) {
      if (job.status() != AnalysisStatus.TRIAGE_FAILED || job.transaction() == null) return;
      publish(job.triageRunning());
      if (!enqueue(id, () -> triage(id, null)))
        publish(job.triageFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.SELECT_XXE) {
      if (job.transaction() == null
          || job.transaction().request() == null
          || job.status() != AnalysisStatus.WAITING_CONFIRMATION
              && job.status() != AnalysisStatus.TRIAGE_FAILED) return;
      publish(job.xxeSelected());
      return;
    }
    if (action == JobAction.CREATE_XXE_ACTIVE_PLAN) {
      if (!"xxe".equals(job.selectionSource())
          || job.transaction() == null
          || job.transaction().request() == null
          || job.status() == AnalysisStatus.ACTIVE_RUNNING
          || job.status() == AnalysisStatus.ACTIVE_PLANNING) return;
      publish(job.xxePlanning());
      if (!enqueue(id, () -> createXxeActivePlan(id)))
        publish(job.xxePlanFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CREATE_SSTI_ACTIVE_PLAN) {
      if (job.transaction() == null) return;
      publish(job.activePlanning());
      if (!enqueue(id, () -> createSstiActivePlan(id)))
        publish(job.activeFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (action == JobAction.CREATE_COMMAND_INJECTION_ACTIVE_PLAN) {
      if (job.transaction() == null || job.transaction().request() == null) return;
      publish(job.commandInjectionPlanning());
      if (!enqueue(id, () -> createCommandInjectionActivePlan(id)))
        publish(job.commandInjectionActiveFailed("Queue full or extension unloaded; retry later."));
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
      if ("os_command_injection".equals(job.selectionSource())) {
        cancelCommandInjectionRun(job);
        return;
      }
      if ("xxe".equals(job.selectionSource())) {
        cancelXxeRun(job);
        return;
      }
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
      if (!sstiBypassReady(job) && !isBypassEligible(job)) return;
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
    if (action == JobAction.RUN_SSTI) {
      if (job.status() != AnalysisStatus.WAITING_CONFIRMATION
          && job.status() != AnalysisStatus.TRIAGE_FAILED) return;
      submitSsti(job);
      return;
    }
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

  private void createSstiActivePlan(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var plan = client.createSstiActivePlan(job.transaction(), id);
      publish(job.activeReady(plan));
      logging.logToOutput(
          "[Infinite Monkey] Active SSTI plan created; job_id="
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

  private void createCommandInjectionActivePlan(String id) {
    AnalysisJob job = states.get(id);
    if (job == null || job.transaction() == null) return;
    try {
      String technologyHint = commandInjectionTechnologyHint(job);
      var plan = client.createCommandInjectionActivePlan(job.transaction(), technologyHint, id);
      publish(job.commandInjectionPlanReady(plan));
      logging.logToOutput(
          "[Infinite Monkey] Command Injection plan created; job_id="
              + id
              + " candidates="
              + plan.candidates().size()
              + " planner="
              + plan.plannerSource());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null)
        publish(job.commandInjectionActiveFailed("Command Injection plan creation interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.commandInjectionActiveFailed(e.userMessage()));
      report("Command Injection plan failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.commandInjectionActiveFailed(
                "Backend unavailable or returned an invalid Command Injection plan."));
      report(
          "Command Injection plan failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.commandInjectionActiveFailed(
                "Command Injection plan failed: " + e.getClass().getSimpleName()));
      report(
          "Command Injection plan failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  private String commandInjectionTechnologyHint(AnalysisJob job) {
    if (job.triage() == null || job.triage().technologies() == null) return "";
    // HTTP metadata descriptions are not technology fingerprints and can exceed the API limit.
    List<String> technologies =
        job.triage().technologies().stream()
            .filter(item -> item.category() != null && !item.category().startsWith("HTTP_"))
            .map(item -> item.technology())
            .filter(java.util.Objects::nonNull)
            .map(String::trim)
            .filter(value -> !value.isEmpty())
            .distinct()
            .limit(2)
            .toList();
    return String.join(", ", technologies);
  }

  private void runActiveAgent(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null || candidateId == null) return;
    if ("os_command_injection".equals(job.selectionSource())) {
      if (job.commandInjectionActive() == null || job.commandInjectionActive().plan() == null)
        return;
      if (!enqueue(id, () -> runCommandInjectionActive(id, candidateId)))
        publish(job.commandInjectionActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if ("xxe".equals(job.selectionSource())) {
      if (job.xxeActive() == null || job.xxeActive().plan() == null) return;
      if (!enqueue(id, () -> runXxeActive(id, candidateId)))
        publish(job.xxePlanFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (isAuthenticationFamily(job.selectionSource())) {
      if (!enqueueRag(id, () -> runAuthenticationActive(id, candidateId)))
        publish(job.authenticationActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if ("authorization_logic".equals(job.selectionSource())) {
      if (!enqueueRag(id, () -> runAuthorizationActive(id, candidateId)))
        publish(job.authorizationActiveFailed("Queue full or extension unloaded; retry later."));
      return;
    }
    if (job.activePlan() == null) return;
    if (!enqueue(id, () -> runActive(id, candidateId)))
      publish(job.activeFailed("Queue full or extension unloaded; retry later."));
  }

  private void runCommandInjectionActive(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.commandInjectionActive() == null
        || job.commandInjectionActive().plan() == null) return;
    try {
      var run =
          client.startCommandInjectionActiveRun(
              job.commandInjectionActive().plan().planId(), candidateId, id);
      publish(job.commandInjectionRunUpdated(run));
      while (!run.terminal()) {
        Thread.sleep(250);
        if (!states.containsKey(id)) {
          cancelCommandInjectionRunId(run.runId());
          return;
        }
        run = client.getCommandInjectionActiveRun(run.runId());
        job = states.get(id);
        if (job == null) return;
        publish(job.commandInjectionRunUpdated(run));
      }
      job = states.get(id);
      if (job != null) publish(job.commandInjectionRunUpdated(run));
      logging.logToOutput(
          "[Infinite Monkey] Command Injection run finished; job_id="
              + id
              + " verdict="
              + (run.result() == null ? "unknown" : run.result().verdict())
              + " state="
              + run.state());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null
          && job.commandInjectionActive() != null
          && job.commandInjectionActive().run() != null)
        cancelCommandInjectionRunId(job.commandInjectionActive().run().runId());
      if (job != null)
        publish(job.commandInjectionActiveFailed("Command Injection run interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.commandInjectionActiveFailed(e.userMessage()));
      report("Command Injection run failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.commandInjectionActiveFailed(
                "Backend unavailable or returned an invalid Command Injection run."));
      report(
          "Command Injection run failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.commandInjectionActiveFailed(
                "Command Injection run failed: " + e.getClass().getSimpleName()));
      report(
          "Command Injection run failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  private void createAuthenticationActivePlan(String id) {
    AnalysisJob job = states.get(id);
    if (job == null || job.authenticationResult() == null || job.transaction() == null) return;
    try {
      var types =
          job.authenticationResult().hypotheses() == null
              ? List.<String>of()
              : job.authenticationResult().hypotheses().stream().map(item -> item.type()).toList();
      var plan =
          isContextAccess(job)
              ? client.createContextAccessActivePlan(job.transaction(), types, id)
              : isJwtOauth(job)
                  ? client.createJwtOauthActivePlan(job.transaction(), types, id)
                  : client.createAuthenticationActivePlan(job.transaction(), types, id);
      publish(job.authenticationActiveReady(plan));
      logging.logToOutput(
          "[Infinite Monkey] Authentication active plan created; job_id="
              + id
              + " candidates="
              + plan.candidates().size());
    } catch (InterruptedException e) {
      publish(job.authenticationActiveFailed("Authentication active plan interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.authenticationActiveFailed(e.userMessage()));
      report("Authentication active plan failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.authenticationActiveFailed(
              "Backend unavailable or returned an invalid Authentication active plan."));
      report(
          "Authentication active plan failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(
          job.authenticationActiveFailed(
              "Authentication active plan failed: " + e.getClass().getSimpleName()));
    }
  }

  private void runAuthenticationActive(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.authenticationActive() == null
        || job.authenticationActive().plan() == null) return;
    try {
      var run =
          isContextAccess(job)
              ? client.startContextAccessActiveRun(
                  job.authenticationActive().plan().planId(), candidateId, id)
              : isJwtOauth(job)
                  ? client.startJwtOauthActiveRun(
                      job.authenticationActive().plan().planId(), candidateId, id)
                  : client.startAuthenticationActiveRun(
                      job.authenticationActive().plan().planId(), candidateId, id);
      publish(job.authenticationActiveRunning(run));
      publish(
          "COMPLETED".equals(run.state())
              ? job.authenticationActiveCompleted(run)
              : job.authenticationActiveFailed(
                  run.error() == null ? "Authentication active run failed." : run.error()));
      logging.logToOutput(
          "[Infinite Monkey] Authentication active run finished; job_id="
              + id
              + " state="
              + run.state());
    } catch (InterruptedException e) {
      publish(job.authenticationActiveFailed("Authentication active run interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.authenticationActiveFailed(e.userMessage()));
      report("Authentication active run failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.authenticationActiveFailed(
              "Backend unavailable or returned an invalid Authentication active run."));
      report(
          "Authentication active run failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(
          job.authenticationActiveFailed(
              "Authentication active run failed: " + e.getClass().getSimpleName()));
    }
  }

  private void confirmAuthenticationActive(String id) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.authenticationActive() == null
        || job.authenticationActive().run() == null) return;
    try {
      var confirm =
          isContextAccess(job)
              ? client.confirmContextAccessActiveRun(job.authenticationActive().run().runId(), id)
              : isJwtOauth(job)
                  ? client.confirmJwtOauthActiveRun(job.authenticationActive().run().runId(), id)
                  : client.confirmAuthenticationActiveRun(
                      job.authenticationActive().run().runId(), id);
      publish(job.authenticationConfirmed(confirm));
      logging.logToOutput(
          "[Infinite Monkey] Authentication active confirmation; job_id="
              + id
              + " confirmed="
              + confirm.confirmed());
    } catch (InterruptedException e) {
      publish(job.authenticationActiveFailed("Authentication confirmation interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.authenticationActiveFailed(e.userMessage()));
      report("Authentication confirmation failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.authenticationActiveFailed(
              "Backend unavailable or returned an invalid Authentication confirmation."));
      report(
          "Authentication confirmation failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(
          job.authenticationActiveFailed(
              "Authentication confirmation failed: " + e.getClass().getSimpleName()));
    }
  }

  private void runActive(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null || job.activePlan() == null) return;
    boolean ssti = "ssti".equals(job.selectionSource()) || sstiFindings(job);
    try {
      var run =
          ssti
              ? client.startSstiActiveRun(job.activePlan().planId(), candidateId, id)
              : client.startXssActiveRun(job.activePlan().planId(), candidateId, id);
      publish(job.activeRunning(run));
      while (!run.terminal()) {
        Thread.sleep(1000);
        if (!states.containsKey(id)) {
          cancelRunId(run.runId(), ssti);
          return;
        }
        run = ssti ? client.getSstiActiveRun(run.runId()) : client.getXssActiveRun(run.runId());
        job = states.get(id);
        if (job == null) return;
        publish(job.activeUpdated(run));
      }
      job = states.get(id);
      if (job != null) publish(job.activeUpdated(run));
      logging.logToOutput(
          "[Infinite Monkey] Active "
              + (ssti ? "SSTI" : "XSS")
              + " run finished; job_id="
              + id
              + " state="
              + run.state());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) {
        var active = job.activeRun();
        if (active != null) cancelRunId(active.runId(), ssti);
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
    if (sstiReadyForConfirm(job)) return true;
    boolean direct =
        "COMPLETED".equals(job.activeRun().state())
            && (("possible_xss_needs_browser_verify".equals(result.finalClassification())
                    && summary != null
                    && "passed".equals(summary.verificationStatus()))
                || ("no_active_reflection_signal".equals(result.finalClassification())
                    && result.limitations() != null
                    && result.limitations().contains("stored_form_not_in_http_body")));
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
        && (("possible_xss_needs_browser_verify".equals(result.finalClassification())
                && summary != null
                && "passed".equals(summary.verificationStatus()))
            || ("no_active_reflection_signal".equals(result.finalClassification())
                && result.limitations() != null
                && result.limitations().contains("stored_form_not_in_http_body")));
  }

  private boolean bypassSentPayload(AnalysisJob job) {
    var bypass = job.bypassRun();
    if (bypass == null || !"completed".equals(bypass.state()) || bypass.payloadAttempts() == null)
      return false;
    return bypass.payloadAttempts().stream().anyMatch(attempt -> attempt.executed());
  }

  private static boolean sstiJob(AnalysisJob job) {
    return job != null && ("ssti".equals(job.selectionSource()) || sstiFindings(job));
  }

  private static boolean sstiBypassReady(AnalysisJob job) {
    if (!sstiJob(job) || job.activeRun() == null || job.activeRun().result() == null) return false;
    var run = job.activeRun();
    if (!"COMPLETED".equals(run.state())) return false;
    if ("template_evaluated".equals(run.result().finalClassification())) return false;
    return run.decisionTrace() != null
        && run.decisionTrace().stream()
            .anyMatch(
                entry ->
                    "REQUEST_BYPASS".equals(entry.proposedAction())
                        && "accepted".equals(entry.policyResult()));
  }

  private static boolean sstiFindings(AnalysisJob job) {
    if (job.result() == null || job.result().findings() == null) return false;
    for (var finding : job.result().findings()) {
      if (finding.weakness() != null && finding.weakness().contains("Template Injection"))
        return true;
    }
    return false;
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
    boolean raw =
        "reflected_but_needs_bypass_attempt".equals(run.result().finalClassification())
            && summary != null
            && "passed".equals(summary.verificationStatus());
    boolean requested =
        run.decisionTrace() != null
            && run.decisionTrace().stream()
                .anyMatch(
                    entry ->
                        "REQUEST_BYPASS".equals(entry.proposedAction())
                            && "accepted".equals(entry.policyResult()));
    return encoded || raw || requested;
  }

  private boolean sstiReadyForConfirm(AnalysisJob job) {
    return job != null
        && sstiJob(job)
        && job.activeRun() != null
        && job.activeRun().result() != null
        && "COMPLETED".equals(job.activeRun().state())
        && "template_evaluated".equals(job.activeRun().result().finalClassification());
  }

  private void verifyInBrowser(String id) {
    AnalysisJob job = states.get(id);
    if (job == null || !isBrowserVerificationEligible(job)) return;
    if (sstiJob(job)) {
      confirmSsti(id, job);
      return;
    }
    try {
      var run = job.activeRun();
      var candidate = run.selectedCandidate();
      boolean fromBypass = bypassSentPayload(job) && !directBrowserConfirm(job);
      String bypassRunId = fromBypass ? job.bypassRun().bypassRunId() : null;
      var verification =
          bypassRunId != null
              ? client.startXssBrowserVerification(
                  run.runId(), candidate.candidateId(), id, bypassRunId)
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
      if (bypassRunId != null) {
        var bypass = client.getXssBypassRun(bypassRunId);
        job = states.get(id);
        if (job == null) return;
        publish(job.bypassUpdated(bypass));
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

  private void confirmSsti(String id, AnalysisJob job) {
    try {
      var verification = client.confirmSsti(job.activeRun().runId(), id);
      publish(job.browserVerificationUpdated(verification));
      logging.logToOutput(
          "[Infinite Monkey] SSTI confirm finished; job_id="
              + id
              + " verdict="
              + verification.verdict());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.browserVerificationFailed("SSTI confirm interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.browserVerificationFailed(e.userMessage()));
      report("SSTI confirm failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.browserVerificationFailed("Backend unavailable or returned an invalid response."));
      report("SSTI confirm failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.browserVerificationFailed("SSTI confirm failed: " + e.getClass().getSimpleName()));
      report("SSTI confirm failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void runSstiBypass(String id, String runId) throws IOException, InterruptedException {
    var active = client.startSstiBypass(runId);
    AnalysisJob job = states.get(id);
    if (job != null) publish(job.activeUpdated(active));
    int pollFailures = 0;
    while (!active.terminal()) {
      Thread.sleep(1000);
      if (!states.containsKey(id)) return;
      try {
        active = client.getSstiActiveRun(runId);
        pollFailures = 0;
      } catch (IOException exception) {
        pollFailures++;
        if (pollFailures >= 4) throw exception;
        continue;
      }
      job = states.get(id);
      if (job == null) return;
      publish(job.activeUpdated(active));
    }
    logging.logToOutput(
        "[Infinite Monkey] SSTI bypass finished; job_id=" + id + " state=" + active.state());
  }

  private void runBypassLoop(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    if (sstiJob(job)) {
      if (!sstiBypassReady(job)) return;
      try {
        runSstiBypass(id, job.activeRun().runId());
      } catch (InterruptedException e) {
        publish(job.bypassFailed("Bypass loop interrupted."));
        Thread.currentThread().interrupt();
      } catch (BackendAnalysisException e) {
        publish(job.bypassFailed(e.userMessage()));
      } catch (IOException e) {
        publish(job.bypassFailed("Backend unavailable or returned an invalid bypass run."));
      } catch (RuntimeException e) {
        publish(job.bypassFailed("Bypass loop failed: " + e.getClass().getSimpleName()));
      }
      return;
    }
    if (!isBypassEligible(job)) return;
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

  private boolean canRunAuthorization(AnalysisJob job) {
    return job.status() == AnalysisStatus.WAITING_CONFIRMATION
        && job.transaction() != null
        && job.transaction().response() != null
        && job.triage() != null
        && job.triage().backendCapabilities().authorizationAnalysisSupported()
        && job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    "authorization_logic".equals(family.family())
                        && "supported_now".equals(family.supportStatus()));
  }

  private void submitAuthorization(AnalysisJob job) {
    publish(job.authorizationAnalyzing());
    if (!enqueueRag(job.id(), () -> analyzeAuthorization(job.id())))
      publish(job.authorizationFailed("Queue full or extension unloaded; retry later."));
  }

  private void analyzeAuthorization(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var result = client.analyzeAuthorization(job.transaction(), id);
      job = states.get(id);
      if (job == null) return;
      publish(job.authorizationCompleted(result));
      int hypotheses = result.hypotheses() == null ? 0 : result.hypotheses().size();
      logging.logToOutput(
          "[Infinite Monkey] Authorization analysis completed; job_id="
              + id
              + " hypotheses="
              + hypotheses);
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.authorizationFailed("Authorization analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.authorizationFailed(e.userMessage()));
      report("Authorization analysis failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.authorizationFailed(
                "Backend unavailable, timed out, or returned an invalid response."));
      report(
          "Authorization analysis failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.authorizationFailed(
                "Authorization analysis failed: " + e.getClass().getSimpleName()));
      report(
          "Authorization analysis failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  private void createAuthorizationActivePlan(String id) {
    AnalysisJob job = states.get(id);
    if (job == null || job.authorizationResult() == null || job.transaction() == null) return;
    try {
      var plan =
          client.createAuthorizationActivePlan(
              job.transaction(), tab.victimObjectReference(), tab.victimMarker(), id);
      publish(job.authorizationActiveReady(plan));
      logging.logToOutput(
          "[Infinite Monkey] Authorization active plan created; job_id="
              + id
              + " candidates="
              + plan.candidates().size());
    } catch (InterruptedException e) {
      publish(job.authorizationActiveFailed("Authorization active plan interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.authorizationActiveFailed(e.userMessage()));
      report("Authorization active plan failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.authorizationActiveFailed(
              "Backend unavailable or returned an invalid Authorization active plan."));
      report(
          "Authorization active plan failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(
          job.authorizationActiveFailed(
              "Authorization active plan failed: " + e.getClass().getSimpleName()));
    }
  }

  private void runAuthorizationActive(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.authorizationActive() == null
        || job.authorizationActive().plan() == null) return;
    publish(job.authorizationActiveRunning(null));
    try {
      var run =
          client.startAuthorizationActiveRun(
              job.authorizationActive().plan().planId(), candidateId, id);
      publish(
          "COMPLETED".equals(run.state())
              ? job.authorizationActiveCompleted(run)
              : job.authorizationActiveFailed(
                  run.error() == null ? "Authorization active run failed." : run.error()));
      logging.logToOutput(
          "[Infinite Monkey] Authorization active run finished; job_id="
              + id
              + " state="
              + run.state());
    } catch (InterruptedException e) {
      publish(job.authorizationActiveFailed("Authorization active run interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.authorizationActiveFailed(e.userMessage()));
      report("Authorization active run failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.authorizationActiveFailed(
              "Backend unavailable or returned an invalid Authorization active run."));
      report(
          "Authorization active run failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(
          job.authorizationActiveFailed(
              "Authorization active run failed: " + e.getClass().getSimpleName()));
    }
  }

  private void confirmAuthorizationActive(String id) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.authorizationActive() == null
        || job.authorizationActive().plan() == null) return;
    var active = job.authorizationActive();
    if (active.run() == null || !"COMPLETED".equals(active.run().state())) {
      String candidateId = active.plan().selectedCandidateId();
      if (candidateId == null
          && active.plan().candidates() != null
          && !active.plan().candidates().isEmpty())
        candidateId = active.plan().candidates().get(0).candidateId();
      if (candidateId == null) return;
      runAuthorizationActive(id, candidateId);
      job = states.get(id);
      if (job == null || job.authorizationActive() == null) return;
      active = job.authorizationActive();
    }
    if (active.run() == null
        || active.run().result() == null
        || !"confirmed_horizontal_idor".equals(active.run().result().finalClassification())) {
      publish(
          job.authorizationActiveFailed(
              "The payload did not read another user's object, so Confirm Execution stopped."));
      return;
    }
    publish(job.authorizationActiveRunning(active.run()));
    try {
      var confirm =
          client.confirmAuthorizationActiveRun(job.authorizationActive().run().runId(), id);
      publish(job.authorizationConfirmed(confirm));
      logging.logToOutput(
          "[Infinite Monkey] Authorization active confirmation; job_id="
              + id
              + " confirmed="
              + confirm.confirmed());
    } catch (InterruptedException e) {
      publish(job.authorizationActiveFailed("Authorization confirmation interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.authorizationActiveFailed(e.userMessage()));
      report("Authorization confirmation failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      publish(
          job.authorizationActiveFailed("Backend unavailable during Authorization confirmation."));
      report(
          "Authorization confirmation failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(
          job.authorizationActiveFailed(
              "Authorization confirmation failed: " + e.getClass().getSimpleName()));
    }
  }

  private static boolean isJwtOauth(AnalysisJob job) {
    return job != null && "jwt_oauth".equals(job.selectionSource());
  }

  private static boolean isContextAccess(AnalysisJob job) {
    return job != null && "context_access_control".equals(job.selectionSource());
  }

  private static boolean isAuthenticationFamily(String selectionSource) {
    return "authentication_logic".equals(selectionSource)
        || "jwt_oauth".equals(selectionSource)
        || "context_access_control".equals(selectionSource);
  }

  private boolean canRunAuthentication(AnalysisJob job) {
    return canRunAuthenticationFamily(job, "authentication_logic");
  }

  private boolean canRunJwtOauth(AnalysisJob job) {
    return canRunAuthenticationFamily(job, "jwt_oauth");
  }

  private boolean canRunContextAccess(AnalysisJob job) {
    return job.status() == AnalysisStatus.WAITING_CONFIRMATION
        && job.transaction() != null
        && job.transaction().response() != null
        && job.triage() != null
        && job.triage().backendCapabilities().authorizationAnalysisSupported()
        && job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    "context_access_control".equals(family.family())
                        && "supported_now".equals(family.supportStatus()));
  }

  private boolean canRunAuthenticationFamily(AnalysisJob job, String familyName) {
    return job.status() == AnalysisStatus.WAITING_CONFIRMATION
        && job.transaction() != null
        && job.transaction().response() != null
        && job.triage() != null
        && job.triage().backendCapabilities().authenticationAnalysisSupported()
        && job.triage().familyCatalog().stream()
            .anyMatch(
                family ->
                    familyName.equals(family.family())
                        && "supported_now".equals(family.supportStatus()));
  }

  private void submitAuthentication(AnalysisJob job) {
    publish(job.authenticationAnalyzing());
    if (!enqueueRag(job.id(), () -> analyzeAuthentication(job.id())))
      publish(job.authenticationFailed("Queue full or extension unloaded; retry later."));
  }

  private void submitJwtOauth(AnalysisJob job) {
    publish(job.jwtOauthAnalyzing());
    if (!enqueueRag(job.id(), () -> analyzeAuthentication(job.id())))
      publish(job.authenticationFailed("Queue full or extension unloaded; retry later."));
  }

  private void submitContextAccess(AnalysisJob job) {
    publish(job.contextAccessAnalyzing());
    if (!enqueueRag(job.id(), () -> analyzeAuthentication(job.id())))
      publish(job.authenticationFailed("Queue full or extension unloaded; retry later."));
  }

  private void analyzeAuthentication(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    long started = System.nanoTime();
    try {
      var result =
          isContextAccess(job)
              ? client.analyzeContextAccess(job.transaction(), id)
              : isJwtOauth(job)
                  ? client.analyzeJwtOauth(job.transaction(), id)
                  : client.analyzeAuthentication(job.transaction(), id);
      job = states.get(id);
      if (job == null) return;
      publish(job.authenticationCompleted(result));
      long durationMs = (System.nanoTime() - started) / 1_000_000L;
      logging.logToOutput(
          "[Infinite Monkey] Authentication analysis completed; job_id="
              + id
              + " duration_ms="
              + durationMs
              + " hypotheses="
              + result.hypotheses().size());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.authenticationFailed("Authentication analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.authenticationFailed(e.userMessage()));
      report("Authentication analysis failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.authenticationFailed(
                "Backend unavailable, timed out, or returned an invalid response."));
      report(
          "Authentication analysis failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.authenticationFailed(
                "Authentication analysis failed: " + e.getClass().getSimpleName()));
      report(
          "Authentication analysis failed; job_id="
              + id
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  private boolean enqueueRag(String id, Runnable operation) {
    FutureTask<Void> task =
        new FutureTask<>(
            () -> {
              try {
                operation.run();
              } finally {
                ragTasks.remove(id);
              }
              return null;
            });
    ragTasks.put(id, task);
    try {
      ragReviewWorker.execute(task);
      return true;
    } catch (RejectedExecutionException e) {
      ragTasks.remove(id);
      return false;
    }
  }

  private void submitSsti(AnalysisJob job) {
    publish(job.sstiAnalyzing());
    if (!enqueue(job.id(), () -> analyzeSsti(job.id())))
      publish(job.failed("Queue full or extension unloaded; retry later."));
  }

  private void createXxeActivePlan(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var plan = client.createXxeActivePlan(job.transaction(), id);
      publish(job.xxePlanReady(plan));
      logging.logToOutput(
          "[Infinite Monkey] XXE plan created; job_id="
              + id
              + " candidates="
              + plan.candidates().size()
              + " planner="
              + plan.plannerSource());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.xxePlanFailed("XXE plan creation interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.xxePlanFailed(e.userMessage()));
      report("XXE plan failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException | RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(job.xxePlanFailed("XXE plan failed: " + e.getClass().getSimpleName()));
      report("XXE plan failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void runXxeActive(String id, String candidateId) {
    AnalysisJob job = states.get(id);
    if (job == null
        || job.xxeActive() == null
        || job.xxeActive().plan() == null
        || candidateId == null) return;
    publish(job.xxeAnalyzing(candidateId));
    try {
      var result = client.runXxeActivePlan(job.xxeActive().plan().planId(), candidateId, id);
      boolean cancelled =
          result.findings() != null
              && !result.findings().isEmpty()
              && result.findings().get(0).weakness() != null
              && result.findings().get(0).weakness().equals("XXE active check cancelled");
      publish(cancelled ? job.xxeCancelled(result) : job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] XXE active check completed; job_id="
              + id
              + " findings="
              + result.findings().size());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.xxePlanFailed("XXE active check interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.xxePlanFailed(e.userMessage()));
      report("XXE active check failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(
            job.xxePlanFailed(
                "Backend unavailable, timed out, or returned an invalid XXE response."));
      report(
          "XXE active check failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null)
        publish(job.xxePlanFailed("XXE active check failed: " + e.getClass().getSimpleName()));
      report(
          "XXE active check failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    }
  }

  private void analyzeSsti(String id) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var result = client.analyzeSsti(job.transaction(), id);
      publish(job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] SSTI analysis completed; job_id="
              + id
              + " findings="
              + result.findings().size());
    } catch (InterruptedException e) {
      job = states.get(id);
      if (job != null) publish(job.failed("SSTI analysis interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      job = states.get(id);
      if (job != null) publish(job.failed(e.userMessage()));
      report("SSTI analysis failed; job_id=" + id + " error_code=" + e.code());
    } catch (IOException e) {
      job = states.get(id);
      if (job != null)
        publish(job.failed("Backend unavailable, timed out, or returned an invalid response."));
      report("SSTI analysis failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      job = states.get(id);
      if (job != null) publish(job.failed("SSTI analysis failed: " + e.getClass().getSimpleName()));
      report("SSTI analysis failed; job_id=" + id + " error_type=" + e.getClass().getSimpleName());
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

  /**
   * Specialised active probes of one family. They go to the inputs the preliminary test covered,
   * or to the inputs the backend suggests when no preliminary test ran.
   */
  private void probeFamily(String id, String family) {
    AnalysisJob job = states.get(id);
    if (job == null) return;
    try {
      var result = client.probeFamily(job.transaction(), id, family, probedInputs(job));
      publish(job.completed(result));
      logging.logToOutput(
          "[Infinite Monkey] Family probe completed; job_id="
              + id
              + " family="
              + family
              + " findings="
              + result.findings().size());
    } catch (InterruptedException e) {
      publish(job.failed("Family probe interrupted."));
      Thread.currentThread().interrupt();
    } catch (BackendAnalysisException e) {
      publish(job.failed(e.userMessage()));
      report("Family probe failed; job_id=" + id + " family=" + family + " error_code=" + e.code());
    } catch (IOException e) {
      publish(job.failed("Backend unavailable, timed out, or returned an invalid response."));
      report(
          "Family probe failed; job_id="
              + id
              + " family="
              + family
              + " error_type="
              + e.getClass().getSimpleName());
    } catch (RuntimeException e) {
      publish(job.failed("Family probe failed: " + e.getClass().getSimpleName()));
      report(
          "Family probe failed; job_id="
              + id
              + " family="
              + family
              + " error_type="
              + e.getClass().getSimpleName());
    }
  }

  /** Inputs the preliminary run sent variants to, in first-seen order; null when none. */
  private static List<String> probedInputs(AnalysisJob job) {
    var state = job.preliminary();
    if (state == null || state.run() == null || state.run().exchanges() == null) return null;
    var known = new java.util.HashSet<String>();
    if (state.surface() != null && state.surface().inputs() != null)
      for (var input : state.surface().inputs()) if (input.testable()) known.add(input.inputId());
    var ids = new java.util.LinkedHashSet<String>();
    for (var exchange : state.run().exchanges())
      if (exchange.inputId() != null && known.contains(exchange.inputId()))
        ids.add(exchange.inputId());
    return ids.isEmpty() ? null : List.copyOf(ids);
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
    if (states.computeIfPresent(job.id(), (id, previous) -> job) == null) return;
    tab.updateJob(job);
    if (InfiniteMonkeyTab.isConfirmed(job)) highlightSource(job.id());
  }

  /**
   * Marks the Burp item a confirmed job came from: red highlight, and a note when the item has
   * none. Done once per job; a failure here never affects the job.
   */
  private void highlightSource(String id) {
    HttpRequestResponse source = sources.get(id);
    if (source == null || !highlighted.add(id)) return;
    try {
      Annotations annotations = source.annotations();
      if (annotations == null) return;
      annotations.setHighlightColor(HighlightColor.RED);
      if (!annotations.hasNotes()) annotations.setNotes("Infinite Monkey: confirmed");
    } catch (RuntimeException e) {
      logging.logToError(
          "[Infinite Monkey] Could not highlight the confirmed request in Burp: "
              + e.getClass().getSimpleName());
    }
  }

  private void cancelJobs(List<String> ids) {
    for (String id : ids) {
      AnalysisJob job = states.get(id);
      states.remove(id);
      sources.remove(id);
      highlighted.remove(id);
      FutureTask<Void> task = tasks.remove(id);
      if (task != null) {
        task.cancel(true);
        worker.remove(task);
      }
      FutureTask<Void> ragTask = ragTasks.remove(id);
      if (ragTask != null) {
        ragTask.cancel(true);
        ragReviewWorker.remove(ragTask);
      }
      if (job != null) {
        cancelActiveRun(job);
        cancelPreliminary(job);
      }
    }
  }

  private void cancelActiveRun(AnalysisJob job) {
    if ("os_command_injection".equals(job.selectionSource())) {
      cancelCommandInjectionRun(job);
      return;
    }
    if ("xxe".equals(job.selectionSource())) {
      cancelXxeRun(job);
      return;
    }
    if (job.activeRun() == null || job.activeRun().terminal()) return;
    cancelRunId(job.activeRun().runId(), sstiJob(job));
  }

  private void cancelXxeRun(AnalysisJob job) {
    Thread thread =
        new Thread(
            () -> {
              try {
                client.cancelXxeActiveRun(job.id());
              } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
              } catch (IOException | RuntimeException ignored) {
                // Best-effort cancellation; the worker request remains bounded by its timeout.
              }
            },
            "infinite-monkey-xxe-cancel");
    thread.setDaemon(true);
    thread.start();
  }

  private void cancelCommandInjectionRun(AnalysisJob job) {
    var active = job.commandInjectionActive();
    if (active == null || active.run() == null || active.run().terminal()) return;
    cancelCommandInjectionRunId(active.run().runId());
  }

  private void cancelCommandInjectionRunId(String runId) {
    Thread thread =
        new Thread(
            () -> {
              try {
                client.cancelCommandInjectionActiveRun(runId);
              } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
              } catch (IOException | RuntimeException ignored) {
                // Best-effort cancellation; the UI row may already be gone.
              }
            },
            "infinite-monkey-command-injection-cancel");
    thread.setDaemon(true);
    thread.start();
  }

  private void cancelRunId(String runId, boolean ssti) {
    Thread thread =
        new Thread(
            () -> {
              try {
                if (ssti) client.cancelSstiActiveRun(runId);
                else client.cancelXssActiveRun(runId);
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
    ragReviewWorker.shutdownNow();
    client.close();
  }
}

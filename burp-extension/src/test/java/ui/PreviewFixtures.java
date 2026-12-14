package ui;

import java.util.List;
import java.util.Map;
import model.AnalysisJob;
import model.AnalysisResponse;
import model.AnalysisScope;
import model.AuthenticationHypothesis;
import model.AuthenticationSource;
import model.AuthorizationAnalysisResult;
import model.BehaviorObservation;
import model.BoundaryEvidence;
import model.BugBoundaryResult;
import model.CommandInjectionActivePlan;
import model.CommandInjectionActiveRun;
import model.CommandInjectionCandidate;
import model.CommandInjectionDecisionTrace;
import model.CommandInjectionExchange;
import model.CommandInjectionRunResult;
import model.Evidence;
import model.FamilyCapability;
import model.Finding;
import model.HeaderEntry;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;
import model.InputSurface;
import model.PreliminaryBaseline;
import model.PreliminaryInput;
import model.PreliminaryRun;
import model.PreliminaryState;
import model.ProbeExchange;
import model.ProbeProfile;
import model.ProbeSummary;
import model.ReviewHint;
import model.TechnologyHint;
import model.TestRecommendation;
import model.TriageActionState;
import model.TriageResponse;

/**
 * Loopback-lab jobs for UI tests and the standalone preview. The shapes follow real backend
 * responses; none of this is shown by the extension itself.
 */
final class PreviewFixtures {
  private PreviewFixtures() {}

  static List<FamilyCapability> catalog() {
    return List.of(
        new FamilyCapability("injection", "xss", "supported_now"),
        new FamilyCapability("injection", "sql_injection", "supported_now"),
        new FamilyCapability("injection", "nosql_injection", "supported_now"),
        new FamilyCapability("injection", "os_command_injection", "supported_now"),
        new FamilyCapability("injection", "ssti", "supported_now"),
        new FamilyCapability("injection", "xxe", "supported_now"),
        new FamilyCapability("injection", "ssrf", "triage_only"),
        new FamilyCapability("authentication", "authentication_logic", "supported_now"),
        new FamilyCapability("authentication", "jwt_oauth", "supported_now"),
        new FamilyCapability("authorization", "authorization_logic", "supported_now"),
        new FamilyCapability("authorization", "context_access_control", "supported_now"),
        new FamilyCapability("authorization", "object_access", "future"),
        new FamilyCapability("authentication", "mfa", "supported_now"),
        new FamilyCapability("authentication", "password_reset", "supported_now"),
        new FamilyCapability("authorization", "vertical_access_control", "supported_now"));
  }

  static TriageResponse triage(String suggestedFamily, List<ReviewHint> hints) {
    var off = new TriageActionState("disabled", "weak_correlation", "Weak match", false, List.of());
    var override =
        new TriageActionState(
            "enabled", "manual_override_available", "Manual option", true, List.of());
    return new TriageResponse(
        "success",
        List.of(
            new TechnologyHint(
                "MySQL/MariaDB",
                "DATABASE",
                "PROBABLE",
                null,
                "UNKNOWN",
                "DIRECT",
                List.of("mysql_mariadb.syntax_error"),
                List.of()),
            new TechnologyHint(
                "Request method: GET",
                "HTTP_REQUEST_METADATA",
                "INFO",
                null,
                "NOT_APPLICABLE",
                "HTTP_METADATA",
                List.of("http.request.method"),
                List.of()),
            new TechnologyHint(
                "HTTP status code: 500",
                "HTTP_RESPONSE_METADATA",
                "INFO",
                null,
                "NOT_APPLICABLE",
                "HTTP_METADATA",
                List.of("http.response.status_code"),
                List.of())),
        catalog(),
        new BugBoundaryResult(
            hints,
            List.of(
                new BoundaryEvidence(
                    "b1", "response.body", "Database error text follows a quoted parameter.")),
            new BugBoundaryResult.Actions(off, override),
            suggestedFamily),
        new TriageResponse.BackendCapabilities("rule", true, true, true));
  }

  static HttpTransaction transaction(
      String method, String url, String requestBody, int status, String responseBody) {
    var requestHeaders = List.of(new HeaderEntry("Host", "127.0.0.1:9000"));
    var responseHeaders = List.of(new HeaderEntry("Content-Type", "text/html; charset=utf-8"));
    return new HttpTransaction(
        new HttpRequestData(
            method, url, Map.of("Host", "127.0.0.1:9000"), requestBody, Map.of(), requestHeaders),
        new HttpResponseData(
            status,
            Map.of("Content-Type", "text/html; charset=utf-8"),
            responseBody,
            responseHeaders));
  }

  private static AnalysisJob captured(String method, String url, int status, String body) {
    String target = url.replaceFirst("^https?://[^/]+", "");
    String host = url.replaceFirst("^https?://([^/]+).*$", "$1");
    return AnalysisJob.queued(method, url)
        .withCapturedMessages(
            method
                + " "
                + target
                + " HTTP/1.1\r\n"
                + "Host: "
                + host
                + "\r\n"
                + "User-Agent: Mozilla/5.0\r\n"
                + "Accept: */*\r\n\r\n",
            "HTTP/1.1 "
                + status
                + (status == 200 ? " OK" : " Internal Server Error")
                + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "
                + body.length()
                + "\r\n\r\n"
                + body)
        .withTransaction(transaction(method, url, null, status, body));
  }

  static Finding sqlFinding() {
    return new Finding(
        "SQL Injection (error-based indicator)",
        "CWE-89",
        "high",
        0.8,
        List.of(
            new Evidence("query.productId", "SQL payload [trailing-quote]: 1'"),
            new Evidence(
                "response.body",
                "MySQL error [MySQL]: You have an error in your SQL syntax near productId='1''"
                    + " (MySQL)")),
        "Input containing SQL syntax was followed by a MySQL error in the response, which indicates"
            + " the value is interpreted inside a SQL statement. Confirm with a boolean or UNION"
            + " probe before reporting.",
        "Use parameterized queries or prepared statements for every value that reaches SQL; never"
            + " build queries by string concatenation. Apply least-privilege DB accounts and return"
            + " generic error pages while logging details server-side.");
  }

  /**
   * A job as the tab sees it over time. When a chooser action is given, the preview picks it in the
   * Security Test dialog after the first stage, the way a user would.
   */
  record Script(List<AnalysisJob> stages, JobAction choose) {
    static Script of(AnalysisJob job) {
      return new Script(List.of(job), null);
    }

    AnalysisJob last() {
      return stages.get(stages.size() - 1);
    }
  }

  /** Passive SQL injection finding on the demo target. */
  static Script sqlInjection() {
    String body = "You have an error in your SQL syntax near productId='1'' (MySQL)";
    var hint =
        new ReviewHint(
            "sqli.error_text",
            "injection",
            "sql_injection",
            "high",
            "supported_now",
            "A database error follows a quoted query parameter.",
            List.of("b1"));
    var waiting =
        captured("GET", "http://127.0.0.1:9000/product?productId=1'", 500, body)
            .waiting(triage("sql_injection", List.of(hint)));
    return new Script(
        List.of(
            waiting,
            waiting.analyzing(),
            waiting.analyzing().completed(new AnalysisResponse("success", List.of(sqlFinding())))),
        JobAction.RUN_SQL_INJECTION);
  }

  static AnalysisJob sqlInjectionCompleted() {
    return sqlInjection().last();
  }

  /** Triage finished; the user has not chosen a test yet. */
  static AnalysisJob waitingForChoice() {
    var hint =
        new ReviewHint(
            "authz.admin_path",
            "authorization",
            "vertical_access_control",
            "medium",
            "supported_now",
            "An administrative path answered 200 without a privileged session marker.",
            List.of("b1"));
    return captured("GET", "http://127.0.0.1:9000/admin", 200, "<h1>Admin panel</h1>")
        .waiting(triage("vertical_access_control", List.of(hint)));
  }

  /** XML request with a captured response, so every supported family can start from it. */
  static AnalysisJob xmlWaitingForChoice() {
    String url = "http://127.0.0.1:9006/vulnerable/xml";
    String xml = "<?xml version=\"1.0\"?><stockCheck><productId>1</productId></stockCheck>";
    return AnalysisJob.queued("POST", url)
        .withTransaction(transaction("POST", url, xml, 200, "ok"))
        .waiting(triage(null, List.of()));
  }

  static AnalysisJob triageFailed() {
    return captured("POST", "http://127.0.0.1:9006/vulnerable/xml", 200, "ok")
        .triageFailed("Backend unavailable, timed out, or returned an invalid response.");
  }

  static Script noSqlRunning() {
    var waiting =
        captured("GET", "http://127.0.0.1:9000/filter?category=Gifts'||1||'", 200, "[]")
            .waiting(triage("nosql_injection", List.of()));
    return new Script(List.of(waiting, waiting.analyzing()), JobAction.RUN_NOSQL_INJECTION);
  }

  static AnalysisJob analyzing() {
    return noSqlRunning().last();
  }

  static AnalysisJob xssNoFinding() {
    return captured("GET", "http://127.0.0.1:9001/search?q=seed", 200, "<p>seed</p>")
        .waiting(triage(null, List.of()))
        .xssAnalyzing("manual_override")
        .completed(
            new AnalysisResponse(
                "success", List.of(), new AnalysisScope(7, 3, 4, true, "MODEL_CALL_BUDGET")));
  }

  /** Passive Horizontal IDOR review with two retrieved notes; nothing is confirmed. */
  static AnalysisJob authorizationReviewed() {
    var review =
        new AuthorizationAnalysisResult(
            "authorization",
            "GET /api/orders/1002 returned another customer's order to session alice.",
            "Order detail lookup by numeric identifier.",
            List.of(
                new AuthenticationHypothesis(
                    "sequential_object_reference",
                    "The order identifier is numeric and the response owner differs from the"
                        + " session user.",
                    List.of("request.url: /api/orders/1002", "response.body: \"owner\":\"bob\""),
                    List.of("Whether order 1002 is shared with alice."),
                    List.of("Replay with a second account and compare owners."))),
            List.of(
                new AuthenticationSource(
                    "AUTHZ-IDOR-003",
                    "sequential_object_reference",
                    "https://portswigger.net/web-security/access-control/idor",
                    0.87,
                    "Numeric identifiers in a path let one user address another user's object."),
                new AuthenticationSource(
                    "AUTHZ-IDOR-011",
                    "ownership_check_missing",
                    "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                    0.74,
                    "The handler loads the object by id without comparing its owner to the"
                        + " session.")),
            true);
    return captured("GET", "http://127.0.0.1:9020/api/orders/1002", 200, "{\"owner\":\"bob\"}")
        .waiting(triage("authorization_logic", List.of()))
        .authorizationAnalyzing()
        .authorizationCompleted(review);
  }

  /** Command injection active run that finished with two output markers. */
  static AnalysisJob commandInjectionConfirmed() {
    return commandInjection(true);
  }

  /** The same transaction with a plan but no run yet. */
  static AnalysisJob commandInjectionPlanReady() {
    return commandInjection(false);
  }

  private static AnalysisJob commandInjection(boolean withRun) {
    var candidate =
        new CommandInjectionCandidate(
            "ci-1", "FORM", "storeId", 1, "body.storeId", "item42", "high");
    var plan =
        new CommandInjectionActivePlan(
            "success",
            "plan-9c1e",
            600,
            List.of(
                candidate,
                new CommandInjectionCandidate(
                    "ci-2", "QUERY", "ref", 1, "query.ref", "home", "low")),
            List.of("posix_echo_semicolon", "posix_echo_pipe"),
            "rule",
            "storeId reaches a stock-check handler; shell-like names rank first.",
            9,
            true,
            "posix_sleep_semicolon",
            "posix_noop_semicolon",
            3,
            1.0,
            "Baseline, two output probes, then timing pairs only if needed.");
    var run =
        new CommandInjectionActiveRun(
            "success",
            "run-41aa",
            "plan-9c1e",
            "COMPLETED",
            "COMPLETED",
            3,
            9,
            candidate,
            List.of(
                new CommandInjectionExchange(
                    1,
                    "baseline",
                    null,
                    "item42",
                    "POST",
                    "http://127.0.0.1:9003/vulnerable/form",
                    "storeId=item42",
                    200,
                    6,
                    "42 units",
                    false,
                    false,
                    null),
                new CommandInjectionExchange(
                    2,
                    "probe",
                    "posix_echo_semicolon",
                    "item42;echo im_7f3a",
                    "POST",
                    "http://127.0.0.1:9003/vulnerable/form",
                    "storeId=item42%3Becho+im_7f3a",
                    200,
                    15,
                    "42 units\nim_7f3a",
                    true,
                    true,
                    null),
                new CommandInjectionExchange(
                    3,
                    "verification",
                    "posix_echo_pipe",
                    "item42|echo im_b21c",
                    "POST",
                    "http://127.0.0.1:9003/vulnerable/form",
                    "storeId=item42%7Cecho+im_b21c",
                    200,
                    6,
                    "im_b21c",
                    true,
                    true,
                    null)),
            List.of(
                new CommandInjectionDecisionTrace(
                    "rule", "OUTPUT_PROBE", "Two independent markers were new versus baseline."),
                new CommandInjectionDecisionTrace(
                    "policy", "STOP", "Output confirmed; timing pairs were not needed.")),
            new CommandInjectionRunResult(
                "confirmed_output",
                0.95,
                "Both benign echo probes returned their random marker, which was absent from the"
                    + " baseline.",
                "2 of 2 output markers observed; 3 of 9 requests used.",
                List.of("loopback lab only")),
            null);
    var ready =
        captured("POST", "http://127.0.0.1:9003/vulnerable/form", 200, "42 units")
            .withTransaction(
                transaction(
                    "POST",
                    "http://127.0.0.1:9003/vulnerable/form",
                    "storeId=item42",
                    200,
                    "42 units"))
            .waiting(triage("os_command_injection", List.of()))
            .commandInjectionPlanning()
            .commandInjectionPlanReady(plan);
    return withRun ? ready.commandInjectionRunUpdated(run) : ready;
  }

  /** Authentication Logic job with plan, run and confirmation, reused from the report fixture. */
  static AnalysisJob authenticationConfirmed() {
    return MockReportFactory.authenticationLogin();
  }

  // ---------------------------------------------------------------------------------------------
  // Behavior-driven workflow: a clean product request on the SQLite lab
  // ---------------------------------------------------------------------------------------------

  static final String PRODUCT_URL = "http://127.0.0.1:9009/vulnerable/product?productId=1";
  static final String PRODUCT_INPUT = "query:productId:1";

  static InputSurface inputSurface() {
    return new InputSurface(
        "success",
        List.of(
            new PreliminaryInput(
                PRODUCT_INPUT, "query", "productId", "1", "integer", 1, true, true, null),
            new PreliminaryInput(
                "cookie:session:1", "cookie", "session", "f3a9...", "string", 1, true, false, null),
            new PreliminaryInput(
                "header:User-Agent:1",
                "header",
                "User-Agent",
                "Mozilla/5.0",
                "string",
                1,
                true,
                false,
                null),
            new PreliminaryInput(
                "xml:/order/note:1",
                "xml",
                "/order/note",
                "gift",
                "string",
                1,
                false,
                false,
                "XML values are listed but cannot be changed yet.")),
        List.of(
            new ProbeProfile(
                "reflection",
                "Unique marker",
                "Checks whether the value comes back in the response.",
                1,
                true),
            new ProbeProfile(
                "special_characters",
                "Character handling",
                "Sends a composite string, then splits it when the endpoint reacts.",
                4,
                true),
            new ProbeProfile(
                "type_validation",
                "Type validation",
                "Sends a value of the wrong type for the detected data type.",
                2,
                true),
            new ProbeProfile(
                "encoding",
                "Encoding handling",
                "Sends a double URL-encoded marker to see how many times the server decodes.",
                1,
                false),
            new ProbeProfile(
                "boundary", "Input boundary", "Sends an empty and a very long value.", 2, false)),
        12,
        3,
        40,
        List.of());
  }

  private static AnalysisJob productCaptured() {
    return captured("GET", PRODUCT_URL, 200, "<h1>Blue mug</h1><p>Price: 12.00</p>");
  }

  /** Triage done and inputs mapped; no request has been sent by the tool. */
  static AnalysisJob productMapped() {
    return productCaptured()
        .waiting(triage(null, List.of()))
        .withPreliminary(new PreliminaryState(inputSurface(), null, null));
  }

  private static ProbeExchange exchange(
      int number, String profile, String probe, String sent, int status, int length, String note) {
    boolean baseline = profile.equals("baseline");
    return new ProbeExchange(
        number,
        baseline ? null : PRODUCT_INPUT,
        profile,
        probe,
        baseline ? "" : sent.substring(1),
        sent,
        "GET /vulnerable/product?productId=" + sent.replace(" ", "%20").replace("'", "%27"),
        status,
        length,
        3,
        note);
  }

  static List<ProbeExchange> productExchanges() {
    return List.of(
        exchange(1, "baseline", "baseline", "1", 200, 36, "Baseline"),
        exchange(2, "baseline", "baseline", "1", 200, 36, "Baseline; identical to the first"),
        exchange(
            3, "reflection", "marker", "1im4c1d9e02", 404, 17, "HTTP 404 (baseline 200)"),
        exchange(
            4,
            "special_characters",
            "composite",
            "1'\"<im-7a2b>{{191*7}}${191*7}%;",
            500,
            61,
            "HTTP 500 (baseline 200); SQLite error signature"),
        exchange(
            5,
            "special_characters",
            "quote",
            "1'",
            500,
            58,
            "HTTP 500 (baseline 200); SQLite error signature"),
        exchange(
            6, "special_characters", "markup", "1<im-9c41 x=\"1\">", 500, 63, "HTTP 500"),
        exchange(
            7, "special_characters", "expression", "1{{191*7}}${191*7}", 500, 60, "HTTP 500"),
        exchange(8, "type_validation", "wrong_type", "abc", 500, 55, "HTTP 500 (baseline 200)"));
  }

  static PreliminaryRun productRun(String state) {
    boolean finished = !state.equals("RUNNING");
    var exchanges = productExchanges();
    return new PreliminaryRun(
        "success",
        "prelim-1",
        state,
        12,
        finished ? 8 : 4,
        new PreliminaryBaseline(200, 36, "text/html; charset=utf-8", 3, null, List.of(), true, null),
        finished ? exchanges : exchanges.subList(0, 4),
        finished
            ? List.of(
                new BehaviorObservation(
                    "obs-1",
                    PRODUCT_INPUT,
                    "error_signature",
                    "A single quote returned HTTP 500 with a SQLite error; the baseline returned"
                        + " HTTP 200.",
                    "The error text names the database engine and the unterminated string.",
                    List.of(5),
                    "sqlite3.OperationalError: unrecognized token: \"'\"",
                    List.of("sql_injection"),
                    "strong",
                    List.of("One error message does not prove the value reaches a query.")),
                new BehaviorObservation(
                    "obs-2",
                    PRODUCT_INPUT,
                    "type_validation",
                    "A non-numeric value returned HTTP 500 instead of a validation error.",
                    "The endpoint does not validate the integer before using it.",
                    List.of(8),
                    "",
                    List.of(),
                    "weak",
                    List.of()),
                new BehaviorObservation(
                    "obs-3",
                    PRODUCT_INPUT,
                    "status_differential",
                    "The marker value returned HTTP 404; it is not reflected.",
                    "",
                    List.of(3),
                    "",
                    List.of(),
                    "weak",
                    List.of()))
            : List.of(),
        finished ? productRecommendations() : List.of(),
        List.of(),
        null);
  }

  static List<TestRecommendation> productRecommendations() {
    var out = new java.util.ArrayList<TestRecommendation>();
    out.add(
        new TestRecommendation(
            "sql_injection",
            "injection",
            "recommended",
            "A single quote on productId returned HTTP 500 with a SQLite error; the baseline"
                + " returned HTTP 200.",
            List.of("obs-1"),
            List.of(),
            true,
            "The error must follow quote parity, or a true/false condition pair must control"
                + " the response."));
    out.add(
        new TestRecommendation(
            "xss",
            "injection",
            "insufficient_evidence",
            "The marker was not reflected in any response.",
            List.of("obs-3"),
            List.of(),
            true,
            "A browser must show script execution on the attack page only."));
    for (String family : List.of("nosql_injection", "ssti", "os_command_injection"))
      out.add(
          new TestRecommendation(
              family,
              "injection",
              "insufficient_evidence",
              "No behaviour pointing to this test was observed.",
              List.of(),
              List.of(),
              true,
              ""));
    out.add(
        new TestRecommendation(
            "xxe",
            "injection",
            "unsupported",
            "The request has no XML body.",
            List.of(),
            List.of(),
            true,
            ""));
    for (String family : List.of("authentication_logic", "jwt_oauth", "mfa", "password_reset"))
      out.add(
          new TestRecommendation(
              family,
              "authentication",
              "context_required",
              "Fuzzing one request says nothing about the login flow.",
              List.of(),
              List.of("the login or recovery requests of the flow"),
              true,
              ""));
    for (String family :
        List.of("authorization_logic", "context_access_control", "vertical_access_control"))
      out.add(
          new TestRecommendation(
              family,
              "authorization",
              "context_required",
              "Access control needs a second identity or role to compare against.",
              List.of(),
              List.of("the same request from another user or role"),
              true,
              ""));
    return out;
  }

  static AnalysisJob productPreliminaryRunning() {
    return productMapped()
        .preliminaryRunning(new PreliminaryState(inputSurface(), productRun("RUNNING"), null));
  }

  /** Preliminary test finished: observations and ranked recommendations are available. */
  static AnalysisJob productSurveyed() {
    return productMapped()
        .preliminaryFinished(new PreliminaryState(inputSurface(), productRun("COMPLETED"), null));
  }

  static Finding booleanSqlFinding() {
    return new Finding(
        "SQL Injection (boolean-based differential)",
        "CWE-89",
        "high",
        0.85,
        List.of(
            new Evidence(
                "probe.request",
                "Probe #4 (boolean true) on productId: GET"
                    + " /vulnerable/product?productId=1%20AND%201=1 returned HTTP 200, the same"
                    + " page as the baseline."),
            new Evidence(
                "probe.request",
                "Probe #5 (boolean false) on productId: GET"
                    + " /vulnerable/product?productId=1%20AND%201=2 returned HTTP 404; the"
                    + " baseline returned HTTP 200."),
            new Evidence(
                "query.productId",
                "Condition appended to the value: 1 AND 1=1 (true) / 1 AND 1=2 (false)"),
            new Evidence(
                "probe.confirmation",
                "The true condition returned the baseline page and the false condition did not,"
                    + " so the condition is evaluated inside the query.")),
        "A condition appended to productId controls which page the endpoint returns.",
        "Use parameterized queries or prepared statements for every value that reaches SQL.");
  }

  /** Clean request → preliminary test → specialised probes confirm SQL injection. */
  static Script productSqlConfirmed() {
    AnalysisJob surveyed = productSurveyed();
    var probe =
        new ProbeSummary(
            "sql_injection",
            12,
            5,
            List.of(
                new ProbeSummary.ProbedInput(
                    PRODUCT_INPUT, true, "A true/false condition pair controls the response")),
            List.of(
                exchange(1, "baseline", "baseline", "1", 200, 36, "Baseline"),
                exchange(2, "sql_injection", "quote", "1'", 500, 58, "HTTP 500; SQLite error"),
                exchange(
                    3, "sql_injection", "quote_repair", "1''", 500, 58, "HTTP 500; SQLite error"),
                exchange(
                    4, "sql_injection", "boolean_true", "1 AND 1=1", 200, 36, "Same as baseline"),
                exchange(
                    5, "sql_injection", "boolean_false", "1 AND 1=2", 404, 17, "HTTP 404")),
            List.of());
    return new Script(
        List.of(
            surveyed,
            surveyed.analyzing(),
            surveyed.completed(
                new AnalysisResponse(
                    "success",
                    List.of(booleanSqlFinding()),
                    null,
                    null,
                    probe,
                    booleanBlindNotes(),
                    "bm25"))),
        JobAction.PROBE_SQL_INJECTION);
  }

  /** Notes the backend returns for a boolean-based SQL injection finding. */
  static List<AuthenticationSource> booleanBlindNotes() {
    String source = "https://portswigger.net/web-security/sql-injection/blind";
    return List.of(
        new AuthenticationSource(
            "sql_injection/boolean-blind#confirmation",
            "Boolean-based blind SQL injection (conditional responses): Confirmation",
            source,
            7.4312,
            "Send a pair that differs only in the truth of the condition."),
        new AuthenticationSource(
            "sql_injection/boolean-blind#trigger-conditions",
            "Boolean-based blind SQL injection (conditional responses): Trigger conditions",
            source,
            6.9021,
            "The response must differ between a true and a false condition."));
  }

  /** The behavior-driven workflow jobs, kept apart from the older set the counters rely on. */
  static List<Script> workflowScripts() {
    return List.of(
        productSqlConfirmed(),
        Script.of(productSurveyed()),
        Script.of(productPreliminaryRunning()),
        Script.of(productMapped()));
  }

  static List<Script> scripts() {
    return List.of(
        sqlInjection(),
        Script.of(authenticationConfirmed()),
        Script.of(authorizationReviewed()),
        Script.of(commandInjectionConfirmed()),
        Script.of(waitingForChoice()),
        noSqlRunning(),
        Script.of(triageFailed()),
        Script.of(xssNoFinding()));
  }

  static List<AnalysisJob> all() {
    return scripts().stream().map(Script::last).toList();
  }
}

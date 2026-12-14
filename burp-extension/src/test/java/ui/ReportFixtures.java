package ui;

import java.util.List;
import java.util.Map;
import model.AnalysisJob;
import model.AnalysisResponse;
import model.AuthenticationActiveCandidate;
import model.AuthenticationActiveChange;
import model.AuthenticationActiveEvidence;
import model.AuthenticationActiveMutation;
import model.AuthenticationActivePlan;
import model.AuthenticationActiveRun;
import model.AuthenticationActiveRunResult;
import model.AuthenticationAnalysisResult;
import model.AuthenticationHypothesis;
import model.AuthenticationSource;
import model.AuthenticationVariant;
import model.AuthorizationActiveCandidate;
import model.AuthorizationActiveConfirm;
import model.AuthorizationActivePlan;
import model.AuthorizationActiveRun;
import model.AuthorizationActiveRunResult;
import model.AuthorizationEvidence;
import model.AuthorizationHttpEvidence;
import model.AuthorizationMutation;
import model.AuthorizationVariant;
import model.BrowserPayloadAttempt;
import model.BrowserVerificationResponse;
import model.BrowserVerificationSignal;
import model.Evidence;
import model.Finding;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;
import model.XssActiveCandidate;
import model.XssActiveEvidence;
import model.XssActivePlan;
import model.XssActiveRun;
import model.XssActiveRunResult;
import model.XssEvidenceSummary;
import model.XssProbeStep;
import model.XxeActiveCandidate;
import model.XxeActivePlan;

/**
 * Loopback-lab jobs for the report tests and the sample generator, covering the families that
 * {@link PreviewFixtures} does not. Shapes follow the backend records; the content is test data.
 */
final class ReportFixtures {
  private ReportFixtures() {}

  /** A job together with the family the user picked for it, as the tab passes them on. */
  record Case(String familyKey, AnalysisJob job) {}

  static AnalysisJob captured(
      String method, String url, String requestBody, int status, String responseBody) {
    String target = url.replaceFirst("^https?://[^/]+", "");
    String host = url.replaceFirst("^https?://([^/]+).*$", "$1");
    return AnalysisJob.queued(method, url)
        .withCapturedMessages(
            method
                + " "
                + target
                + " HTTP/1.1\r\nHost: "
                + host
                + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
                + (requestBody == null ? "" : requestBody),
            "HTTP/1.1 "
                + status
                + " "
                + (status == 200 ? "OK" : status == 302 ? "Found" : "Error")
                + "\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
                + responseBody)
        .withTransaction(
            new HttpTransaction(
                new HttpRequestData(method, url, Map.of("Host", host), requestBody, Map.of()),
                new HttpResponseData(
                    status, Map.of("Content-Type", "text/html; charset=utf-8"), responseBody)));
  }

  private static AnalysisJob passive(AnalysisJob captured, Finding... findings) {
    return captured
        .waiting(PreviewFixtures.triage(null, List.of()))
        .analyzing()
        .completed(new AnalysisResponse("success", List.of(findings)));
  }

  static AnalysisJob noSqlInjection() {
    return passive(
        captured(
            "GET", "http://127.0.0.1:9000/filter?category=Gifts'||1||'", null, 200, "[{\"id\":1}]"),
        new Finding(
            "NoSQL Injection (operator indicator)",
            "CWE-943",
            "high",
            0.75,
            List.of(
                new Evidence("query.category", "NoSQL payload [js-or]: Gifts'||1||'"),
                new Evidence("response.body", "The filter returned records outside the category.")),
            "A JavaScript-style OR expression in the category filter changed the result set.",
            "Bind user input as data and reject operator syntax in scalar fields."));
  }

  static AnalysisJob mfa() {
    return passive(
        captured("GET", "http://127.0.0.1:9000/login2?debug=1", null, 200, "code=123456"),
        new Finding(
            "MFA code exposed in response",
            "CWE-308",
            "medium",
            0.7,
            List.of(new Evidence("response.body", "A six-digit verification code is in the body.")),
            "The second-factor page returns the expected code to the client.",
            "Never send the expected code to the client; verify it on the server only."));
  }

  static AnalysisJob passwordReset() {
    return passive(
        captured(
            "POST",
            "http://127.0.0.1:9000/forgot-password",
            "username=wiener",
            200,
            "Reset link: http://127.0.0.1:9000/reset?token=abc123def456"),
        new Finding(
            "Password reset token disclosed in response",
            "CWE-640",
            "high",
            0.8,
            List.of(
                new Evidence("body.username", "Account identifier: wiener"),
                new Evidence(
                    "response.body", "A reset link with a token is returned to the caller.")),
            "The reset request answers with the reset token instead of sending it out of band.",
            "Deliver reset tokens only through the verified channel."));
  }

  static AnalysisJob verticalAccess() {
    return passive(
        captured("GET", "http://127.0.0.1:9000/admin", null, 200, "<h1>Admin panel</h1>"),
        new Finding(
            "Administrative function reachable without a privileged session",
            "CWE-285",
            "high",
            0.7,
            List.of(
                new Evidence("request.url", "/admin was requested without a session cookie"),
                new Evidence(
                    "response.body", "The admin panel markup was returned with status 200.")),
            "An administrative path answered 200 to a request that carried no privileged session.",
            "Enforce role checks on the server for every administrative route."));
  }

  /** Two labelled captures analysed as one sequence job. */
  static AnalysisJob verticalAccessSequence() {
    return AnalysisJob.queued("SEQUENCE", "vertical_access_control (2 transactions)")
        .withCapturedMessages(
            "--- Item 1 request ---\n"
                + "GET /admin HTTP/1.1\n"
                + "Host: 127.0.0.1:9000\n"
                + "Cookie: session=low-demo\n\n"
                + "\n\n"
                + "--- Item 2 request ---\n"
                + "GET /admin HTTP/1.1\n"
                + "Host: 127.0.0.1:9000\n"
                + "Cookie: session=high-demo\n\n",
            "--- Item 1 response ---\nHTTP/1.1 200 OK\n\n<h1>Admin panel</h1>"
                + "\n\n--- Item 2 response ---\nHTTP/1.1 200 OK\n\n<h1>Admin panel</h1>")
        .analyzing()
        .completed(
            new AnalysisResponse(
                "success",
                List.of(
                    new Finding(
                        "Low-privilege session reaches the same administrative response",
                        "CWE-285",
                        "high",
                        0.8,
                        List.of(
                            new Evidence("item 1 (low)", "GET /admin returned 200"),
                            new Evidence("item 2 (high)", "GET /admin returned 200, same body")),
                        "The low-privilege and high-privilege captures received the same response.",
                        "Enforce role checks on the server for every administrative route."))));
  }

  private static XssActiveCandidate xssCandidate() {
    return new XssActiveCandidate(
        "cand-1", "query", "q", 1, null, "seed", "hash", List.of("html_text"), "observed");
  }

  /** Active run that ended with the given classification; no browser check has run. */
  static AnalysisJob activeRunEnded(String classification) {
    return xssBase().activeUpdated(xssRun(classification));
  }

  private static XssActiveRun xssRun(String classification) {
    var summary =
        new XssEvidenceSummary(
            "observed", "none", "risky_context_observed", "not_tested", "passed");
    return new XssActiveRun(
        "success",
        "run-1",
        "plan-1",
        "COMPLETED",
        "COMPLETED",
        4,
        5,
        2,
        2,
        xssCandidate(),
        List.of(
            new XssProbeStep(
                1,
                "SEND_CONTEXT_PROBE",
                "marker_probe",
                "marker",
                "done",
                "The marker was reflected unencoded in HTML text.",
                List.of("e1"),
                null)),
        List.of(
            new XssActiveEvidence(
                "e1",
                1,
                "marker_probe",
                "observed",
                "none",
                "risky_context_observed",
                "html_text",
                "exact",
                200,
                "<p>Results for imxss_7f3a</p>",
                null)),
        summary,
        List.of(),
        new XssActiveRunResult(
            classification,
            0.7,
            "The marker is reflected without encoding in HTML text.",
            List.of(),
            summary),
        null);
  }

  private static AnalysisJob xssBase() {
    var plan =
        new XssActivePlan(
            "success",
            "plan-1",
            600,
            List.of(xssCandidate()),
            List.of(),
            List.of("SEND_CONTEXT_PROBE"),
            "preview");
    return captured(
            "GET", "https://lab.test/search?q=seed&page=1", null, 200, "<p>Results for seed</p>")
        .waiting(PreviewFixtures.triage("xss", List.of()))
        .xssAnalyzing("suggested")
        .completed(
            new AnalysisResponse(
                "success",
                List.of(
                    new Finding(
                        "Reflected input in HTML text",
                        "CWE-79",
                        "medium",
                        0.6,
                        List.of(
                            new Evidence(
                                "response.body", "Input q:'seed' is reflected in HTML text.")),
                        "The query value is written into the page.",
                        "Encode the value for the HTML text context."))))
        .activeReady(plan)
        .activeUpdated(xssRun("possible_xss_needs_browser_verify"));
  }

  /** Active run finished; the browser check has not been run. */
  static AnalysisJob xssNeedsVerification() {
    return xssBase();
  }

  /** Browser verification recorded a dialog on the attack page only. */
  static AnalysisJob xssConfirmed() {
    var attempt =
        new BrowserPayloadAttempt(
            1,
            "img_onerror_alert",
            "lab_sheet",
            "q",
            "dialog_marker",
            "<img src=x onerror=alert('__TOKEN__')>",
            "hash",
            "<img src=x onerror=alert('imxss_7f3a')>",
            "accepted",
            null,
            null,
            true);
    var verification =
        new BrowserVerificationResponse(
            "success",
            "verify-1",
            "run-1",
            "plan-1",
            "cand-1",
            "completed",
            "headless",
            "q",
            List.of(attempt),
            List.of(
                new BrowserVerificationSignal(
                    "b1",
                    1,
                    "img_onerror_alert",
                    "baseline",
                    "dialog_marker",
                    "imxss_7f3a",
                    false,
                    "dialog",
                    "",
                    null)),
            List.of(
                new BrowserVerificationSignal(
                    "a1",
                    1,
                    "img_onerror_alert",
                    "attack",
                    "dialog_marker",
                    "imxss_7f3a",
                    true,
                    "dialog",
                    "imxss_7f3a",
                    null)),
            "confirmed_xss",
            1.0,
            List.of(),
            List.of(),
            null,
            "now",
            "now");
    return xssBase().browserVerificationUpdated(verification);
  }

  static AnalysisJob sstiNotConfirmed() {
    return captured(
            "GET", "http://127.0.0.1:9002/render?name=guest", null, 200, "<p>Hello guest</p>")
        .waiting(PreviewFixtures.triage("ssti", List.of()))
        .sstiAnalyzing()
        .completed(
            new AnalysisResponse(
                "success",
                List.of(
                    new Finding(
                        "Server-Side Template Injection indicator",
                        "CWE-1336",
                        "medium",
                        0.5,
                        List.of(
                            new Evidence("query.name", "Template syntax reaches the response.")),
                        "The name parameter is rendered by a template; evaluation is not"
                            + " confirmed.",
                        "Pass user input as template data, never as template source."))));
  }

  static AnalysisJob xxeConfirmed() {
    var candidate =
        new XxeActiveCandidate(
            "xxe-1", "text", "/stockCheck/productId/text()", "productId", "high", "1", true, "");
    var plan =
        new XxeActivePlan(
            "plan-x1", 600, List.of(candidate), "xxe-1", "rule", "First text node.", 4, "preview");
    return captured(
            "POST",
            "http://127.0.0.1:9006/vulnerable/xml",
            "<?xml version=\"1.0\"?><stockCheck><productId>1</productId></stockCheck>",
            200,
            "42 units")
        .xxeSelected()
        .xxePlanReady(plan)
        .xxeAnalyzing("xxe-1")
        .completed(
            new AnalysisResponse(
                "success",
                List.of(
                    new Finding(
                        "XXE — confirmed external entity resolution",
                        "CWE-611",
                        "medium",
                        0.95,
                        List.of(
                            new Evidence("request #1 baseline", "status 200, no callback"),
                            new Evidence(
                                "request #2 internal entity control",
                                "status 200, entity expanded"),
                            new Evidence(
                                "request #3 external entity probe", "callback token A requested"),
                            new Evidence(
                                "request #4 external entity probe", "callback token B requested")),
                        "Both independent, unique loopback callback tokens were requested while"
                            + " processing the modified XML.",
                        "Disable external general and parameter entities in the XML parser."))));
  }

  private static AuthenticationAnalysisResult authReview(String type) {
    return new AuthenticationAnalysisResult(
        "authentication",
        "The endpoint accepted a bearer token.",
        "Admin API guarded by a JWT.",
        List.of(
            new AuthenticationHypothesis(
                type,
                "The token header selects the verification algorithm.",
                List.of("request.header: Authorization: Bearer <jwt>"),
                List.of("Whether unsigned tokens are rejected."),
                List.of("Replay with the alg none variant from the active plan."))),
        List.of(
            new AuthenticationSource(
                "JWT-ALG-001",
                "jwt_alg_none",
                "https://datatracker.ietf.org/doc/html/rfc8725",
                0.83,
                "Accepting alg none lets a caller forge claims.")),
        true);
  }

  /** JWT review with one hypothesis and no active run. */
  static AnalysisJob jwtHypothesis() {
    return captured(
            "GET",
            "http://127.0.0.1:9007/vulnerable/jwt/alg-none/admin",
            null,
            200,
            "{\"role\":\"user\"}")
        .waiting(PreviewFixtures.triage("jwt_oauth", List.of()))
        .jwtOauthAnalyzing()
        .authenticationCompleted(authReview("jwt_alg_none"));
  }

  /** Context access run that tested one variant and found no bypass. */
  static AnalysisJob contextAccessNotConfirmed() {
    var mutation =
        new AuthenticationActiveMutation(
            "ctx-v1",
            "set",
            List.of("step"),
            "confirm",
            "Skip to the confirm step.",
            List.of("CTX-FLOW-002"));
    var variant =
        new AuthenticationVariant(
            "ctx-v1",
            "Skip the payment step",
            List.of(mutation),
            "{\"step\":\"confirm\"}",
            "application/json",
            "HTTP 200 with an order confirmation.");
    var candidate =
        new AuthenticationActiveCandidate(
            "context_workflow_step_skip-1",
            "context_workflow_step_skip",
            "Workflow step can be skipped",
            "The confirm step does not check the previous step.",
            List.of(mutation),
            List.of(variant),
            "",
            "HTTP 200",
            List.of("CTX-FLOW-002"),
            "The confirm step may accept a request without payment.");
    var plan =
        new AuthenticationActivePlan(
            "success",
            "plan-c1",
            600,
            List.of(candidate),
            candidate.candidateId(),
            List.of("ctx-v1"),
            List.of("CTX-FLOW-002"),
            "The confirm step may be reachable directly.",
            "The workflow note matches the checkout shape.",
            List.of(
                new AuthenticationSource(
                    "CTX-FLOW-002",
                    "context_workflow_step_skip",
                    "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                    0.79)),
            "preview");
    var evidence =
        new AuthenticationActiveEvidence(
            "Applied variant 'ctx-v1': skip the payment step.",
            new AuthenticationActiveEvidence.Request(
                "POST",
                "http://127.0.0.1:9008/patched/context/checkout/confirm",
                "application/json",
                "{\"order_id\":1,\"step\":\"pay\"}",
                List.of("Content-Type: application/json")),
            new AuthenticationActiveEvidence.Response(
                200, "application/json", "{\"status\":\"paid\"}", List.of()),
            new AuthenticationActiveEvidence.Request(
                "POST",
                "http://127.0.0.1:9008/patched/context/checkout/confirm",
                "application/json",
                "{\"order_id\":1,\"step\":\"confirm\"}",
                List.of("Content-Type: application/json")),
            new AuthenticationActiveEvidence.Response(
                409, "application/json", "{\"error\":\"payment required\"}", List.of()),
            List.of(
                new AuthenticationActiveChange(
                    "request",
                    "set",
                    "body.step",
                    "\"pay\"",
                    "\"confirm\"",
                    "Skip to the confirm step.")),
            List.of("status=409"));
    var result =
        new AuthenticationActiveRunResult(
            "no_bypass_observed",
            "context_workflow_step_skip",
            "info",
            "CWE-841",
            0.0,
            "",
            "The server rejected the skipped step.",
            List.of(mutation),
            List.of(evidence),
            List.of("ctx-v1"),
            null,
            List.of(),
            List.of());
    var run =
        new AuthenticationActiveRun(
            "success", "run-c1", "plan-c1", "COMPLETED", candidate, result, null);
    return captured(
            "POST",
            "http://127.0.0.1:9008/patched/context/checkout/confirm",
            "{\"order_id\":1,\"step\":\"pay\"}",
            200,
            "{\"status\":\"paid\"}")
        .waiting(PreviewFixtures.triage("context_access_control", List.of()))
        .contextAccessAnalyzing()
        .authenticationCompleted(
            new AuthenticationAnalysisResult(
                "context_access_control",
                "Checkout confirm endpoint.",
                "Order workflow.",
                List.of(
                    new AuthenticationHypothesis(
                        "context_workflow_step_skip",
                        "The confirm step may not check the workflow state.",
                        List.of("request.body: step"),
                        List.of(),
                        List.of("Send confirm without pay."))),
                List.of(),
                true))
        .authenticationActivePlanning()
        .authenticationActiveReady(plan)
        .authenticationActiveCompleted(run);
  }

  /** Horizontal IDOR with plan, run and a positive Confirm Execution. */
  static AnalysisJob authorizationConfirmed() {
    var mutation =
        new AuthorizationMutation(
            "idor-v1",
            "replace",
            "path.order_id",
            "1003",
            "Replace the order id with a neighbour.",
            List.of("AUTHZ-IDOR-003"));
    var variant =
        new AuthorizationVariant(
            "idor-v1",
            "Neighbouring order id",
            "GET",
            "http://127.0.0.1:9020/api/orders/1003",
            Map.of("Cookie", "session=alice-session-value"),
            null,
            List.of(mutation));
    var candidate =
        new AuthorizationActiveCandidate(
            "sequential_object_reference-1",
            "sequential_object_reference",
            "Neighbouring order id",
            "The id is numeric and sequential.",
            "Another user's order may be readable.",
            List.of("AUTHZ-IDOR-003"),
            List.of(variant));
    var plan =
        new AuthorizationActivePlan(
            "success",
            "plan-a1",
            600,
            List.of(candidate),
            candidate.candidateId(),
            List.of("idor-v1"),
            List.of("AUTHZ-IDOR-003"),
            "Order 1003 belongs to another customer.",
            "The sequential-reference note matches the path.",
            List.of(
                new AuthenticationSource(
                    "AUTHZ-IDOR-003",
                    "sequential_object_reference",
                    "https://portswigger.net/web-security/access-control/idor",
                    0.87,
                    "Numeric identifiers in a path let one user address another user's object.")),
            "preview");
    var evidence =
        new AuthorizationEvidence(
            "Applied variant 'idor-v1'.",
            new AuthorizationHttpEvidence(
                "GET",
                "http://127.0.0.1:9020/api/orders/1002",
                null,
                null,
                List.of("Cookie: session=alice-session-value")),
            new AuthorizationHttpEvidence(
                null, null, "{\"order_id\":1002,\"owner\":\"alice\"}", 200, List.of()),
            new AuthorizationHttpEvidence(
                "GET",
                "http://127.0.0.1:9020/api/orders/1003",
                null,
                null,
                List.of("Cookie: session=alice-session-value")),
            new AuthorizationHttpEvidence(
                null,
                null,
                "{\"order_id\":1003,\"owner\":\"bob\",\"email\":\"bob@example.test\"}",
                200,
                List.of()),
            List.of(),
            "bob",
            "order 1003");
    var result =
        new AuthorizationActiveRunResult(
            "confirmed_horizontal_idor",
            "sequential_object_reference",
            "medium",
            "CWE-639",
            6.5,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "The changed reference returned an order owned by another user.",
            List.of(mutation),
            List.of(evidence),
            List.of("idor-v1"),
            "idor-v1",
            List.of());
    var run =
        new AuthorizationActiveRun(
            "success", "run-a1", "plan-a1", "COMPLETED", null, candidate, result);
    var confirmation =
        new AuthorizationActiveConfirm(
            "success",
            "run-a1",
            true,
            "confirmed_horizontal_idor",
            "sequential_object_reference",
            "medium",
            "CWE-639",
            6.5,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            List.of(evidence),
            List.of(evidence),
            "The replay returned bob's order to alice's session; the model judged it a horizontal"
                + " IDOR.");
    return PreviewFixtures.authorizationReviewed()
        .authorizationActivePlanning()
        .authorizationActiveReady(plan)
        .authorizationActiveCompleted(run)
        .authorizationConfirmed(confirmation);
  }

  /** Captured messages full of credentials and personal data, for the redaction tests. */
  static AnalysisJob withSecrets() {
    String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl";
    return AnalysisJob.queued("POST", "http://127.0.0.1:9000/login?token=tok_live_12345")
        .withCapturedMessages(
            "POST /login?token=tok_live_12345 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n"
                + "Cookie: session=s3cr3t-session; theme=dark\r\nAuthorization: Bearer "
                + jwt
                + "\r\n"
                + "X-Api-Key: key-abcdef123456\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"username\":\"alice\",\"password\":\"hunter2\",\"email\":\"alice@example.test\"}",
            "HTTP/1.1 200 OK\r\nSet-Cookie: session=n3w-session-value; Path=/; HttpOnly\r\n\r\n"
                + "{\"access_token\":\""
                + jwt
                + "\",\"note\":\"welcome alice@example.test\"}")
        .analyzing()
        .completed(
            new AnalysisResponse(
                "success",
                List.of(
                    new Finding(
                        "SQL Injection (error-based indicator)",
                        "CWE-89",
                        "high",
                        0.8,
                        List.of(
                            new Evidence("query.token", "value tok_live_12345 reached the query")),
                        "Token for alice@example.test was accepted with password=hunter2 in the"
                            + " trace.",
                        "Use parameterized queries."))));
  }

  /** Finding text with Vietnamese and CJK characters, for the Unicode path of the PDF. */
  static AnalysisJob unicode() {
    return passive(
        captured(
            "GET",
            "http://127.0.0.1:9000/product?productId=1'",
            null,
            500,
            "Lỗi cú pháp SQL gần productId='1'' — データベースエラー 数据库错误"),
        new Finding(
            "SQL Injection (error-based indicator)",
            "CWE-89",
            "high",
            0.8,
            List.of(new Evidence("response.body", "Thông báo lỗi cơ sở dữ liệu: 数据库错误")),
            "Giá trị đầu vào được đưa vào câu lệnh SQL.",
            "Dùng truy vấn tham số hóa."));
  }

  /** A response whose single line is far longer than a page is wide. */
  static AnalysisJob longLines() {
    return passive(
        captured(
            "GET",
            "http://127.0.0.1:9000/product?productId=1'",
            null,
            500,
            "x".repeat(40) + "<td>" + "A1b2C3d4E5".repeat(260) + "</td>"),
        PreviewFixtures.sqlFinding());
  }

  /** One job per vulnerability family, with the family key the tab would pass. */
  static List<Case> thirteenFamilies() {
    return List.of(
        new Case("xss", xssConfirmed()),
        new Case("sql_injection", PreviewFixtures.sqlInjectionCompleted()),
        new Case("nosql_injection", noSqlInjection()),
        new Case("os_command_injection", PreviewFixtures.commandInjectionConfirmed()),
        new Case("ssti", sstiNotConfirmed()),
        new Case("xxe", xxeConfirmed()),
        new Case("authentication_logic", PreviewFixtures.authenticationConfirmed()),
        new Case("jwt_oauth", jwtHypothesis()),
        new Case("mfa", mfa()),
        new Case("password_reset", passwordReset()),
        new Case("authorization_logic", authorizationConfirmed()),
        new Case("context_access_control", contextAccessNotConfirmed()),
        new Case("vertical_access_control", verticalAccess()));
  }
}

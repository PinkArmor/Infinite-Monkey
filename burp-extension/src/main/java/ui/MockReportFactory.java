package ui;

import java.util.List;
import java.util.Map;
import model.AnalysisJob;
import model.AuthenticationActiveCandidate;
import model.AuthenticationActiveChange;
import model.AuthenticationActiveConfirm;
import model.AuthenticationActiveEvidence;
import model.AuthenticationActiveMutation;
import model.AuthenticationActivePlan;
import model.AuthenticationActiveRun;
import model.AuthenticationActiveRunResult;
import model.AuthenticationAnalysisResult;
import model.AuthenticationHypothesis;
import model.AuthenticationSource;
import model.AuthenticationVariant;
import model.BugBoundaryResult;
import model.FamilyCapability;
import model.HttpRequestData;
import model.HttpResponseData;
import model.HttpTransaction;
import model.TriageActionState;
import model.TriageResponse;

/** Creates a complete authentication report fixture without a backend job. */
final class MockReportFactory {
  private MockReportFactory() {}

  static AnalysisJob plannerSelectionJob() {
    var transaction =
        new HttpTransaction(
            new HttpRequestData(
                "POST",
                "http://127.0.0.1:9010/php/login",
                Map.of("Content-Type", "application/json"),
                "{\"username\":\"demo-user\"}",
                Map.of()),
            new HttpResponseData(
                401,
                Map.of("Content-Type", "application/json"),
                "{\"status\":\"error\",\"message\":\"Invalid credentials\"}"));
    var disabled =
        new TriageActionState(
            "disabled", "preview", "No XSS input correlation in this sample.", false, List.of());
    var override =
        new TriageActionState(
            "enabled",
            "manual_override_available",
            "Security tests remain available for the preview.",
            true,
            List.of());
    var triage =
        new TriageResponse(
            "success",
            List.of(),
            List.of(
                new FamilyCapability("injection", "xss", "supported_now"),
                new FamilyCapability("injection", "ssti", "supported_now"),
                new FamilyCapability("authentication", "authentication_logic", "supported_now"),
                new FamilyCapability("authorization", "authorization_logic", "supported_now")),
            new BugBoundaryResult(
                List.of(),
                List.of(),
                new BugBoundaryResult.Actions(disabled, override),
                "authentication_logic"),
            new TriageResponse.BackendCapabilities("rule", true, true, true));
    return AnalysisJob.queued("POST", transaction.request().url())
        .withTransaction(transaction)
        .waiting(triage);
  }

  static AnalysisJob authenticationLogin() {
    var mutation =
        new AuthenticationActiveMutation(
            "preview-empty-form-v1",
            "replace_body",
            List.of("username", "password"),
            "",
            "Replace the JSON body with an empty form body.",
            List.of("LOGIC-PARSER-001", "LOGIC-COMPARE-001"));
    var variant =
        new AuthenticationVariant(
            "preview-empty-form-v1",
            "Empty form body with omitted credentials",
            List.of(mutation),
            "",
            "application/x-www-form-urlencoded",
            "HTTP 200 with a new authenticated session.");
    var candidate =
        new AuthenticationActiveCandidate(
            "missing_field_loose_comparison-1",
            "missing_field_loose_comparison",
            "Missing credentials reached a loose comparison",
            "The parser loses both credential fields before the authentication comparison.",
            List.of(mutation),
            List.of(variant),
            "",
            "HTTP 200 with an access token.",
            List.of("LOGIC-PARSER-001", "LOGIC-COMPARE-001"),
            "A missing password may become null and match the stored value.");
    var source =
        new AuthenticationSource(
            "LOGIC-PARSER-001",
            "parser_content_type",
            "https://medium.com/@21bec131/how-i-bypassed-a-billion-dollar-fintechs-mfa-with-a-single-content-type-twist-64642a09144d",
            0.91);
    var compareSource =
        new AuthenticationSource(
            "LOGIC-COMPARE-001",
            "missing_field_loose_comparison",
            "https://www.php.net/manual/en/types.comparisons.php",
            0.89);
    var plan =
        new AuthenticationActivePlan(
            "success",
            "preview-7d2f",
            600,
            List.of(candidate),
            candidate.candidateId(),
            List.of(variant.variantId()),
            List.of("LOGIC-PARSER-001", "LOGIC-COMPARE-001"),
            "Missing credentials may reach a loose comparison.",
            "The parser and comparison notes match the observed login shape.",
            List.of(source, compareSource),
            "Mock active plan.");
    var originalRequest =
        new AuthenticationActiveEvidence.Request(
            "POST",
            "http://127.0.0.1:9010/php/login",
            "application/json",
            "{\"username\":\"demo-user\",\"password\":\"[redacted]\"}",
            List.of(
                "Host: 127.0.0.1:9010",
                "Content-Type: application/json",
                "Cookie: im_php_session=[redacted]"));
    var originalResponse =
        new AuthenticationActiveEvidence.Response(
            401,
            "application/json",
            "{\"status\":\"error\",\"message\":\"Invalid credentials\"}",
            List.of("Content-Type: application/json", "Content-Length: 50"));
    var mutatedRequest =
        new AuthenticationActiveEvidence.Request(
            "POST",
            "http://127.0.0.1:9010/php/login",
            "application/x-www-form-urlencoded",
            "",
            List.of(
                "Host: 127.0.0.1:9010",
                "Content-Type: application/x-www-form-urlencoded",
                "Content-Length: 0",
                "Cookie: im_php_session=[redacted]"));
    var mutatedResponse =
        new AuthenticationActiveEvidence.Response(
            200,
            "application/json",
            "{\"status\":\"success\",\"access_token\":\"[redacted]\"}",
            List.of(
                "Content-Type: application/json",
                "Content-Length: 70",
                "Set-Cookie: im_php_session=[redacted]; Path=/php"));
    var evidence =
        new AuthenticationActiveEvidence(
            "Applied mock variant 'preview-empty-form-v1': empty form body.",
            originalRequest,
            originalResponse,
            mutatedRequest,
            mutatedResponse,
            List.of(
                new AuthenticationActiveChange(
                    "request",
                    "removed",
                    "body.username",
                    "\"demo-user\"",
                    null,
                    "Removed request field username."),
                new AuthenticationActiveChange(
                    "request",
                    "removed",
                    "body.password",
                    "[redacted]",
                    null,
                    "Removed request field password."),
                new AuthenticationActiveChange(
                    "request",
                    "changed",
                    "Content-Type",
                    "application/json",
                    "application/x-www-form-urlencoded",
                    "The request parser changed selection."),
                new AuthenticationActiveChange(
                    "response",
                    "changed",
                    "status_code",
                    "401",
                    "200",
                    "The response status changed."),
                new AuthenticationActiveChange(
                    "response",
                    "added",
                    "body.access_token",
                    null,
                    "[redacted]",
                    "Added an authenticated access token.")),
            List.of("status=success", "access_token=present"));
    var result =
        new AuthenticationActiveRunResult(
            "confirmed_bypass",
            candidate.bugType(),
            "medium",
            "CWE-697 Incorrect Comparison",
            6.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "The mock login mutation returned an authenticated success state.",
            List.of(mutation),
            List.of(evidence),
            List.of(variant.variantId()),
            variant.variantId(),
            List.of(),
            List.of());
    var run =
        new AuthenticationActiveRun(
            "success", "preview-run", "preview-7d2f", "COMPLETED", candidate, result, null);
    var confirmation =
        new AuthenticationActiveConfirm(
            "success",
            "preview-run",
            true,
            "confirmed_bypass",
            candidate.bugType(),
            result.severity(),
            result.cwe(),
            result.cvssScore(),
            result.cvssVector(),
            result.mutations(),
            result.evidence(),
            result.evidence(),
            result.explanation());
    var review =
        new AuthenticationAnalysisResult(
            "authentication",
            "POST /php/login. Empty form body. Status 200.",
            "Password login.",
            List.of(
                new AuthenticationHypothesis(
                    candidate.bugType(),
                    "The parser may lose credential fields before a loose comparison.",
                    List.of("Empty body.", "Status 200."),
                    List.of("Production comparison implementation."),
                    List.of("Replay the bounded form-body mutation."))),
            List.of(source, compareSource),
            true);
    return AnalysisJob.queued("POST", "http://127.0.0.1:9010/php/login")
        .withCapturedMessages(
            """
            POST /php/login HTTP/1.1
            Host: 127.0.0.1:9010
            Content-Type: application/json

            {"username":"demo-user","password":"[redacted]"}""",
            """
            HTTP/1.1 401 Unauthorized
            Content-Type: application/json

            {"status":"error","message":"Invalid credentials"}""")
        .authenticationAnalyzing()
        .authenticationCompleted(review)
        .authenticationActivePlanning()
        .authenticationActiveReady(plan)
        .authenticationActiveCompleted(run)
        .authenticationConfirmed(confirmation);
  }
}

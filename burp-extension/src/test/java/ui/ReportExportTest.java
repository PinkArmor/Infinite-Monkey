package ui;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Inflater;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import model.AnalysisJob;
import model.AnalysisResponse;
import model.Evidence;
import model.Finding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ui.ReportModel.Mode;
import ui.ReportModel.Options;
import ui.ReportModel.Overrides;

/** The unified report: model mapping, the two renderers, redaction and the Report tab. */
class ReportExportTest {
  private static ReportDocument document(String family, AnalysisJob job) {
    return ReportAssembler.document(job, family, 0, Options.defaults());
  }

  private static ReportDocument document(String family, AnalysisJob job, Options options) {
    return ReportAssembler.document(job, family, 0, options);
  }

  private static String value(ReportDocument document, String key) {
    for (var block : document.blocks())
      if (block instanceof ReportDocument.KeyValues table)
        for (String[] row : table.rows()) if (row[0].equals(key)) return row[1];
    return null;
  }

  private static String title(ReportDocument document) {
    return ((ReportDocument.Title) document.blocks().get(0)).text();
  }

  private static List<ReportDocument.Code> code(ReportDocument document) {
    List<ReportDocument.Code> out = new ArrayList<>();
    for (var block : document.blocks())
      if (block instanceof ReportDocument.Code code) out.add(code);
    return out;
  }

  private static List<String> steps(ReportDocument document) {
    for (var block : document.blocks())
      if (block instanceof ReportDocument.Steps steps) return steps.items();
    return List.of();
  }

  /** Inflates the content streams and returns the literal strings shown with the standard fonts. */
  private static List<String> pdfStrings(byte[] pdf) throws Exception {
    String raw = new String(pdf, StandardCharsets.ISO_8859_1);
    List<String> out = new ArrayList<>();
    Matcher stream = Pattern.compile(">>\nstream\n").matcher(raw);
    while (stream.find()) {
      int start = stream.end();
      int end = raw.indexOf("\nendstream", start);
      byte[] data = raw.substring(start, end).getBytes(StandardCharsets.ISO_8859_1);
      String content;
      try {
        Inflater inflater = new Inflater();
        inflater.setInput(data);
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        while (!inflater.finished()) {
          int count = inflater.inflate(buffer);
          if (count == 0 && (inflater.needsInput() || inflater.needsDictionary())) break;
          plain.write(buffer, 0, count);
        }
        inflater.end();
        content = plain.toString(StandardCharsets.ISO_8859_1);
      } catch (java.util.zip.DataFormatException e) {
        continue;
      }
      if (!content.contains(" Tj")) continue;
      Matcher line = Pattern.compile("BT (.*?)ET\n", Pattern.DOTALL).matcher(content);
      while (line.find()) {
        StringBuilder text = new StringBuilder();
        Matcher literal = Pattern.compile("\\(((?:\\\\.|[^\\\\)])*)\\) Tj").matcher(line.group(1));
        while (literal.find())
          text.append(
              literal
                  .group(1)
                  .replaceAll("\\\\([0-7]{3})", "?")
                  .replace("\\(", "(")
                  .replace("\\)", ")")
                  .replace("\\\\", "\\"));
        if (text.length() > 0) out.add(text.toString());
      }
    }
    return out;
  }

  @Test
  void everyFamilyProducesTheSameReportStructure() throws Exception {
    Set<String> ids = new HashSet<>();
    var cases = ReportFixtures.thirteenFamilies();
    assertEquals(13, cases.size());
    for (var item : cases) {
      String family = item.familyKey();
      assertTrue(ReportAssembler.reportable(item.job()), family);
      ReportDocument document = document(family, item.job());
      assertInstanceOf(ReportDocument.Title.class, document.blocks().get(0), family);
      var headings = document.headings();
      for (String section :
          List.of(
              "Steps to reproduce",
              "Request/response evidence",
              "Impact",
              "Remediation",
              "References")) assertTrue(headings.contains(section), family + " lacks " + section);
      for (String field :
          List.of("Severity", "CVSS 3.1", "Status", "Endpoint", "Vulnerability class"))
        assertNotNull(value(document, field), family + " lacks " + field);
      assertFalse(steps(document).isEmpty(), family);
      String markdown = ReportMarkdown.render(document);
      assertTrue(markdown.startsWith("# "), family);
      assertTrue(markdown.contains("## Steps to reproduce"), family);
      byte[] pdf = ReportPdf.render(document);
      String head = new String(pdf, 0, 8, StandardCharsets.ISO_8859_1);
      assertTrue(head.startsWith("%PDF-1."), family);
      String raw = new String(pdf, StandardCharsets.ISO_8859_1);
      assertTrue(raw.contains("/MediaBox [0 0 595.28 841.89]"), family + " is not A4");
      assertTrue(raw.trim().endsWith("%%EOF"), family);
      ids.add(document.reportId().replaceAll("-[0-9A-F]+$", ""));
    }
    assertEquals(13, ids.size(), "each family has its own report id prefix: " + ids);
  }

  @Test
  void titleAndStatusDistinguishPotentialConfirmedAndUnconfirmedResults() {
    var passive = document("sql_injection", PreviewFixtures.sqlInjectionCompleted());
    assertTrue(title(passive).startsWith("Potential SQL Injection"));
    assertTrue(value(passive, "Status").startsWith("Potential finding."));
    assertTrue(value(passive, "Status").contains("has not been actively verified"));

    var confirmed = document("os_command_injection", PreviewFixtures.commandInjectionConfirmed());
    assertTrue(title(confirmed).startsWith("OS Command Injection in storeId"));
    assertTrue(value(confirmed, "Status").startsWith("Confirmed."));

    var rejected = document("context_access_control", ReportFixtures.contextAccessNotConfirmed());
    assertTrue(title(rejected).contains("not confirmed"));
    assertTrue(value(rejected, "Status").startsWith("Not confirmed."));
    assertTrue(steps(rejected).stream().anyMatch(step -> step.contains("no_bypass_observed")));

    var hypothesis = document("jwt_oauth", ReportFixtures.jwtHypothesis());
    assertTrue(title(hypothesis).startsWith("Potential JWT / OAuth Flaw"));
    assertTrue(value(hypothesis, "Status").startsWith("Needs verification."));
    assertTrue(
        steps(hypothesis).stream()
            .anyMatch(step -> step.startsWith("Recommended check (not performed)")));

    var review = document("authorization_logic", PreviewFixtures.authorizationReviewed());
    assertTrue(value(review, "Status").startsWith("Needs verification."));
    assertFalse(ReportMarkdown.render(review).contains("**Status:** Confirmed"));

    var xxe = document("xxe", ReportFixtures.xxeConfirmed());
    assertTrue(value(xxe, "Status").startsWith("Confirmed."));
    assertEquals("/stockCheck/productId/text()", value(xxe, "Vulnerable parameter"));
  }

  @Test
  void severityAndCvssArePendingUnlessTheBackendSuppliedThem() {
    var passive = document("sql_injection", PreviewFixtures.sqlInjectionCompleted());
    assertEquals("High", value(passive, "Severity"));
    assertEquals(ReportModel.PENDING, value(passive, "CVSS 3.1"));
    assertEquals("CWE-89", value(passive, "CWE"));

    var command = document("os_command_injection", PreviewFixtures.commandInjectionConfirmed());
    assertEquals(ReportModel.PENDING, value(command, "Severity"));
    assertEquals(ReportModel.PENDING, value(command, "CVSS 3.1"));
    assertEquals("CWE-78 (class reference)", value(command, "CWE"));

    var authentication =
        document("authentication_logic", PreviewFixtures.authenticationConfirmed());
    assertEquals("Medium", value(authentication, "Severity"));
    assertEquals(
        "6.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)", value(authentication, "CVSS 3.1"));

    var review = document("authorization_logic", PreviewFixtures.authorizationReviewed());
    assertEquals(ReportModel.PENDING, value(review, "Severity"));
    assertEquals(ReportModel.PENDING, value(review, "CVSS 3.1"));

    var idor = document("authorization_logic", ReportFixtures.authorizationConfirmed());
    assertEquals("Medium", value(idor, "Severity"));
    assertTrue(value(idor, "CVSS 3.1").startsWith("6.5 (CVSS:3.1/"));
    assertEquals("path.order_id", value(idor, "Vulnerable parameter"));

    var hypothesis = document("jwt_oauth", ReportFixtures.jwtHypothesis());
    assertEquals(ReportModel.PENDING, value(hypothesis, "Severity"));
    assertEquals("CWE-347 (class reference)", value(hypothesis, "CWE"));
  }

  @Test
  void redactionIsOnByDefaultAndTouchesOnlyTheExport() {
    AnalysisJob job = ReportFixtures.withSecrets();
    String before = job.requestText() + job.responseText();
    String masked = ReportMarkdown.render(document("sql_injection", job));
    for (String secret :
        List.of(
            "s3cr3t-session",
            "n3w-session-value",
            "hunter2",
            "key-abcdef123456",
            "tok_live_12345",
            "alice@example.test",
            "eyJhbGciOiJIUzI1NiJ9")) assertFalse(masked.contains(secret), "leaked " + secret);
    assertTrue(masked.contains("Cookie: session=[redacted]; theme=[redacted]"));
    assertTrue(masked.contains("Authorization: Bearer [redacted]"));
    assertTrue(masked.contains("Set-Cookie: session=[redacted]; Path=/; HttpOnly"));
    assertTrue(masked.contains("\"password\":\"[redacted]\""));
    assertTrue(masked.contains("[redacted]@example.test"));
    assertTrue(masked.contains("are masked as [redacted] in this export"));
    assertEquals(masked, ReportRedactor.redact(masked), "redaction is idempotent");

    String open =
        ReportMarkdown.render(document("sql_injection", job, Options.defaults().withRedact(false)));
    assertTrue(open.contains("s3cr3t-session"));
    assertTrue(open.contains("hunter2"));
    assertFalse(open.contains("are masked as"));
    assertEquals(before, job.requestText() + job.responseText(), "the job is never modified");
  }

  @Test
  void manualEditsChangeReviewerFieldsButNeverEvidenceOrStatus() {
    AnalysisJob job = PreviewFixtures.sqlInjectionCompleted();
    var plain = document("sql_injection", job);
    var edits =
        new Overrides(
            "SQL injection in product lookup",
            "Critical",
            "9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            "Full read access to the orders database was demonstrated.",
            "Use prepared statements in ProductDao.");
    var edited = document("sql_injection", job, Options.defaults().withOverrides(edits));
    assertEquals("SQL injection in product lookup", title(edited));
    assertEquals("Critical", value(edited, "Severity"));
    assertTrue(value(edited, "CVSS 3.1").startsWith("9.8"));
    String markdown = ReportMarkdown.render(edited);
    assertTrue(markdown.contains("Full read access to the orders database was demonstrated."));
    assertTrue(markdown.contains("Use prepared statements in ProductDao."));
    assertFalse(
        markdown.contains("General guidance for this vulnerability class, not an assessment"));
    assertEquals(value(plain, "Status"), value(edited, "Status"), "status is not editable");
    assertEquals(code(plain), code(edited), "evidence is not editable");
    assertEquals(steps(plain), steps(edited));
    assertEquals(
        "Potential finding",
        ReportAssembler.assemble(job, "sql_injection", 0, Mode.BUG_BOUNTY)
            .withOverrides(edits)
            .status()
            .label());
  }

  @Test
  void markdownAndPdfCarryTheSameSections() throws Exception {
    for (var item :
        List.of(
            new ReportFixtures.Case("sql_injection", PreviewFixtures.sqlInjectionCompleted()),
            new ReportFixtures.Case(
                "os_command_injection", PreviewFixtures.commandInjectionConfirmed()),
            new ReportFixtures.Case(
                "authorization_logic", PreviewFixtures.authorizationReviewed()))) {
      for (Mode mode : Mode.values()) {
        var document = document(item.familyKey(), item.job(), Options.defaults().withMode(mode));
        String markdown = ReportMarkdown.render(document);
        byte[] pdf = ReportPdf.render(document);
        List<String> strings = pdfStrings(pdf);
        String joined = String.join("\n", strings);
        boolean standardFonts =
            !new String(pdf, StandardCharsets.ISO_8859_1).contains("/FontFile2");
        for (String heading : document.headings()) {
          assertTrue(
              markdown.contains("# " + ReportMarkdown.inline(heading)),
              mode + " markdown lacks " + heading);
          // Literal strings can be read back only for the standard fonts and ASCII text.
          if (standardFonts && heading.chars().allMatch(c -> c < 127))
            assertTrue(strings.contains(heading), mode + " pdf lacks " + heading);
        }
        assertTrue(joined.contains("Infinite Monkey"));
        assertTrue(joined.contains("Page 1 of "));
        assertTrue(joined.contains(document.reportId()));
      }
    }
  }

  @Test
  void longHttpLinesAreWrappedAndLongReportsFlowOverPages() throws Exception {
    var document = document("sql_injection", ReportFixtures.longLines());
    byte[] pdf = ReportPdf.render(document);
    List<String> strings = pdfStrings(pdf);
    long pieces = strings.stream().filter(text -> text.contains("A1b2C3d4E5")).count();
    assertTrue(pieces >= 20, "the 2,600 character line is split into many lines: " + pieces);
    // Courier at 8 pt is 4.8 pt per character and the block is 483 pt wide inside its padding.
    for (String text : strings)
      if (text.contains("A1b2C3d4E5"))
        assertTrue(text.length() <= 100, "a line would run past the page: " + text.length());
    String rebuilt =
        String.join("", strings.stream().filter(text -> text.contains("A1b2C3d4E5")).toList());
    assertTrue(rebuilt.contains("A1b2C3d4E5".repeat(40)), "no character is dropped at a break");
    String raw = new String(pdf, StandardCharsets.ISO_8859_1);
    assertTrue(raw.contains("/Count 2") || raw.contains("/Count 3"));
    assertTrue(String.join("\n", strings).contains("Page 2 of "));
  }

  @Test
  void textOutsideWindows1252UsesAnEmbeddedSubsetOrSaysSo() throws Exception {
    AnalysisJob job = ReportFixtures.unicode();
    var document = document("sql_injection", job);
    String markdown = ReportMarkdown.render(document);
    assertTrue(markdown.contains("Giá trị đầu vào được đưa vào câu lệnh SQL."));
    assertTrue(markdown.contains("数据库错误"));
    byte[] pdf = ReportPdf.render(document);
    String raw = new String(pdf, StandardCharsets.ISO_8859_1);
    boolean fontAvailable =
        ReportPdfFonts.forText(List.of("ệ")).resources().get(0) instanceof ReportPdfFonts.Embedded;
    if (fontAvailable) {
      assertTrue(raw.contains("/Subtype /CIDFontType2"));
      assertTrue(raw.contains("/Encoding /Identity-H"));
      assertTrue(raw.contains("/ToUnicode"));
      assertTrue(raw.contains("/FontFile2"));
      assertTrue(pdf.length < 600_000, "fonts are embedded as subsets: " + pdf.length);
    } else {
      assertTrue(String.join("\n", pdfStrings(pdf)).contains("shown as ?"));
    }
    // Plain reports keep to the standard fonts and stay small.
    byte[] ascii =
        ReportPdf.render(document("sql_injection", PreviewFixtures.sqlInjectionCompleted()));
    assertFalse(new String(ascii, StandardCharsets.ISO_8859_1).contains("/FontFile2"));
    assertTrue(ascii.length < 20_000);
  }

  @Test
  void executionLogStaysSeparateFromTheVulnerabilityReport() {
    AnalysisJob command = PreviewFixtures.commandInjectionConfirmed();
    var report = document("os_command_injection", command);
    assertFalse(report.headings().contains("Decision trace"));
    assertFalse(report.headings().contains("Run summary"));

    var log =
        document("os_command_injection", command, Options.defaults().withMode(Mode.EXECUTION_LOG));
    assertTrue(title(log).startsWith("Execution log: "));
    assertTrue(
        log.headings().containsAll(List.of("Run summary", "Recorded details", "Decision trace")));
    assertFalse(log.headings().contains("Impact"));
    assertFalse(log.headings().contains("Remediation"));
    assertEquals("3 of 9 used", value(log, "Request budget"));
    assertEquals("Confirmed", value(log, "Verification"));

    var withDiagnostics =
        document("os_command_injection", command, Options.defaults().withDiagnostics(true));
    var headings = withDiagnostics.headings();
    assertTrue(headings.contains("Technical diagnostics"));
    assertTrue(headings.indexOf("Technical diagnostics") > headings.indexOf("References"));
    assertTrue(headings.contains("Decision trace"));

    var passive =
        ReportMarkdown.render(
            document(
                "sql_injection",
                PreviewFixtures.sqlInjectionCompleted(),
                Options.defaults().withMode(Mode.EXECUTION_LOG)));
    assertTrue(passive.contains("Finding 1: SQL Injection (error-based indicator)"));
    assertFalse(passive.contains("XSS"), "a passive family does not get the XSS log template");
  }

  @Test
  void technicalReportAddsMethodKnowledgeAndLimitations() {
    AnalysisJob job = PreviewFixtures.authenticationConfirmed();
    var brief = document("authentication_logic", job);
    assertFalse(brief.headings().contains("Analysis methodology"));
    var technical =
        document("authentication_logic", job, Options.defaults().withMode(Mode.TECHNICAL));
    assertTrue(
        technical
            .headings()
            .containsAll(
                List.of(
                    "Analysis methodology",
                    "Verification method",
                    "Confidence and evidence strength",
                    "AI/RAG contribution",
                    "Knowledge references")));
    String markdown = ReportMarkdown.render(technical);
    assertTrue(
        markdown.contains(
            "LOGIC-PARSER-001 (parser_content_type), retrieval score 0.91, cited by the model"));
    assertTrue(
        markdown.contains("Model hypothesis: Missing credentials may reach a loose comparison."));
    assertTrue(markdown.contains("Confirmed by a recorded verification step."));

    var passive =
        ReportMarkdown.render(
            document(
                "sql_injection",
                PreviewFixtures.sqlInjectionCompleted(),
                Options.defaults().withMode(Mode.TECHNICAL)));
    assertTrue(passive.contains("The tool sent no request to the target for this finding."));
    assertTrue(passive.contains("Passive indicator only."));
    assertTrue(passive.contains("0.80 (assessment confidence, not exploit probability)"));
  }

  @Test
  void proofUrlAppearsOnlyForABrowserConfirmedQueryXss() {
    var confirmed = document("xss", ReportFixtures.xssConfirmed());
    String first = steps(confirmed).get(0);
    assertTrue(
        first.startsWith(
            "Open the proof-of-concept URL in a browser: https://lab.test/search?q=%3Cimg"));
    assertTrue(first.endsWith("&page=1"), first);
    assertTrue(
        ReportMarkdown.render(confirmed)
            .contains("built from the payload recorded by the browser verification"));
    assertTrue(value(confirmed, "Status").startsWith("Confirmed."));

    var pending = document("xss", ReportFixtures.xssNeedsVerification());
    assertTrue(title(pending).startsWith("Potential Cross-Site Scripting"));
    assertTrue(steps(pending).stream().noneMatch(step -> step.contains("proof-of-concept")));
    assertTrue(
        steps(pending).stream().anyMatch(step -> step.startsWith("The tool sent probe #1 (")));
    assertTrue(
        ReportMarkdown.render(pending).contains("Execution in a browser has not been confirmed."));
  }

  @Test
  void capturedTextCannotBecomeMarkupOrEscapeItsCodeBlock() {
    var finding =
        new Finding(
            "<script>alert(1)</script> [click](http://evil.test) *bold*",
            "CWE-79",
            "low",
            0.4,
            List.of(new Evidence("response.body", "# not a heading")),
            "Line one\n# also not a heading",
            "None.");
    AnalysisJob job =
        ReportFixtures.captured(
                "GET", "http://127.0.0.1:9000/x", null, 200, "before\n```\n# injected\n```\nafter")
            .analyzing()
            .completed(new AnalysisResponse("success", List.of(finding)));
    var document = document(null, job);
    String markdown = ReportMarkdown.render(document);
    assertTrue(
        markdown.contains(
            "\\<script\\>alert(1)\\</script\\> [click\\](http://evil.test) \\*bold\\*"));
    assertFalse(markdown.contains("\n# also not a heading"));
    assertTrue(markdown.contains("\\# also not a heading"));
    assertTrue(markdown.contains("````text\n"), "the fence is longer than the backticks inside");
    assertTrue(ReportPdf.render(document).length > 1000);
  }

  @Test
  void evidenceBlocksSayWhetherTheyAreCapturesExcerptsOrBackendRecords() {
    for (var block : code(document("sql_injection", PreviewFixtures.sqlInjectionCompleted())))
      assertEquals("full capture from Burp", block.caption());
    var command =
        code(document("os_command_injection", PreviewFixtures.commandInjectionConfirmed()));
    assertEquals(5, command.size(), "request, response and three recorded exchanges");
    assertEquals(
        "recorded by the backend during the test, not a raw capture", command.get(2).caption());
    assertTrue(command.get(3).text().contains("Input value: item42;echo im_7f3a"));

    AnalysisJob large =
        ReportFixtures.captured(
                "GET", "http://127.0.0.1:9000/big", null, 200, "line of text\n".repeat(900))
            .analyzing()
            .completed(new AnalysisResponse("success", List.of(PreviewFixtures.sqlFinding())));
    var brief = code(document("sql_injection", large));
    assertTrue(brief.get(1).caption().startsWith("excerpt of the Burp capture; first 6000 of "));
    assertEquals(6000, brief.get(1).text().length());
    var full = code(document("sql_injection", large, Options.defaults().withMode(Mode.TECHNICAL)));
    assertEquals("full capture from Burp", full.get(1).caption());

    AnalysisJob bare =
        AnalysisJob.queued("GET", "http://127.0.0.1:9000/none")
            .analyzing()
            .completed(new AnalysisResponse("success", List.of(PreviewFixtures.sqlFinding())));
    var missing = document("sql_injection", bare);
    assertTrue(code(missing).isEmpty(), "no request or response is invented");
    assertTrue(ReportMarkdown.render(missing).contains("No request or response was captured"));
  }

  @Test
  void sequenceJobsAndJobsWithoutResultsAreHandled() {
    var sequence = document("vertical_access_control", ReportFixtures.verticalAccessSequence());
    assertTrue(title(sequence).endsWith("in the captured sequence"));
    assertEquals(
        "Replay the captured transactions in the order shown under Evidence.",
        steps(sequence).get(0));
    assertEquals("Captured requests", code(sequence).get(0).label());

    assertFalse(ReportAssembler.reportable(null));
    assertFalse(ReportAssembler.reportable(PreviewFixtures.waitingForChoice()));
    assertFalse(ReportAssembler.reportable(PreviewFixtures.commandInjectionPlanReady()));
    var empty =
        ReportAssembler.document(PreviewFixtures.waitingForChoice(), null, 0, Options.defaults());
    assertEquals("No report available", title(empty));
    assertTrue(ReportPdf.render(empty).length > 500);
  }

  @Test
  void olderLogMarkdownIsReadIntoBlocks() {
    var document = new ReportDocument("X", "log");
    ReportDocument.appendMarkdown(
        document,
        "# Title `code`\n\n"
            + "Report `XSS-1`\n\n"
            + "## Summary\n\n"
            + "- Status: **ok**\n"
            + "  Source: detail\n"
            + "- Second\n\n"
            + "| Field | Value |\n"
            + "|---|---|\n"
            + "| Target | GET / |\n\n"
            + "1. First step\n"
            + "2. Second step\n\n"
            + "Response excerpt:\n\n"
            + "````text\n"
            + "raw ``` body\n"
            + "````\n",
        0);
    assertEquals(List.of("Title code", "Summary"), document.headings());
    var blocks = document.blocks();
    assertEquals(new ReportDocument.Paragraph("Report XSS-1"), blocks.get(1));
    assertEquals(
        List.of("Status: ok; Source: detail", "Second"),
        ((ReportDocument.Bullets) blocks.get(3)).items());
    assertArrayEquals(
        new String[] {"Target", "GET /"}, ((ReportDocument.KeyValues) blocks.get(4)).rows().get(0));
    assertEquals(
        List.of("First step", "Second step"), ((ReportDocument.Steps) blocks.get(5)).items());
    var code = (ReportDocument.Code) blocks.get(6);
    assertEquals("Response excerpt", code.label());
    assertEquals("raw ``` body", code.text());
  }

  @Test
  void reportTabOffersModesEditsRedactionCopyAndExport(@TempDir File directory) throws Exception {
    AtomicReference<ReportPanel> ref = new AtomicReference<>();
    List<String> status = new ArrayList<>();
    AtomicReference<SwingWorker<String, Void>> pdfWorker = new AtomicReference<>();
    AtomicReference<SwingWorker<String, Void>> markdownWorker = new AtomicReference<>();
    AtomicReference<String> exported = new AtomicReference<>();
    File pdf = new File(directory, "report.pdf");
    File markdown = new File(directory, "report.md");
    SwingUtilities.invokeAndWait(
        () -> {
          var panel = new ReportPanel();
          ref.set(panel);
          panel.setStatusListener(status::add);
          for (String name : List.of("Copy Markdown", "Export Markdown", "Export PDF")) {
            JButton button = UiTestSupport.findButton(panel, name);
            assertNotNull(button, name);
            assertFalse(button.isEnabled(), name);
          }
          assertTrue(panel.previewText().contains("Select a transaction"));

          panel.showJob(ReportFixtures.withSecrets(), "sql_injection");
          JComboBox<?> mode = named(panel, JComboBox.class, "report.mode");
          JComboBox<?> severity = named(panel, JComboBox.class, "report.severity");
          JCheckBox redact = named(panel, JCheckBox.class, "report.redact");
          JCheckBox diagnostics = named(panel, JCheckBox.class, "report.diagnostics");
          JTextField title = named(panel, JTextField.class, "report.title");
          JTextArea impact = named(panel, JTextArea.class, "report.impact");
          assertTrue(redact.isSelected(), "redaction is on by default");
          assertFalse(diagnostics.isSelected());
          assertEquals(Mode.BUG_BOUNTY, mode.getSelectedItem());
          String first = panel.previewText();
          assertTrue(first.startsWith("# Potential SQL Injection"));
          assertFalse(first.contains("hunter2"));
          assertTrue(title.getText().startsWith("Potential SQL Injection"));
          assertTrue(UiTestSupport.findButton(panel, "Export PDF").isEnabled());

          redact.doClick();
          assertTrue(panel.previewText().contains("hunter2"));
          redact.doClick();
          assertFalse(panel.previewText().contains("hunter2"));

          mode.setSelectedItem(Mode.TECHNICAL);
          assertTrue(panel.previewText().contains("## Analysis methodology"));
          mode.setSelectedItem(Mode.EXECUTION_LOG);
          assertTrue(panel.previewText().startsWith("# Execution log: "));
          assertFalse(title.isEnabled(), "the log has no reviewer fields");
          mode.setSelectedItem(Mode.BUG_BOUNTY);

          title.setText("SQL injection in login");
          severity.setSelectedItem("Critical");
          impact.setText("Verified read access to the users table.");
          String edited = panel.previewText();
          assertTrue(edited.startsWith("# SQL injection in login\n"));
          assertTrue(edited.contains("| Severity | Critical |"));
          assertTrue(edited.contains("Verified read access to the users table."));
          assertTrue(edited.contains("| Status | Potential finding."), "status is not editable");
          assertEquals(edited, ReportMarkdown.render(panel.currentDocument()));

          exported.set(edited);
          pdfWorker.set(panel.export(pdf, true));
          assertFalse(
              UiTestSupport.findButton(panel, "Export PDF").isEnabled(), "disabled while saving");
        });
    assertTrue(pdfWorker.get().get(20, TimeUnit.SECONDS).startsWith("Report saved: "));
    SwingUtilities.invokeAndWait(() -> markdownWorker.set(ref.get().export(markdown, false)));
    assertTrue(markdownWorker.get().get(20, TimeUnit.SECONDS).startsWith("Report saved: "));
    // SwingWorker delivers done() to the EDT a moment after get() returns.
    for (int attempt = 0; attempt < 200; attempt++) {
      AtomicReference<Integer> saved = new AtomicReference<>(0);
      SwingUtilities.invokeAndWait(() -> saved.set(status.size()));
      if (saved.get() >= 2) break;
      Thread.sleep(20);
    }
    SwingUtilities.invokeAndWait(
        () -> {
          var panel = ref.get();
          assertTrue(UiTestSupport.findButton(panel, "Export PDF").isEnabled());
          assertEquals(
              2, status.stream().filter(text -> text.startsWith("Report saved: ")).count());
          UiTestSupport.findButton(panel, "Reset Edits").doClick();
          assertTrue(panel.previewText().startsWith("# Potential SQL Injection"));
          panel.showJob(null, null);
          assertTrue(panel.previewText().contains("Select a transaction"));
          assertFalse(UiTestSupport.findButton(panel, "Export PDF").isEnabled());
        });
    byte[] bytes = Files.readAllBytes(pdf.toPath());
    assertEquals("%PDF-", new String(bytes, 0, 5, StandardCharsets.ISO_8859_1));
    assertTrue(String.join("\n", pdfStrings(bytes)).contains("SQL injection in login"));
    assertEquals(exported.get(), Files.readString(markdown.toPath(), StandardCharsets.UTF_8));
  }

  private static <T extends java.awt.Component> T named(
      ReportPanel panel, Class<T> type, String name) {
    for (T component : UiTestSupport.findAll(panel, type))
      if (name.equals(component.getName())) return component;
    throw new AssertionError("no component named " + name);
  }
}

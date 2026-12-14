package ui;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import model.AnalysisJob;
import ui.ReportModel.Mode;
import ui.ReportModel.Options;

/**
 * Writes sample reports from fixture jobs, as PDF and Markdown. Developer tool for inspecting the
 * export; the content is fixture data, not a test result against a real target.
 *
 * <p>Usage: ReportSamples &lt;out-dir&gt;
 */
public final class ReportSamples {
  private ReportSamples() {}

  public static void main(String[] args) throws Exception {
    File out = new File(args.length > 0 ? args[0] : "target/report-samples");
    out.mkdirs();
    write(
        out,
        "injection-sql-injection",
        "sql_injection",
        PreviewFixtures.sqlInjectionCompleted(),
        true);
    write(
        out,
        "injection-command-injection",
        "os_command_injection",
        PreviewFixtures.commandInjectionConfirmed(),
        true);
    write(out, "injection-xss-confirmed", "xss", ReportFixtures.xssConfirmed(), false);
    write(
        out,
        "authentication-logic-confirmed",
        "authentication_logic",
        PreviewFixtures.authenticationConfirmed(),
        true);
    write(
        out,
        "access-control-idor-review",
        "authorization_logic",
        PreviewFixtures.authorizationReviewed(),
        false);
    write(
        out,
        "access-control-idor-confirmed",
        "authorization_logic",
        ReportFixtures.authorizationConfirmed(),
        false);
    write(
        out,
        "access-control-vertical",
        "vertical_access_control",
        ReportFixtures.verticalAccess(),
        false);
    write(out, "unicode-sample", "sql_injection", ReportFixtures.unicode(), false);
    write(out, "long-lines-sample", "sql_injection", ReportFixtures.longLines(), false);
    System.exit(0);
  }

  private static void write(File out, String name, String family, AnalysisJob job, boolean log)
      throws Exception {
    for (Mode mode : Mode.values()) {
      if (mode == Mode.EXECUTION_LOG && !log) continue;
      String suffix =
          switch (mode) {
            case BUG_BOUNTY -> "bug-bounty";
            case TECHNICAL -> "technical";
            case EXECUTION_LOG -> "execution-log";
          };
      Options options = Options.defaults().withMode(mode);
      ReportDocument document = ReportAssembler.document(job, family, 0, options);
      File markdown = new File(out, name + "-" + suffix + ".md");
      File pdf = new File(out, name + "-" + suffix + ".pdf");
      Files.writeString(markdown.toPath(), ReportMarkdown.render(document), StandardCharsets.UTF_8);
      Files.write(pdf.toPath(), ReportPdf.render(document));
      System.out.println(pdf.getPath());
    }
  }
}

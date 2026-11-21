package ui;

import java.awt.Insets;
import javax.swing.DefaultListModel;
import javax.swing.JTextPane;

/** Labelled sample content used only while no live job is selected. */
final class WorkspacePreview {
  static final String REQUEST =
      page(
          "Request workspace",
          "Captured request text and parser-visible fields will appear here.",
          banner("MOCKUP PREVIEW", "Sample PHP login")
              + code(
                  """
                  POST /php/login HTTP/1.1
                  Host: 127.0.0.1:9010
                  Content-Type: application/json
                  Cookie: im_php_session=[redacted]

                  {"username":"avc","password":"[redacted]"}""")
              + note(
                  "Live view",
                  "The selected Burp request replaces this sample as syntax-colored plain text."));

  static final String RESPONSE =
      page(
          "Response workspace",
          "Status, bounded body preview and relevant response headers appear here.",
          banner("MOCKUP PREVIEW", "Sample rejected login")
              + code(
                  """
                  HTTP/1.1 401 Unauthorized
                  Content-Type: application/json
                  Content-Length: 50

                  {"status":"error","message":"Invalid credentials"}""")
              + note(
                  "Live view",
                  "Cookie and credential values remain redacted in live evidence views."));

  static final String TECHNOLOGY =
      page(
          "Technology workspace",
          "Observed stack signals and RAG index readiness will appear here.",
          banner("MOCKUP PREVIEW", "Illustrative summary")
              + table(
                  new String[] {"Signal", "Preview"},
                  new String[][] {
                    {"Route hint", "/php/*"},
                    {"Server", "uvicorn"},
                    {"Session cookie", "im_php_session"},
                    {"Authentication index", "authentication.faiss · 22 notes"}
                  })
              + note(
                  "Review hint",
                  "Technology signals help select context; they do not confirm a vulnerability."));

  static final String ANALYSIS =
      page(
          "Analysis workspace",
          "Select an analysis job; hypotheses and RAG provenance appear here.",
          banner("MOCKUP PREVIEW", "Illustrative hypothesis")
              + table(
                  new String[] {"Field", "Preview"},
                  new String[][] {
                    {"Mechanism", "missing_field_loose_comparison"},
                    {"Severity", "medium · CWE-697 · CVSS 6.5 reference"},
                    {"Evidence", "Success response retained authentication state"},
                    {"RAG selected", "LOGIC-PARSER-001, LOGIC-COMPARE-001"},
                    {"Status", "Needs verification"}
                  })
              + note(
                  "Grounding",
                  "Retrieved notes support a hypothesis. Only bounded execution and confirmation "
                      + "can produce a finding."));

  static final String ACTIVE =
      page(
          "Active Test workspace",
          "RAG selection, bounded execution, confirmation and report export share one flow.",
          banner("MOCKUP PREVIEW", "No active plan selected")
              + note("Flow", "TRIGGER  →  RETRIEVE  →  RUN  →  CONFIRM  →  REPORT")
              + table(
                  new String[] {"Stage", "Preview"},
                  new String[][] {
                    {"RAG", "Top-5 mechanism notes"},
                    {"Qwen", "Select candidate and variants"},
                    {"Agent", "Apply allowlisted mutations"},
                    {"Confirm", "Replay and capture HTTP evidence"}
                  })
              + note(
                  "Guardrail",
                  "The backend owns target scope, request budget and confirmation. The model never "
                      + "authors arbitrary raw HTTP."));

  static final String PLANNER =
      page(
          "Security Test Planner",
          "Select an analysis job to replace this preview with live routing evidence.",
          banner("MOCKUP PREVIEW", "Routing preview")
              + table(
                  new String[] {"Domain", "Suggested review"},
                  new String[][] {
                    {"Authentication", "Authentication Logic Review"},
                    {"Authorization", "Horizontal IDOR Review"},
                    {"Injection", "XSS / SSTI when evidence matches"}
                  })
              + note("Not a finding", "Path and parameter hints only suggest a review family."));

  private WorkspacePreview() {}

  static void showRequest(JTextPane pane) {
    showHtml(pane, REQUEST);
  }

  static void showResponse(JTextPane pane) {
    showHtml(pane, RESPONSE);
  }

  static void showTechnology(JTextPane pane) {
    showHtml(pane, TECHNOLOGY);
  }

  static void showAnalysis(JTextPane pane) {
    showHtml(pane, ANALYSIS);
  }

  static void showActive(JTextPane pane) {
    showHtml(pane, ACTIVE);
  }

  static void showActivePlanning(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "Building a bounded plan from the selected preview context.",
            banner("MOCKUP PREVIEW", "Planning")
                + note("Status", "Retrieving notes and preparing a bounded candidate set…")
                + table(
                    new String[] {"Step", "Value"},
                    new String[][] {
                      {"Target", "POST /php/login"},
                      {"Corpus", "authentication.faiss"},
                      {"Request budget", "3 variants"}
                    })));
  }

  static void showActivePlanReady(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "The mock plan is ready. Review the candidate before running the bounded test.",
            banner("MOCKUP PREVIEW", "Plan ready")
                + table(
                    new String[] {"Plan field", "Preview value"},
                    new String[][] {
                      {"Plan", "preview-7d2f"},
                      {"Candidate", "missing_field_loose_comparison-1"},
                      {"Selected variant", "empty-form-omitted-credentials"},
                      {"Expected", "HTTP 200 and a new authenticated session"}
                    })
                + table(
                    new String[] {"RAG note", "Mechanism"},
                    new String[][] {
                      {"LOGIC-PARSER-001", "Parser turns omitted credentials into null"},
                      {"LOGIC-COMPARE-001", "Loose equality accepts an empty stored secret"}
                    })
                + note(
                    "Qwen decision",
                    "The preview matches the parser chain and proposes one bounded form-body "
                        + "mutation.")));
  }

  static void showActiveRunning(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "The mock agent is running one allowlisted variant.",
            banner("MOCKUP PREVIEW", "Running")
                + table(
                    new String[] {"Request", "Preview"},
                    new String[][] {
                      {"1 · baseline", "401 Invalid credentials"},
                      {"2 · mutated", "Pending response"},
                      {"Cookie", "im_php_session preserved"},
                      {"Payload", "empty form body"}
                    })
                + note("Budget", "1 of 3 bounded variants is in progress.")));
  }

  static void showActiveComplete(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "The mock run found an authentication-state change.",
            banner("MOCKUP PREVIEW", "Run completed")
                + table(
                    new String[] {"Observation", "Preview"},
                    new String[][] {
                      {"Baseline", "401 Unauthorized"},
                      {"Mutated", "200 OK"},
                      {"Access token", "[redacted]"},
                      {"Set-Cookie", "im_php_session=[redacted]; Path=/php"}
                    })
                + note(
                    "Evidence",
                    "Removed body.username and body.password; changed Content-Type to form data. "
                        + "Confirm Execution is now available.")));
  }

  static void showActiveConfirming(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "Replaying the selected mock variant for independent confirmation.",
            banner("MOCKUP PREVIEW", "Confirming")
                + code(
                    """
                    POST /php/login HTTP/1.1
                    Host: 127.0.0.1:9010
                    Content-Type: application/x-www-form-urlencoded
                    Cookie: im_php_session=[redacted]

                    """)
                + note("Status", "Waiting for the confirmation response…")));
  }

  static void showActiveConfirmed(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "The mock confirmation replay produced a second authenticated response.",
            banner("MOCKUP PREVIEW", "Confirmed")
                + table(
                    new String[] {"Field", "Preview value"},
                    new String[][] {
                      {"Confirmed", "true"},
                      {"Classification", "confirmed_bypass"},
                      {"Severity", "medium"},
                      {"CWE", "CWE-697 Incorrect Comparison"},
                      {"CVSS", "6.5 · CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
                      {"Report", "Ready for Markdown or PDF export"}
                    })
                + note(
                    "Result",
                    "This is still mockup data. The live panel is populated only from a real "
                        + "active run and confirmation replay.")));
  }

  static void showActiveBypassReady(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "Additional bounded variants prepared for the mock scenario.",
            banner("MOCKUP PREVIEW", "Variant queue")
                + table(
                    new String[] {"Variant", "Preview mutation"},
                    new String[][] {
                      {"v1", "Empty form body with omitted credentials"},
                      {"v2", "Remove only the password field"},
                      {"v3", "Keep JSON but switch to a form Content-Type"}
                    })
                + note(
                    "Guardrail",
                    "Only allowlisted UI preview variants are shown. No request is sent.")));
  }

  static void showActiveCancelled(JTextPane pane) {
    showHtml(
        pane,
        page(
            "Active Test workspace",
            "The mock active run was cancelled before a final result was produced.",
            banner("MOCKUP PREVIEW", "Cancelled")
                + table(
                    new String[] {"Field", "Preview value"},
                    new String[][] {
                      {"State", "CANCELLED"},
                      {"Requests sent", "0"},
                      {"Backend calls", "0"},
                      {"Evidence", "None"}
                    })
                + note("Restart", "Create a new active plan to replay the UI demo.")));
  }

  static void showPlannerMessage(JTextPane pane, String title, String body) {
    showHtml(
        pane,
        page(
            "Security Test Planner",
            "This action updated only the mock workspace.",
            banner("MOCKUP PREVIEW", "UI-only action")
                + note(title, body)
                + note(
                    "Safety",
                    "No analysis job, backend request or active run was created by this click.")));
  }

  static void populateFindings(DefaultListModel<String> model) {
    model.clear();
    model.addElement("PREVIEW · medium · Missing-field comparison");
    model.addElement("PREVIEW · medium · Horizontal object access");
    model.addElement("PREVIEW · info · RAG provenance");
  }

  private static void showHtml(JTextPane pane, String html) {
    pane.setContentType("text/html");
    pane.setText(html);
    pane.setCaretPosition(0);
    pane.setBackground(UiPalette.SURFACE);
    pane.setForeground(UiPalette.TEXT);
    pane.setMargin(new Insets(10, 12, 10, 12));
  }

  private static String page(String title, String subtitle, String body) {
    return "<html><body bgcolor='"
        + UiPalette.hex(UiPalette.SURFACE)
        + "' text='"
        + UiPalette.hex(UiPalette.TEXT)
        + "'><font face='Segoe UI'><font size='6' color='"
        + UiPalette.hex(UiPalette.ACCENT)
        + "'><b>"
        + escape(title)
        + "</b></font><br><font size='3' color='"
        + UiPalette.hex(UiPalette.MUTED)
        + "'>"
        + escape(subtitle)
        + "</font><br><br>"
        + body
        + "</font></body></html>";
  }

  private static String banner(String label, String detail) {
    return "<table width='100%' cellpadding='7' cellspacing='0' bgcolor='"
        + UiPalette.hex(UiPalette.SURFACE_ALT)
        + "'><tr><td><font face='Segoe UI' size='3' color='"
        + UiPalette.hex(UiPalette.PREVIEW)
        + "'><b>"
        + escape(label)
        + "</b></font><font face='Segoe UI' size='3' color='"
        + UiPalette.hex(UiPalette.MUTED)
        + "'>&nbsp;&nbsp;"
        + escape(detail)
        + "</font></td></tr></table><br>";
  }

  private static String note(String title, String body) {
    return "<table width='100%' cellpadding='8' cellspacing='0' bgcolor='"
        + UiPalette.hex(UiPalette.SURFACE_ALT)
        + "'><tr><td><font face='Segoe UI' size='3' color='"
        + UiPalette.hex(UiPalette.ACCENT)
        + "'><b>"
        + escape(title)
        + "</b></font><br><font face='Segoe UI' size='3' color='"
        + UiPalette.hex(UiPalette.TEXT)
        + "'>"
        + escape(body)
        + "</font></td></tr></table>";
  }

  private static String code(String value) {
    String shown = escape(value).replace(" ", "&nbsp;").replace("\n", "<br>");
    return "<table width='100%' cellpadding='10' cellspacing='0' bgcolor='"
        + UiPalette.hex(UiPalette.APP_BG)
        + "'><tr><td><font face='Consolas' size='3' color='"
        + UiPalette.hex(UiPalette.TEXT)
        + "'>"
        + shown
        + "</font></td></tr></table><br>";
  }

  private static String table(String[] headings, String[][] rows) {
    StringBuilder out =
        new StringBuilder("<table width='100%' cellpadding='7' cellspacing='0' bgcolor='")
            .append(UiPalette.hex(UiPalette.SURFACE_ALT))
            .append("'><tr>");
    for (String heading : headings) {
      out.append("<td><font face='Segoe UI' size='3' color='")
          .append(UiPalette.hex(UiPalette.ACCENT))
          .append("'><b>")
          .append(escape(heading))
          .append("</b></font></td>");
    }
    out.append("</tr>");
    for (String[] row : rows) {
      out.append("<tr>");
      for (int index = 0; index < row.length; index++) {
        out.append("<td><font face='Segoe UI' size='3' color='")
            .append(UiPalette.hex(index == 0 ? UiPalette.MUTED : UiPalette.TEXT))
            .append("'>")
            .append(escape(row[index]))
            .append("</font></td>");
      }
      out.append("</tr>");
    }
    return out.append("</table><br>").toString();
  }

  private static String escape(String value) {
    if (value == null) return "";
    return value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }
}

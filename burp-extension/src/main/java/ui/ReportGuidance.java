package ui;

import java.util.List;
import java.util.Map;
import ui.ReportModel.Reference;

/**
 * Class-level facts per vulnerability family: display name, taxonomy and general guidance. This is
 * reference text about the vulnerability class, not evidence about a target; reports label it as
 * general guidance and the user can replace it.
 */
final class ReportGuidance {
  private ReportGuidance() {}

  record Family(
      String code,
      String name,
      String cwe,
      String impact,
      String remediation,
      List<Reference> references) {}

  private static Reference cwe(int id, String name) {
    return new Reference(
        "CWE-" + id + ": " + name, "https://cwe.mitre.org/data/definitions/" + id + ".html");
  }

  private static Reference owasp(String label, String path) {
    return new Reference(label, "https://cheatsheetseries.owasp.org/cheatsheets/" + path);
  }

  private static final Reference TOP10_INJECTION =
      new Reference(
          "OWASP Top 10 A03:2021 Injection", "https://owasp.org/Top10/A03_2021-Injection/");
  private static final Reference TOP10_ACCESS =
      new Reference(
          "OWASP Top 10 A01:2021 Broken Access Control",
          "https://owasp.org/Top10/A01_2021-Broken_Access_Control/");
  private static final Reference TOP10_AUTH =
      new Reference(
          "OWASP Top 10 A07:2021 Identification and Authentication Failures",
          "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/");

  private static final Family GENERIC =
      new Family(
          "GEN",
          "Security finding",
          null,
          "The impact depends on what the affected function exposes. Assess it against the data"
              + " and actions reachable through this endpoint.",
          "Review the affected code path and apply the control recommended for this weakness"
              + " class.",
          List.of());

  private static final Map<String, Family> FAMILIES =
      Map.ofEntries(
          Map.entry(
              "xss",
              new Family(
                  "XSS",
                  "Cross-Site Scripting (XSS)",
                  "CWE-79",
                  "An attacker who gets a victim to load a crafted page can run script in the"
                      + " victim's session on this origin: read page data, act as the user, or"
                      + " capture what the user types.",
                  "Encode the value for the context that writes it (HTML text, attribute,"
                      + " JavaScript string or URL), avoid HTML-parsing sinks such as innerHTML"
                      + " and document.write, and add a restrictive Content-Security-Policy as a"
                      + " second control.",
                  List.of(
                      cwe(79, "Improper Neutralization of Input During Web Page Generation"),
                      owasp(
                          "OWASP Cross Site Scripting Prevention Cheat Sheet",
                          "Cross_Site_Scripting_Prevention_Cheat_Sheet.html")))),
          Map.entry(
              "sql_injection",
              new Family(
                  "SQLI",
                  "SQL Injection",
                  "CWE-89",
                  "If the value reaches a SQL statement, an attacker may read or change data that"
                      + " the application's database account can access and, depending on the"
                      + " query, bypass checks built on it.",
                  "Use parameterized queries or prepared statements for every value that reaches"
                      + " SQL, run the application with a least-privilege database account, and"
                      + " return generic error pages.",
                  List.of(
                      cwe(89, "Improper Neutralization of Special Elements used in an SQL Command"),
                      owasp(
                          "OWASP SQL Injection Prevention Cheat Sheet",
                          "SQL_Injection_Prevention_Cheat_Sheet.html"),
                      TOP10_INJECTION))),
          Map.entry(
              "nosql_injection",
              new Family(
                  "NOSQLI",
                  "NoSQL Injection",
                  "CWE-943",
                  "If the value changes the structure of a NoSQL query, an attacker may read"
                      + " records outside the intended filter or bypass checks built on that"
                      + " query.",
                  "Bind user input as data, reject operator objects and query syntax in scalar"
                      + " fields, validate types at the HTTP boundary, and disable server-side"
                      + " JavaScript evaluation in the database where it is not needed.",
                  List.of(
                      cwe(943, "Improper Neutralization of Special Elements in Data Query Logic"),
                      owasp(
                          "OWASP Injection Prevention Cheat Sheet",
                          "Injection_Prevention_Cheat_Sheet.html"),
                      TOP10_INJECTION))),
          Map.entry(
              "os_command_injection",
              new Family(
                  "CMDI",
                  "OS Command Injection",
                  "CWE-78",
                  "Input that is evaluated by a system shell lets an attacker run commands with"
                      + " the privileges of the application process, which can expose data and"
                      + " the host itself.",
                  "Do not pass user input to a shell. Call the program directly with an argument"
                      + " array, validate the value against an allowlist, and run the process"
                      + " with the least privileges it needs.",
                  List.of(
                      cwe(78, "Improper Neutralization of Special Elements used in an OS Command"),
                      owasp(
                          "OWASP OS Command Injection Defense Cheat Sheet",
                          "OS_Command_Injection_Defense_Cheat_Sheet.html"),
                      TOP10_INJECTION))),
          Map.entry(
              "ssti",
              new Family(
                  "SSTI",
                  "Server-Side Template Injection (SSTI)",
                  "CWE-1336",
                  "Input evaluated by a server-side template engine can read data available to"
                      + " the template and, depending on the engine and its sandbox, may lead to"
                      + " code execution on the server.",
                  "Never build templates from user input. Pass user values as template data,"
                      + " use a logic-less or sandboxed engine where user-supplied templates are"
                      + " required, and keep the engine patched.",
                  List.of(
                      cwe(
                          1336,
                          "Improper Neutralization of Special Elements Used in a Template Engine"),
                      new Reference(
                          "OWASP WSTG-INPV-18 Testing for Server-side Template Injection",
                          "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"),
                      TOP10_INJECTION))),
          Map.entry(
              "xxe",
              new Family(
                  "XXE",
                  "XML External Entity (XXE) Injection",
                  "CWE-611",
                  "A parser that resolves external entities can be made to request attacker-"
                      + "chosen resources, which may expose local files or internal services"
                      + " reachable from the server.",
                  "Disable external general and parameter entities and DTD processing in the XML"
                      + " parser, or use a parser configuration that rejects DOCTYPE"
                      + " declarations.",
                  List.of(
                      cwe(611, "Improper Restriction of XML External Entity Reference"),
                      owasp(
                          "OWASP XML External Entity Prevention Cheat Sheet",
                          "XML_External_Entity_Prevention_Cheat_Sheet.html")))),
          Map.entry(
              "authentication_logic",
              new Family(
                  "AUTH",
                  "Authentication Logic Flaw",
                  "CWE-287",
                  "A flaw in the authentication decision can let a caller obtain a session"
                      + " without valid credentials. The impact depends on the privileges of the"
                      + " resulting identity.",
                  "Validate presence and type of every credential field before the comparison,"
                      + " compare with type-safe functions, and fail closed when a required"
                      + " value is missing.",
                  List.of(
                      cwe(287, "Improper Authentication"),
                      owasp("OWASP Authentication Cheat Sheet", "Authentication_Cheat_Sheet.html"),
                      TOP10_AUTH))),
          Map.entry(
              "jwt_oauth",
              new Family(
                  "JWTOAUTH",
                  "JWT / OAuth Flaw",
                  "CWE-347",
                  "A token that is accepted without proper verification lets a caller choose"
                      + " its own identity or scope. The impact depends on what the forged claims"
                      + " unlock.",
                  "Verify the signature with a fixed, expected algorithm and key, reject"
                      + " unsigned tokens, validate issuer, audience and expiry, and bind OAuth"
                      + " codes and state to the client and session that requested them.",
                  List.of(
                      cwe(347, "Improper Verification of Cryptographic Signature"),
                      owasp(
                          "OWASP JSON Web Token Cheat Sheet",
                          "JSON_Web_Token_for_Java_Cheat_Sheet.html"),
                      TOP10_AUTH))),
          Map.entry(
              "mfa",
              new Family(
                  "MFA",
                  "MFA / 2FA Weakness",
                  "CWE-308",
                  "If the second factor can be skipped or guessed, an attacker who knows a"
                      + " password can complete the login without it.",
                  "Grant the authenticated session only after the second factor succeeds, bind"
                      + " the challenge to the pre-authentication session, limit attempts, and"
                      + " never expose the expected code to the client.",
                  List.of(
                      cwe(308, "Use of Single-factor Authentication"),
                      owasp(
                          "OWASP Multifactor Authentication Cheat Sheet",
                          "Multifactor_Authentication_Cheat_Sheet.html"),
                      TOP10_AUTH))),
          Map.entry(
              "password_reset",
              new Family(
                  "RESET",
                  "Password Reset Weakness",
                  "CWE-640",
                  "A weak recovery flow can let an attacker reset another user's password or"
                      + " learn which accounts exist.",
                  "Issue single-use, random, short-lived reset tokens bound to the account,"
                      + " deliver them only through the verified channel, answer the same way"
                      + " for known and unknown accounts, and build reset links from a fixed"
                      + " host name.",
                  List.of(
                      cwe(640, "Weak Password Recovery Mechanism for Forgotten Password"),
                      owasp(
                          "OWASP Forgot Password Cheat Sheet", "Forgot_Password_Cheat_Sheet.html"),
                      TOP10_AUTH))),
          Map.entry(
              "authorization_logic",
              new Family(
                  "IDOR",
                  "Horizontal IDOR",
                  "CWE-639",
                  "A user who changes an object reference can read or act on another user's"
                      + " object. The impact depends on the data and actions behind that"
                      + " endpoint.",
                  "Check on the server that the object belongs to the session user on every"
                      + " request, and do not rely on identifiers being hard to guess.",
                  List.of(
                      cwe(639, "Authorization Bypass Through User-Controlled Key"),
                      owasp(
                          "OWASP Insecure Direct Object Reference Prevention Cheat Sheet",
                          "Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html"),
                      TOP10_ACCESS))),
          Map.entry(
              "context_access_control",
              new Family(
                  "CTXAC",
                  "Context-Dependent Access Control Flaw",
                  "CWE-841",
                  "If a step of a workflow can be reached without the steps and conditions that"
                      + " should precede it, a user can complete an action the application meant"
                      + " to gate.",
                  "Enforce the workflow state and the caller's rights on the server for every"
                      + " step, and do not trust client-supplied context such as Referer, role or"
                      + " step fields.",
                  List.of(
                      cwe(841, "Improper Enforcement of Behavioral Workflow"),
                      owasp("OWASP Authorization Cheat Sheet", "Authorization_Cheat_Sheet.html"),
                      TOP10_ACCESS))),
          Map.entry(
              "vertical_access_control",
              new Family(
                  "VAC",
                  "Vertical Access Control Weakness",
                  "CWE-285",
                  "If a lower-privileged or anonymous caller can reach an administrative"
                      + " function, they can perform actions reserved for a higher role.",
                  "Enforce role checks on the server for every privileged route, deny by"
                      + " default, and do not rely on hidden links or client-side role flags.",
                  List.of(
                      cwe(285, "Improper Authorization"),
                      owasp("OWASP Authorization Cheat Sheet", "Authorization_Cheat_Sheet.html"),
                      TOP10_ACCESS))));

  static Family of(String familyKey) {
    return familyKey == null ? GENERIC : FAMILIES.getOrDefault(familyKey, GENERIC);
  }

  /** Link for a CWE identifier found in backend text; null when there is none. */
  static Reference cweReference(String cwe) {
    if (cwe == null) return null;
    var match = java.util.regex.Pattern.compile("CWE-(\\d+)").matcher(cwe);
    if (!match.find()) return null;
    return new Reference(
        "CWE-" + match.group(1),
        "https://cwe.mitre.org/data/definitions/" + match.group(1) + ".html");
  }
}

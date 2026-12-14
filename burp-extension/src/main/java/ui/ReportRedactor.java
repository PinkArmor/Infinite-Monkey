package ui;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Masks credentials and personal data in text that is about to be rendered. It works on copies: the
 * job, its captured messages and its verification results are never changed.
 */
final class ReportRedactor {
  private ReportRedactor() {}

  static final String MASK = "[redacted]";

  private static final String SECRET_NAMES =
      "password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token"
          + "|api_key|apikey|api-key|session|sessionid|session_id|sid|auth|authorization|otp|pin"
          + "|csrf|csrf_token|csrfmiddlewaretoken|xsrf|private_key";

  private static final Pattern COOKIE_HEADER =
      Pattern.compile("(?im)^(\\s*(?:-\\s*)?(?:Header:\\s*)?Cookie\\s*:\\s*)(.*)$");
  private static final Pattern SET_COOKIE_HEADER =
      Pattern.compile(
          "(?im)^(\\s*(?:-\\s*)?(?:Header:\\s*)?Set-Cookie\\s*:\\s*)([^=;\\s]+)=([^;\\n]*)(.*)$");
  private static final Pattern AUTH_HEADER =
      Pattern.compile(
          "(?im)^(\\s*(?:-\\s*)?(?:Header:\\s*)?(?:Proxy-)?Authorization\\s*:\\s*)(\\S+)([ \\t]+)(\\S.*)$");
  private static final Pattern KEY_HEADER =
      Pattern.compile(
          "(?im)^(\\s*(?:-\\s*)?(?:Header:\\s*)?(?:X-Api-Key|Api-Key|X-Auth-Token|X-Access-Token"
              + "|X-CSRF-Token|X-XSRF-Token|X-Amz-Security-Token)\\s*:\\s*)(\\S.*)$");
  private static final Pattern JWT =
      Pattern.compile("\\beyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]*");
  private static final Pattern BEARER =
      Pattern.compile("(?i)\\b(Bearer)\\s+(?!\\[redacted)[A-Za-z0-9._~+/=-]{8,}");
  private static final Pattern PAIR =
      Pattern.compile(
          "(?i)(?<![A-Za-z0-9_])(" + SECRET_NAMES + ")=(?!\\[redacted)([^&\\s\"'<>;,]+)");
  private static final Pattern JSON_PAIR =
      Pattern.compile("(?i)(\"(?:" + SECRET_NAMES + ")\"\\s*:\\s*)\"((?:[^\"\\\\]|\\\\.)*)\"");
  private static final Pattern EMAIL =
      Pattern.compile(
          "\\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,})\\b");

  /** Returns the text with secrets masked; null stays null. Applying it twice changes nothing. */
  static String redact(String text) {
    return redact(text, null);
  }

  /**
   * Masks one text and, when a collector is given, records the values it masked so that the same
   * value can be masked where it appears without its field name.
   */
  static String redact(String text, java.util.Set<String> found) {
    if (text == null || text.isEmpty()) return text;
    String out = text;
    out =
        replace(
            COOKIE_HEADER,
            out,
            match -> {
              if (found != null)
                for (String part : match.group(2).split(";")) {
                  int split = part.indexOf('=');
                  if (split > 0) remember(found, part.substring(split + 1));
                }
              return match.group(1) + maskCookiePairs(match.group(2));
            });
    out =
        replace(
            SET_COOKIE_HEADER,
            out,
            match -> {
              remember(found, match.group(3));
              return match.group(1) + match.group(2) + "=" + MASK + match.group(4);
            });
    out =
        replace(
            AUTH_HEADER,
            out,
            match -> {
              remember(found, match.group(4));
              return match.group(1) + match.group(2) + match.group(3) + MASK;
            });
    out =
        replace(
            KEY_HEADER,
            out,
            match -> {
              remember(found, match.group(2));
              return match.group(1) + MASK;
            });
    out =
        replace(
            JWT,
            out,
            match -> {
              remember(found, match.group());
              return "[redacted-jwt]";
            });
    out = replace(BEARER, out, match -> match.group(1) + " " + MASK);
    out =
        replace(
            JSON_PAIR,
            out,
            match -> {
              remember(found, match.group(2));
              return match.group(1) + "\"" + MASK + "\"";
            });
    out =
        replace(
            PAIR,
            out,
            match -> {
              remember(found, match.group(2));
              return match.group(1) + "=" + MASK;
            });
    out = replace(EMAIL, out, match -> MASK + "@" + match.group(1));
    return out;
  }

  /** Short values are too likely to be ordinary words to be masked on their own. */
  private static void remember(java.util.Set<String> found, String value) {
    if (found == null || value == null) return;
    String text = value.strip();
    if (text.length() >= 6 && !text.contains(MASK) && !text.startsWith("[redacted"))
      found.add(text);
  }

  /** Masks every literal occurrence of the given values. */
  static String maskValues(String text, java.util.Set<String> values) {
    if (text == null || values == null || values.isEmpty()) return text;
    String out = text;
    for (String value : values) if (out.contains(value)) out = out.replace(value, MASK);
    return out;
  }

  private static String maskCookiePairs(String value) {
    StringBuilder out = new StringBuilder();
    for (String part : value.split(";")) {
      String piece = part.strip();
      if (piece.isEmpty()) continue;
      if (out.length() > 0) out.append("; ");
      int split = piece.indexOf('=');
      out.append(split <= 0 ? piece : piece.substring(0, split + 1) + MASK);
    }
    return out.toString();
  }

  private interface Replacement {
    String apply(Matcher match);
  }

  private static String replace(Pattern pattern, String text, Replacement replacement) {
    Matcher match = pattern.matcher(text);
    StringBuilder out = null;
    while (match.find()) {
      if (out == null) out = new StringBuilder();
      match.appendReplacement(out, Matcher.quoteReplacement(replacement.apply(match)));
    }
    if (out == null) return text;
    match.appendTail(out);
    return out.toString();
  }
}

package ui;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Turns stored reflection excerpts into one fact per line, with the sink intact. */
final class EvidenceText {
  private static final Pattern META =
      Pattern.compile(
          "Input ([^:\\n]+):'([^']*)' occurrence=(\\d+), path=([^;\\n]*); "
              + "context=([^,\\n]+), character=([^,\\n]+), length=([^:\\n]+):");
  private static final Pattern SCRIPT = Pattern.compile("(?is)<script\\b[^>]*>.*?</script>");
  private static final Pattern FOLLOWING =
      Pattern.compile("(?is)\\s*<(section|div|p|a|h1|form|header)\\b[^>]*>.*?</\\1>");
  private static final Pattern SINK =
      Pattern.compile(
          "(?i)document\\.write|\\.innerHTML|\\.outerHTML|\\beval\\s*\\(|\\.attr\\s*\\(");
  private static final Pattern REQUEST_TARGET =
      Pattern.compile("(?m)^(GET|POST|PUT|PATCH|DELETE|HEAD) ([^\\s]+)");
  private static final Pattern SENTENCE = Pattern.compile("(?<=[.!?])\\s+(?=[A-Z`])");

  private EvidenceText() {}

  static String present(String description, String response) {
    if (description == null || description.isBlank()) return "";
    List<int[]> spans = new ArrayList<>();
    Matcher again = META.matcher(description);
    while (again.find()) spans.add(new int[] {again.start(), again.end()});
    if (spans.isEmpty()) return description.strip();
    StringBuilder out = new StringBuilder();
    for (int index = 0; index < spans.size(); index++) {
      int contentStart = spans.get(index)[1];
      int contentEnd = index + 1 < spans.size() ? spans.get(index)[0] : description.length();
      Matcher one = META.matcher(description);
      one.region(spans.get(index)[0], spans.get(index)[1]);
      if (!one.find()) continue;
      if (!out.isEmpty()) out.append("\n");
      appendOne(out, one, description.substring(contentStart, contentEnd), response);
    }
    return out.toString().strip();
  }

  static String searchScript(String request, String response) {
    String value = queryValue(request, "search");
    if (value == null || value.length() < 2 || response == null) return null;
    Matcher scripts = SCRIPT.matcher(response);
    while (scripts.find()) {
      String block = scripts.group();
      if (block.contains(value) && SINK.matcher(block).find())
        return withFollowing(response, scripts.start(), scripts.end());
    }
    return null;
  }

  static String sentences(String value) {
    if (value == null || value.isBlank()) return value == null ? "" : value;
    StringBuilder out = new StringBuilder();
    for (String raw : value.split("\n", -1)) {
      String line = raw.trim();
      if (line.isEmpty()) {
        if (!out.isEmpty() && out.charAt(out.length() - 1) != '\n') out.append("\n");
        continue;
      }
      Matcher matcher = SENTENCE.matcher(line);
      int last = 0;
      while (matcher.find()) {
        out.append(line, last, matcher.start()).append("\n");
        last = matcher.end();
      }
      out.append(line.substring(last)).append("\n");
    }
    return out.toString().strip();
  }

  private static void appendOne(StringBuilder out, Matcher meta, String excerpt, String response) {
    String context = meta.group(5).trim();
    String body = visibleBody(excerpt, context, response);
    out.append("Source: ")
        .append(meta.group(1).trim())
        .append(" '")
        .append(meta.group(2))
        .append("'\n");
    out.append("Occurrence: ").append(meta.group(3)).append("\n");
    out.append("Path: ").append(meta.group(4).trim()).append("\n");
    out.append("Context: ").append(context).append("\n");
    out.append("Character: ").append(meta.group(6).trim()).append("\n");
    out.append("Length: ").append(meta.group(7).trim()).append("\n");
    String sink = sink(body);
    if (sink != null) out.append("Sink: ").append(sink).append("\n");
    out.append(body.strip());
  }

  private static String visibleBody(String excerpt, String context, String response) {
    String tail = excerpt == null ? "" : excerpt.strip();
    int scriptAt = indexOfIgnoreCase(tail, "<script");
    if (scriptAt >= 0) return tail.substring(scriptAt).strip();
    if ("JAVASCRIPT".equals(context)) {
      String block = scriptAround(response, tail);
      if (block != null) return block;
    }
    return tail;
  }

  private static String scriptAround(String response, String excerpt) {
    if (response == null || excerpt == null || excerpt.isBlank()) return null;
    String needle = excerpt.strip();
    if (needle.length() > 48) needle = needle.substring(0, 48);
    Matcher scripts = SCRIPT.matcher(response);
    while (scripts.find()) {
      if (!scripts.group().contains(needle)) continue;
      return withFollowing(response, scripts.start(), scripts.end());
    }
    return null;
  }

  private static String withFollowing(String response, int start, int end) {
    Matcher following = FOLLOWING.matcher(response);
    if (following.find(end) && following.start() - end <= 80)
      return response.substring(start, following.end()).strip();
    return response.substring(start, end).strip();
  }

  private static String sink(String text) {
    if (text == null) return null;
    Matcher matcher = SINK.matcher(text);
    if (!matcher.find()) return null;
    String found = matcher.group().toLowerCase();
    if (found.contains("document.write")) return "document.write";
    if (found.contains("innerhtml")) return "innerHTML";
    if (found.contains("outerhtml")) return "outerHTML";
    if (found.contains("eval")) return "eval";
    if (found.contains("attr")) return "attr";
    return found;
  }

  private static String queryValue(String request, String name) {
    if (request == null || name == null) return null;
    Matcher target = REQUEST_TARGET.matcher(request);
    if (!target.find()) return null;
    String path = target.group(2);
    int query = path.indexOf('?');
    if (query < 0) return null;
    for (String part : path.substring(query + 1).split("&")) {
      int split = part.indexOf('=');
      if (split <= 0 || !part.substring(0, split).equals(name)) continue;
      return URLDecoder.decode(part.substring(split + 1), StandardCharsets.UTF_8);
    }
    return null;
  }

  private static int indexOfIgnoreCase(String value, String needle) {
    return value.toLowerCase().indexOf(needle.toLowerCase());
  }
}

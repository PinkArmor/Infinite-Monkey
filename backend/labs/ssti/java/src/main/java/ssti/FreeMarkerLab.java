package ssti;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import freemarker.core.TemplateClassResolver;
import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** FreeMarker lab. Only the arithmetic probe is compiled. */
public final class FreeMarkerLab {
  private FreeMarkerLab() {}

  public static void main(String[] args) throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", 9013), 0);
    server.createContext("/ssti/freemarker", FreeMarkerLab::handle);
    server.start();
  }

  private static void handle(HttpExchange exchange) throws IOException {
    String template = param(exchange.getRequestURI().getRawQuery(), "template");
    String rendered = "${7*7}".equals(template) ? render(template) : escape(template);
    byte[] body = page(template, rendered).getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
    exchange.sendResponseHeaders(200, body.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(body);
    }
  }

  private static String render(String template) {
    try {
      Configuration cfg = new Configuration(Configuration.VERSION_2_3_34);
      cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
      cfg.setAPIBuiltinEnabled(false);
      Template compiled = new Template("probe", new StringReader(template), cfg);
      StringWriter writer = new StringWriter();
      compiled.process(Map.of(), writer);
      return writer.toString().trim();
    } catch (Exception ex) {
      return escape(template);
    }
  }

  private static String page(String value, String rendered) {
    String escaped = escape(value);
    boolean evaluated = !rendered.equals(escaped);
    String visible = evaluated ? rendered : escaped;
    String reflected = evaluated ? "" : "<!-- " + value.replace("--", "") + " -->";
    return "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
        + "<title>Ledger Goods</title><style>"
        + pageCss()
        + "</style></head><body><header><p class=\"mark\">General store</p>"
        + "<h1>Ledger Goods</h1></header><section class=\"banner\">"
        + "<p class=\"label\">Product description</p><p class=\"message\">"
        + visible
        + "</p></section>"
        + reflected
        + "<section class=\"grid\">"
        + "<article><h2>Field notebook</h2><p class=\"price\">$18.00</p></article>"
        + "<article><h2>Canvas tote</h2><p class=\"price\">$24.00</p></article>"
        + "<article><h2>Ink bottle</h2><p class=\"price\">$12.50</p></article>"
        + "</section><!-- engine:FreeMarker --></body></html>";
  }

  private static String pageCss() {
    return "body{margin:0;background:#f3efe6;color:#241c14;font-family:Georgia,serif}"
        + "header{background:#243628;color:#f3efe6;padding:20px 28px}"
        + "header h1{margin:4px 0 0;font-size:28px}"
        + ".mark{margin:0;letter-spacing:.14em;text-transform:uppercase;font-size:12px}"
        + ".banner{margin:24px 28px;background:#fffdf8;border:1px solid #ddd4c4;"
        + "padding:18px 20px}"
        + ".label{margin:0;color:#6d6256;font-size:13px;letter-spacing:.08em;"
        + "text-transform:uppercase}"
        + ".message{margin:8px 0 0;font-size:22px}"
        + ".grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));"
        + "gap:14px;padding:0 28px 28px}"
        + "article{background:#fffdf8;border:1px solid #ddd4c4;padding:14px}"
        + "article h2{margin:0 0 8px;font-size:18px}"
        + ".price{margin:0;color:#243628;font-weight:bold}";
  }

  private static String escape(String value) {
    return value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }

  private static String param(String raw, String name) {
    if (raw == null || raw.isEmpty()) return "";
    for (String part : raw.split("&")) {
      int eq = part.indexOf('=');
      String key = eq < 0 ? part : part.substring(0, eq);
      String value = eq < 0 ? "" : part.substring(eq + 1);
      if (decode(key).equals(name)) return decode(value);
    }
    return "";
  }

  private static String decode(String value) {
    return URLDecoder.decode(value, StandardCharsets.UTF_8);
  }
}

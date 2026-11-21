import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

public class AuthLab {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 9114), 0);
        server.createContext("/", AuthLab::handle);
        server.start();
    }

    private static void handle(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        String path = exchange.getRequestURI().getPath();
        String raw = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Result result = dispatch(method, path, raw);
        if (result.text) {
            text(exchange, result.status, result.body);
            return;
        }
        json(exchange, result.status, result.body);
    }

    private static Result dispatch(String method, String path, String raw) throws IOException {
        if ("GET".equals(method) && "/lab/health".equals(path)) {
            return Result.text(200, "ok");
        }
        if ("POST".equals(method) && "/lab/reset".equals(path)) {
            return Result.text(200, "ok");
        }
        if ("POST".equals(method) && "/api/payment".equals(path)) {
            JsonNode amount = raw.isBlank()
                ? MAPPER.missingNode()
                : MAPPER.readTree(raw).path("amount");
            if (!amount.isValueNode()) {
                return Result.json(
                    400, "{\"status\":\"error\",\"message\":\"amount required\"}"
                );
            }
            if (amount.isNumber() && amount.intValue() == 0) {
                return Result.json(
                    400, "{\"status\":\"error\",\"message\":\"amount rejected\"}"
                );
            }
            int stored = MAPPER.convertValue(amount, Integer.class);
            return Result.json(
                200,
                "{\"status\":\"success\",\"amount\":" + stored
                    + ",\"payment_status\":\"approved\"}"
            );
        }
        if ("POST".equals(method) && "/lab/run".equals(path)) {
            String id = raw.isBlank()
                ? ""
                : MAPPER.readTree(raw).path("scenario_id").asText("");
            return Result.json(200, runScenario(id));
        }
        return Result.text(404, "not found");
    }

    private static String runScenario(String id) throws IOException {
        ArrayNode steps = MAPPER.createArrayNode();
        if ("JAVA-AMOUNT-COERCION-01".equals(id)) {
            Result rejected = record(
                steps, dispatch("POST", "/api/payment", "{\"amount\":0}")
            );
            Result stored = record(
                steps, dispatch("POST", "/api/payment", "{\"amount\":\"0\"}")
            );
            boolean passed = rejected.status == 400 && stored.status == 200;
            return report(id, steps, passed);
        }
        return report(id, steps, false);
    }

    private static Result record(ArrayNode steps, Result result) throws IOException {
        ObjectNode row = MAPPER.createObjectNode();
        row.put("method", "POST");
        row.put("path", "/api/payment");
        row.put("status", result.status);
        row.set("response_body", MAPPER.readTree(result.body));
        steps.add(row);
        return result;
    }

    private static String report(String id, ArrayNode steps, boolean passed)
        throws IOException {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("runtime", "java");
        root.put("scenario_id", id);
        root.set("steps", steps);
        ArrayNode observations = MAPPER.createArrayNode();
        observations.add(
            MAPPER.createObjectNode().put(
                "binding", "numeric zero rejected, string zero coerced and accepted"
            )
        );
        root.set("observations", observations);
        root.set("expected", MAPPER.createObjectNode().put("amount", 0));
        root.set("observed", MAPPER.createObjectNode().put("amount", 0));
        root.put("passed", passed);
        return MAPPER.writeValueAsString(root);
    }

    private static void text(HttpExchange exchange, int status, String body) throws IOException {
        byte[] data = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain");
        exchange.sendResponseHeaders(status, data.length);
        exchange.getResponseBody().write(data);
        exchange.close();
    }

    private static void json(HttpExchange exchange, int status, String body)
        throws IOException {
        byte[] data = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, data.length);
        exchange.getResponseBody().write(data);
        exchange.close();
    }

    private static final class Result {
        private final int status;
        private final String body;
        private final boolean text;

        private Result(int status, String body, boolean text) {
            this.status = status;
            this.body = body;
            this.text = text;
        }

        private static Result text(int status, String body) {
            return new Result(status, body, true);
        }

        private static Result json(int status, String body) {
            return new Result(status, body, false);
        }
    }
}

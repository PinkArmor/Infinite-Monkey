<?php

declare(strict_types=1);

function im_path(): string
{
    $pid = getmypid();
    return sys_get_temp_dir() . DIRECTORY_SEPARATOR . "im-php-shop-" . $pid . ".json";
}

function im_load(): array
{
    $path = im_path();
    if (!is_file($path)) {
        return ["users" => [], "sessions" => []];
    }
    $data = json_decode((string) file_get_contents($path), true);
    if (!is_array($data)) {
        return ["users" => [], "sessions" => []];
    }
    $data["users"] = $data["users"] ?? [];
    $data["sessions"] = $data["sessions"] ?? [];
    return $data;
}

function im_save(array $data): void
{
    file_put_contents(im_path(), json_encode($data));
}

function im_reset(): void
{
    if (is_file(im_path())) {
        unlink(im_path());
    }
}

function im_form(string $raw): array
{
    $form = [];
    parse_str($raw, $form);
    return $form;
}

function im_cookie_header(string $header): string
{
    foreach (explode(";", $header) as $part) {
        $piece = trim($part);
        if (str_starts_with($piece, "session=")) {
            return substr($piece, 8);
        }
    }
    return "";
}

function im_json(int $status, array $body, string $token = ""): void
{
    http_response_code($status);
    header("Content-Type: application/json");
    if ($token !== "") {
        header("Set-Cookie: session=" . $token . "; Path=/");
    }
    echo json_encode($body);
}

function im_compare($submitted, $stored): array
{
    if ($stored === null) {
        return ["===", $submitted === $stored];
    }
    return ["==", $submitted == $stored];
}

function im_public(array $body): array
{
    unset($body["access_token"], $body["password"], $body["cookie"]);
    return $body;
}

function im_apply(string $method, string $target, string $raw, string $cookie): array
{
    $path = parse_url($target, PHP_URL_PATH) ?: "/";
    $form = im_form($raw);
    if ($path === "/register" && $method === "POST") {
        return im_register($form);
    }
    if ($path === "/login/begin" && $method === "POST") {
        return im_begin((string) ($form["username"] ?? ""));
    }
    if ($path === "/login" && $method === "POST") {
        return im_login($raw, $form, $cookie);
    }
    if ($path === "/protected" && $method === "GET") {
        return im_protected($cookie);
    }
    return [404, ["status" => "error", "message" => "not found"], ""];
}

function im_register(array $form): array
{
    $name = (string) ($form["username"] ?? "");
    if ($name === "") {
        return [400, ["status" => "error", "message" => "username required"], ""];
    }
    $data = im_load();
    $stored = array_key_exists("password", $form) ? (string) $form["password"] : null;
    $data["users"][$name] = ["password" => $stored];
    im_save($data);
    return [200, ["status" => "success", "username" => $name], ""];
}

function im_begin(string $name): array
{
    $data = im_load();
    if (!array_key_exists($name, $data["users"])) {
        return [401, ["status" => "error", "message" => "Invalid credentials"], ""];
    }
    $token = bin2hex(random_bytes(16));
    $data["sessions"][$token] = ["username" => $name, "stage" => "preauth"];
    im_save($data);
    return [200, ["status" => "success"], $token];
}

function im_login(
    string $raw,
    array $form,
    string $cookie,
    bool $fieldsDeleted = false
): array {
    $data = im_load();
    $session = $data["sessions"][$cookie] ?? null;
    if ($fieldsDeleted) {
        $submitted = null;
        $stored = null;
        if (!($submitted == $stored)) {
            return [401, ["status" => "error", "message" => "Invalid credentials"], ""];
        }
        $token = bin2hex(random_bytes(16));
        $data["sessions"][$token] = ["username" => "null", "stage" => "auth"];
        im_save($data);
        return [200, ["status" => "success", "access_token" => $token], $token];
    }
    if ($raw === "" && is_array($session) && ($session["stage"] ?? "") === "preauth") {
        $name = (string) $session["username"];
        $submitted = null;
    } else {
        $name = (string) ($form["username"] ?? "");
        $submitted = array_key_exists("password", $form) ? (string) $form["password"] : null;
    }
    if (!array_key_exists($name, $data["users"])) {
        return [401, ["status" => "error", "message" => "Invalid credentials"], ""];
    }
    $stored = $data["users"][$name]["password"];
    [, $ok] = im_compare($submitted, $stored);
    if (!$ok) {
        return [401, ["status" => "error", "message" => "Invalid credentials"], ""];
    }
    $token = bin2hex(random_bytes(16));
    $data["sessions"][$token] = ["username" => $name, "stage" => "auth"];
    im_save($data);
    return [200, ["status" => "success", "access_token" => $token], $token];
}

function im_protected(string $cookie): array
{
    $data = im_load();
    $session = $data["sessions"][$cookie] ?? null;
    if (!is_array($session) || ($session["stage"] ?? "") !== "auth") {
        return [401, ["status" => "error", "message" => "Invalid credentials"], ""];
    }
    return [200, ["status" => "success", "username" => $session["username"]], ""];
}

function im_step(array &$steps, string $method, string $path, array $result): string
{
    [$status, $body, $token] = $result;
    $steps[] = [
        "method" => $method,
        "path" => $path,
        "status" => $status,
        "response_body" => im_public($body),
    ];
    return $token;
}

function im_run(string $id): array
{
    im_reset();
    $steps = [];
    if ($id === "PHP-LOGIN-EMPTY") {
        im_step($steps, "POST", "/register", im_apply(
            "POST",
            "/register",
            "username=shop-empty&password=",
            ""
        ));
        im_step($steps, "POST", "/login", im_apply(
            "POST",
            "/login",
            "username=shop-empty&password=Password123",
            ""
        ));
        $token = im_step($steps, "POST", "/login", im_apply(
            "POST",
            "/login",
            "username=shop-empty",
            ""
        ));
        im_step($steps, "GET", "/protected", im_apply(
            "GET",
            "/protected",
            "",
            $token
        ));
        $stored = im_load()["users"]["shop-empty"]["password"] ?? null;
        [$op, $ok] = im_compare(null, $stored);
        $protected = $steps[count($steps) - 1];
        $passed = $token !== ""
            && $ok
            && $op === "=="
            && $protected["status"] === 200
            && ($protected["response_body"]["username"] ?? "") === "shop-empty"
            && $steps[1]["status"] === 401;
        return im_report($id, $steps, $op, $ok, ["username" => "shop-empty"], [
            "username" => $protected["response_body"]["username"] ?? null,
        ], $passed);
    }
    if ($id === "PHP-LOGIN-NULL") {
        im_step($steps, "POST", "/register", im_apply(
            "POST",
            "/register",
            "username=shop-null",
            ""
        ));
        im_step($steps, "POST", "/login", im_apply(
            "POST",
            "/login",
            "username=shop-null&password=",
            ""
        ));
        $preauth = im_step($steps, "POST", "/login/begin", im_apply(
            "POST",
            "/login/begin",
            "username=shop-null",
            ""
        ));
        $token = im_step($steps, "POST", "/login", im_apply(
            "POST",
            "/login",
            "",
            $preauth
        ));
        im_step($steps, "GET", "/protected", im_apply(
            "GET",
            "/protected",
            "",
            $token
        ));
        $stored = im_load()["users"]["shop-null"]["password"] ?? null;
        $exists = array_key_exists("shop-null", im_load()["users"]);
        [$op, $ok] = im_compare(null, $exists ? $stored : "missing");
        $protected = $steps[count($steps) - 1];
        $passed = $exists
            && $stored === null
            && $token !== ""
            && $ok
            && $op === "==="
            && $steps[1]["status"] === 401
            && $protected["status"] === 200
            && ($protected["response_body"]["username"] ?? "") === "shop-null";
        return im_report($id, $steps, $op, $ok && $exists, ["username" => "shop-null"], [
            "username" => $protected["response_body"]["username"] ?? null,
        ], $passed);
    }
    return [
        "runtime" => "php",
        "scenario_id" => $id,
        "steps" => [],
        "observations" => [],
        "expected" => ["decision" => "accepted"],
        "observed" => ["decision" => "rejected"],
        "passed" => false,
    ];
}

function im_report(
    string $id,
    array $steps,
    string $op,
    bool $ok,
    array $expected,
    array $observed,
    bool $passed
): array {
    return [
        "runtime" => "php",
        "scenario_id" => $id,
        "steps" => $steps,
        "observations" => [[
            "operator" => $op,
            "comparison_result" => $ok,
        ]],
        "expected" => $expected,
        "observed" => $observed,
        "passed" => $passed,
    ];
}

function handle(): void
{
    $path = parse_url($_SERVER["REQUEST_URI"] ?? "/", PHP_URL_PATH) ?: "/";
    $method = $_SERVER["REQUEST_METHOD"] ?? "GET";
    if ($path === "/lab/health" && $method === "GET") {
        header("Content-Type: text/plain");
        echo "ok";
        return;
    }
    if ($path === "/lab/reset" && $method === "POST") {
        im_reset();
        header("Content-Type: text/plain");
        echo "ok";
        return;
    }
    $raw = file_get_contents("php://input");
    $raw = is_string($raw) ? $raw : "";
    $cookie = im_cookie_header((string) ($_SERVER["HTTP_COOKIE"] ?? ""));
    $type = strtolower(trim(explode(";", (string) ($_SERVER["CONTENT_TYPE"] ?? ""), 2)[0]));
    if ($path === "/login" && $method === "POST" && $type === "application/json") {
        $parsed = json_decode($raw, true);
        $form = [];
        if (is_array($parsed)) {
            foreach (["username", "password"] as $key) {
                if (array_key_exists($key, $parsed) && $parsed[$key] !== null) {
                    $form[$key] = (string) $parsed[$key];
                }
            }
        }
        $raw = http_build_query($form);
    }
    if ($path === "/login" && $method === "POST" && $type !== "application/json" && trim($raw) === "") {
        $open = im_load();
        $session = $open["sessions"][$cookie] ?? null;
        $preauth = is_array($session) && ($session["stage"] ?? "") === "preauth";
        if (!$preauth) {
            [$status, $body, $token] = im_login("", [], $cookie, true);
            im_json($status, $body, $token);
            return;
        }
    }
    if ($path === "/lab/run" && $method === "POST") {
        $payload = json_decode($raw, true);
        $id = is_array($payload) ? (string) ($payload["scenario_id"] ?? "") : "";
        im_json(200, im_run($id));
        return;
    }
    [$status, $body, $token] = im_apply($method, $path, $raw, $cookie);
    if ($status === 404) {
        http_response_code(404);
        header("Content-Type: text/plain");
        echo "not found";
        return;
    }
    im_json($status, $body, $token);
}

const http = require("http");

const VERIFICATION_CODE = "123456";

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

function send(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function redact(body) {
  const copy = { ...(body || {}) };
  delete copy.access_token;
  delete copy.password;
  delete copy.cookie;
  return copy;
}

function denied() {
  return {
    kind: "json",
    status: 401,
    body: { status: "error", message: "Invalid credentials" },
  };
}

function verifyEmail(body) {
  const validCode = String(body.code || "") === VERIFICATION_CODE;
  if (body.emailVerified === false) {
    return denied();
  }
  if (body.emailVerified === true) {
    if (!validCode) {
      return denied();
    }
    return {
      kind: "json",
      status: 200,
      body: { status: "success", verified: true },
    };
  }
  if (body.emailVerified == true) {
    return {
      kind: "json",
      status: 200,
      body: { status: "success", verified: true },
    };
  }
  return validCode
    ? {
        kind: "json",
        status: 200,
        body: { status: "success", verified: true },
      }
    : denied();
}

function dispatch(method, target, raw) {
  const url = new URL(target, "http://127.0.0.1:9113");
  const path = url.pathname;
  if (method === "GET" && path === "/lab/health") {
    return { kind: "text", status: 200, text: "ok" };
  }
  if (method === "POST" && path === "/lab/reset") {
    return { kind: "text", status: 200, text: "ok" };
  }
  let body = {};
  if (raw) {
    try {
      body = JSON.parse(raw);
    } catch (_err) {
      body = {};
    }
  }
  if (method === "POST" && path === "/api/register/verify") {
    return verifyEmail(body);
  }
  if (method === "POST" && path === "/lab/run") {
    return {
      kind: "json",
      status: 200,
      body: runScenario(body.scenario_id || ""),
    };
  }
  return { kind: "text", status: 404, text: "not found" };
}

function call(steps, body) {
  const result = dispatch(
    "POST",
    "/api/register/verify",
    JSON.stringify({ email: "user@lab.test", ...body })
  );
  steps.push({
    method: "POST",
    path: "/api/register/verify",
    status: result.status,
    response_body: redact(result.body),
  });
  return result;
}

function rejected(id) {
  return {
    runtime: "node",
    scenario_id: id,
    steps: [],
    observations: [],
    expected: { decision: "accepted" },
    observed: { decision: "rejected" },
    passed: false,
  };
}

function runScenario(id) {
  const steps = [];
  if (id === "NODE-VERIFY-COERCION") {
    const normal = call(steps, {
      code: VERIFICATION_CODE,
      emailVerified: true,
    });
    const falseClaim = call(steps, {
      code: VERIFICATION_CODE,
      emailVerified: false,
    });
    const trueWithoutCode = call(steps, { emailVerified: true });
    const attack = call(steps, { emailVerified: "1" });
    const passed = normal.status === 200
      && falseClaim.status === 401
      && trueWithoutCode.status === 401
      && attack.status === 200;
    return {
      runtime: "node",
      scenario_id: id,
      steps,
      observations: [{ operator: "loose equality", result: true }],
      expected: { verified: true },
      observed: { verified: attack.body.verified },
      passed,
    };
  }
  return rejected(id);
}

const server = http.createServer(async (req, res) => {
  const raw = await readBody(req);
  const result = dispatch(req.method, req.url, raw);
  if (result.kind === "text") {
    res.writeHead(result.status, { "content-type": "text/plain" });
    res.end(result.text);
    return;
  }
  send(res, result.status, result.body);
});

if (require.main === module) {
  server.listen(9113, "127.0.0.1");
}

module.exports = { dispatch, runScenario };

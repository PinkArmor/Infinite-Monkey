require "json"
require "socket"
require "uri"

def read_headers(sock)
  headers = {}
  loop do
    line = sock.gets
    break if line.nil? || line.strip.empty?

    name, value = line.split(":", 2)
    headers[name.to_s.strip.downcase] = value.to_s.strip
  end
  headers
end

def form_pairs(body)
  return {} if body.nil? || body.empty?

  URI.decode_www_form(body).each_with_object({}) do |(key, value), form|
    if key.end_with?("[]")
      name = key.delete_suffix("[]")
      form[name] = form.key?(name) ? Array(form[name]) << value : [value]
    else
      form[key] = value
    end
  end
end

def remember_mode(value)
  return "normal" if value.nil?
  return %w[1 true].include?(value) ? "persistent" : "normal" if value.is_a?(String)

  value ? "persistent" : "normal"
end

def reply(sock, status, body, content_type)
  lines = [
    "HTTP/1.1 #{status} #{status == 200 ? "OK" : "ERR"}",
    "Content-Type: #{content_type}",
    "Content-Length: #{body.bytesize}",
    "Connection: close",
    "",
    body
  ]
  sock.write(lines.join("\r\n"))
end

def json_body(status, payload)
  [status, JSON.generate(payload), "application/json"]
end

def route(method, path, form, body)
  if method == "GET" && path == "/lab/health"
    return [200, "ok", "text/plain"]
  end
  if method == "POST" && path == "/lab/reset"
    return [200, "ok", "text/plain"]
  end
  if method == "POST" && path == "/session/remember"
    remember = remember_mode(form["remember_me"])
    return json_body(200, { "status" => "success", "remember" => remember })
  end
  if method == "POST" && path == "/lab/run"
    payload = body.empty? ? {} : JSON.parse(body)
    return run_scenario(payload["scenario_id"].to_s)
  end
  [404, "not found", "text/plain"]
end

def serve(method, target, body, content_type)
  uri = URI.parse(target.to_s.empty? ? "/" : target)
  type = content_type.to_s.split(";", 2).first.to_s.downcase
  path = uri.path.to_s
  path = "/" if path.empty?
  form = type.include?("json") ? {} : form_pairs(body)
  route(method, path, form, body)
end

def public_payload(payload)
  JSON.parse(payload)
rescue JSON::ParserError
  {}
end

def push(steps, path, result)
  status, payload, = result
  steps << {
    "method" => "POST",
    "path" => path,
    "status" => status,
    "response_body" => public_payload(payload)
  }
  result
end

def run_scenario(id)
  steps = []
  form = "application/x-www-form-urlencoded"
  unless id == "RUBY-SESSION-TRUTHY-01"
    return json_body(200, {
      "runtime" => "ruby", "scenario_id" => id, "steps" => [],
      "observations" => [], "expected" => { "remember" => "persistent" },
      "observed" => { "decision" => "rejected" }, "passed" => false
    })
  end
  control, control_body, = push(
    steps, "/session/remember",
    serve("POST", "/session/remember", "remember_me=false", form)
  )
  normal, normal_body, = push(
    steps, "/session/remember",
    serve("POST", "/session/remember", "remember_me=true", form)
  )
  attack, attack_body, = push(
    steps, "/session/remember",
    serve("POST", "/session/remember", "remember_me[]=false", form)
  )
  control_state = public_payload(control_body)["remember"]
  normal_state = public_payload(normal_body)["remember"]
  remembered = public_payload(attack_body)["remember"]
  passed = control == 200 && control_state == "normal" &&
    normal == 200 && normal_state == "persistent" &&
    attack == 200 && remembered == "persistent"
  json_body(200, {
    "runtime" => "ruby",
    "scenario_id" => id,
    "steps" => steps,
    "observations" => [{ "coercion" => "non-empty string is truthy" }],
    "expected" => { "remember" => "persistent" },
    "observed" => { "remember" => remembered },
    "passed" => passed
  })
end

server = TCPServer.new("127.0.0.1", 9117)
loop do
  sock = server.accept
  begin
    request = sock.gets.to_s
    method, target, = request.split(" ", 3)
    headers = read_headers(sock)
    length = headers["content-length"].to_i
    body = length.positive? ? sock.read(length).to_s : ""
    type = (headers["content-type"] || "").split(";", 2).first.to_s.downcase
    status, payload, content_type = serve(method, target.to_s, body, type)
    reply(sock, status, payload, content_type)
  rescue StandardError => e
    warn e.full_message
    reply(sock, 500, "ERR", "text/plain")
  ensure
    sock.close
  end
end

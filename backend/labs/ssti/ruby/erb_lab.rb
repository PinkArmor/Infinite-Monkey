# ERB lab. Only the arithmetic probe is compiled by ERB.
require "erb"
require "socket"
require "uri"

PROBE = "<%= 7*7 %>".freeze

def escape_html(value)
  value.to_s
    .gsub("&", "&amp;")
    .gsub("<", "&lt;")
    .gsub(">", "&gt;")
    .gsub('"', "&quot;")
    .gsub("'", "&#39;")
end

def query_param(query, name)
  URI.decode_www_form(query.to_s).each do |key, value|
    return value if key == name
  end
  ""
end

  def lab_page(value, rendered, engine)
  escaped = escape_html(value)
  evaluated = rendered != escaped
  visible = evaluated ? rendered : escaped
  reflected = evaluated ? "" : "<!-- #{value.gsub("--", "")} -->"
  store_page("Outpost Market", "Stock message", visible, reflected, engine)
end

def store_page(shop, label, visible, reflected, engine)
  css = "body{margin:0;background:#f3efe6;color:#241c14;font-family:Georgia,serif}" \
    "header{background:#243628;color:#f3efe6;padding:20px 28px}" \
    "header h1{margin:4px 0 0;font-size:28px}" \
    ".mark{margin:0;letter-spacing:.14em;text-transform:uppercase;font-size:12px}" \
    ".banner{margin:24px 28px;background:#fffdf8;border:1px solid #ddd4c4;padding:18px 20px}" \
    ".label{margin:0;color:#6d6256;font-size:13px;letter-spacing:.08em;text-transform:uppercase}" \
    ".message{margin:8px 0 0;font-size:22px}" \
    ".grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;padding:0 28px 28px}" \
    "article{background:#fffdf8;border:1px solid #ddd4c4;padding:14px}" \
    "article h2{margin:0 0 8px;font-size:18px}" \
    ".price{margin:0;color:#243628;font-weight:bold}"
  "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>#{shop}</title>" \
    "<style>#{css}</style></head><body>" \
    "<header><p class=\"mark\">General store</p><h1>#{shop}</h1></header>" \
    "<section class=\"banner\"><p class=\"label\">#{label}</p>" \
    "<p class=\"message\">#{visible}</p></section>#{reflected}" \
    "<section class=\"grid\">" \
    "<article><h2>Field notebook</h2><p class=\"price\">$18.00</p></article>" \
    "<article><h2>Canvas tote</h2><p class=\"price\">$24.00</p></article>" \
    "<article><h2>Ink bottle</h2><p class=\"price\">$12.50</p></article>" \
    "</section><!-- engine:#{engine} --></body></html>"
end

def read_request(client)
  request = client.gets.to_s
  loop do
    line = client.gets
    break if line.nil? || line == "\r\n" || line == "\n"
  end
  request
end

server = TCPServer.new("127.0.0.1", 9014)
trap("INT") { server.close }
trap("TERM") { server.close }

loop do
  client = nil
  begin
    client = server.accept
    request = read_request(client)
    target = request.split[1].to_s
    path, query = target.split("?", 2)
    preview = query_param(query, "preview")
    if path == "/ssti/erb"
      rendered = if preview == PROBE
        ERB.new(preview).result(binding).strip
      else
        escape_html(preview)
      end
      body = lab_page(preview, rendered, "ERB template")
      status = "200 OK"
      kind = "text/html; charset=utf-8"
    else
      body = "not found"
      status = "404 Not Found"
      kind = "text/plain"
    end
    client.write(
      "HTTP/1.1 #{status}\r\nContent-Type: #{kind}\r\n" \
      "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
    )
  rescue StandardError => e
    warn e.full_message
  ensure
    client&.close
  end
end

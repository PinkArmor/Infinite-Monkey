"""One HTML template for the comparison labs."""

from __future__ import annotations

from labs.authentication.manifest import page

_SHELL = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{title}</title>
  <style>
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: #f3efe7; color: #241c14;
      font-family: "Segoe UI", sans-serif;
    }
    main {
      width: min(440px, calc(100% - 32px)); padding: 28px;
      background: #fffdf8; border-radius: 18px;
      box-shadow: 0 16px 40px rgba(36, 28, 20, 0.08);
    }
    h1 {
      margin: 0 0 8px; font-family: Georgia, serif;
      font-weight: 500; font-size: 32px;
    }
    p { line-height: 1.45; }
    a { color: {accent}; }
    label { display: block; margin: 14px 0; }
    input {
      display: block; width: 100%; box-sizing: border-box;
      margin-top: 6px; padding: 10px 12px;
      border: 1px solid #e4d9cc; border-radius: 10px;
    }
    button {
      margin: 8px 8px 0 0; padding: 10px 16px;
      border: 0; border-radius: 999px; cursor: pointer;
      background: {accent}; color: white;
    }
    button.quiet {
      background: transparent; color: {accent};
      border: 1px solid {accent};
    }
    #result { min-height: 1.4em; color: #5c5148; }
  </style>
</head>
<body>
  <main>
    {body}
  </main>
</body>
</html>
"""

_ACCENT = {
    "php": "#8f3d4a",
    "node": "#1f6b4a",
    "java": "#8a4b08",
    "go": "#0f6e8c",
    "dotnet": "#3d348b",
    "ruby": "#9b2335",
}


def page_for(runtime: str, leaf: str) -> str:
    spec = page(runtime)
    if leaf == "protected":
        body = _state(runtime, spec)
    elif leaf == "register":
        body = _register(runtime, spec)
    elif leaf == "login":
        body = _screen(runtime, spec)
    else:
        body = _home(runtime, spec)
    html = _SHELL.replace("{title}", spec["title"])
    html = html.replace("{accent}", _ACCENT[runtime])
    return html.replace("{body}", body)


def _home(runtime: str, spec: dict) -> str:
    return (
        f"<h1>{spec['title']}</h1>"
        f"<p>{spec['lede']}</p>"
        f'<p><a href="/{runtime}/login">Open</a></p>'
    )


def _state(runtime: str, spec: dict) -> str:
    path = f"/{runtime}{spec['protected_path']}"
    return f"""
    <h1>{spec["title"]}</h1>
    <p id="result">Checking the account…</p>
    <p><a href="/{runtime}/login">Back</a></p>
    <script>
      const result = document.querySelector("#result");
      fetch("{path}", {{
        headers: {{ accept: "application/json" }}
      }}).then(async (response) => {{
        const text = await response.text();
        result.textContent = response.status + " " + text;
      }});
    </script>
    """


def _register(runtime: str, spec: dict) -> str:
    if runtime != "php":
        return _home(runtime, spec)
    fields = _pair("username", "Username") + _pair("password", "Password")
    return _form(
        spec["title"],
        "Create a shop account.",
        fields,
        "Create account",
        f"/{runtime}/login",
        _post_form(f"/{runtime}/register"),
    )


def _screen(runtime: str, spec: dict) -> str:
    title = spec["title"]
    if runtime == "php":
        fields = _pair("username", "Username") + _pair("password", "Password")
        return _form(
            title,
            "Sign in to the shop.",
            fields,
            "Sign in",
            f"/{runtime}/register",
            _post_json(f"/{runtime}/login", f"/{runtime}/protected"),
        )
    if runtime == "node":
        return _node(title)
    if runtime == "java":
        return _java(title)
    if runtime == "go":
        return _go(title)
    if runtime == "dotnet":
        return _dotnet(title)
    return _ruby(title)


def _pair(name: str, label: str) -> str:
    return f'<label>{label}<input name="{name}" autocomplete="off"></label>'


def _form(
    title: str,
    lede: str,
    fields: str,
    submit: str,
    other: str,
    script: str,
) -> str:
    other_label = "Create account" if other.endswith("/register") else "Sign in"
    return (
        f"<h1>{title}</h1>"
        f"<p>{lede}</p>"
        f"<form>{fields}"
        f'<button type="submit">{submit}</button></form>'
        f'<p id="result"></p>'
        f'<p><a href="{other}">{other_label}</a></p>'
        f"<script>{script}</script>"
    )


def _post_form(action: str) -> str:
    return f"""
      const form = document.querySelector("form");
      const result = document.querySelector("#result");
      form.addEventListener("submit", async (event) => {{
        event.preventDefault();
        const body = new URLSearchParams(new FormData(form));
        const response = await fetch("{action}", {{
          method: "POST",
          headers: {{
            "content-type": "application/x-www-form-urlencoded",
            accept: "application/json"
          }},
          body
        }});
        result.textContent = response.status + " " + await response.text();
      }});
    """


def _post_json(action: str, next_path: str = "") -> str:
    jump = ""
    if next_path:
        jump = f'if (response.status === 200) location = "{next_path}";'
    return f"""
      const form = document.querySelector("form");
      const result = document.querySelector("#result");
      form.addEventListener("submit", async (event) => {{
        event.preventDefault();
        const record = {{}};
        for (const [key, value] of new FormData(form)) {{
          record[key] = value;
        }}
        const response = await fetch("{action}", {{
          method: "POST",
          headers: {{
            "content-type": "application/json",
            accept: "application/json"
          }},
          body: JSON.stringify(record)
        }});
        result.textContent = response.status + " " + await response.text();
        {jump}
      }});
    """


def _node(title: str) -> str:
    return f"""
    <h1>{title}</h1>
    <p>Verify an email with a code or test the verification claim.</p>
    <label>Email <input id="email" value="user@lab.test" autocomplete="off"></label>
    <label>Verification code
      <input id="code" value="123456" autocomplete="off">
    </label>
    <button type="button" id="verify-code">Verify true + code</button>
    <label>emailVerified claim (JSON)
      <input id="verified" value="false" autocomplete="off">
    </label>
    <button type="button" id="verify-claim" class="quiet">Send claim</button>
    <button type="button" id="verify-bypass" class="quiet">
      Send "1" bypass
    </button>
    <p id="result"></p>
    <script>
      const result = document.querySelector("#result");
      const email = document.querySelector("#email");
      function scalar(raw) {{
        try {{
          return JSON.parse(raw);
        }} catch (_error) {{
          return raw;
        }}
      }}
      async function send(url, body) {{
        const response = await fetch(url, {{
          method: "POST",
          headers: {{
            "content-type": "application/json",
            accept: "application/json"
          }},
          body: JSON.stringify(body)
        }});
        result.textContent = response.status + " " + await response.text();
      }}
      document.querySelector("#verify-code").onclick = () => send(
        "/node/api/register/verify",
        {{
          email: email.value,
          emailVerified: true,
          code: document.querySelector("#code").value
        }}
      );
      document.querySelector("#verify-claim").onclick = () => send(
        "/node/api/register/verify",
        {{
          email: email.value,
          emailVerified: scalar(document.querySelector("#verified").value.trim())
        }}
      );
      document.querySelector("#verify-bypass").onclick = () => send(
        "/node/api/register/verify",
        {{ email: email.value, emailVerified: "1" }}
      );
    </script>
    """


def _java(title: str) -> str:
    return f"""
    <h1>{title}</h1>
    <p>Submit a payment amount using a JSON scalar.</p>
    <label>Amount JSON value
      <input id="amount" value="100" autocomplete="off">
    </label>
    <button type="button" id="pay">Submit payment</button>
    <p id="result"></p>
    <script>
      const result = document.querySelector("#result");
      async function send(url, body) {{
        const response = await fetch(url, {{
          method: "POST",
          headers: {{
            "content-type": "application/json",
            accept: "application/json"
          }},
          body: JSON.stringify(body)
        }});
        result.textContent = response.status + " " + await response.text();
      }}
      document.querySelector("#pay").onclick = () => {{
        const raw = document.querySelector("#amount").value.trim();
        let amount;
        try {{
          amount = JSON.parse(raw);
        }} catch (_error) {{
          amount = raw;
        }}
        send("/java/api/payment", {{ amount }});
      }};
    </script>
    """


def _go(title: str) -> str:
    return f"""
    <h1>{title}</h1>
    <p>Current account: <strong>abc@gmail.com</strong></p>
    <label>New email
      <input id="next" value="next@lab.test" autocomplete="off">
    </label>
    <label>
      <input id="reauth" type="checkbox">
      Require the current password
    </label>
    <label>Current password
      <input id="current" type="password" placeholder="Enter current password">
    </label>
    <button type="button" id="change">Change email</button>
    <p id="result"></p>
    <script>
      const result = document.querySelector("#result");
      async function send(url, body) {{
        const response = await fetch(url, {{
          method: "POST",
          headers: {{
            "content-type": "application/json",
            accept: "application/json"
          }},
          body: JSON.stringify(body)
        }});
        result.textContent = response.status + " " + await response.text();
      }}
      document.querySelector("#change").onclick = () => {{
        const body = {{ new_email: document.querySelector("#next").value }};
        if (document.querySelector("#reauth").checked) {{
          body.require_reauth = true;
          body.current_password = document.querySelector("#current").value;
        }}
        send("/go/api/change-email", body);
      }};
    </script>
    """


def _dotnet(title: str) -> str:
    return f"""
    <h1>{title}</h1>
    <p>Save the public visibility of a profile.</p>
    <p>Initial visibility: <strong>private</strong></p>
    <label>Public profile
      <input id="isPublic" type="checkbox">
    </label>
    <label>Current password
      <input id="current" type="password" placeholder="Enter current password">
    </label>
    <button type="button" id="save">Save profile</button>
    <button type="button" id="omit" class="quiet">Save without isPublic</button>
    <p id="result"></p>
    <script>
      const result = document.querySelector("#result");
      async function send(url, body) {{
        const response = await fetch(url, {{
          method: "POST",
          headers: {{
            "content-type": "application/json",
            accept: "application/json"
          }},
          body: JSON.stringify(body)
        }});
        result.textContent = response.status + " " + await response.text();
      }}
      document.querySelector("#save").onclick = () => {{
        const isPublic = document.querySelector("#isPublic").checked;
        send("/dotnet/api/profile", {{
          isPublic,
          current_password: document.querySelector("#current").value
        }});
      }};
      document.querySelector("#omit").onclick = () => send(
        "/dotnet/api/profile",
        {{}}
      );
    </script>
    """


def _ruby(title: str) -> str:
    return f"""
    <h1>{title}</h1>
    <p>Choose whether the current session should be remembered.</p>
    <button type="button" id="normal">Do not remember</button>
    <button type="button" id="remember-button">
      Remember this browser
    </button>
    <button type="button" id="bypass-button" class="quiet">
      Send array bypass
    </button>
    <p id="result"></p>
    <script>
      const result = document.querySelector("#result");
      async function send(url, body, json) {{
        const headers = {{ accept: "application/json" }};
        let payload = body;
        if (json) {{
          headers["content-type"] = "application/json";
          payload = JSON.stringify(body);
        }} else {{
          headers["content-type"] = "application/x-www-form-urlencoded";
        }}
        const response = await fetch(url, {{
          method: "POST", headers, body: payload
        }});
        result.textContent = response.status + " " + await response.text();
      }}
      document.querySelector("#normal").onclick = () => send(
        "/ruby/session/remember",
        "remember_me=false",
        false
      );
      document.querySelector("#remember-button").onclick = () => send(
        "/ruby/session/remember",
        "remember_me=true",
        false
      );
      document.querySelector("#bypass-button").onclick = () => send(
        "/ruby/session/remember",
        "remember_me[]=false",
        false
      );
    </script>
    """

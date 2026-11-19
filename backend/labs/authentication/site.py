"""Browser pages for the authentication lab.

A navigation that asks for text/html gets these pages. API clients that do
not ask for HTML still receive the plain-text lab responses.
"""

from __future__ import annotations

from fastapi import Request

_CSS = """
:root {
  --paper: #f3efe6;
  --ink: #241c14;
  --muted: #6d6256;
  --line: #ddd4c4;
  --card: #fffdf8;
  --pine: #243628;
  --rose: #8f3d4a;
  --rose-ink: #fff7f4;
  --ok: #1c2b24;
  --bad: #3a241c;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  color: var(--ink);
  background:
    radial-gradient(640px 240px at 100% -10%, #eadfce 0%, transparent 70%),
    var(--paper);
  font-family: "Segoe UI", sans-serif;
}
a { color: inherit; }
header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  padding: 18px 28px;
  background: var(--pine);
  color: var(--paper);
}
.brand { text-decoration: none; }
.brand p {
  margin: 0;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  font-size: 11px;
}
.brand strong {
  display: block;
  margin-top: 2px;
  font-family: Palatino, Georgia, serif;
  font-size: 26px;
  font-weight: 500;
}
nav { display: flex; flex-wrap: wrap; gap: 8px; }
nav a {
  text-decoration: none;
  padding: 7px 12px;
  border: 1px solid rgba(243, 239, 230, 0.35);
  border-radius: 999px;
  font-size: 14px;
}
nav a:hover { background: rgba(243, 239, 230, 0.12); }
main { width: min(760px, calc(100% - 32px)); margin: 28px auto 48px; }
.hero h1, .card h1 {
  margin: 0;
  font-family: Palatino, Georgia, serif;
  font-weight: 500;
  font-size: 36px;
  letter-spacing: -0.03em;
}
.lede { color: var(--muted); line-height: 1.5; }
.grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
.card, .tile {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 18px;
  padding: 18px;
}
.tile strong { display: block; margin-bottom: 6px; }
.tile span { color: var(--muted); font-size: 14px; }
form { display: grid; gap: 12px; margin-top: 18px; }
label { display: grid; gap: 6px; font-size: 14px; }
input {
  width: 100%;
  padding: 11px 12px;
  border: 1px solid var(--line);
  border-radius: 12px;
  background: #fff;
  color: var(--ink);
  font: inherit;
}
button, .button {
  justify-self: start;
  border: 0;
  border-radius: 999px;
  padding: 11px 16px;
  background: var(--rose);
  color: var(--rose-ink);
  font: inherit;
  text-decoration: none;
  cursor: pointer;
}
.notice {
  margin: 0;
  padding: 10px 12px;
  border-radius: 12px;
  background: #f6e7df;
  color: var(--bad);
}
.notice a { text-decoration: underline; }
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
@media (max-width: 720px) {
  .grid { grid-template-columns: 1fr; }
  .hero h1, .card h1 { font-size: 30px; }
}
"""

_SCRIPT = """
<script>
document.querySelectorAll("form[data-action]").forEach((form) => {
  const query = new URLSearchParams(location.search);
  const payment = form.querySelector("input[name=payment]");
  const paymentPreset = query.get("payment");
  if (paymentPreset && payment && !payment.value) payment.value = paymentPreset;
  const token = form.querySelector("input[name=token]");
  const tokenPreset = query.get("token");
  if (tokenPreset && token && !token.value) token.value = tokenPreset;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const notice = form.querySelector(".notice");
    const params = new URLSearchParams();
    for (const [key, value] of new FormData(form)) {
      if (form.dataset.omitEmpty === "true" && String(value) === "") continue;
      params.append(key, value);
    }
    const response = await fetch(form.dataset.action, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "accept": "text/plain"
      },
      body: params
    });
    const text = await response.text();
    if (response.ok && text.startsWith("reset ")) {
      const issued = text.slice(6).trim();
      notice.hidden = false;
      notice.textContent = "";
      notice.append(document.createTextNode("Reset token issued. "));
      const link = document.createElement("a");
      link.href = "/reset-password/complete?token=" + encodeURIComponent(issued);
      link.textContent = "Choose a new password";
      notice.append(link);
      return;
    }
    if (response.ok && text.startsWith("open ")) {
      const id = text.slice(5).trim();
      notice.hidden = false;
      notice.textContent = "";
      notice.append(document.createTextNode("Payment " + id + ". "));
      const link = document.createElement("a");
      link.href = "/pay/confirm?payment=" + encodeURIComponent(id);
      link.textContent = "Confirm this payment";
      notice.append(link);
      return;
    }
    if (response.ok && form.dataset.next) {
      const carried = params.get("payment");
      if (form.dataset.carry === "payment" && carried) {
        const target = form.dataset.next + "?payment=" + encodeURIComponent(carried);
        location.assign(target);
        return;
      }
      location.assign(form.dataset.next);
      return;
    }
    notice.hidden = false;
    notice.textContent = response.ok && form.dataset.success
      ? form.dataset.success
      : text;
  });
});
const logout = document.querySelector("#logout");
if (logout) {
  logout.addEventListener("click", async () => {
    await fetch("/logout", {method: "POST", headers: {accept: "text/plain"}});
    location.assign("/shop");
  });
}
</script>
"""


def wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "").lower()


def shop_page() -> str:
    return _page(
        "Pink Armor",
        """
        <section class="hero">
          <h1>Pink Armor</h1>
          <p class="lede">A small armory counter. Sign in to see your account,
          or ask the desk to reset a password.</p>
        </section>
        <section class="grid">
          <article class="tile">
            <strong>Field notebook</strong><span>$18.00</span>
          </article>
          <article class="tile">
            <strong>Canvas tote</strong><span>$24.00</span>
          </article>
          <article class="tile"><strong>Ink bottle</strong><span>$12.50</span></article>
        </section>
        """,
    )


def login_page() -> str:
    return _form(
        "Sign in",
        "Use the account name from the counter.",
        "/login",
        """
        <label>Username <input name="username" autocomplete="username" required></label>
        <label>Password
          <input name="password" type="password" autocomplete="current-password">
        </label>
        """,
        "Sign in",
        next_path="/account",
        omit_empty=True,
    )


def reset_request_page() -> str:
    return _page(
        "Reset password",
        """
        <section class="card">
          <h1>Reset form</h1>
          <p class="lede">This sends a normal form request and asks for a reset
          token. The reset line in the response is a local lab convenience so
          this page can open the next step. It is not a production reset
          message. An unknown username receives 400.</p>
          <form data-action="/reset-password">
            <p class="notice" hidden></p>
            <label>Username
              <input name="username" autocomplete="username" required>
            </label>
            <button type="submit">Send reset</button>
          </form>
        </section>
        <section class="card">
          <h1>Mismatch</h1>
          <p class="lede">A form header with a JSON body is not this button.
          Open the lab console scenario Content-Type mismatch, or change the
          header and body in Burp Repeater.</p>
        </section>
        """,
    )


def reset_complete_page() -> str:
    return _form(
        "Choose a new password",
        "Finish the reset for an account.",
        "/reset-password/complete",
        """
        <label>Username <input name="username" autocomplete="username" required></label>
        <label>Token <input name="token" autocomplete="one-time-code"></label>
        <label>New password <input name="new_password" type="password" required></label>
        """,
        "Update password",
        success="Password updated. Return to sign in.",
    )


def account_page(username: str) -> str:
    safe = _escape(username)
    return _page(
        "Account",
        f"""
        <section class="card">
          <h1>Hello, {safe}</h1>
          <p class="lede">This is the counter account for {safe}.</p>
          <div class="row">
            <button id="logout" type="button">Log out</button>
            <a class="button" href="/pay">Pay</a>
          </div>
        </section>
        """,
    )


def admin_page() -> str:
    return _form(
        "Admin desk",
        "The desk stays closed unless the counter lets you through.",
        "/admin",
        "",
        "Enter admin desk",
        success="Admin desk is open.",
    )


def pay_page() -> str:
    return _form(
        "Open a payment",
        "Start a counter payment. The reply names the payment.",
        "/pay",
        '<label>Amount <input name="amount" required></label>',
        "Open payment",
    )


def pay_confirm_page() -> str:
    return _form(
        "Confirm payment",
        "Confirm a payment that belongs to the signed-in account.",
        "/pay/confirm",
        '<label>Payment <input name="payment" required></label>',
        "Confirm",
        next_path="/pay/capture",
        carry_payment=True,
    )


def pay_capture_page() -> str:
    return _form(
        "Capture payment",
        "Capture a payment after it has been confirmed.",
        "/pay/capture",
        '<label>Payment <input name="payment" required></label>',
        "Capture",
        success="Payment captured.",
    )


def _form(
    title: str,
    lede: str,
    action: str,
    fields: str,
    submit: str,
    *,
    next_path: str = "",
    success: str = "",
    omit_empty: bool = False,
    carry_payment: bool = False,
) -> str:
    next_attr = f' data-next="{next_path}"' if next_path else ""
    success_attr = f' data-success="{_escape(success)}"' if success else ""
    omit_attr = ' data-omit-empty="true"' if omit_empty else ""
    carry_attr = ' data-carry="payment"' if carry_payment else ""
    return _page(
        title,
        f"""
        <section class="card">
          <h1>{title}</h1>
          <p class="lede">{lede}</p>
          <form data-action="{action}"{next_attr}{success_attr}{omit_attr}{carry_attr}>
            <p class="notice" hidden></p>
            {fields}
            <button type="submit">{submit}</button>
          </form>
        </section>
        """,
    )


def _page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} · Pink Armor</title>
  <style>{_CSS}</style>
</head>
<body>
  <header>
    <a class="brand" href="/shop"><p>General store</p><strong>Pink Armor</strong></a>
    <nav>
      <a href="/shop">Shop</a>
      <a href="/login">Login</a>
      <a href="/account">Account</a>
      <a href="/admin">Admin</a>
      <a href="/pay">Pay</a>
      <a href="/reset-password">Reset</a>
    </nav>
  </header>
  <main>{body}</main>
  {_SCRIPT}
</body>
</html>
"""


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )

"""Offline, accessible, zero-dependency HTML renderers for user 2FA onboarding.

Produces self-contained HTML5 pages for:
1. New-account 2FA setup (3-step guide, inline offline SVG QR code, grouped
   manual entry key, accessible numeric OTP input, optional CSRF hidden field).
2. One-time recovery codes confirmation screen (printable grid, copy-all button,
   clear single-display warning).

Makes zero external network calls, emits zero CDN/external URLs, escapes all
dynamic text with ``html.escape`` (CWE-79), and validates form/link targets to
reject ``javascript:``, ``data:``, and protocol-relative URLs.
"""

from __future__ import annotations

from html import escape
from typing import Sequence

from .otp import _reject_control_chars
from .service import EnrollmentChallenge

_MAX_TEXT_LEN = 256
_MAX_URL_LEN = 512


def _validate_safe_target(url: str, field_name: str) -> str:
    """Allow only safe relative paths (e.g. ``/2fa/confirm``) or same-origin paths."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{field_name} must be a non-empty path")
    if len(url) > _MAX_URL_LEN:
        raise ValueError(f"{field_name} exceeds maximum length of {_MAX_URL_LEN}")
    _reject_control_chars(url, field_name)
    cleaned = url.strip()
    lower = cleaned.lower()
    if lower.startswith(("javascript:", "data:", "vbscript:", "http://", "https://", "//")):
        raise ValueError(
            f"{field_name} must be a relative same-origin path (starting with '/'); got {url!r}"
        )
    if not cleaned.startswith("/"):
        raise ValueError(f"{field_name} must start with '/' to prevent open redirects")
    return cleaned


def _validate_text(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if len(value) > _MAX_TEXT_LEN:
        raise ValueError(f"{field_name} exceeds maximum length of {_MAX_TEXT_LEN}")
    _reject_control_chars(value, field_name)
    return value


_BASE_STYLES = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
  background: #f5f7fa;
  color: #111827;
}
.card {
  max-width: 520px;
  margin: 0 auto;
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 12px;
  padding: 28px 24px;
  box-shadow: 0 2px 10px rgba(0, 0, 0, 0.04);
}
h1 { margin: 0 0 8px; font-size: 1.4rem; }
.subtitle { margin: 0 0 20px; color: #4b5563; font-size: 0.95rem; }
.step {
  margin: 18px 0;
  padding-top: 14px;
  border-top: 1px solid #f0f2f5;
}
.step-title {
  margin: 0 0 8px;
  font-size: 0.95rem;
  font-weight: 600;
}
.qr-wrap {
  display: flex;
  justify-content: center;
  padding: 12px;
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 8px;
  margin: 10px 0;
}
.qr-wrap svg { max-width: 240px; height: auto; display: block; }
details.manual { margin-top: 10px; font-size: 0.9rem; }
details.manual summary { cursor: pointer; color: #1d4ed8; font-weight: 500; }
.key-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-top: 8px;
  padding: 10px 12px;
  background: #f3f4f6;
  border-radius: 6px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.9rem;
  word-break: break-word;
}
.alert-error {
  padding: 10px 12px;
  margin: 0 0 16px;
  border-radius: 8px;
  background: #fef2f2;
  border: 1px solid #fecaca;
  color: #991b1b;
  font-size: 0.9rem;
}
.alert-warn {
  padding: 12px 14px;
  margin: 0 0 18px;
  border-radius: 8px;
  background: #fffbeb;
  border: 1px solid #fde68a;
  color: #92400e;
  font-size: 0.9rem;
}
label { display: block; font-size: 0.9rem; font-weight: 600; margin-bottom: 6px; }
input[type="text"] {
  width: 100%;
  padding: 10px 12px;
  font-size: 1.15rem;
  letter-spacing: 0.18em;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  border: 1px solid #d1d5db;
  border-radius: 8px;
  margin-bottom: 14px;
}
.btn {
  display: inline-block;
  padding: 10px 16px;
  font-size: 0.95rem;
  font-weight: 600;
  border-radius: 8px;
  border: 1px solid transparent;
  cursor: pointer;
  text-decoration: none;
}
.btn-primary { width: 100%; background: #1d4ed8; color: #ffffff; text-align: center; }
.btn-primary:hover { background: #1e40af; }
.btn-secondary { background: #ffffff; color: #111827; border-color: #d1d5db; }
.btn-secondary:hover { background: #f9fafb; }
.btn-sm { padding: 6px 10px; font-size: 0.82rem; white-space: nowrap; }
.actions { display: flex; gap: 10px; flex-wrap: wrap; margin: 16px 0; }
.codes-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  list-style: none;
  padding: 0;
  margin: 14px 0;
}
.codes-grid li {
  padding: 10px;
  background: #f3f4f6;
  border: 1px solid #e5e7eb;
  border-radius: 6px;
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.95rem;
  font-weight: 600;
}
.hint { font-size: 0.85rem; color: #6b7280; margin: 6px 0 0; }
@media (prefers-color-scheme: dark) {
  body { background: #0f172a; color: #f8fafc; }
  .card { background: #1e293b; border-color: #334155; }
  .subtitle, .hint { color: #cbd5e1; }
  .step { border-color: #334155; }
  .key-box, .codes-grid li { background: #0f172a; border-color: #334155; color: #f8fafc; }
  input[type="text"] { background: #0f172a; color: #f8fafc; border-color: #475569; }
  .btn-secondary { background: #0f172a; color: #f8fafc; border-color: #475569; }
}
@media print {
  body { background: #ffffff; color: #000000; padding: 0; }
  .card { box-shadow: none; border: none; max-width: 100%; }
  .no-print { display: none !important; }
}
""".strip()


def render_enrollment_html(
    challenge: EnrollmentChallenge,
    *,
    confirm_action: str,
    code_field_name: str = "code",
    digits: int = 6,
    error_message: str | None = None,
    csrf_field_name: str | None = None,
    csrf_token: str | None = None,
    title: str = "Set Up Two-Factor Authentication",
    app_name: str | None = None,
) -> str:
    """Render a self-contained, accessible 3-step HTML page for new-account 2FA setup.

    Serve this response with ``Cache-Control: no-store, max-age=0``.
    """
    action = _validate_safe_target(confirm_action, "confirm_action")
    field_name = _validate_text(code_field_name, "code_field_name").strip()
    if not field_name:
        raise ValueError("code_field_name must not be empty")
    if isinstance(digits, bool) or not isinstance(digits, int) or digits not in (6, 7, 8):
        raise ValueError(f"digits must be 6, 7, or 8; got {digits!r}")

    safe_title = escape(_validate_text(title, "title"), quote=True)
    safe_action = escape(action, quote=True)
    safe_field = escape(field_name, quote=True)
    safe_key = escape(challenge.formatted_secret, quote=True)

    subtitle_text = (
        f"Protect your {app_name} account with an authenticator app."
        if app_name
        else "Protect your account with an authenticator app."
    )
    safe_subtitle = escape(_validate_text(subtitle_text, "app_name"), quote=True)

    error_html = ""
    if error_message:
        safe_err = escape(_validate_text(error_message, "error_message"), quote=True)
        error_html = f'<div class="alert-error" role="alert">{safe_err}</div>'

    csrf_html = ""
    if csrf_field_name is not None and csrf_token is not None:
        safe_csrf_name = escape(_validate_text(csrf_field_name, "csrf_field_name"), quote=True)
        safe_csrf_val = escape(_validate_text(csrf_token, "csrf_token"), quote=True)
        csrf_html = f'<input type="hidden" name="{safe_csrf_name}" value="{safe_csrf_val}">'

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title}</title>
  <style>{_BASE_STYLES}</style>
</head>
<body>
  <main class="card">
    <h1>{safe_title}</h1>
    <p class="subtitle">{safe_subtitle}</p>
    {error_html}
    <section class="step">
      <p class="step-title">Step 1: Open your authenticator app</p>
      <p class="hint">Works with Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Apple Passwords, and Authy.</p>
    </section>
    <section class="step">
      <p class="step-title">Step 2: Scan this QR code</p>
      <div class="qr-wrap">{challenge.qr_svg}</div>
      <details class="manual">
        <summary>Can&rsquo;t scan the QR code? Enter the setup key manually</summary>
        <div class="key-box">
          <code id="manual-key">{safe_key}</code>
          <button type="button" class="btn btn-secondary btn-sm" id="copy-key-btn">Copy</button>
        </div>
      </details>
    </section>
    <section class="step">
      <p class="step-title">Step 3: Enter the {digits}-digit code to activate</p>
      <form method="post" action="{safe_action}" autocomplete="off">
        {csrf_html}
        <label for="totp-code">Verification code</label>
        <input id="totp-code" name="{safe_field}" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{{{digits},{digits + 2}}}" maxlength="{digits + 2}" placeholder="{"0" * digits}" required autofocus>
        <button type="submit" class="btn btn-primary">Verify &amp; Activate 2FA</button>
      </form>
      <p class="hint">Two-factor authentication is not active until this code is verified.</p>
    </section>
  </main>
  <script>
    (function () {{
      var btn = document.getElementById("copy-key-btn");
      var keyEl = document.getElementById("manual-key");
      if (btn && keyEl && navigator.clipboard) {{
        btn.addEventListener("click", function () {{
          navigator.clipboard.writeText(keyEl.textContent.replace(/\\s+/g, "")).then(function () {{
            btn.textContent = "Copied";
            setTimeout(function () {{ btn.textContent = "Copy"; }}, 1800);
          }});
        }});
      }}
    }})();
  </script>
</body>
</html>"""


def render_recovery_codes_html(
    recovery_codes: Sequence[str],
    *,
    continue_url: str = "/",
    continue_label: str = "I Have Saved These Codes — Continue",
    title: str = "Save Your Recovery Codes",
    app_name: str | None = None,
) -> str:
    """Render a printable, offline one-time recovery codes screen after activation.

    Serve this response with ``Cache-Control: no-store, max-age=0``.
    """
    if not recovery_codes:
        raise ValueError("recovery_codes must not be empty")
    safe_continue = escape(_validate_safe_target(continue_url, "continue_url"), quote=True)
    safe_continue_label = escape(_validate_text(continue_label, "continue_label"), quote=True)
    safe_title = escape(_validate_text(title, "title"), quote=True)

    subtitle_text = (
        f"Two-factor authentication is now active on your {app_name} account."
        if app_name
        else "Two-factor authentication is now active on your account."
    )
    safe_subtitle = escape(_validate_text(subtitle_text, "app_name"), quote=True)

    code_items: list[str] = []
    for code in recovery_codes:
        safe_code = escape(_validate_text(code, "recovery_code"), quote=True)
        code_items.append(f"<li>{safe_code}</li>")
    items_html = "\n      ".join(code_items)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title}</title>
  <style>{_BASE_STYLES}</style>
</head>
<body>
  <main class="card">
    <h1>{safe_title}</h1>
    <p class="subtitle">{safe_subtitle}</p>
    <div class="alert-warn" role="alert">
      <strong>Shown once only:</strong> Save these single-use recovery codes in a password manager or print them now. Each code works once if you lose access to your authenticator app.
    </div>
    <ul class="codes-grid" id="recovery-codes">
      {items_html}
    </ul>
    <div class="actions no-print">
      <button type="button" class="btn btn-secondary" id="copy-codes-btn">Copy all codes</button>
      <button type="button" class="btn btn-secondary" onclick="window.print()">Print codes</button>
    </div>
    <a class="btn btn-primary no-print" href="{safe_continue}">{safe_continue_label}</a>
  </main>
  <script>
    (function () {{
      var btn = document.getElementById("copy-codes-btn");
      var list = document.getElementById("recovery-codes");
      if (btn && list && navigator.clipboard) {{
        btn.addEventListener("click", function () {{
          var text = Array.prototype.map.call(list.querySelectorAll("li"), function (li) {{
            return li.textContent.trim();
          }}).join("\\n");
          navigator.clipboard.writeText(text).then(function () {{
            btn.textContent = "Copied all codes";
            setTimeout(function () {{ btn.textContent = "Copy all codes"; }}, 1800);
          }});
        }});
      }}
    }})();
  </script>
</body>
</html>"""

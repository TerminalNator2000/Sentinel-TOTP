"""Zero-dependency local onboarding demo for Sentinel TOTP (stdlib http.server).

Run with:
    python examples/quickstart_demo.py

Then open http://127.0.0.1:8000 in your browser to create a new user account,
scan the offline SVG QR code with your authenticator app, confirm activation,
view/print your recovery codes, and test login + recovery end-to-end.
"""

from __future__ import annotations

from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote

from sentinel_totp import (
    AlreadyEnrolledError,
    EnrollmentChallenge,
    InMemorySecretStore,
    TotpService,
    VerifyReason,
    render_enrollment_html,
    render_recovery_codes_html,
)

store = InMemorySecretStore()
totp = TotpService(store, issuer="SentinelDemo")
_pending_challenges: dict[str, EnrollmentChallenge] = {}

_HOME_STYLE = """
body{margin:0;padding:24px 16px;font-family:system-ui,sans-serif;background:#f5f7fa;color:#111827}
.card{max-width:520px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:28px 24px}
label{display:block;font-size:.9rem;font-weight:600;margin:12px 0 6px}
input{width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;box-sizing:border-box}
button{width:100%;margin-top:14px;padding:10px 16px;background:#1d4ed8;color:#fff;border:0;border-radius:8px;font-weight:600;cursor:pointer}
.msg{padding:10px 12px;margin:12px 0;border-radius:8px;background:#eff6ff;border:1px solid #bfdbfe;color:#1e3a8a}
.err{background:#fef2f2;border-color:#fecaca;color:#991b1b}
hr{border:0;border-top:1px solid #e5e7eb;margin:22px 0}
""".strip()


def _render_home(message: str = "", error: str = "") -> str:
    msg_html = f'<div class="msg">{escape(message)}</div>' if message else ""
    err_html = f'<div class="msg err">{escape(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel TOTP — New Account Setup Demo</title><style>{_HOME_STYLE}</style></head>
<body><main class="card">
  <h1>Sentinel TOTP — Account Setup</h1>
  {msg_html}{err_html}
  <form method="post" action="/setup">
    <h2>1. Set up a new user account</h2>
    <label for="acct">Email or username</label>
    <input id="acct" name="account" placeholder="alice@example.com" required>
    <button type="submit">Start 2FA Setup</button>
  </form>
  <hr>
  <form method="post" action="/verify">
    <h2>2. Test login or recovery code</h2>
    <label for="v-acct">Account</label>
    <input id="v-acct" name="account" placeholder="alice@example.com" required>
    <label for="v-code">6-digit authenticator code or recovery code</label>
    <input id="v-code" name="code" placeholder="123456 or XXXX-XXXX-XXXX" required>
    <button type="submit">Verify Code</button>
  </form>
</main></body></html>"""


class _DemoHandler(BaseHTTPRequestHandler):
    def _send_html(self, html: str, status: int = 200) -> None:
        data = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 8192)).decode("utf-8", errors="replace")
        return {k: v[0] for k, v in parse_qs(raw).items() if v}

    def do_GET(self) -> None:  # noqa: N802
        self._send_html(_render_home())

    def do_POST(self) -> None:  # noqa: N802
        form = self._read_form()
        if self.path == "/setup":
            acct = form.get("account", "").strip()
            if not acct:
                self._send_html(_render_home(error="Please enter an email or username."), 400)
                return
            try:
                challenge = totp.begin_enrollment(acct, account_name=acct)
            except AlreadyEnrolledError:
                self._send_html(_render_home(error=f"{acct} already has 2FA enabled."), 409)
                return
            except ValueError as exc:
                self._send_html(_render_home(error=str(exc)), 400)
                return
            _pending_challenges[acct] = challenge
            html = render_enrollment_html(
                challenge,
                confirm_action=f"/confirm?account={quote(acct, safe='')}",
                digits=totp.digits,
                app_name="SentinelDemo",
            )
            self._send_html(html)
            return

        if self.path.startswith("/confirm?account="):
            acct = parse_qs(self.path.split("?", 1)[1]).get("account", [""])[0]
            code = form.get("code", "")
            result = totp.confirm_enrollment(acct, code)
            if not result:
                challenge = _pending_challenges.get(acct)
                if challenge is None or result.reason == VerifyReason.EXPIRED:
                    self._send_html(_render_home(error="Setup expired. Please start again."), 400)
                    return
                msg = (
                    "Too many failed attempts. Please wait before trying again."
                    if result.reason == VerifyReason.LOCKED
                    else "That code did not match. Check the current code in your authenticator app and try again."
                )
                html = render_enrollment_html(
                    challenge,
                    confirm_action=f"/confirm?account={quote(acct, safe='')}",
                    digits=totp.digits,
                    error_message=msg,
                    app_name="SentinelDemo",
                )
                self._send_html(html, 429 if result.reason == VerifyReason.LOCKED else 400)
                return
            _pending_challenges.pop(acct, None)
            html = render_recovery_codes_html(
                result.recovery_codes,
                continue_url="/",
                app_name="SentinelDemo",
            )
            self._send_html(html)
            return

        if self.path == "/verify":
            acct = form.get("account", "").strip()
            code = form.get("code", "").strip()
            res = totp.verify_detailed(acct, code)
            if res:
                self._send_html(_render_home(message=f"Verified live TOTP code for {acct}."))
                return
            if res.reason == VerifyReason.REPLAYED:
                self._send_html(_render_home(error="That code was already used. Wait for the next code."), 401)
                return
            if res.reason == VerifyReason.LOCKED:
                self._send_html(_render_home(error="Account temporarily locked due to failed attempts."), 429)
                return
            rec = totp.verify_recovery_detailed(acct, code)
            if rec:
                rem = totp.remaining_recovery_codes(acct)
                self._send_html(_render_home(message=f"Verified one-time recovery code for {acct} ({rem} remaining)."))
                return
            self._send_html(_render_home(error=f"Invalid code for {acct} ({res.reason.value})."), 401)
            return

        self._send_html(_render_home(error="Not found."), 404)


def main() -> None:
    server = HTTPServer(("127.0.0.1", 8000), _DemoHandler)
    print("Sentinel TOTP onboarding demo running at http://127.0.0.1:8000 (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

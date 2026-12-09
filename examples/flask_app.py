"""Production-hardened minimal Flask adapter for Sentinel TOTP.

Uses ``render_enrollment_html`` and ``render_recovery_codes_html`` for a clean,
offline 3-step user onboarding flow with ``Cache-Control: no-store``, optional
AES-256-GCM at-rest encryption (``TOTP_AES256_KEY_HEX``), and ``429`` lockouts.
"""

from __future__ import annotations

import os
from urllib.parse import quote

from flask import Flask, jsonify, make_response, request

from sentinel_totp import (
    AesGcmSecretCipher,
    AlreadyEnrolledError,
    EncryptingSecretStore,
    SQLiteSecretStore,
    SecretStore,
    TotpService,
    VerifyReason,
    render_enrollment_html,
    render_recovery_codes_html,
)

app = Flask(__name__)


def _build_store() -> SecretStore:
    base: SecretStore = SQLiteSecretStore("totp_demo.sqlite3")
    key_hex = os.environ.get("TOTP_AES256_KEY_HEX")
    if key_hex:
        cipher = AesGcmSecretCipher({"k1": bytes.fromhex(key_hex)}, active_key_id="k1")
        return EncryptingSecretStore(base, cipher)
    return base


totp = TotpService(_build_store(), issuer="ExampleApp")
_NO_STORE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"}


@app.get("/2fa/enroll/<user_id>")
def enroll_page(user_id: str):
    """Render the guided 3-step enrollment page (require authenticated session in prod)."""
    try:
        challenge = totp.begin_enrollment(user_id, account_name=f"{user_id}@example.com")
    except AlreadyEnrolledError:
        return ("Already enrolled. Reset 2FA before enrolling again.", 409)

    html = render_enrollment_html(
        challenge,
        confirm_action=f"/2fa/enroll/{quote(user_id, safe='')}/confirm",
        digits=totp.digits,
        app_name="ExampleApp",
    )
    return html, 200, {"Content-Type": "text/html; charset=utf-8", **_NO_STORE}


@app.post("/2fa/enroll/<user_id>/confirm")
def confirm_enrollment(user_id: str):
    """Activate 2FA after live verification and display recovery codes once (no-store)."""
    is_json = request.is_json
    code = (request.get_json(silent=True) or {}).get("code", "") if is_json else request.form.get("code", "")
    result = totp.confirm_enrollment(user_id, code)
    if not result:
        status = 429 if result.reason == VerifyReason.LOCKED else 400
        return jsonify({"activated": False, "reason": result.reason.value}), status
    if is_json:
        resp = make_response(jsonify({"activated": True, "recovery_codes": list(result.recovery_codes)}), 200)
    else:
        html = render_recovery_codes_html(result.recovery_codes, continue_url="/", app_name="ExampleApp")
        resp = make_response(html, 200)
        resp.headers["Content-Type"] = "text/html; charset=utf-8"
    resp.headers.update(_NO_STORE)
    return resp


@app.post("/2fa/challenge/<user_id>")
def verify_challenge(user_id: str):
    """Verify a login TOTP code with lockout status handling."""
    payload = request.get_json(silent=True) or {}
    code = payload.get("code") or request.form.get("code", "")
    res = totp.verify_detailed(user_id, code)
    if not res:
        status = 429 if res.reason == VerifyReason.LOCKED else 401
        return jsonify({"verified": False, "reason": res.reason.value}), status
    return jsonify({"verified": True}), 200


@app.post("/2fa/recovery/<user_id>")
def verify_recovery(user_id: str):
    """Verify and consume a one-time recovery code with lockout status handling."""
    payload = request.get_json(silent=True) or {}
    code = payload.get("code") or request.form.get("code", "")
    res = totp.verify_recovery_detailed(user_id, code)
    if not res:
        status = 429 if res.reason == VerifyReason.LOCKED else 401
        return jsonify({"verified": False, "reason": res.reason.value}), status
    return jsonify(
        {"verified": True, "remaining_codes": totp.remaining_recovery_codes(user_id)}
    ), 200


if __name__ == "__main__":
    app.run(debug=False)

"""Production-hardened minimal FastAPI adapter for Sentinel TOTP.

Uses ``render_enrollment_html`` and ``render_recovery_codes_html`` for a clean,
offline 3-step user onboarding flow with ``Cache-Control: no-store``, optional
AES-256-GCM at-rest encryption (``TOTP_AES256_KEY_HEX``), and ``429`` lockouts.
"""

from __future__ import annotations

import os
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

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

app = FastAPI(title="Sentinel TOTP FastAPI Example")
_NO_STORE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"}


def _build_store() -> SecretStore:
    base: SecretStore = SQLiteSecretStore("totp_demo.sqlite3")
    key_hex = os.environ.get("TOTP_AES256_KEY_HEX")
    if key_hex:
        cipher = AesGcmSecretCipher({"k1": bytes.fromhex(key_hex)}, active_key_id="k1")
        return EncryptingSecretStore(base, cipher)
    return base


totp = TotpService(_build_store(), issuer="ExampleApp")


class CodePayload(BaseModel):
    code: str


@app.get("/2fa/enroll/{user_id}", response_class=HTMLResponse)
def enroll_page(user_id: str) -> HTMLResponse:
    """Render the guided 3-step enrollment page with no-store headers."""
    try:
        challenge = totp.begin_enrollment(user_id, account_name=f"{user_id}@example.com")
    except AlreadyEnrolledError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    html = render_enrollment_html(
        challenge,
        confirm_action=f"/2fa/enroll/{quote(user_id, safe='')}/confirm",
        digits=totp.digits,
        app_name="ExampleApp",
    )
    return HTMLResponse(content=html, headers=_NO_STORE)


@app.post("/2fa/enroll/{user_id}/confirm", response_class=HTMLResponse)
def confirm_enrollment(user_id: str, code: str = Form(...)) -> HTMLResponse:
    """Activate 2FA after live verification and render printable recovery codes once."""
    result = totp.confirm_enrollment(user_id, code)
    if not result:
        status = 429 if result.reason == VerifyReason.LOCKED else 400
        raise HTTPException(status_code=status, detail=result.reason.value)
    html = render_recovery_codes_html(result.recovery_codes, continue_url="/", app_name="ExampleApp")
    return HTMLResponse(content=html, headers=_NO_STORE)


@app.post("/2fa/challenge/{user_id}")
def verify_challenge(user_id: str, payload: CodePayload) -> dict[str, bool]:
    """Verify a login TOTP code with lockout 429 handling."""
    res = totp.verify_detailed(user_id, payload.code)
    if not res:
        status = 429 if res.reason == VerifyReason.LOCKED else 401
        raise HTTPException(status_code=status, detail=res.reason.value)
    return {"verified": True}


@app.post("/2fa/recovery/{user_id}")
def verify_recovery(user_id: str, payload: CodePayload) -> dict[str, object]:
    """Verify and consume a one-time recovery code with lockout 429 handling."""
    res = totp.verify_recovery_detailed(user_id, payload.code)
    if not res:
        status = 429 if res.reason == VerifyReason.LOCKED else 401
        raise HTTPException(status_code=status, detail=res.reason.value)
    return {
        "verified": True,
        "remaining_codes": totp.remaining_recovery_codes(user_id),
    }

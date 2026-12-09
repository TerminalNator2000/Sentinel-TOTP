"""Production-hardened minimal Django views and URL patterns for Sentinel TOTP.

Uses ``render_enrollment_html`` (with Django CSRF token integration) and
``render_recovery_codes_html`` for a clean, offline 3-step onboarding flow.
"""

from __future__ import annotations

import json
import os
from urllib.parse import quote

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.middleware.csrf import get_token
from django.urls import path
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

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


def _build_store() -> SecretStore:
    base: SecretStore = SQLiteSecretStore("totp_demo.sqlite3")
    key_hex = os.environ.get("TOTP_AES256_KEY_HEX")
    if key_hex:
        cipher = AesGcmSecretCipher({"k1": bytes.fromhex(key_hex)}, active_key_id="k1")
        return EncryptingSecretStore(base, cipher)
    return base


totp = TotpService(_build_store(), issuer="ExampleApp")


def _extract_code(request: HttpRequest) -> str:
    if request.content_type == "application/json":
        try:
            body = json.loads(request.body.decode("utf-8") or "{}")
            return str(body.get("code", ""))
        except ValueError:
            return ""
    return str(request.POST.get("code", ""))


@never_cache
@require_GET
def enroll_page(request: HttpRequest, user_id: str) -> HttpResponse:
    """Render the guided 3-step enrollment page (protect with @login_required in prod)."""
    try:
        challenge = totp.begin_enrollment(user_id, account_name=f"{user_id}@example.com")
    except AlreadyEnrolledError:
        return HttpResponse("Already enrolled.", status=409)

    html = render_enrollment_html(
        challenge,
        confirm_action=f"/2fa/enroll/{quote(user_id, safe='')}/confirm/",
        digits=totp.digits,
        csrf_field_name="csrfmiddlewaretoken",
        csrf_token=get_token(request),
        app_name="ExampleApp",
    )
    resp = HttpResponse(html, content_type="text/html; charset=utf-8")
    resp["Cache-Control"] = "no-store, max-age=0"
    return resp


@never_cache
@require_POST
def confirm_enrollment(request: HttpRequest, user_id: str) -> HttpResponse:
    """Activate 2FA after live verification and display recovery codes once (no-store)."""
    result = totp.confirm_enrollment(user_id, _extract_code(request))
    if not result:
        status = 429 if result.reason == VerifyReason.LOCKED else 400
        return JsonResponse({"activated": False, "reason": result.reason.value}, status=status)
    if request.content_type == "application/json":
        resp: HttpResponse = JsonResponse(
            {"activated": True, "recovery_codes": list(result.recovery_codes)}, status=200
        )
    else:
        html = render_recovery_codes_html(result.recovery_codes, continue_url="/", app_name="ExampleApp")
        resp = HttpResponse(html, content_type="text/html; charset=utf-8")
    resp["Cache-Control"] = "no-store, max-age=0"
    return resp


@require_POST
def verify_challenge(request: HttpRequest, user_id: str) -> JsonResponse:
    """Verify a login TOTP code with lockout 429 handling."""
    res = totp.verify_detailed(user_id, _extract_code(request))
    if not res:
        status = 429 if res.reason == VerifyReason.LOCKED else 401
        return JsonResponse({"verified": False, "reason": res.reason.value}, status=status)
    return JsonResponse({"verified": True}, status=200)


@require_POST
def verify_recovery(request: HttpRequest, user_id: str) -> JsonResponse:
    """Verify and consume a one-time recovery code with lockout 429 handling."""
    res = totp.verify_recovery_detailed(user_id, _extract_code(request))
    if not res:
        status = 429 if res.reason == VerifyReason.LOCKED else 401
        return JsonResponse({"verified": False, "reason": res.reason.value}, status=status)
    return JsonResponse(
        {"verified": True, "remaining_codes": totp.remaining_recovery_codes(user_id)}, status=200
    )


urlpatterns = [
    path("enroll/<str:user_id>/", enroll_page, name="totp-enroll"),
    path("enroll/<str:user_id>/confirm/", confirm_enrollment, name="totp-confirm"),
    path("challenge/<str:user_id>/", verify_challenge, name="totp-challenge"),
    path("recovery/<str:user_id>/", verify_recovery, name="totp-recovery"),
]

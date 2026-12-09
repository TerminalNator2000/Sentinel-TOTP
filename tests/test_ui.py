"""Tests for manual-key formatting and offline onboarding HTML UI renderers."""

from __future__ import annotations

import unittest

from sentinel_totp import (
    InMemorySecretStore,
    TotpService,
    decode_secret,
    format_secret_manual,
    generate_secret,
    render_enrollment_html,
    render_recovery_codes_html,
    totp,
)


class TestOnboardingUiAndManualKey(unittest.TestCase):
    """Verify grouped manual keys, offline HTML onboarding, XSS escaping, and URL safety."""

    def test_format_secret_manual_and_challenge_property(self) -> None:
        secret = generate_secret()
        grouped = format_secret_manual(secret)
        self.assertEqual(grouped.replace(" ", ""), secret)
        self.assertEqual(decode_secret(grouped), decode_secret(secret))
        self.assertTrue(all(len(part) == 4 for part in grouped.split(" ")))

        svc = TotpService(InMemorySecretStore(), issuer="UiDemo")
        ch = svc.begin_enrollment("alice@example.com")
        self.assertEqual(ch.formatted_secret.replace(" ", ""), ch.secret)
        # Repr must still redact both raw and formatted secrets
        self.assertNotIn(ch.secret, repr(ch))
        self.assertNotIn(ch.formatted_secret, repr(ch))

    def test_render_enrollment_html_is_offline_accessible_and_complete(self) -> None:
        svc = TotpService(InMemorySecretStore(), issuer="UiDemo")
        ch = svc.begin_enrollment("alice@example.com")
        html = render_enrollment_html(
            ch,
            confirm_action="/2fa/confirm",
            digits=6,
            error_message="Code did not match.",
            csrf_field_name="csrf_token",
            csrf_token="tok-123",
            app_name="Acme Portal",
        )

        self.assertIn("<!doctype html>", html.lower())
        self.assertIn(ch.qr_svg, html)
        self.assertIn(ch.formatted_secret, html)
        self.assertIn('action="/2fa/confirm"', html)
        self.assertIn('autocomplete="one-time-code"', html)
        self.assertIn('inputmode="numeric"', html)
        self.assertIn('name="csrf_token" value="tok-123"', html)
        self.assertIn("Code did not match.", html)
        self.assertIn("Acme Portal", html)

        # Zero external URLs, CDNs, stylesheets, or remote scripts
        lower = html.lower()
        for forbidden in ("https://", "<link", "<img", "src=", "url("):
            self.assertNotIn(forbidden, lower)
        without_xmlns = html.replace('xmlns="http://www.w3.org/2000/svg"', "")
        self.assertNotIn("http://", without_xmlns.lower())

    def test_render_recovery_codes_html_is_offline_and_renders_all_codes(self) -> None:
        svc = TotpService(
            InMemorySecretStore(),
            issuer="UiDemo",
            recovery_kdf="scrypt",
            recovery_scrypt_n=16384,
        )
        ch = svc.begin_enrollment("bob@example.com")
        conf = svc.confirm_enrollment("bob@example.com", totp(ch.secret))
        self.assertTrue(conf)

        html = render_recovery_codes_html(
            conf.recovery_codes,
            continue_url="/dashboard",
            app_name="Acme Portal",
        )
        for rc in conf.recovery_codes:
            self.assertIn(f"<li>{rc}</li>", html)
        self.assertIn('href="/dashboard"', html)
        self.assertIn("window.print()", html)
        self.assertNotIn("https://", html.lower())
        self.assertNotIn("http://", html.lower())

    def test_ui_escapes_xss_and_rejects_unsafe_urls(self) -> None:
        svc = TotpService(InMemorySecretStore(), issuer="UiDemo")
        ch = svc.begin_enrollment("carol@example.com")

        xss = '<script>alert("xss")</script>'
        html = render_enrollment_html(
            ch,
            confirm_action="/confirm",
            title=xss,
            app_name=xss,
            error_message=xss,
            csrf_field_name="csrf",
            csrf_token='" onfocus="alert(1)',
        )
        self.assertNotIn(xss, html)
        self.assertNotIn('" onfocus="', html)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html)

        for bad_url in (
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://evil.example/steal",
            "//evil.example/steal",
            "relative/no-leading-slash",
            "/bad\r\nheader",
        ):
            with self.assertRaises(ValueError):
                render_enrollment_html(ch, confirm_action=bad_url)
            with self.assertRaises(ValueError):
                render_recovery_codes_html(["ABCD-EFGH-JKLM"], continue_url=bad_url)

        with self.assertRaises(ValueError):
            render_recovery_codes_html([])


if __name__ == "__main__":
    unittest.main()

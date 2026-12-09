# Changelog

All notable changes to Sentinel TOTP will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

### Added
- Pure-stdlib RFC 4226 (HOTP) and RFC 6238 (TOTP) core supporting `SHA1`, `SHA256`, and `SHA512`; 6/7/8 digits; configurable period; injectable UTC clock; constant-time verification; monotonic time-step replay protection; and strict input/DoS bounds.
- Cryptographically secure 160-bit (default) and 256-bit (Grover-margin) Base32 secret generation and Key Uri Format `otpauth://` provisioning URI builder with control-character rejection.
- Pure-stdlib ISO/IEC 18004 offline QR code encoder with inline SVG rendering (`render_qr_svg`), strict color allowlisting, dimension caps, and optional PNG rendering (`render_qr_png`) via `sentinel-totp[png]` (`Pillow>=10.4.0`).
- One-time recovery code generation and constant-time verification supporting both PBKDF2-HMAC-SHA256 (`>=200,000` iterations, bounded `<=5,000,000`) and memory-hard stdlib `scrypt` (32 MiB, `N=32768`), with input-length DoS guards.
- Pending-to-active enrollment lifecycle (`TotpService`) with configurable pending TTL (`pending_ttl_seconds`, default 15 min), persistent brute-force lockout (`max_failed_attempts`, `lockout_seconds`, `is_locked`, `unlock`), constant-work anti-enumeration, structured `verify_detailed()` / `verify_recovery_detailed()` outcomes (`VerifyResult`, `VerifyReason`), secret-free `AuditEvent` hooks (`on_event`), self-service/admin recovery-code regeneration (`regenerate_recovery_codes`, `admin_regenerate_recovery_codes`), redacted `__repr__` on sensitive dataclasses, and named `SecurityProfile` presets (`STANDARD`, `HARDENED_COMPAT`, `HARDENED_256`).
- Storage-agnostic `SecretStore` and `AtomicSecretStore` protocols with optimistic compare-and-swap in `InMemorySecretStore` and `SQLiteSecretStore` (WAL mode, `BEGIN IMMEDIATE`, POSIX `0o600` file permissions, corrupted-JSON guards, automatic schema migration).
- At-rest AEAD encryption decorator (`EncryptingSecretStore` + `SecretCipher` protocol) binding `subject_id` as AAD to prevent cross-account ciphertext swapping, online key rotation (`needs_reencrypt`, `reencrypt`), plus optional `AesGcmSecretCipher` (`sentinel-totp[crypto]`, `cryptography>=43.0.0`, AES-256-GCM with key-ID rotation).
- Drop-in offline, accessible onboarding HTML renderers (`render_enrollment_html`, `render_recovery_codes_html`) and 4-character manual key formatting (`format_secret_manual`, `EnrollmentChallenge.formatted_secret`) with zero external URLs/CDNs, CSRF field support, strict XSS escaping, and same-origin URL validation.
- Production-hardened framework examples for Flask, FastAPI, and Django (`Cache-Control: no-store`, `429` lockout handling, optional `TOTP_AES256_KEY_HEX`), a multi-worker PostgreSQL `AtomicSecretStore` reference adapter (`examples/postgres_store.py`), and a zero-dependency interactive browser setup demo (`examples/quickstart_demo.py`).
- CI/CD workflows for Python 3.10–3.13 core + extras testing, `ruff`, `mypy --strict`, `bandit`, `pip-audit`, wheel smoke tests, and tag-gated PyPI OIDC Trusted Publisher releases (`.github/workflows/release.yml`).
- Full 56-test `unittest` suite covering RFC 4226/6238 vectors, QR decode round-trips & boundary capacities, Unicode/Y2100 edge cases, recovery codes, concurrent CAS replay defense, lockout, audit hooks, TTL expiry, key rotation, offline onboarding UI/XSS/URL guards, and SQLite/PostgreSQL persistence.

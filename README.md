# Sentinel TOTP

A standalone, zero-dependency Python library for authenticator-app two-factor authentication (TOTP / HOTP). Sentinel TOTP generalizes patterns proven in production healthcare software into a clean, framework-agnostic package built exclusively on the Python standard library.

## Features

- **Standards-compliant core**: RFC 4226 HOTP and RFC 6238 TOTP supporting `SHA1` (default), `SHA256`, and `SHA512`; 6, 7, or 8 digits; configurable period (default 30s); UTC epoch time-steps; injectable clock for deterministic testing.
- **Zero required dependencies**: Pure Python standard library (`hmac`, `hashlib`, `secrets`, `sqlite3`, `base64`), eliminating transitive third-party dependency CVEs in core.
- **Offline QR codes**: Pure-stdlib ISO/IEC 18004 QR encoder generating crisp inline SVG locally with no external web service, no CDN, and no network calls. Strict color allowlisting and dimension caps guard against XSS and allocation bombs. Optional PNG export via `sentinel-totp[png]`.
- **Safe enrollment lifecycle with pending TTL**: Pending secrets never authenticate until confirmed with a live authenticator code (`begin_enrollment` -> `confirm_enrollment`) and expire automatically after `pending_ttl_seconds` (default 15 minutes).
- **Structured audit hooks & detailed outcomes**: Optional `on_event` callback emits immutable, secret-free `AuditEvent` records for SIEM/compliance pipelines, and `verify_detailed()` / `verify_recovery_detailed()` return exact `VerifyReason` codes (`valid`, `invalid_code`, `replayed`, `locked`, `not_enrolled`, `conflict`, `expired`).
- **Self-service & admin recovery rotation**: `regenerate_recovery_codes()` rotates all recovery hashes atomically after verifying a live TOTP code (no QR re-scan needed); `admin_regenerate_recovery_codes()` supports helpdesk rotation.
- **Online at-rest key rotation**: `EncryptingSecretStore.needs_reencrypt()` and `reencrypt()` rotate encrypted secrets from old to active keys via atomic CAS with zero downtime.
- **Atomic replay protection & constant-time checks**: Optimistic compare-and-swap (`compare_and_swap` / SQLite `BEGIN IMMEDIATE`) blocks concurrent race-condition replay and recovery-code double-spend (CWE-367). All OTP/recovery checks use `hmac.compare_digest` with constant-work anti-enumeration for unknown/pending/locked subjects (CWE-208).
- **Built-in persistent lockout**: Tracks failed attempts and lockouts in `SecretStore` (default 5 failures -> 300s lockout) with admin `unlock()` support (CWE-307).
- **Salted one-time recovery codes**: Default 8 single-use codes per enrollment; supports stdlib `PBKDF2-HMAC-SHA256` (`>=200,000` iterations) and memory-hard stdlib `scrypt` (32 MiB, `N=32768`), with strict work-factor and input-length bounds (CWE-400).
- **Hardened 256-bit profiles & AEAD store wrapper**: Ready-made `SecurityProfile.HARDENED_COMPAT` and `SecurityProfile.HARDENED_256` profiles (256-bit secrets for a ~128-bit Grover security margin, SHA-256, 8 digits, 120-bit recovery codes, memory-hard `scrypt`), plus `EncryptingSecretStore` and optional `AesGcmSecretCipher` (`sentinel-totp[crypto]`) binding `subject_id` as AAD (CWE-312, CWE-345).
- **Drop-in user onboarding UI**: Pure-stdlib `render_enrollment_html()` and `render_recovery_codes_html()` render offline, responsive, accessible 3-step setup and printable recovery-code pages (grouped manual key via `challenge.formatted_secret`, `autocomplete="one-time-code"`, CSRF support, zero external CSS/JS/CDNs, strict XSS/URL guards).
- **Storage-agnostic**: Small `SecretStore` protocol (`load` / `save` / `delete`) with built-in atomic `InMemorySecretStore` and `SQLiteSecretStore` (POSIX `0o600` file mode, WAL mode, automatic schema migration).

---

## Prerequisites

- Python **3.10+** (tested on Python 3.10, 3.11, 3.12, and 3.13)
- Optional: `Pillow>=10.4.0` only for raster PNG QR output (`sentinel-totp[png]`)
- Optional: `cryptography>=43.0.0` only for the built-in AES-256-GCM at-rest cipher (`sentinel-totp[crypto]`)

## Installation

```bash
pip install sentinel-totp
```

With optional extras:

```bash
pip install "sentinel-totp[png]"     # Raster PNG QR export
pip install "sentinel-totp[crypto]"  # Built-in AES-256-GCM SecretCipher
```

From a local checkout (editable install for development):

```bash
pip install -e .
```

No environment variables are required by the core library.

---

## 60-Second Quickstart

```python
from sentinel_totp import SQLiteSecretStore, TotpService

# 1. Initialize with any SecretStore (SQLite, InMemory, or your own DB adapter)
store = SQLiteSecretStore("totp.sqlite3")
totp_service = TotpService(store, issuer="AcmeApp")

# 2. Begin enrollment (status is PENDING — cannot authenticate yet)
challenge = totp_service.begin_enrollment("user-42", account_name="alice@example.com")
print(challenge.secret)            # Manual entry key (160-bit Base32)
print(challenge.provisioning_uri)  # otpauth://totp/AcmeApp:alice%40example.com?...
svg_markup = challenge.qr_svg      # Inline offline <svg>...</svg> for your HTML page

# 3. User scans QR code and submits their first live 6-digit code
user_code = input("Enter 6-digit code from authenticator app: ")
confirmation = totp_service.confirm_enrollment("user-42", user_code)

if confirmation:
    # 2FA is now ACTIVE. Display recovery codes ONCE and never log them.
    print("Save these one-time recovery codes:", confirmation.recovery_codes)

# 4. Subsequent logins (replay-protected, +/-1 step drift window by default)
is_valid = totp_service.verify("user-42", input("Login 2FA code: "))

# 5. Account recovery (each code works once)
recovered = totp_service.verify_recovery("user-42", input("Recovery code: "))

# 6. Admin-initiated reset (invalidates secret + all unused recovery codes)
totp_service.reset("user-42")
```

Thin production-hardened framework adapters for **Flask**, **FastAPI**, and **Django** (using `render_enrollment_html` / `render_recovery_codes_html`, `Cache-Control: no-store`, `429` lockout handling, and optional `TOTP_AES256_KEY_HEX` encryption), a multi-worker **PostgreSQL** `AtomicSecretStore` reference adapter, and a zero-dependency interactive browser demo (`python examples/quickstart_demo.py`) are provided in [`examples/`](examples/).

### Drop-In New User Account Setup UI

For a polished, offline 3-step setup flow (QR code + grouped manual entry key + accessible verification form + printable one-time recovery codes sheet):

```python
from sentinel_totp import (
    SQLiteSecretStore,
    TotpService,
    render_enrollment_html,
    render_recovery_codes_html,
)

totp_service = TotpService(SQLiteSecretStore("totp.sqlite3"), issuer="AcmeApp")

# 1. Start enrollment and render the 3-step setup page (serve with Cache-Control: no-store)
challenge = totp_service.begin_enrollment("user-42", account_name="alice@example.com")
setup_html = render_enrollment_html(
    challenge,
    confirm_action="/2fa/confirm",
    digits=totp_service.digits,
    app_name="AcmeApp",
)

# 2. After confirming a live code, render the printable recovery codes screen once
confirmation = totp_service.confirm_enrollment("user-42", submitted_code)
if confirmation:
    recovery_html = render_recovery_codes_html(
        confirmation.recovery_codes,
        continue_url="/dashboard",
        app_name="AcmeApp",
    )
```

Try the full interactive new-account setup flow locally with zero extra packages:

```bash
python examples/quickstart_demo.py
# Open http://127.0.0.1:8000 in your browser
```

### Audit Hooks, Detailed Verification & Recovery Regeneration

```python
from sentinel_totp import AuditEvent, InMemorySecretStore, TotpService, VerifyReason

def log_audit(event: AuditEvent) -> None:
    # Guaranteed secret-free: never contains TOTP secrets, URIs, or recovery codes
    print(event.timestamp, event.event_type.value, event.subject_id, dict(event.metadata))

svc = TotpService(
    InMemorySecretStore(),
    issuer="AcmeApp",
    pending_ttl_seconds=900,  # Pending QR setups expire after 15 minutes
    on_event=log_audit,
)

# Detailed verification distinguishes wrong code vs. replay vs. lockout
res = svc.verify_detailed("user-42", submitted_code)
if not res and res.reason == VerifyReason.LOCKED:
    ...  # Return HTTP 429 Too Many Requests

# Rotate recovery codes without forcing QR re-enrollment
fresh_codes = svc.regenerate_recovery_codes("user-42", live_totp_code)
```

### Zero-Downtime Encryption Key Rotation

```python
# 1. Deploy with both old (k1) and new (k2) keys, marking k2 active
cipher = AesGcmSecretCipher({"k1": old_key, "k2": new_key}, active_key_id="k2")
enc_store = EncryptingSecretStore(base_store, cipher)

# 2. Rotate active subjects online via atomic CAS
if enc_store.needs_reencrypt("user-42"):
    enc_store.reencrypt("user-42")

# 3. Once all rows are rotated, remove k1 from config
```

---

## Enrollment & Authentication Flow

```text
  [Not Enrolled]
        |
        |  begin_enrollment(subject_id, account_name)
        v
  [PENDING]  --(verify / verify_recovery)--> REJECTED (always False)
        |
        |  Render challenge.qr_svg (offline SVG) + manual challenge.secret
        |  User scans QR in authenticator app & submits live code
        |
        |  confirm_enrollment(subject_id, live_code)
        |     |-- invalid code --> stays [PENDING]
        |     '-- valid code   --> records last_used_step,
        |                          generates 8 recovery codes (stores PBKDF2 hashes only),
        |                          returns plaintext codes ONCE
        v
  [ACTIVE]
        |-- verify(subject_id, code)
        |       checks window [step-w .. step+w] in constant time
        |       rejects any step <= last_used_step (replay protection)
        |       persists new last_used_step on success
        |
        |-- verify_recovery(subject_id, recovery_code)
        |       checks PBKDF2-HMAC-SHA256 hashes in constant time
        |       deletes matched hash on success (single-use)
        |
        '-- reset(subject_id)
                deletes secret + all remaining recovery hashes
                returns to [Not Enrolled]
```

---

## Hardened 256-Bit Profiles (Grover Margin) & Encryption at Rest

Sentinel TOTP is **not** a post-quantum system and makes no quantum-proof or quantum-resistant claim. Because TOTP and HOTP rely solely on symmetric MACs (HMAC-SHA-1/256/512) with zero asymmetric cryptography, Shor's algorithm (which breaks RSA, ECDSA, and DH) does not apply. For symmetric keys and offline hashes, Grover's algorithm halves the effective brute-force search margin ($n$-bit secrets retain roughly an $n/2$-bit margin).

Sentinel TOTP provides three explicit profiles to match your compatibility and Grover-margin requirements:

| Profile | Secret Size | Grover Margin | Hash | Digits | Recovery Codes | Recovery KDF | Consumer App Compat |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SecurityProfile.STANDARD` | 160-bit | ~80-bit | `SHA1` | 6 | 12 chars (60-bit) | PBKDF2-SHA256 (210k) | Universal |
| `SecurityProfile.HARDENED_COMPAT` | **256-bit** | **~128-bit** | `SHA1` | 6 | 16 chars (80-bit) | **scrypt (32 MiB)** | Universal |
| `SecurityProfile.HARDENED_256` | **256-bit** | **~128-bit** | **`SHA256`** | **8** | **24 chars (120-bit)** | **scrypt (32 MiB)** | Modern / controlled apps |

```python
import os
from sentinel_totp import (
    AesGcmSecretCipher,
    EncryptingSecretStore,
    SQLiteSecretStore,
    TotpService,
)

# 256-bit AES-GCM key loaded from your KMS / secrets manager (never hardcoded)
cipher = AesGcmSecretCipher(
    keys={"k1": bytes.fromhex(os.environ["TOTP_AES256_KEY_HEX"])},
    active_key_id="k1",
)
store = EncryptingSecretStore(SQLiteSecretStore("totp.sqlite3"), cipher)

# Hardened 256-bit profile (256-bit secret, SHA-256, 8 digits, 120-bit scrypt recovery)
totp_service = TotpService.hardened_256(store, issuer="AcmeVault")
```

> **Note:** `EncryptingSecretStore` binds `subject_id` into Additional Authenticated Data (AAD), preventing an attacker with database write access from swapping one user's encrypted secret into another user's row (CWE-345).

---

## Security Notes & Operational Checklist

Please read these honestly before shipping to production:

1. **TOTP is a possession factor only.**
   TOTP proves possession of a shared secret at a point in time. Always require a primary authentication factor (password, passkey, or SSO) *before* prompting for a TOTP challenge, and never treat a valid TOTP code alone as a login.
2. **Encrypt secrets at rest in YOUR database.**
   `InMemorySecretStore` and `SQLiteSecretStore` store plaintext secrets unless wrapped. In production, wrap your store with `EncryptingSecretStore` + `AesGcmSecretCipher` (or your cloud KMS envelope cipher implementing `SecretCipher`).
3. **Defense-in-depth rate limiting & built-in lockout.**
   Sentinel TOTP includes persistent per-subject lockout (`max_failed_attempts=5`, `lockout_seconds=300` by default) to stop single-account brute force (CWE-307). Pair this with IP/edge rate limiting on your HTTP endpoints to defend against distributed credential stuffing:

   ```python
   # Minimal per-IP / per-subject edge rate limiter example
   import time
   from collections import defaultdict

   attempts: dict[str, list[float]] = defaultdict(list)

   def allow_attempt(key: str, max_attempts: int = 10, window_sec: int = 300) -> bool:
       now = time.monotonic()
       recent = [t for t in attempts[key] if now - t < window_sec]
       attempts[key] = recent
       if len(recent) >= max_attempts:
           return False
       recent.append(now)
       return True
   ```

4. **Recovery codes are your account-recovery attack surface.**
   A stolen recovery code bypasses the authenticator device completely.
   - Display recovery codes **once** on enrollment confirmation over TLS with `Cache-Control: no-store`.
   - Never log plaintext recovery codes or TOTP secrets (`SubjectRecord`, `EnrollmentChallenge`, and `ConfirmationResult` redact sensitive fields in `__repr__`, CWE-532).
   - Notify the user (e.g., via email) whenever a recovery code is consumed.
   - Prompt users to rotate/re-enroll when their remaining recovery count runs low.
5. **Atomic replay updates in multi-worker deployments.**
   Both `InMemorySecretStore` and `SQLiteSecretStore` implement `AtomicSecretStore.compare_and_swap` (SQLite `BEGIN IMMEDIATE` + optimistic `version` check) to block concurrent replay and recovery-code double-spend races (CWE-367). For PostgreSQL/MySQL custom stores, implement `AtomicSecretStore` using `UPDATE ... WHERE subject_id = :id AND version = :expected` or `SELECT ... FOR UPDATE`.
6. **Time synchronization.**
   Ensure server clocks are synchronized via NTP. Default `window=1` tolerates up to ±30 seconds of client clock skew while keeping the attack window narrow.

---

## Authenticator Compatibility

Tested against the Key Uri Format (`otpauth://totp/...`) with default settings (`SHA1`, `6` digits, `30`s period):

- Google Authenticator (iOS & Android)
- Microsoft Authenticator
- 1Password
- Bitwarden Authenticator
- Authy
- Apple Passwords (iOS / macOS)
- Proton Authenticator
- Duo Mobile
- FreeOTP / Aegis / 2FAS

> **Note on SHA-256 / SHA-512:** RFC 6238 defines SHA-256 and SHA-512, and Sentinel TOTP supports both. However, some consumer authenticator apps silently ignore non-SHA1 `algorithm` parameters in `otpauth://` URIs. Stick with the default `SHA1` unless you control the client authenticator.

---

## Verification & Testing

Run the full test suite using only the Python standard library (zero extra test dependencies required):

```bash
python -m unittest discover -s tests -v
```

The test suite verifies:
- All 10 **RFC 4226 Appendix D** HOTP vectors
- All 18 **RFC 6238 Appendix B** TOTP vectors (`SHA1`, `SHA256`, `SHA512`)
- Offline ISO/IEC 18004 QR generation, SVG well-formedness, absence of external references, and full matrix/SVG decode round-trip with Reed-Solomon syndrome verification
- PBKDF2-HMAC-SHA256 recovery code hashing (`>=200,000` iterations, unique per-code salt, single-use consumption)
- Enrollment lifecycle, replay protection, drift window bounds, admin reset, and persistent SQLite round-trip
- Zero non-stdlib imports in core

---

## Security Disclosures & White Paper

- **White Paper:** Read [*The Gates We Closed*](docs/WHITEPAPER.md) for the full threat model, bypass taxonomy, and audit-backed defense architecture behind Sentinel TOTP.
- **Security Disclosures:** Please do **not** open a public GitHub issue for security vulnerabilities. See [SECURITY.md](SECURITY.md) for private disclosure instructions.

## License

MIT License — Copyright (c) 2026 Dynamic Data Solutions LV. See [LICENSE](LICENSE).

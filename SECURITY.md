# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

If you discover a security vulnerability in Sentinel TOTP, please report it privately to the Dynamic Data Solutions LV security team:

- **Email:** `security@ddslv.com` (subject: `[SECURITY] sentinel-totp: <short summary>`)
- **GitHub Private Vulnerability Reporting:** Use the repository's **Security -> Advisories -> Report a vulnerability** workflow if enabled.

### What to include

- A clear description of the vulnerability and its potential impact.
- Minimal reproduction steps or a proof-of-concept test case.
- Affected version(s) and Python runtime version.
- Any suggested remediation, if known.

### Response timeline

- **Acknowledgement:** Within 2 business days.
- **Triage & assessment:** Within 5 business days.
- **Coordinated disclosure:** We will work with you on a fix, release timeline, and credit (if desired) before any public advisory is published.

## Hardening & CVE/CWE Mitigations Built Into Core

| Threat Class | CWE | Mitigation in Sentinel TOTP |
| :--- | :--- | :--- |
| Timing side-channels & user enumeration | CWE-208, CWE-203 | Full-window `hmac.compare_digest` checks; constant-work dummy verification for absent/pending/locked subjects |
| Concurrent replay & recovery double-spend | CWE-367, CWE-294 | Optimistic compare-and-swap (`AtomicSecretStore.compare_and_swap`) and SQLite `BEGIN IMMEDIATE` transactions |
| Online brute-force guessing | CWE-307 | Persistent per-subject failure counter and lockout (`max_failed_attempts`, `lockout_seconds`, `unlock()`) |
| KDF CPU/memory DoS & QR allocation bombs | CWE-400, CWE-770 | Upper bounds on PBKDF2 iterations (`<=5M`), `scrypt` `N`/`r`/`p`/`maxmem`, recovery code length (`<=128`), OTP `window` (`<=10`), and QR `border`/`module_size` |
| SVG XSS & URI/log control-char injection | CWE-79, CWE-74, CWE-20 | Strict allowlist regex on SVG colors; ASCII control-character rejection on `issuer`, `account_name`, and `subject_id` |
| Secret exposure in logs / tracebacks | CWE-532 | Redacted `__repr__` on `SubjectRecord`, `EnrollmentChallenge`, and `ConfirmationResult` |
| Weak database file permissions | CWE-732 | POSIX `0o600` mode applied to newly created SQLite database files |
| Cross-subject ciphertext swapping at rest | CWE-345, CWE-312 | `EncryptingSecretStore` + `AesGcmSecretCipher` (AES-256-GCM, 96-bit random nonce, `subject_id` bound as AAD, key rotation) |
| Grover search margin on symmetric keys | Symmetric Margin | `SecurityProfile.HARDENED_COMPAT` and `SecurityProfile.HARDENED_256` (256-bit secrets retain ~128-bit Grover margin, SHA-256, 8 digits, 120-bit recovery codes, 32 MiB memory-hard `scrypt`, AES-256-GCM; Sentinel TOTP is not a post-quantum system) |
| Third-party transitive CVEs | Supply Chain | Core library has zero third-party dependencies; optional extras pin minimum patched floors (`Pillow>=10.4.0`, `cryptography>=43.0.0`) |

## Scope Notes

Sentinel TOTP is a library component. The host application remains responsible for:

- Configuring at-rest encryption (`EncryptingSecretStore` + KMS/AES-256-GCM key management).
- Enforcing edge/IP rate limiting, TLS transport security, and primary authentication factors.
- Providing atomic compare-and-swap (`AtomicSecretStore`) when implementing custom multi-node database stores.

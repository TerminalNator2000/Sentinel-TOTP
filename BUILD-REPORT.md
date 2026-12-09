# Sentinel TOTP v1.0.0 — Build Report (Fix Round 1 + Onboarding UI)

**Date:** 2026-12-09
**Package:** `sentinel-totp` (`sentinel_totp`) v1.0.0
**License:** MIT (Copyright 2026 Dynamic Data Solutions LV)
**Delivery Mode:** Complete project tree + archive (`sentinel-totp.zip`)

---

## Summary of Completed Fixes & Onboarding Additions

- **F-01 (BLOCKER):** Decoupled `tests/test_lifecycle.py::test_core_uses_zero_third_party_dependencies` from the source tree (`sentinel_totp.__file__` resolved at runtime; installed wheel imports directly from `site-packages`); made `tests/test_production_features.py` out-of-tree safe; captured full build, `twine check`, and fresh-venv out-of-tree proof below.
- **F-02:** No action (`[project.urls]` unchanged at `https://github.com/ddslv/sentinel-totp`).
- **F-03:** Renamed `SecurityProfile.HARDENED_256`, `TotpService.hardened_256()`, and `HARDENED_256_*` constants globally with Grover-margin framing and explicit denials.
- **F-04:** Migrated `pyproject.toml` to PEP 639 SPDX form (`license = "MIT"`, `license-files = ["LICENSE"]`, `setuptools>=77.0.3`), zero deprecation warnings.
- **User-Friendly New Account Onboarding (`sentinel_totp/ui.py`, `examples/`):**
  - Added `format_secret_manual()` and `EnrollmentChallenge.formatted_secret` (4-character grouped setup key for manual authenticator entry).
  - Added pure-stdlib offline HTML renderers `render_enrollment_html()` (3-step setup guide, inline SVG QR, expandable grouped manual key with copy button, `autocomplete="one-time-code"`, CSRF hidden input support, strict XSS escaping & relative-path URL validation) and `render_recovery_codes_html()` (printable one-time recovery grid with copy-all and print controls).
  - Updated `examples/flask_app.py`, `examples/fastapi_app.py`, `examples/django_views.py` to use the onboarding UI renderers, and added a zero-dependency local browser demo (`examples/quickstart_demo.py`).

---

## Build Proof 1 — `python -m build` (sdist + wheel, zero deprecation warnings)

```text
* Creating isolated environment: venv+pip...
* Installing packages in isolated environment:
  - setuptools>=77.0.3
* Getting build dependencies for sdist...
* Installed build dependency versions:
  - setuptools==84.2.1
* Building sdist...
* Building wheel from sdist
* Creating isolated environment: venv+pip...
* Installing packages in isolated environment:
  - setuptools>=77.0.3
* Getting build dependencies for wheel...
* Installed build dependency versions:
  - setuptools==84.2.1
* Building wheel...
adding 'sentinel_totp/__init__.py'
adding 'sentinel_totp/otp.py'
adding 'sentinel_totp/py.typed'
adding 'sentinel_totp/qr.py'
adding 'sentinel_totp/recovery.py'
adding 'sentinel_totp/service.py'
adding 'sentinel_totp/store.py'
adding 'sentinel_totp/ui.py'
adding 'sentinel_totp-1.0.0.dist-info/licenses/LICENSE'
adding 'sentinel_totp-1.0.0.dist-info/METADATA'
adding 'sentinel_totp-1.0.0.dist-info/WHEEL'
adding 'sentinel_totp-1.0.0.dist-info/top_level.txt'
adding 'sentinel_totp-1.0.0.dist-info/RECORD'
Successfully built sentinel_totp-1.0.0.tar.gz and sentinel_totp-1.0.0-py3-none-any.whl
```

---

## Build Proof 2 — `twine check dist/*`

```text
Checking dist/sentinel_totp-1.0.0-py3-none-any.whl: PASSED
Checking dist/sentinel_totp-1.0.0.tar.gz: PASSED
```

---

## Build Proof 3 — Fresh-Venv Installed-Wheel Out-of-Tree Test Run

```text
IMPORT_ORIGIN: <venv>/Lib/site-packages/sentinel_totp/__init__.py
test_configurable_drift_window_behavior (test_lifecycle.TestInMemoryLifecycle.test_configurable_drift_window_behavior) ... ok
test_pending_secret_cannot_authenticate_until_confirmed (test_lifecycle.TestInMemoryLifecycle.test_pending_secret_cannot_authenticate_until_confirmed) ... ok
test_re_enrolling_active_subject_requires_reset (test_lifecycle.TestInMemoryLifecycle.test_re_enrolling_active_subject_requires_reset) ... ok
test_recovery_code_single_use_and_reset_invalidates_everything (test_lifecycle.TestInMemoryLifecycle.test_recovery_code_single_use_and_reset_invalidates_everything) ... ok
test_replay_protection_blocks_reused_and_older_steps (test_lifecycle.TestInMemoryLifecycle.test_replay_protection_blocks_reused_and_older_steps) ... ok
test_core_uses_zero_third_party_dependencies (test_lifecycle.TestSQLiteFileRoundTripAndZeroDeps.test_core_uses_zero_third_party_dependencies)
Importing and exercising sentinel_totp core must not pull any non-stdlib module. ... ok
test_sqlite_file_persistence_round_trip (test_lifecycle.TestSQLiteFileRoundTripAndZeroDeps.test_sqlite_file_persistence_round_trip) ... ok
test_configurable_drift_window_behavior (test_lifecycle.TestSQLiteInMemoryLifecycle.test_configurable_drift_window_behavior) ... ok
test_pending_secret_cannot_authenticate_until_confirmed (test_lifecycle.TestSQLiteInMemoryLifecycle.test_pending_secret_cannot_authenticate_until_confirmed) ... ok
test_re_enrolling_active_subject_requires_reset (test_lifecycle.TestSQLiteInMemoryLifecycle.test_re_enrolling_active_subject_requires_reset) ... ok
test_recovery_code_single_use_and_reset_invalidates_everything (test_lifecycle.TestSQLiteInMemoryLifecycle.test_recovery_code_single_use_and_reset_invalidates_everything) ... ok
test_replay_protection_blocks_reused_and_older_steps (test_lifecycle.TestSQLiteInMemoryLifecycle.test_replay_protection_blocks_reused_and_older_steps) ... ok
test_audit_events_cover_full_lifecycle_and_never_leak_secrets (test_production_features.TestAuditHooksAndDetailedResults.test_audit_events_cover_full_lifecycle_and_never_leak_secrets) ... ok
test_encrypting_store_online_key_rotation_and_old_key_retirement (test_production_features.TestKeyRotationFuzzAndEdgeCases.test_encrypting_store_online_key_rotation_and_old_key_retirement) ... ok
test_postgres_example_store_contract_and_all_examples_parse (test_production_features.TestKeyRotationFuzzAndEdgeCases.test_postgres_example_store_contract_and_all_examples_parse) ... skipped 'examples/ directory is not present outside source checkout'
test_qr_capacity_boundaries_versions_1_through_20 (test_production_features.TestKeyRotationFuzzAndEdgeCases.test_qr_capacity_boundaries_versions_1_through_20) ... ok
test_sqlite_rejects_corrupted_recovery_hashes_json (test_production_features.TestKeyRotationFuzzAndEdgeCases.test_sqlite_rejects_corrupted_recovery_hashes_json) ... ok
test_unicode_emoji_uri_qr_round_trip_and_y2100_timestamps (test_production_features.TestKeyRotationFuzzAndEdgeCases.test_unicode_emoji_uri_qr_round_trip_and_y2100_timestamps) ... ok
test_pending_enrollment_expires_after_ttl (test_production_features.TestPendingTtlAndRecoveryRegeneration.test_pending_enrollment_expires_after_ttl) ... ok
test_regenerate_recovery_codes_self_service_and_admin (test_production_features.TestPendingTtlAndRecoveryRegeneration.test_regenerate_recovery_codes_self_service_and_admin) ... ok
test_alignment_and_ec_table_invariants (test_qr.TestQrEncoderAndSvg.test_alignment_and_ec_table_invariants) ... ok
test_png_missing_pillow_raises_clear_importerror (test_qr.TestQrEncoderAndSvg.test_png_missing_pillow_raises_clear_importerror) ... ok
test_png_optional_extra (test_qr.TestQrEncoderAndSvg.test_png_optional_extra) ... ok
test_round_trip_across_short_medium_and_long_versions (test_qr.TestQrEncoderAndSvg.test_round_trip_across_short_medium_and_long_versions) ... ok
test_round_trip_decode_provisioning_uri_across_ec_levels (test_qr.TestQrEncoderAndSvg.test_round_trip_decode_provisioning_uri_across_ec_levels) ... ok
test_svg_is_well_formed_offline_and_decodes_to_exact_uri (test_qr.TestQrEncoderAndSvg.test_svg_is_well_formed_offline_and_decodes_to_exact_uri) ... ok
test_consume_recovery_code_is_single_use (test_recovery.TestRecoveryCodes.test_consume_recovery_code_is_single_use) ... ok
test_generate_default_eight_unique_codes (test_recovery.TestRecoveryCodes.test_generate_default_eight_unique_codes) ... ok
test_hash_uses_pbkdf2_sha256_per_code_salt_and_min_200k_iterations (test_recovery.TestRecoveryCodes.test_hash_uses_pbkdf2_sha256_per_code_salt_and_min_200k_iterations) ... ok
test_rejects_weak_iteration_count (test_recovery.TestRecoveryCodes.test_rejects_weak_iteration_count) ... ok
test_verification_tolerates_case_and_separators (test_recovery.TestRecoveryCodes.test_verification_tolerates_case_and_separators) ... ok
test_all_rfc4226_appendix_d_vectors (test_rfc_vectors.TestRfc4226HotpVectors.test_all_rfc4226_appendix_d_vectors) ... ok
test_base32_secret_matches_raw_bytes (test_rfc_vectors.TestRfc4226HotpVectors.test_base32_secret_matches_raw_bytes) ... ok
test_algorithm_alias_normalization (test_rfc_vectors.TestRfc6238TotpVectors.test_algorithm_alias_normalization) ... ok
test_all_rfc6238_appendix_b_vectors (test_rfc_vectors.TestRfc6238TotpVectors.test_all_rfc6238_appendix_b_vectors) ... ok
test_decode_secret_tolerates_case_padding_and_spaces (test_rfc_vectors.TestSecretsDigitsAndUri.test_decode_secret_tolerates_case_padding_and_spaces) ... ok
test_digits_6_7_8_supported (test_rfc_vectors.TestSecretsDigitsAndUri.test_digits_6_7_8_supported) ... ok
test_generate_secret_default_160_bits (test_rfc_vectors.TestSecretsDigitsAndUri.test_generate_secret_default_160_bits) ... ok
test_invalid_parameters_rejected (test_rfc_vectors.TestSecretsDigitsAndUri.test_invalid_parameters_rejected) ... ok
test_provisioning_uri_key_uri_format (test_rfc_vectors.TestSecretsDigitsAndUri.test_provisioning_uri_key_uri_format) ... ok
test_provisioning_uri_rejects_colon_in_issuer (test_rfc_vectors.TestSecretsDigitsAndUri.test_provisioning_uri_rejects_colon_in_issuer) ... ok
test_aes_gcm_cipher_missing_cryptography_raises_clear_error (test_security_hardening.TestAtRestEncryptionRedactionAndInputGuards.test_aes_gcm_cipher_missing_cryptography_raises_clear_error) ... ok
test_encrypting_store_protects_secrets_and_blocks_cross_subject_swap (test_security_hardening.TestAtRestEncryptionRedactionAndInputGuards.test_encrypting_store_protects_secrets_and_blocks_cross_subject_swap) ... ok
test_injection_xss_and_dos_guards (test_security_hardening.TestAtRestEncryptionRedactionAndInputGuards.test_injection_xss_and_dos_guards) ... ok
test_repr_redacts_secrets_uris_and_recovery_codes (test_security_hardening.TestAtRestEncryptionRedactionAndInputGuards.test_repr_redacts_secrets_uris_and_recovery_codes) ... ok
test_sqlite_auto_migrates_legacy_v1_schema (test_security_hardening.TestAtRestEncryptionRedactionAndInputGuards.test_sqlite_auto_migrates_legacy_v1_schema) ... ok
test_concurrent_replay_blocked_in_memory (test_security_hardening.TestConcurrencyRaceAndLockout.test_concurrent_replay_blocked_in_memory) ... ok
test_concurrent_replay_blocked_in_sqlite_file (test_security_hardening.TestConcurrencyRaceAndLockout.test_concurrent_replay_blocked_in_sqlite_file) ... ok
test_persistent_lockout_and_admin_unlock (test_security_hardening.TestConcurrencyRaceAndLockout.test_persistent_lockout_and_admin_unlock) ... ok
test_hardened_256_profile_parameters_and_end_to_end (test_security_hardening.TestHardened256AndScryptHardening.test_hardened_256_profile_parameters_and_end_to_end) ... ok
test_hardened_compat_profile_uses_256bit_secret_with_sha1_6digit (test_security_hardening.TestHardened256AndScryptHardening.test_hardened_compat_profile_uses_256bit_secret_with_sha1_6digit) ... ok
test_scrypt_and_pbkdf2_kdf_dos_and_downgrade_guards (test_security_hardening.TestHardened256AndScryptHardening.test_scrypt_and_pbkdf2_kdf_dos_and_downgrade_guards) ... ok
test_format_secret_manual_and_challenge_property (test_ui.TestOnboardingUiAndManualKey.test_format_secret_manual_and_challenge_property) ... ok
test_render_enrollment_html_is_offline_accessible_and_complete (test_ui.TestOnboardingUiAndManualKey.test_render_enrollment_html_is_offline_accessible_and_complete) ... ok
test_render_recovery_codes_html_is_offline_and_renders_all_codes (test_ui.TestOnboardingUiAndManualKey.test_render_recovery_codes_html_is_offline_and_renders_all_codes) ... ok
test_ui_escapes_xss_and_rejects_unsafe_urls (test_ui.TestOnboardingUiAndManualKey.test_ui_escapes_xss_and_rejects_unsafe_urls) ... ok

----------------------------------------------------------------------
Ran 56 tests in 56.354s

OK (skipped=1)
```

---

## Source-Tree Test Suite & Static Audit

```text
python -m unittest discover -s tests -v -> Ran 56 tests in 53.928s — OK
AST Strict-Typing & Static Security Audit -> FUNCTIONS_AUDITED=112, STATIC_ISSUES=0
```

---

## F-03 Acceptance & Global Local-Folder Recursive Grep

Regex: `post_quantum|POST_QUANTUM|Post-Quantum|post-quantum|quantum-proof|quantum-resistant`

```text
LOCAL_PATHS_CHECKED=35
LOCAL_PATH_NAME_HITS=0
LOCAL_CONTENT_HITS=2
  README.md:205: Sentinel TOTP is **not** a post-quantum system and makes no quantum-proof or quantum-resistant claim. Because TOTP and HOTP rely solely on symmetric MACs (HMAC-SHA-1/256/512) with zero asymmetric cryptography, Shor's algorithm (which breaks RSA, ECDSA, and DH) does not apply. For symmetric keys and offline hashes, Grover's algorithm halves the effective brute-force search margin ($n$-bit secrets retain roughly an $n/2$-bit margin).
  SECURITY.md:43: | Grover search margin on symmetric keys | Symmetric Margin | `SecurityProfile.HARDENED_COMPAT` and `SecurityProfile.HARDENED_256` (256-bit secrets retain ~128-bit Grover margin, SHA-256, 8 digits, 120-bit recovery codes, 32 MiB memory-hard `scrypt`, AES-256-GCM; Sentinel TOTP is not a post-quantum system) |
```

---

## Scrub-Grep Verification

```text
FILES_SCANNED=30
SCRUB_HITS=0
```

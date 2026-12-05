# Testing CIPHER

CIPHER has four layers of automated checks. Any failure in any of them blocks a release (see [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md) for the recorded results of 2.1.0).

| Layer | What | Command |
|---|---|---|
| Unit and integration | engine, file handling, key store, API, configuration | `python -m pytest tests --ignore=tests/e2e` |
| Browser end-to-end | the real interface in headless Chromium against a real server | `python -m pytest tests/e2e` |
| Packaged build | the built executable, through its real API | `python packaging/smoke_test.py <executable>` |
| Static and supply chain | lint, types, known-vulnerable dependencies | `ruff`, `mypy`, `pip-audit` |

## Running the tests

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -r requirements-dev.txt
python -m playwright install chromium               # only for the browser tests
python -m pytest tests -q                           # everything
python -m pytest tests -q --cov=backend             # with coverage
CIPHER_SCREENSHOTS=1 python -m pytest tests/e2e     # also refresh documentation/screenshots
CIPHER_E2E_EXECUTABLE=packaging/dist/cipher/cipher python -m pytest tests/e2e   # browser tests against a packaged build
```

The test configuration lowers Argon2id to the allowed minimum (19 MiB, 1 pass) so the suite runs quickly. One test, `test_argon2id_is_the_default_for_new_password_data`, checks the real defaults (64 MiB, 3 passes, 4 lanes), and the packaged smoke test checks the defaults in a fresh installation.

Static checks:

```bash
ruff check backend scripts packaging run.py --select E,F,W,B,S,UP,SIM --ignore E501,S101
ruff check tests --select E,F,W,B,S,UP,SIM --ignore E501,S101,S105,S106,S108
mypy backend --ignore-missing-imports
pip-audit -r requirements.lock
```

## Required security tests and where they are

| Requirement | Tests (file → function) |
|---|---|
| Correct encryption and decryption | `test_engine.py` → `test_text_roundtrip`, `test_binary_all_byte_values`, `test_chunk_boundaries`; `test_files.py` → `test_file_roundtrip_download`; `test_v21.py` → `test_argon2id_roundtrip_and_wrong_password`; e2e → `test_file_round_trip_download` |
| Wrong passwords | `test_engine.py` → `test_wrong_password`, `test_wrong_raw_key`; `test_api.py` → `test_text_wrong_password_has_no_output`; `test_files.py` → `test_wrong_password_no_output`; `test_v21.py` → `test_reencrypt_wrong_old_password_fails_closed` |
| Modified ciphertext | `test_engine.py` → `test_every_ciphertext_byte_is_authenticated` (flips each byte), `test_modified_tag`, `test_zeroed_tag`, `test_tampered_header_metadata_is_authenticated`, `test_chunk_reordering_detected`, `test_appended_data_detected`; `test_v21.py` → `test_argon2id_parameters_are_authenticated` |
| Corrupted files | `test_files.py` → `test_tampered_last_chunk_fails_closed`, `test_invalid_file_format_rejected_before_job`; `test_v21.py` → `test_reencrypt_tampered_file_fails_closed`, `test_restore_rejects_tampered_backup_without_changes` |
| Invalid headers | `test_engine.py` → `test_invalid_formats`, `test_unsupported_version`, `test_invalid_iterations_rejected`, `test_duplicate_header_keys_rejected`; `test_engine_v2.py` → `test_v2_normalization_field_strict`, `test_v1_header_rejects_v2_fields`; `test_v21.py` → `test_argon2id_header_bounds`, `test_argon2id_not_accepted_in_v1_container` |
| Truncated files | `test_engine.py` → `test_truncation_detected`, `test_truncation_at_exact_chunk_boundary`, `test_header_only_no_ciphertext`; `test_files.py` → `test_truncated_file`; `packaging/smoke_test.py` |
| Empty files | `test_engine.py` → `test_empty_bytes`, `test_unicode_and_empty_text`; `test_engine_v2.py` → `test_metadata_with_empty_payload` |
| Large files | `test_engine.py` → `test_large_file_streaming`, `test_large_text_input`; `test_files.py` → `test_large_file`; `scripts/benchmark.py` (manual, up to GiB sizes) |
| Interrupted operations | `test_engine_v2.py` → `test_cancel_during_encrypt`, `test_cancel_during_decrypt`; `test_files.py` → `test_cancel_running_job`, `test_crash_leftovers_cleaned_on_start`, `test_job_reports_disk_full_during_write`; `test_v21.py` → `test_interrupted_upload_leaves_no_partial_file` (client disconnects mid-upload), `test_failure_is_published_only_after_partial_output_is_removed` (a regression found on Windows CI); `test_api.py` → `test_oversized_streamed_body_rejected` |
| Nonce management | `test_engine.py` → `test_multiple_encryptions_unique` (fresh salt and nonce prefix every time), `test_chunk_reordering_detected` (counter binding) |
| Key handling | `test_api.py` → `test_keystore_lifecycle`, `test_onetime_key_generation_is_not_stored`, `test_unlock_backoff_after_repeated_failures`, `test_no_secrets_on_disk`, `test_keystore_file_cannot_be_decrypted_as_a_file`; `test_v21.py` → rotation, rollback, backup and restore tests; `test_engine_v2.py` → `test_key_material_refused_by_user_decryption` |
| Invalid input | `test_api.py` → `test_invalid_requests_rejected_without_echo`, `test_malformed_json`, `test_oversized_json_rejected_by_content_length`, `test_garbage_token`; `test_engine.py` → `test_password_validation`, `test_key_size_enforced`, `test_invalid_tokens`; `test_v21.py` → `test_weak_or_unknown_encrypt_parameters_refused` |
| Path traversal | `test_files.py` → `test_storage_path_traversal`, `test_upload_name_is_sanitised`; `test_infrastructure.py` → `test_safe_filename`; the documentation endpoint uses a fixed allow-list (`test_v21.py`) |
| Dependency vulnerabilities | `pip-audit -r requirements.lock` in CI on every platform |
| Offline operation | `test_v21.py` → `test_no_outbound_network_during_full_workflow` (blocks every non-loopback socket during a full workflow), `test_backend_has_no_network_client_code`; e2e → `test_interface_makes_no_external_requests` |
| No secrets in logs | `test_infrastructure.py` → `test_redaction`, `test_log_file_written_and_redacted`; `test_api.py` → `test_activity_log_has_no_secrets` |
| Interface cannot report false success | e2e → `test_file_round_trip_download` (wrong password shows failure and no download button), `test_text_round_trip_and_failures`; API success is produced only after verification (`test_files.py` → `test_tampered_last_chunk_fails_closed`) |

## Browser tests

`tests/e2e/test_ui.py` starts a real server with session-token protection, then drives every page in headless Chromium. Covered: onboarding, navigation of all 12 pages, the real Content-Security-Policy, text and file round trips, failure display, key management (generate, rotate, back up, restore), re-encryption, Security and Application settings, the light/dark/system theme, the activity history, the documentation viewer, a check that every network request goes to 127.0.0.1, mobile layouts, keyboard handling and quitting. Any JavaScript error or CSP violation fails the test.

## Packaged-build smoke test

`packaging/smoke_test.py` uses only the Python standard library. It starts the built executable with a temporary data folder and drives its API: self-test, interface and bundled docs served, Argon2id defaults in a real token header, text round trip, wrong-password and tamper refusal, a 5 MiB file round trip, truncation refusal, and a clean exit. CI runs it on the freshly built package **and** on the installed copy (Windows installer, macOS disk image).

## What the tests do not cover

- Firefox and Safari: browser tests run only in Chromium.
- Consumer Windows 10/11 and physical Macs: CI uses GitHub-hosted Windows Server and macOS virtual machines (see [LIMITATIONS.md](LIMITATIONS.md)).
- POSIX permission checks (`conftest.posix_permissions`, plus two mode assertions in `test_infrastructure.py`) are skipped on Windows, which has no mode bits. The Windows data folder relies on the user profile's ACL, which no test checks.
- Side-channel resistance, memory wiping and secure deletion: not testable in this way, and not claimed.
- Independent review: the tests were written by the same authors as the code.

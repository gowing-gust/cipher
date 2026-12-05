# Developer Guide

## Set up

```bash
git clone https://github.com/gowing-gust/cipher && cd cipher
./setup.sh                                  # creates .venv from requirements.lock (Windows: setup.bat)
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium   # only for the browser tests
.venv/bin/python run.py --dev               # auto-reload; prints the link
```

In `--dev` mode the server reloads on code changes and still binds only to 127.0.0.1. Never run it on a shared machine.

## Checks to run before committing

```bash
python -m pytest tests -q                                           # backend and browser tests
ruff check backend scripts packaging run.py --select E,F,W,B,S,UP,SIM --ignore E501,S101
ruff check tests --select E,F,W,B,S,UP,SIM --ignore E501,S101,S105,S106,S108
mypy backend --ignore-missing-imports
pip-audit -r requirements.lock
```

CI ([`.github/workflows/desktop.yml`](../.github/workflows/desktop.yml)) runs all of these on Windows, macOS (arm64 and Intel) and Linux, then builds and tests the packages. **A failing security test blocks the release**, because the release job depends on every platform job.

## Rules for contributors

These rules are part of the design. A change that breaks one of them will not be accepted.

1. **Cryptography lives only in `backend/core/engine.py`.** It uses `cryptography` primitives (AESGCM, Argon2id, PBKDF2HMAC, HKDF) and `secrets`/`os.urandom`. Do not implement or invent primitives. The frontend must never encrypt, decrypt, derive keys or generate secrets.
2. **Authenticate before releasing data.** Decrypted bytes go to a private `.part` file and are published only after the final chunk has been verified. A job may report `succeeded` only after the engine has returned.
3. **Never log secrets.** Do not put passwords, keys, tokens or plaintext into log messages or exception messages. `logging_setup.RedactingFilter` is a safety net, not a licence.
4. **Never overwrite.** Output publication is exclusive (`fileops.publish_exclusive`).
5. **No network.** CIPHER makes no outbound connections. `tests/test_v21.py::test_no_outbound_network_during_full_workflow` and the browser test `test_interface_makes_no_external_requests` enforce this. Do not add dependencies that phone home.
6. **No silent downgrade.** If you change a default, change it upwards, document the decision in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) and keep old files decryptable.
7. **Errors go through `backend/errors.py`.** Every exception maps to one stable code. Unknown exceptions become `internal_error` with no message content.
8. **No placeholder controls.** Every button in the interface must call a real endpoint. Add a browser test for any new control.

## Project layout

See [ARCHITECTURE.md](ARCHITECTURE.md). In short: `backend/core` holds pure logic, `backend/services` holds state, `backend/api` holds HTTP, `frontend/` is the interface, `packaging/` the builds, and `tests/` the tests.

## Common tasks

- **Add a setting:** add a field with a range to `services/settings.py`, then add the control to `security-settings.js` or `app-settings.js` using `bindSettings`. Add a test in `test_api.py`.
- **Add a documentation page:** add the file to `documentation/` and an entry in `DOCS` in `routes_system.py`. `build_desktop.py` bundles every `documentation/*.md` file, and the smoke test fails if a listed page is missing.
- **Change the container format:** read [FILE_FORMAT.md](FILE_FORMAT.md), "Extensibility", first. Bump the version, keep the reader for older versions, and add known-answer tests.
- **Screenshots:** `CIPHER_SCREENSHOTS=1 python -m pytest tests/e2e -q` writes `documentation/screenshots/`.
- **Benchmarks:** `python scripts/benchmark.py`.

## Releasing

1. Update `backend/__init__.py`, `pyproject.toml`, `CHANGELOG.md` and `RELEASE_NOTES.md`.
2. Push to `main` and wait for CI to pass on every platform.
3. Update `RELEASE_VERIFICATION.md` with the **actual** run results. Never write results that were not observed.
4. Tag `vX.Y.Z` and push the tag. The release job builds again, then publishes the packages and `SHA256SUMS.txt`.

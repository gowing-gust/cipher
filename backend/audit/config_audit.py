"""Configuration auditing: static inspection of the source plus the live configuration and settings."""

from __future__ import annotations

import ast
import logging
import os
import stat
import sys
from typing import Any

from ..api import security as sec
from ..core import engine as ce
from ..logging_setup import RedactingFilter, redact
from ..services.settings import Settings, SettingsError
from .env import AuditEnv
from .model import (
    FAIL,
    HIGH,
    INFO,
    LOW,
    M_CONFIG,
    M_STATIC,
    M_TEST,
    MEDIUM,
    NOT_APPLICABLE,
    NOT_RUN,
    PASS,
    CheckSpec,
    FindingDraft,
    Outcome,
)

LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
# OWASP Password Storage Cheat Sheet: equivalent Argon2id configurations (memory MiB, passes)
OWASP_ARGON2 = [(46, 1), (19, 2), (12, 3), (9, 4), (7, 5)]
OWASP_ARGON2_URL = "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id"
OWASP_PBKDF2_SHA256 = 600_000


def argon2_meets_owasp(memory_mib: int, passes: int) -> bool:
    """True if (m, t) is at least as strong as one OWASP row: m >= row memory and t >= row passes."""
    return any(memory_mib >= m and passes >= t for m, t in OWASP_ARGON2)


def _f(rule: str, title: str, sev: str, component: str, description: str, impact: str, remediation: str,
       evidence: dict[str, Any], file: str | None = None, cwe: str | None = None, basis: str = "rule default",
       reproduce: str = "python -m backend.audit run --only config") -> FindingDraft:
    return FindingDraft(rule_id=rule, title=title, description=description, component=component, severity=sev,
                        impact=impact, remediation=remediation, evidence=evidence, file=file, cwe=cwe,
                        severity_basis=basis, reproduce=reproduce, fingerprint_material=rule)


# --------------------------------------------------------------------------- #
def check_binding(env: AuditEnv) -> Outcome:
    """Every `host=` passed to the server in launcher.py is a loopback literal."""
    rel = "backend/launcher.py"
    tree = ast.parse(env.read(rel))
    hosts, binds = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg == "host":
                    hosts.append({"line": node.lineno, "value": k.value.value if isinstance(k.value, ast.Constant) else ast.unparse(k.value)})
            if isinstance(node.func, ast.Attribute) and node.func.attr == "bind" and node.args and isinstance(node.args[0], ast.Tuple):
                first = node.args[0].elts[0]
                binds.append({"line": node.lineno, "value": first.value if isinstance(first, ast.Constant) else ast.unparse(first)})
    bad = [h for h in hosts + binds if h["value"] not in LOOPBACK]
    ev = {"file": rel, "server_hosts": hosts, "socket_binds": binds}
    if not hosts:
        return Outcome(FAIL, ev, [_f("CFG-BIND-UNKNOWN", "Server binding could not be determined", MEDIUM, "launcher",
                                     "No host= argument was found in launcher.py.", "The listening address may default to all interfaces.",
                                     "Pass host='127.0.0.1' explicitly.", ev, rel)])
    if bad:
        return Outcome(FAIL, ev, [_f("CFG-BIND-NONLOOPBACK", "Server can bind to a non-loopback address", HIGH, "launcher",
                                     f"Non-loopback bindings: {bad}.", "Other machines on the network could reach the API.",
                                     "Bind to 127.0.0.1 only.", ev, rel, "CWE-1327")])
    return Outcome(PASS, ev)


def check_session_token(env: AuditEnv) -> Outcome:
    cfg = env.config
    ev: dict[str, Any] = {"require_session_token": cfg.require_session_token}
    src = env.read("backend/launcher.py")
    ev["launcher_generates_token_with_secrets_module"] = "secrets.token_urlsafe(32)" in src
    findings = []
    if not cfg.require_session_token:
        findings.append(_f("CFG-SESSION-DISABLED", "Session token requirement disabled", HIGH, "configuration",
                           "require_session_token is false in the active configuration.",
                           "Any process or other user account on this computer can use the local API without a token.",
                           "Set [server] require_session_token = true.", ev, cwe="CWE-306"))
    if not ev["launcher_generates_token_with_secrets_module"]:
        findings.append(_f("CFG-SESSION-TOKEN-SOURCE", "Session token generation not found", HIGH, "launcher",
                           "launcher.py does not create the session token with secrets.token_urlsafe(32).",
                           "A weak or missing session token allows local access by other accounts.",
                           "Generate it with the secrets module (256 bits).", ev, "backend/launcher.py", "CWE-330"))
    ev["note"] = "The development server (--reload) runs without a session token by design; it is not used by packaged builds."
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_hosts_and_cors(env: AuditEnv) -> Outcome:
    from ..api.app import ALLOWED_HOSTS
    app_src = env.read("backend/api/app.py")
    ev = {"allowed_hosts": list(ALLOWED_HOSTS), "cors_middleware_present": "CORSMiddleware" in app_src,
          "trusted_host_middleware_present": "TrustedHostMiddleware" in app_src}
    findings = []
    extra = [h for h in ALLOWED_HOSTS if h not in LOOPBACK]
    if extra or "*" in ALLOWED_HOSTS:
        findings.append(_f("CFG-HOSTS", "Host allow-list includes non-loopback names", HIGH, "api",
                           f"ALLOWED_HOSTS contains {extra}.", "DNS-rebinding protection is weakened.",
                           "Allow only 127.0.0.1, localhost and [::1].", ev, "backend/api/app.py", "CWE-350"))
    if not ev["trusted_host_middleware_present"]:
        findings.append(_f("CFG-NO-TRUSTEDHOST", "Host header is not validated", HIGH, "api", "TrustedHostMiddleware is not installed.",
                           "DNS-rebinding attacks can reach the API.", "Install TrustedHostMiddleware.", ev, "backend/api/app.py"))
    if ev["cors_middleware_present"]:
        findings.append(_f("CFG-CORS", "CORS middleware enabled", MEDIUM, "api", "CORSMiddleware is configured.",
                           "Cross-origin pages may be able to call the API.", "Remove CORS; the UI is same-origin.", ev, "backend/api/app.py", "CWE-942"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_security_headers(env: AuditEnv) -> Outcome:
    csp = {k.strip().split(" ")[0]: k.strip() for k in sec.CSP.split(";") if k.strip()}
    headers = {k.decode(): v.decode() for k, v in sec.SECURITY_HEADERS}
    ev = {"csp": sec.CSP, "headers": headers}
    problems = []
    for directive, want in (("default-src", "'self'"), ("script-src", "'self'"), ("object-src", "'none'"),
                            ("frame-ancestors", "'none'"), ("base-uri", "'none'")):
        if want not in csp.get(directive, ""):
            problems.append(f"CSP {directive} is not {want}")
    if "unsafe-inline" in csp.get("script-src", "") or "unsafe-eval" in sec.CSP:
        problems.append("CSP allows unsafe-inline/unsafe-eval scripts")
    for h, v in (("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"), ("referrer-policy", "no-referrer")):
        if headers.get(h) != v:
            problems.append(f"header {h} is not {v}")
    if problems:
        return Outcome(FAIL, ev, [_f("CFG-HEADERS", "Security headers incomplete", MEDIUM, "access-control", "; ".join(problems),
                                     "Weaker protection against script injection and click-jacking.", "Restore the missing directives.",
                                     ev, "backend/api/security.py", "CWE-693")])
    ev["note"] = "Static values only; the access audit verifies that responses actually carry them."
    return Outcome(PASS, ev)


def check_kdf_policy(env: AuditEnv) -> Outcome:
    """Executes the settings validator: which password-KDF parameters does CIPHER accept for NEW encryption?"""
    lim = Settings.INT_LIMITS
    ev: dict[str, Any] = {"limits": {k: list(lim[k]) for k in ("argon2_memory_mib", "argon2_iterations", "pbkdf2_iterations")},
                          "owasp_argon2id_rows_mib_passes": OWASP_ARGON2, "owasp_pbkdf2_sha256_iterations": OWASP_PBKDF2_SHA256,
                          "reference": OWASP_ARGON2_URL}
    findings: list[FindingDraft] = []
    weakest: list[list[int]] = []
    for mem in range(lim["argon2_memory_mib"][0], 64):
        for t in range(lim["argon2_iterations"][0], 4):
            try:
                Settings.validate_update(Settings(), {"argon2_memory_mib": mem, "argon2_iterations": t})
            except SettingsError:
                continue
            if not argon2_meets_owasp(mem, t):
                weakest.append([mem, t])
    ev["accepted_argon2_below_owasp"] = weakest[:20]
    ev["accepted_argon2_below_owasp_count"] = len(weakest)
    if weakest:
        findings.append(_f(
            "CRYPTO-ARGON2-BELOW-OWASP", "Settings accept Argon2id parameters below the OWASP minimum", MEDIUM, "settings",
            f"The settings validator accepts {len(weakest)} memory/passes combinations below every OWASP row, e.g. "
            f"{weakest[0][0]} MiB with {weakest[0][1]} pass(es). Each limit is checked separately, not the combination.",
            "If an administrator lowers both values, new password-protected data is cheaper to attack by offline guessing. "
            "Defaults (64 MiB, 3 passes) are not affected.",
            "Validate the (memory, passes) pair against the OWASP table: require passes >= 2 at 19-45 MiB, or memory >= 46 MiB for 1 pass.",
            ev, "backend/services/settings.py", "CWE-916",
            basis="medium: weakens a security control only after an explicit administrator change; no CVSS vector (not remotely exploitable)"))
    pbkdf_min = lim["pbkdf2_iterations"][0]
    try:
        Settings.validate_update(Settings(), {"password_kdf": "pbkdf2", "pbkdf2_iterations": pbkdf_min})
        accepted = True
    except SettingsError:
        accepted = False
    ev["pbkdf2_min_accepted"] = pbkdf_min if accepted else None
    if accepted and pbkdf_min < OWASP_PBKDF2_SHA256:
        findings.append(_f(
            "CRYPTO-PBKDF2-BELOW-OWASP", "Settings accept PBKDF2-HMAC-SHA256 iterations below the OWASP recommendation", LOW, "settings",
            f"pbkdf2_iterations can be set to {pbkdf_min}; OWASP recommends {OWASP_PBKDF2_SHA256} for PBKDF2-HMAC-SHA256 "
            "(210,000 is the OWASP figure for PBKDF2-HMAC-SHA512, which CIPHER does not use).",
            "Lower offline-guessing cost for new data encrypted with the optional PBKDF2 mode after an administrator change.",
            f"Raise the minimum to {OWASP_PBKDF2_SHA256} (files with fewer iterations remain decryptable).",
            ev, "backend/services/settings.py", "CWE-916",
            basis="low: opt-in legacy mode, administrator change required; default is compliant"))
    if env.settings is not None:
        s = env.settings
        ev["active"] = {"password_kdf": s.password_kdf, "argon2_memory_mib": s.argon2_memory_mib,
                        "argon2_iterations": s.argon2_iterations, "pbkdf2_iterations": s.pbkdf2_iterations}
        if s.password_kdf == "argon2id" and not argon2_meets_owasp(s.argon2_memory_mib, s.argon2_iterations):  # noqa: S105 - setting name, not a password
            findings.append(_f("CFG-ACTIVE-ARGON2-WEAK", "Active Argon2id settings are below the OWASP minimum", MEDIUM, "settings",
                               f"Current settings: {s.argon2_memory_mib} MiB, {s.argon2_iterations} pass(es).",
                               "New password-protected data is cheaper to attack.", "Raise memory or passes in Security settings.", ev["active"]))
        if s.password_kdf == "pbkdf2" and s.pbkdf2_iterations < OWASP_PBKDF2_SHA256:  # noqa: S105 - setting name, not a password
            findings.append(_f("CFG-ACTIVE-PBKDF2-WEAK", "Active PBKDF2 iterations are below the OWASP recommendation", LOW, "settings",
                               f"Current setting: {s.pbkdf2_iterations} iterations.", "New data is cheaper to attack.",
                               f"Use Argon2id, or at least {OWASP_PBKDF2_SHA256} iterations.", ev["active"]))
    else:
        ev["active"] = "not inspected (audit not running inside the application)"
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_data_permissions(env: AuditEnv) -> Outcome:
    if env.data_dir is None:
        return Outcome(NOT_RUN, {"reason": "No live data folder for this audit (CLI run without --data-dir). Not a pass."},
                       failure="no data folder supplied")
    if sys.platform == "win32":
        return Outcome(NOT_APPLICABLE, {"reason": "POSIX permission bits do not exist on Windows. Windows ACLs are NOT inspected (known coverage gap); "
                                                  "folder protection relies on the user-profile ACL.",
                                        "data_dir": str(env.data_dir)})
    checked, findings = [], []
    targets = [(env.data_dir, 0o700), (env.data_dir / "keystore.cipher", 0o600), (env.data_dir / "settings.json", 0o600),
               (env.data_dir / "audit-signing", 0o700), (env.data_dir / "audit-signing" / "audit-signing-ed25519.pem", 0o600),
               (env.data_dir / "audit", 0o700), (env.data_dir / "logs", 0o700)]
    for path, want in targets:
        if not path.exists():
            continue
        mode = stat.S_IMODE(os.stat(path).st_mode)
        ok = (mode & 0o077) == 0
        checked.append({"path": path.name if path != env.data_dir else "<data>", "mode": oct(mode), "expected": oct(want), "private": ok})
        if not ok:
            findings.append(_f("CFG-PERMISSIONS", "CIPHER file readable by other accounts", MEDIUM, "storage",
                               f"{path.name} has mode {oct(mode)}.", "Other local users may read encrypted key material or audit data.",
                               f"chmod {oct(want)[2:]} the file or folder.", {"path": str(path), "mode": oct(mode)}, cwe="CWE-732",
                               basis="medium: key store contents are themselves encrypted"))
    return Outcome(FAIL if findings else PASS, {"checked": checked}, findings)


def check_log_redaction(env: AuditEnv) -> Outcome:
    """Dynamic: feed synthetic secrets through the real RedactingFilter and check none survive."""
    synthetic = {"session_token": "Tk" + "q" * 41, "hex_key": "ab" * 32, "cipher_token": "CIPHER1." + "Z" * 30,
                 "query_password": "password=" + "Pw" + "x" * 10}
    record = logging.LogRecord("cipher.audit", logging.INFO, __file__, 1,
                               "values %s %s %s %s", tuple(synthetic.values()), None)
    RedactingFilter().filter(record)
    out = record.getMessage()
    leaked = [k for k, v in synthetic.items() if v in out or v.split("=")[-1] in out]
    src = env.read("backend/logging_setup.py")
    handlers_filtered = src.count("addFilter(RedactingFilter())")
    ev = {"synthetic_values_tested": list(synthetic), "leaked": leaked, "handlers_with_filter_in_source": handlers_filtered,
          "redact_function_available": callable(redact),
          "limitation": "Redaction is a pattern-based safety net. It cannot detect short or low-entropy secrets (e.g. a short password passed in a free-form message)."}
    findings = []
    if leaked:
        findings.append(_f("LOG-REDACTION", "Log redaction does not mask a sensitive value", MEDIUM, "logging",
                           f"Values that survived redaction: {leaked}.", "Secrets could be written to log files.",
                           "Extend the redaction patterns.", ev, "backend/logging_setup.py", "CWE-532"))
    if handlers_filtered < 2:
        findings.append(_f("LOG-HANDLER-UNFILTERED", "A log handler is not redacted", MEDIUM, "logging",
                           "setup_logging attaches RedactingFilter to fewer than two handlers (console and file).",
                           "Unredacted log output.", "Attach RedactingFilter to every handler.", ev, "backend/logging_setup.py", "CWE-532"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_runtime_config(env: AuditEnv) -> Outcome:
    cfg = env.config
    ev = {"log_level": cfg.log_level, "max_upload_mib": cfg.max_upload_mib, "max_json_mib": cfg.max_json_mib,
          "job_workers": cfg.job_workers, "result_ttl_minutes": cfg.result_ttl_minutes, "upload_ttl_minutes": cfg.upload_ttl_minutes,
          "api_docs_path": "/api/docs (requires the session; tested by the access audit)"}
    findings = []
    if cfg.log_level == "debug":
        findings.append(_f("CFG-DEBUG-LOGGING", "Debug logging enabled", INFO, "configuration", "log_level is 'debug'.",
                           "More detail in logs (still redacted).", "Use 'info' in normal operation.", ev))
    try:
        cfg.validated()
        ev["config_validates"] = True
    except Exception as e:  # noqa: BLE001 - reported as evidence
        ev["config_validates"] = False
        findings.append(_f("CFG-INVALID", "Active configuration does not validate", MEDIUM, "configuration", str(e)[:200],
                           "Unexpected behaviour.", "Fix cipher.toml.", ev))
    ev["engine_registry"] = list(ce.AEAD_REGISTRY)
    if env.data_dir is not None and (env.data_dir / "settings.json").is_file():
        from .inventory import sha256_file
        ev["settings_sha256"] = sha256_file(env.data_dir / "settings.json")  # used by drift detection; settings hold no secrets
    if env.settings is not None:
        ev["settings"] = {k: getattr(env.settings, k) for k in ("password_kdf", "argon2_memory_mib", "argon2_iterations",
                                                                 "pbkdf2_iterations", "chunk_size_kib", "keystore_autolock_minutes")}
    return Outcome(FAIL if any(f.severity != INFO for f in findings) else PASS, ev, findings)


CHECKS = [
    CheckSpec("config.binding", "Server listens on loopback only", "config", "launcher", M_STATIC, check_binding),
    CheckSpec("config.session_token", "Session token required and generated securely", "config", "access-control", M_CONFIG, check_session_token),
    CheckSpec("config.hosts_cors", "Host allow-list and no CORS", "config", "api", M_STATIC, check_hosts_and_cors),
    CheckSpec("config.security_headers", "Content-Security-Policy and security headers configured", "config", "access-control", M_STATIC, check_security_headers),
    CheckSpec("crypto.kdf_parameters", "Password KDF parameters accepted by settings vs. OWASP minimums", "crypto", "settings", M_TEST, check_kdf_policy),
    CheckSpec("config.data_permissions", "Data folder and key files are private", "config", "storage", M_CONFIG, check_data_permissions),
    CheckSpec("config.log_redaction", "Log redaction masks synthetic secrets", "config", "logging", M_TEST, check_log_redaction),
    CheckSpec("config.runtime", "Active runtime configuration", "config", "configuration", M_CONFIG, check_runtime_config),
]


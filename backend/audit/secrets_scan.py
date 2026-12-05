"""Secret scanning over every text file in the inventory (not only code).

Matched values are MASKED in all evidence (first 4 characters and the length);
the full value is never stored, logged or reported. Matches inside test code
(policy.test_fixture_paths) are kept but rated informational, because tests
legitimately contain throw-away credentials.
"""

from __future__ import annotations

import re
from typing import Any

from .inventory import FileEntry, Inventory
from .model import CRITICAL, HIGH, INFO, MEDIUM, FindingDraft

_B = "-----BEGIN "
PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("SEC-PRIVATE-KEY", "Private key block", CRITICAL,
     re.compile(re.escape(_B) + r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("SEC-AWS-KEY", "AWS access key ID", HIGH, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC-GITHUB-TOKEN", "GitHub token", HIGH, re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("SEC-SLACK-TOKEN", "Slack token", HIGH, re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("SEC-GOOGLE-KEY", "Google API key", HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("SEC-STRIPE-KEY", "Stripe secret key", HIGH, re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}\b")),
    ("SEC-JWT", "JSON Web Token", MEDIUM, re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("SEC-CREDENTIAL-ASSIGNMENT", "Hard-coded credential", MEDIUM, re.compile(
        r"""(?i)\b(?P<name>password|passwd|passphrase|secret|secret_key|api_key|apikey|access_token|auth_token|private_key|client_secret)\b"""
        r"""\s*[:=]\s*(?P<q>["'])(?P<val>[^"'\s]{8,})(?P=q)""")),
]
SENSITIVE_FILENAMES = {
    ".env": ("Environment file in the source tree", MEDIUM),
    "id_rsa": ("SSH private key file", CRITICAL), "id_ed25519": ("SSH private key file", CRITICAL),
    "keystore.cipher": ("CIPHER key store outside the data folder", HIGH),
    "cipher.toml": ("Local configuration file (check it contains no credentials)", INFO),
}
SENSITIVE_SUFFIXES = {".pem": ("PEM file in the source tree", HIGH), ".p12": ("PKCS#12 file", HIGH), ".pfx": ("PKCS#12 file", HIGH),
                      ".key": ("Key file in the source tree", HIGH)}
PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|\.+|<[^>]+>|\$\{?[A-Z_]+\}?|changeme|example\w*|placeholder|your[_-]?\w*|redacted|dummy\w*|test\w*|correct horse.*|hunter2)$")
# `"prefix-" + os.urandom(8).hex()`: the literal is only a prefix of a value generated at run time.
RUNTIME_SUFFIX = re.compile(r"\s*\+\s*[A-Za-z_][\w.]*\(")


def _shown(value: str) -> int:
    """How many leading characters a mask may show: none for short values (an 8-character password must not
    lose half of itself), at most 4 for long tokens whose prefix only names the token type."""
    return 4 if len(value) >= 24 else 2 if len(value) >= 12 else 0


def mask(value: str) -> str:
    return f"{value[:_shown(value)]}… ({len(value)} characters, masked)"


def redact(text: str) -> str:
    """Mask every secret-pattern match in a code excerpt before it is stored as evidence (SAST, bandit, ruff)."""
    def _sub(m: re.Match[str]) -> str:
        if "val" in m.re.groupindex:
            v = m.group("val")
            return m.group(0).replace(v, mask(v))
        return mask(m.group(0))

    out = text
    for _rule, _title, _sev, rx in PATTERNS:
        out = rx.sub(_sub, out)
    return out


def _is_fixture(entry: FileEntry, policy: dict[str, Any]) -> bool:
    return entry.path.startswith(tuple(policy.get("test_fixture_paths", [])))


def scan(inv: Inventory, policy: dict[str, Any]) -> dict[str, Any]:
    findings: list[FindingDraft] = []
    inspected: list[str] = []
    for entry in inv.files:
        name = entry.path.rsplit("/", 1)[-1]
        fixture = _is_fixture(entry, policy)
        sens = SENSITIVE_FILENAMES.get(name) or SENSITIVE_SUFFIXES.get("." + name.rsplit(".", 1)[-1] if "." in name else "")
        if sens:
            title, sev = sens
            findings.append(FindingDraft(
                rule_id="SEC-SENSITIVE-FILE", title=title, component=entry.component,
                severity=INFO if fixture else sev, file=entry.path,
                description=f"A file named '{name}' exists in the audited tree (tracked by git: {entry.tracked}).",
                impact="Credentials committed to a source tree are exposed to everyone with access to it.",
                remediation="Remove the file from the tree and rotate any credential it contained.",
                evidence={"file": entry.path, "tracked_by_git": entry.tracked, "size": entry.size},
                severity_basis="rule default" if not fixture else "informational: test path",
                reproduce="python -m backend.audit run --only secrets", cwe="CWE-798", fingerprint_material=name))
        if not entry.text:
            continue
        text = entry.read_text(inv.root)
        inspected.append(entry.path)
        for no, line in enumerate(text.splitlines(), start=1):
            for rule, title, sev, rx in PATTERNS:
                for m in rx.finditer(line):
                    value = m.group("val") if "val" in rx.groupindex else m.group(0)
                    if rule == "SEC-CREDENTIAL-ASSIGNMENT" and (
                            PLACEHOLDER.match(value) or value.lower() == m.group("name").lower()
                            or RUNTIME_SUFFIX.match(line, m.end())):
                        continue  # a placeholder, a label repeating the field name, or a prefix joined to a run-time value
                    severity = INFO if fixture else sev
                    findings.append(FindingDraft(
                        rule_id=rule, title=title, component=entry.component, severity=severity,
                        file=entry.path, line=no, cwe="CWE-798",
                        description=f"{title} pattern matched. The value is masked: {mask(value)}.",
                        impact="A credential in source code can be read by anyone with the code and cannot be rotated without a release.",
                        remediation="Remove the value, rotate the credential, and load secrets at run time from a protected store.",
                        evidence={"file": entry.path, "line": no, "match": mask(value), "pattern": rule},
                        severity_basis="informational: test path (policy.test_fixture_paths)" if fixture else "rule default",
                        reproduce="python -m backend.audit run --only secrets",
                        fingerprint_material=f"{rule}:{value[:_shown(value)]}:{len(value)}"))  # no line number: moving a secret is not a fix
    return {"findings": findings, "inspected": inspected, "patterns": [p[0] for p in PATTERNS]}

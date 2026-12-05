"""Software composition analysis (SCA): inventory, pinning, SBOM and known vulnerabilities.

Vulnerability data sources, in order:
  1. an OSV advisory export supplied by the administrator (offline; `--advisories FILE`)
  2. the OSV API, only when the administrator explicitly enables online checks for this audit
If neither is available the vulnerability check is recorded as NOT RUN, never as passed.
"""

from __future__ import annotations

import json
import re
from importlib import metadata
from pathlib import Path
from typing import Any

from . import netclient
from .env import AuditEnv
from .model import (
    CRITICAL,
    FAIL,
    HIGH,
    INFO,
    LOW,
    M_INVENTORY,
    M_TOOL,
    MEDIUM,
    NOT_RUN,
    PASS,
    CheckSpec,
    FindingDraft,
    Outcome,
)

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
PYPI = "https://pypi.org/pypi/{name}/json"


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(text: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().rstrip("\\").strip()
        if "==" not in line or line.startswith("-"):
            continue
        name, _, rest = line.partition("==")
        version = rest.split(";")[0].split()[0]
        out[canonical(name)] = {"name": name.strip(), "version": version, "hashes": "--hash=" in raw}
    return out


def _version_key(v: str) -> tuple[Any, ...]:
    """Simplified PEP 440 ordering (release numbers, then pre/post markers). Sufficient for OSV ranges of PyPI packages."""
    try:
        from packaging.version import (
            Version,  # available in most environments; preferred
        )
        return (0, Version(v))
    except Exception:  # noqa: BLE001 - fall back to a simple parser
        nums = [int(x) for x in re.findall(r"\d+", v.split("+")[0])[:6]]
        pre = 0 if re.search(r"(a|b|rc|dev)\d*", v) else 1
        return (1, tuple(nums), pre)


def affected(version: str, osv: dict[str, Any], name: str) -> bool:
    for aff in osv.get("affected", []):
        pkg = aff.get("package", {})
        if canonical(pkg.get("name", "")) != name or pkg.get("ecosystem", "PyPI") != "PyPI":
            continue
        if version in aff.get("versions", []):
            return True
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            introduced, hit = None, False
            for ev in rng.get("events", []):
                if "introduced" in ev:
                    introduced = ev["introduced"]
                    hit = introduced == "0" or _version_key(version) >= _version_key(introduced)
                elif "fixed" in ev and hit:
                    if _version_key(version) < _version_key(ev["fixed"]):
                        return True
                    hit = False
                elif "last_affected" in ev and hit:
                    if _version_key(version) <= _version_key(ev["last_affected"]):
                        return True
                    hit = False
            if hit and introduced is not None:
                return True
    return False


def installed_runtime(env: AuditEnv) -> dict[str, str]:
    lock = parse_lock(env.read("requirements.lock")) if env.exists("requirements.lock") else {}
    out = {}
    for key, entry in lock.items():
        try:
            out[key] = metadata.version(entry["name"])
        except metadata.PackageNotFoundError:
            out[key] = ""
    return out


def _severity_from_osv(v: dict[str, Any]) -> tuple[str, str | None, float | None, str]:
    from .cvss import CvssError, base_score, rating
    for s in v.get("severity", []):
        vec = s.get("score", "")
        if s.get("type") == "CVSS_V3" and vec.startswith("CVSS:3.1/"):
            try:
                score = base_score(vec)
                return rating(score), vec, score, "CVSS v3.1 base score from the advisory"
            except CvssError:
                pass
    db = str((v.get("database_specific") or {}).get("severity", "")).lower()
    mapping = {"critical": CRITICAL, "high": HIGH, "moderate": MEDIUM, "medium": MEDIUM, "low": LOW}
    if db in mapping:
        return mapping[db], None, None, "advisory database severity label"
    return MEDIUM, None, None, "no severity in the advisory: medium assumed until reviewed (not inflated to high)"


# --------------------------------------------------------------------------- #
def check_lock(env: AuditEnv) -> Outcome:
    if not env.exists("requirements.lock"):
        return Outcome(FAIL, {"reason": "requirements.lock missing"}, [FindingDraft(
            rule_id="SCA-NO-LOCK", title="No dependency lock file", description="requirements.lock is missing.", component="dependencies",
            severity=MEDIUM, impact="Unreviewed dependency versions may be installed.", remediation="Commit an exact-version lock file.",
            fingerprint_material="nolock")])
    lock = parse_lock(env.read("requirements.lock"))
    inst = installed_runtime(env)
    mismatched = {k: {"locked": lock[k]["version"], "installed": v or "not installed"} for k, v in inst.items() if v != lock[k]["version"]}
    unhashed = [k for k, e in lock.items() if not e["hashes"]]
    ranges = [ln.strip() for ln in env.read("requirements.txt").splitlines() if ln.strip() and not ln.startswith("#")] if env.exists("requirements.txt") else []
    ev = {"locked_packages": len(lock), "mismatched": mismatched, "packages_without_hashes": len(unhashed), "declared_ranges": ranges}
    findings = []
    if mismatched:
        findings.append(FindingDraft(rule_id="SCA-LOCK-MISMATCH", title="Installed dependencies differ from the lock file", component="dependencies",
                                     severity=MEDIUM, description=f"{len(mismatched)} package(s) differ: {sorted(mismatched)[:10]}.",
                                     impact="CIPHER runs with versions that were not tested.", remediation="python -m pip install -r requirements.lock",
                                     evidence={"mismatched": mismatched}, file="requirements.lock", cwe="CWE-1104",
                                     fingerprint_material=",".join(sorted(mismatched))))
    if unhashed:
        findings.append(FindingDraft(rule_id="SCA-NO-HASHES", title="Dependency lock file has no integrity hashes", component="dependencies",
                                     severity=LOW, description=f"{len(unhashed)} of {len(lock)} locked packages have no --hash pin.",
                                     impact="A compromised package index or mirror could substitute a different file with the same version number.",
                                     remediation="Generate the lock with hashes (e.g. pip-compile --generate-hashes) and install with --require-hashes.",
                                     evidence={"count": len(unhashed)}, file="requirements.lock", cwe="CWE-494",
                                     severity_basis="low: packages come from PyPI over TLS; exploitation needs a compromised index or mirror",
                                     fingerprint_material="nohashes"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def build_sbom(env: AuditEnv) -> dict[str, Any]:
    from .. import __version__
    comps = []
    lock = parse_lock(env.read("requirements.lock")) if env.exists("requirements.lock") else {}
    for key, entry in sorted(lock.items()):
        try:
            ver = metadata.version(entry["name"])
            lic = metadata.metadata(entry["name"]).get("License-Expression") or metadata.metadata(entry["name"]).get("License") or ""
        except metadata.PackageNotFoundError:
            ver, lic = "", ""
        comps.append({"type": "library", "name": key, "version": ver or entry["version"], "purl": f"pkg:pypi/{key}@{ver or entry['version']}",
                      "licenses": [lic[:80]] if lic else [], "installed": bool(ver)})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "cipher", "version": __version__}},
            "components": comps,
            "note": "Runtime dependencies from requirements.lock with installed versions. Transitive build tools are not included."}


def check_sbom(env: AuditEnv) -> Outcome:
    sbom = build_sbom(env)
    env.cache["sbom"] = sbom
    missing = [c["name"] for c in sbom["components"] if not c["installed"]]
    ev = {"components": len(sbom["components"]), "not_installed": missing, "sbom": sbom}
    return Outcome(PASS if sbom["components"] else FAIL, ev)


def _load_advisories(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text("utf-8"))
    if isinstance(data, dict):
        data = data.get("vulns") or data.get("results") or [data]
    if not isinstance(data, list):
        raise ValueError("advisory file must contain an OSV object, a list of them, or {'vulns': [...]}")
    return [d for d in data if isinstance(d, dict) and "id" in d]


def check_vulnerabilities(env: AuditEnv) -> Outcome:
    inst = {k: v for k, v in installed_runtime(env).items() if v}
    sources: list[str] = []
    advisories: list[dict[str, Any]] = []
    errors: list[str] = []
    if env.options.advisory_file:
        try:
            advisories += _load_advisories(Path(env.options.advisory_file))
            sources.append(f"offline OSV file ({Path(env.options.advisory_file).name}, {len(advisories)} advisories)")
        except (OSError, ValueError) as e:
            errors.append(f"advisory file unreadable: {type(e).__name__}")
    if env.options.online:
        try:
            q = {"queries": [{"package": {"name": k, "ecosystem": "PyPI"}, "version": v} for k, v in sorted(inst.items())]}
            res = netclient.request_json(OSV_BATCH, q, enabled=env.options.online)
            ids = sorted({v["id"] for r in res.get("results", []) for v in (r.get("vulns") or [])})
            for vid in ids[:100]:
                advisories.append(netclient.request_json(OSV_VULN.format(id=vid), None, enabled=env.options.online))
            sources.append(f"OSV API (online, explicitly enabled; sent {len(inst)} package names and versions)")
        except Exception as e:  # noqa: BLE001 - network failures are recorded, never treated as "no vulnerabilities"
            errors.append(f"OSV API query failed: {type(e).__name__}")
    ev: dict[str, Any] = {"packages_checked": inst, "sources": sources, "errors": errors}
    if not sources:
        ev["reason"] = ("No vulnerability data source was available: online checks are disabled and no offline advisory file was supplied. "
                        "This is NOT a pass. Supply an OSV export with --advisories FILE or enable the online check.")
        return Outcome(NOT_RUN, ev, failure="no vulnerability data source")
    findings = []
    seen = set()
    for adv in advisories:
        for name, ver in inst.items():
            if (adv["id"], name) in seen or not affected(ver, adv, name):
                continue
            seen.add((adv["id"], name))
            sev, vec, score, basis = _severity_from_osv(adv)
            fixed = sorted({e["fixed"] for a in adv.get("affected", []) for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e})
            findings.append(FindingDraft(
                rule_id="SCA-VULN", title=f"{name} {ver}: {adv['id']}", component="dependencies", severity=sev,
                description=(adv.get("summary") or adv.get("details") or "")[:400], impact="A known vulnerability affects an installed dependency.",
                remediation=f"Upgrade {name} to a fixed version ({', '.join(fixed) or 'see advisory'}) and update requirements.lock.",
                evidence={"advisory": adv["id"], "aliases": adv.get("aliases", [])[:10], "package": name, "installed": ver, "fixed": fixed},
                cvss_vector=vec, cvss_score=score, severity_basis=basis, file="requirements.lock",
                reproduce="python -m backend.audit run --only deps.vulnerabilities --online", fingerprint_material=f"{adv['id']}:{name}"))
    ev["advisories_evaluated"] = len(advisories)
    ev["limitation"] = "Only advisories present in the data source are found; an empty result does not prove the absence of vulnerabilities."
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_outdated(env: AuditEnv) -> Outcome:
    inst = {k: v for k, v in installed_runtime(env).items() if v}
    if not env.options.online:
        return Outcome(NOT_RUN, {"reason": "Online checks are disabled; outdated-version detection needs PyPI. Not a pass."},
                       failure="online checks disabled")
    newer, errors = {}, []
    for name, ver in sorted(inst.items()):
        try:
            latest = netclient.request_json(PYPI.format(name=name), None, enabled=env.options.online)["info"]["version"]
        except Exception as e:  # noqa: BLE001
            errors.append(f"{name}: {type(e).__name__}")
            continue
        if _version_key(latest) > _version_key(ver):
            newer[name] = {"installed": ver, "latest": latest}
    ev = {"newer_versions_available": newer, "errors": errors, "sent": "package names only (PyPI JSON API)"}
    findings = [FindingDraft(rule_id="SCA-OUTDATED", title=f"Newer version of {n} available", component="dependencies", severity=INFO,
                             description=f"Installed {d['installed']}, latest {d['latest']}.", impact="Missing fixes and improvements (not necessarily security-relevant).",
                             remediation="Review the changelog, update the lock file and re-run the tests.", evidence=d,
                             fingerprint_material=f"{n}:{d['latest']}") for n, d in newer.items()]
    return Outcome(PASS, ev, findings)


CHECKS = [
    CheckSpec("deps.lock", "Lock file pinning matches installed packages", "dependencies", "dependencies", M_INVENTORY, check_lock),
    CheckSpec("deps.sbom", "Software bill of materials generated", "dependencies", "dependencies", M_INVENTORY, check_sbom),
    CheckSpec("deps.vulnerabilities", "Known vulnerabilities in dependencies (OSV)", "dependencies", "dependencies", M_TOOL, check_vulnerabilities),
    CheckSpec("deps.outdated", "Outdated dependencies (PyPI)", "dependencies", "dependencies", M_TOOL, check_outdated, required=False),
]

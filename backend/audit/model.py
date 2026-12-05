"""Data model shared by every audit module: check results, finding drafts and their vocabularies."""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

# ---- check results --------------------------------------------------------- #
PASS = "pass"  # noqa: S105 - result label. The check ran completely and found no problem.
FAIL = "fail"              # the check ran and found at least one problem (findings attached)
ERROR = "error"            # the check could not complete (exception, missing input)
SKIPPED = "skipped"        # the check was not executed (tool missing, not enabled)
NOT_RUN = "not_run"        # a required data source was unavailable (e.g. no advisory data)
NOT_APPLICABLE = "not_applicable"  # the check does not apply on this platform/configuration
UNVERIFIED = "unverified"  # the property cannot be established by an automated check

RESULTS = (PASS, FAIL, ERROR, SKIPPED, NOT_RUN, NOT_APPLICABLE, UNVERIFIED)
# Only these mean "the check ran to completion". Anything else is missing evidence.
EXECUTED = frozenset({PASS, FAIL})
# A required check is satisfied for completeness if it executed, or if the property it tests does not exist on
# this platform (the reason is recorded). NOT_RUN / SKIPPED / ERROR / UNVERIFIED are never satisfied.
SATISFIED = EXECUTED | {NOT_APPLICABLE}

# Methodologies (how strong the evidence is)
M_TEST = "dynamic_test"       # executed code and observed behaviour
M_STATIC = "static_analysis"  # inspected source code without executing it
M_CONFIG = "configuration_inspection"
M_INVENTORY = "inventory"
M_TOOL = "external_tool"      # an independent third-party tool
M_DOCS = "document_review"
M_CROSSCHECK = "cross_check"  # re-running or comparing other results

# ---- findings -------------------------------------------------------------- #
CRITICAL, HIGH, MEDIUM, LOW, INFO = "critical", "high", "medium", "low", "informational"
SEVERITIES = (CRITICAL, HIGH, MEDIUM, LOW, INFO)
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # 0 = most severe

# Finding lifecycle. A finding is never deleted; state changes are appended events.
S_OPEN = "open"
S_FIX_PROPOSED = "fix_proposed"
S_FIX_APPLIED = "fix_applied"        # a change was made, NOT yet verified
S_RESOLVED = "resolved"              # a later complete check no longer reproduces it
S_FALSE_POSITIVE = "false_positive"  # triaged with a written justification
S_ACCEPTED = "accepted_risk"         # triaged with a written justification
S_REOPENED = "reopened"
STATUSES = (S_OPEN, S_FIX_PROPOSED, S_FIX_APPLIED, S_RESOLVED, S_FALSE_POSITIVE, S_ACCEPTED, S_REOPENED)
UNRESOLVED = frozenset({S_OPEN, S_FIX_PROPOSED, S_FIX_APPLIED, S_REOPENED})


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class FindingDraft:
    """A problem observed by a check during one audit."""

    rule_id: str
    title: str
    description: str
    component: str
    severity: str
    impact: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    file: str | None = None
    line: int | None = None
    cvss_vector: str | None = None
    cvss_score: float | None = None
    severity_basis: str = "rule default (not a contextual risk analysis)"
    reproduce: str = ""
    cwe: str | None = None
    fingerprint_material: str = ""  # stable text identifying the issue (e.g. the normalised source line)

    def fingerprint(self) -> str:
        material = "|".join([self.rule_id, self.component, self.file or "", self.fingerprint_material])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d


@dataclass
class CheckResult:
    check_id: str
    title: str
    category: str
    component: str
    methodology: str
    result: str
    started_at: str
    finished_at: str
    duration_ms: int
    evidence: dict[str, Any] = field(default_factory=dict)
    failure: str | None = None
    findings: list[FindingDraft] = field(default_factory=list)
    required: bool = True
    versions: dict[str, str] = field(default_factory=dict)

    @property
    def executed(self) -> bool:
        return self.result in EXECUTED

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d


@dataclass
class Outcome:
    """What a check function returns. The runner adds timing and metadata."""

    result: str
    evidence: dict[str, Any] = field(default_factory=dict)
    findings: list[FindingDraft] = field(default_factory=list)
    failure: str | None = None

    def __post_init__(self) -> None:
        if self.result not in RESULTS:
            raise ValueError(f"invalid result {self.result!r}")
        # Fail-safe: a check that reports findings above informational cannot pass.
        if self.result == PASS and any(f.severity != INFO for f in self.findings):
            self.result = FAIL


class Stopwatch:
    def __init__(self) -> None:
        self.started_at = utc_now()
        self._t0 = time.perf_counter()

    def elapsed_ms(self) -> int:
        return int((time.perf_counter() - self._t0) * 1000)


@dataclass(frozen=True)
class CheckSpec:
    """A registered check. `fn(env) -> Outcome`. `required` checks must execute for a complete audit."""

    check_id: str
    title: str
    category: str      # sast | secrets | config | crypto | access | dependencies | external | inventory | verification | regression
    component: str
    methodology: str
    fn: Any
    required: bool = True
    description: str = ""

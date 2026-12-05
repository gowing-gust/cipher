"""The environment an audit runs in: what is audited and with which options."""

from __future__ import annotations

import contextlib
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from .inventory import Inventory, build_inventory, load_policy, source_root


@dataclass
class AuditOptions:
    online: bool = False            # explicit opt-in: query OSV/PyPI with package names and versions only
    advisory_file: Path | None = None  # offline OSV advisory export supplied by the administrator
    external_tools: bool = True     # run bandit / ruff / pip-audit if installed (pip-audit only when online)
    run_test_suite: bool = False    # run the project's pytest suite as a regression check (source checkouts)
    only: list[str] | None = None   # restrict to check-id prefixes (the audit is then marked partial)
    seed: int = 20261204            # seed for reproducible fuzzing
    trigger: str = "manual"         # manual | scheduled | cli | ci


@dataclass
class AuditEnv:
    root: Path
    policy: dict[str, Any]
    config: Config
    data_dir: Path | None            # the live data folder (only metadata is inspected, never key contents)
    settings: Any | None             # live Settings object, if running inside the app
    options: AuditOptions
    workdir: Path                    # private temporary directory for dynamic tests
    _inventory: Inventory | None = field(default=None, repr=False)
    cache: dict[str, Any] = field(default_factory=dict)
    cleanups: list[Any] = field(default_factory=list)

    def cleanup(self) -> None:
        while self.cleanups:
            fn = self.cleanups.pop()
            with contextlib.suppress(Exception):  # best-effort cleanup of the audit's own temporary resources
                fn()

    @property
    def inventory(self) -> Inventory:
        if self._inventory is None:
            self._inventory = build_inventory(self.root, self.policy)
        return self._inventory

    def read(self, rel: str) -> str:
        return (self.root / rel).read_text("utf-8")

    def exists(self, rel: str) -> bool:
        return (self.root / rel).is_file()


def make_env(*, config: Config | None = None, data_dir: Path | None = None, settings: Any | None = None,
             options: AuditOptions | None = None, root: Path | None = None, workdir: Path | None = None) -> AuditEnv:
    wd = workdir or Path(tempfile.mkdtemp(prefix="cipher-audit-"))
    return AuditEnv(root=(root or source_root()).resolve(), policy=load_policy(), config=config or Config(),
                    data_dir=data_dir, settings=settings, options=options or AuditOptions(), workdir=wd)

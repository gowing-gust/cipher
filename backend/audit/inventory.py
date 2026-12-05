"""Source inventory: enumerate EVERY file under the source root (no sampling).

For each file: relative path, size, SHA-256, component, file type, whether its
content can be scanned as text. Excluded directories are listed with the reason
from policy.json, so a report always says exactly what was and was not inspected.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess  # noqa: S404 - fixed argument lists, no shell
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import platform_integration as pi

POLICY_FILE = Path(__file__).with_name("policy.json")
MANIFEST_NAME = "SOURCE_MANIFEST.json"
MAX_TEXT_SCAN = 2 * 1024 * 1024  # larger text files are hashed but not content-scanned (recorded)

TYPES = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".html": "html", ".htm": "html",
    ".css": "css", ".md": "markdown", ".json": "json", ".toml": "toml", ".txt": "text",
    ".sh": "shell", ".bat": "batch", ".cmd": "batch", ".ps1": "powershell", ".yml": "yaml", ".yaml": "yaml",
    ".iss": "installer", ".svg": "svg", ".cfg": "config", ".ini": "config", ".lock": "lockfile",
}
COMPONENTS = (
    ("backend/core/engine.py", "encryption-engine"), ("backend/core/", "storage"),
    ("backend/services/keystore.py", "key-management"), ("backend/services/", "services"),
    ("backend/api/security.py", "access-control"), ("backend/api/", "api"),
    ("backend/audit/", "assurance-subsystem"), ("backend/", "backend"),
    ("frontend/", "frontend"), ("tests/", "tests"), ("packaging/", "packaging"),
    (".github/", "ci"), ("documentation/", "documentation"), ("scripts/", "tooling"),
)


def load_policy() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(POLICY_FILE.read_text("utf-8"))
    return data


def source_root() -> Path:
    """The tree that is audited: the project checkout, or in a packaged build the bundled source copy."""
    if pi.FROZEN:
        return pi.resource_root() / "source"
    return pi.PROJECT_ROOT


def component_of(rel: str) -> str:
    for prefix, name in COMPONENTS:
        if rel == prefix or rel.startswith(prefix):
            return name
    return "project-root"


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: str
    component: str
    type: str
    text: bool
    tracked: bool | None = None
    note: str | None = None

    def read_text(self, root: Path) -> str:
        return (root / self.path).read_text("utf-8", errors="replace")


@dataclass
class Inventory:
    root: Path
    files: list[FileEntry] = field(default_factory=list)
    excluded: list[dict[str, Any]] = field(default_factory=list)
    unreadable: list[dict[str, str]] = field(default_factory=list)
    git: dict[str, Any] = field(default_factory=dict)
    manifest: dict[str, Any] = field(default_factory=dict)

    def by_type(self, *types: str) -> list[FileEntry]:
        return [f for f in self.files if f.type in types and f.text]

    def get(self, rel: str) -> FileEntry | None:
        return next((f for f in self.files if f.path == rel), None)

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for f in self.files:
            counts[f.type] = counts.get(f.type, 0) + 1
        return {"root": str(self.root), "file_count": len(self.files), "total_bytes": sum(f.size for f in self.files),
                "by_type": dict(sorted(counts.items())), "excluded": self.excluded, "unreadable": self.unreadable,
                "git": self.git, "manifest": self.manifest}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _git(root: Path, *args: str) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        out = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603, S607
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def git_info(root: Path) -> dict[str, Any]:
    head = _git(root, "rev-parse", "HEAD")
    if head is None:
        return {"available": False}
    status = _git(root, "status", "--porcelain") or ""
    return {"available": True, "revision": head.strip(), "dirty": bool(status.strip()),
            "uncommitted_paths": [line[3:] for line in status.splitlines()][:200],
            "branch": (_git(root, "rev-parse", "--abbrev-ref", "HEAD") or "").strip()}


def build_inventory(root: Path | None = None, policy: dict[str, Any] | None = None) -> Inventory:
    root = (root or source_root()).resolve()
    policy = policy or load_policy()
    excluded_dirs: dict[str, str] = policy.get("excluded_dirs", {})
    inv = Inventory(root=root)
    inv.git = git_info(root)
    tracked: set[str] | None = None
    if inv.git.get("available"):
        listing = _git(root, "ls-files", "-z")
        tracked = set(filter(None, (listing or "").split("\0")))

    excluded_seen: dict[str, dict[str, Any]] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            reason = excluded_dirs.get(rel) or (excluded_dirs.get(d) if d in {"__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache", "node_modules"} else None)
            if reason:
                excluded_seen[rel] = {"path": rel + "/", "reason": reason}
            elif os.path.islink(os.path.join(dirpath, d)):
                excluded_seen[rel] = {"path": rel + "/", "reason": "symbolic link (not followed)"}
            else:
                keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = Path(dirpath) / name
            if full.is_symlink():
                inv.excluded.append({"path": rel, "reason": "symbolic link (not followed)"})
                continue
            try:
                size = full.stat().st_size
                digest = sha256_file(full)
                with open(full, "rb") as f:
                    head = f.read(8192)
            except OSError as e:
                inv.unreadable.append({"path": rel, "error": type(e).__name__})
                continue
            ftype = TYPES.get(full.suffix.lower(), "other")
            if name in {"LICENSE", ".gitignore", "requirements.lock"}:
                ftype = "text" if name != "requirements.lock" else "lockfile"
            binary = b"\0" in head
            note = None
            if binary:
                ftype = "binary"
                note = "binary file: hashed, content not scanned"
            elif size > MAX_TEXT_SCAN:
                note = f"larger than {MAX_TEXT_SCAN} bytes: hashed, content not scanned"
            inv.files.append(FileEntry(path=rel, size=size, sha256=digest, component=component_of(rel), type=ftype,
                                       text=not binary and size <= MAX_TEXT_SCAN,
                                       tracked=(rel in tracked) if tracked is not None else None, note=note))
    inv.excluded = sorted(excluded_seen.values(), key=lambda e: e["path"]) + inv.excluded
    inv.manifest = compare_manifest(root, inv)
    return inv


def make_manifest(root: Path, files: list[str]) -> dict[str, Any]:
    """Used by the packaging script: hashes of the bundled source copy."""
    from .. import __version__
    return {"version": __version__, "files": {rel: sha256_file(root / rel) for rel in sorted(files)}}


def compare_manifest(root: Path, inv: Inventory) -> dict[str, Any]:
    path = root / MANIFEST_NAME
    if not path.exists():
        return {"present": False, "note": "No SOURCE_MANIFEST.json (normal for a source checkout)."}
    try:
        manifest = json.loads(path.read_text("utf-8"))
        expected: dict[str, str] = manifest["files"]
    except (ValueError, KeyError, OSError):
        return {"present": True, "valid": False, "note": "SOURCE_MANIFEST.json is unreadable or malformed."}
    actual = {f.path: f.sha256 for f in inv.files if f.path != MANIFEST_NAME}
    missing = sorted(set(expected) - set(actual))
    modified = sorted(p for p in expected if p in actual and actual[p] != expected[p])
    extra = sorted(set(actual) - set(expected))
    return {"present": True, "valid": True, "version": manifest.get("version"), "expected_files": len(expected),
            "missing": missing, "modified": modified, "unexpected": extra,
            "matches": not missing and not modified and not extra,
            "note": "Compares the bundled source copy with the manifest written at build time. "
                    "It does NOT prove that the compiled program was built from this copy."}

"""Activity log: operation metadata only (operation, status, size, key ID).

It never records plaintext, passwords, keys or file names.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from ..core.fileops import atomic_write
from .settings import SettingsStore

ALLOWED_FIELDS = frozenset({"op", "status", "bytes", "mode", "key_id", "detail", "duration_ms"})


class ActivityLog:
    def __init__(self, data_dir: Path, settings: SettingsStore):
        self.path = data_dir / "activity.json"
        self.settings = settings
        self._lock = threading.Lock()

    def entries(self) -> list[dict[str, Any]]:
        try:
            v = json.loads(self.path.read_text("utf-8"))
        except (FileNotFoundError, ValueError):
            return []
        return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []

    def add(self, **entry_fields: Any) -> None:
        """Record one operation. Unknown fields are dropped (allow-list)."""
        if not self.settings.settings.activity_log_enabled:
            return
        entry = {k: v for k, v in entry_fields.items() if k in ALLOWED_FIELDS and v is not None}
        entry["time"] = int(time.time())
        with self._lock:
            items = [entry, *self.entries()][: self.settings.settings.activity_log_limit]
            atomic_write(self.path, json.dumps(items).encode())

    def clear(self) -> None:
        with self._lock:
            atomic_write(self.path, b"[]")

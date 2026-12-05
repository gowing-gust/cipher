"""Logging with defence-in-depth redaction.

CIPHER's code never passes secrets to the logger. As a safety net, the
`RedactingFilter` masks anything that looks like key material, encrypted
tokens or session tokens before a record is written. Logs go to the console
and to a size-limited rotating file at `<data>/logs/cipher.log`.
"""

from __future__ import annotations

import logging
import logging.handlers
import re
from pathlib import Path

from .core.fileops import ensure_private_dir

_PATTERNS = [
    (re.compile(r"CIPHER1\.[A-Za-z0-9_\-]+"), "CIPHER1.[redacted]"),
    (re.compile(r"(?i)(token|password|passwd|secret|key)=([^\s&]+)"), r"\1=[redacted]"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "[redacted-hex]"),
    (re.compile(r"[A-Za-z0-9_\-+/]{40,}={0,2}"), "[redacted-b64]"),
]


def redact(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        record.msg, record.args = redact(msg), None
        return True


def setup_logging(level: str = "info", data_dir: Path | None = None, to_file: bool = True) -> Path | None:
    """Configure the 'cipher' logger. Returns the log file path, if any."""
    logger = logging.getLogger("cipher")
    logger.setLevel(level.upper())
    logger.propagate = False
    for h in list(logger.handlers):
        logger.removeHandler(h)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    console.addFilter(RedactingFilter())
    logger.addHandler(console)
    log_file = None
    if to_file and data_dir is not None:
        log_dir = ensure_private_dir(data_dir / "logs")
        log_file = log_dir / "cipher.log"
        fh = logging.handlers.RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        fh.addFilter(RedactingFilter())
        logger.addHandler(fh)
    return log_file

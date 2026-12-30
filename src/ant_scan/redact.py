"""Strict redaction helpers: no raw identifiers, URLs, paths, or tokens leave ant-scan."""

from __future__ import annotations

import os
import re
from pathlib import Path

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{32,}\b")


def scrub_home_path(path: Path | str, home: Path | None = None) -> str:
    """Replace the user's home directory prefix with '~' and strip any embedded usernames."""
    home_str = str((home or Path.home()).resolve())
    raw = str(path)
    if raw == home_str:
        return "~"
    if raw.startswith(home_str + os.sep):
        return "~" + raw[len(home_str):]
    # Also catch non-resolved or nested /Users/<name> or /home/<name>
    raw = re.sub(r"(^|/)Users/[^/]+", r"\1Users/<redacted>", raw)
    raw = re.sub(r"(^|/)home/[^/]+", r"\1home/<redacted>", raw)
    if raw.startswith("/Users/<redacted>"):
        raw = "~" + raw[len("/Users/<redacted>"):]
    elif raw.startswith("/home/<redacted>"):
        raw = "~" + raw[len("/home/<redacted>"):]
    return raw


def scrub_text(text: str, home: Path | None = None) -> str:
    """Defensive scrub for any error label or diagnostic text."""
    out = scrub_home_path(text, home=home)
    out = _EMAIL_RE.sub("<redacted-email>", out)
    out = _UUID_RE.sub("<redacted-uuid>", out)
    out = _LONG_TOKEN_RE.sub("<redacted-token>", out)
    return out


def safe_error_code(exc: BaseException) -> str:
    """Return an error class name only — never raw exception text containing paths or values."""
    return type(exc).__name__


class ChronologicalLabeler:
    """Assigns deterministic within-run labels (e.g., S1, S2) in chronological order.

    Raw values never leave this object.
    """

    def __init__(self, prefix: str) -> None:
        self._prefix = prefix
        self._seen: dict[str, str] = {}

    def label(self, raw_value: str | None) -> str | None:
        if raw_value is None or raw_value == "":
            return None
        if raw_value not in self._seen:
            self._seen[raw_value] = f"{self._prefix}{len(self._seen) + 1}"
        return self._seen[raw_value]

    @property
    def unique_count(self) -> int:
        return len(self._seen)

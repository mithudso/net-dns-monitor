"""Private draft recovery and read-only access to the existing Settings backups."""

import json
import math
import os
import re
import stat
from pathlib import Path

from netdnsmonitor import distribution
from netdnsmonitor.config import load_config
from netdnsmonitor.report_storage import _atomic_write
from netdnsmonitor.service_monitor import _PRESETS


def _eligible(key: str, value: object, kinds: dict[str, str]) -> bool:
    # Check types on both write and read. No raw editor text, host lists,
    # credentials, paths, redaction strings or custom endpoints in a draft.
    kind = kinds.get(key)
    if kind == "bool":
        return type(value) is bool
    if kind == "int":
        return type(value) is int and 0 <= value <= 2**53 - 1
    if kind == "float":
        return type(value) in (int, float) and 0 <= value <= 2**53 - 1 and math.isfinite(value)
    if key == "recovery_mode" and kind == "str":
        return value in ("observe", "assist", "automatic", "resilient")
    if key == "service_checks" and kind == "list" and isinstance(value, list):
        return all(isinstance(v, str) and v.casefold() in _PRESETS for v in value)
    return False


class Draft:
    """An allowlisted set of edits, each conditional on its original saved value."""

    def __init__(self, path: str, kinds: dict[str, str]):
        self.path = Path(f"{path}.draft.json")
        self.kinds = kinds
        self._last = None
        self._pairs = {}

    def _revision(self) -> tuple | None:
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return None
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > 65536
        ):
            raise ValueError("Unexpected draft file")
        return info.st_ino, info.st_mtime_ns

    def read(self, saved: dict) -> tuple[dict, int]:
        revision = self._revision()
        if revision is None:
            return {}, 0
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if (
            not isinstance(raw, dict)
            or raw.get("version") != 1
            or not isinstance(raw.get("edits"), dict)
        ):
            raise ValueError("Unknown draft format")
        self._last = revision
        self._pairs = raw["edits"]
        edits = {}
        skipped = 0
        for key, pair in raw["edits"].items():
            if (
                isinstance(pair, list)
                and len(pair) == 2
                and all(_eligible(key, v, self.kinds) for v in pair)
                and saved.get(key) == pair[0]
            ):
                edits[key] = pair[1]
            elif not isinstance(pair, list) or len(pair) != 2 or saved.get(key) != pair[1]:
                skipped += 1
        return edits, skipped

    def write(self, saved: dict, edits: dict) -> int:
        pairs = {
            key: [saved[key], value]
            for key, value in edits.items()
            if _eligible(key, saved.get(key), self.kinds) and _eligible(key, value, self.kinds)
        }
        if self._revision() != self._last:
            raise ValueError("Another copy changed the draft")
        # Typing in a field excluded from recovery leaves the saved patch
        # untouched, even when other recoverable edits are pending.
        if pairs and pairs == self._pairs:
            return len(pairs)
        if pairs:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _atomic_write(str(self.path), json.dumps({"version": 1, "edits": pairs}))
        elif self._last is not None:
            self.path.unlink()
        self._last = self._revision()
        self._pairs = pairs
        return len(pairs)


def config_revision(path: str) -> tuple | None:
    try:
        info = os.stat(path)
    except OSError:
        # A missing config is normal on first use.
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def previous_settings(path: str, store_build: bool) -> dict:
    """Load the latest backup in the same directory used by save_config."""
    source = Path(path).resolve()
    pattern = re.compile(re.escape(source.name) + r"\.bak-(\d{1,15})(?:-(\d{1,12}))?")
    candidates = {
        (int(m[1]), int(m[2] or 0)): p
        for p in source.parent.iterdir()
        if (m := pattern.fullmatch(p.name)) and not p.is_symlink() and p.is_file()
    }
    if not candidates:
        raise FileNotFoundError
    # If the newest backup is invalid, do not silently revert to an older one.
    caps = distribution.detect({distribution.SANDBOX_ENV: "1"} if store_build else {})
    return load_config(str(candidates[max(candidates)]), distribution.default_overrides(caps))

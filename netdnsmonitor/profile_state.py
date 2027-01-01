"""Private, cross-process serialized records for trusted networks and repair limits."""

import fcntl
import json
import math
import os
import stat
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from netdnsmonitor.report_storage import _atomic_write

MAX_BYTES = 8_388_608


@contextmanager
def edit_record(path: Path) -> Iterator[dict]:
    """Never treat an unreadable budget or profile as a fresh start."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    lock_fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT | flags, 0o600)
    with os.fdopen(lock_fd, "r+b"):
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fd = os.open(path, os.O_RDONLY | flags)
        except FileNotFoundError:
            data = {}
        else:
            with os.fdopen(fd, "rb") as f:
                s = os.fstat(fd)
                if (
                    not stat.S_ISREG(s.st_mode)
                    or s.st_uid != os.geteuid()
                    or s.st_mode & 0o077
                    or s.st_size > MAX_BYTES
                ):
                    raise ValueError("Cannot safely read local state")
                data = json.loads(f.read(MAX_BYTES + 1))
                if not isinstance(data, dict) or not data:
                    raise ValueError("Invalid local record")
        before = json.dumps(data, allow_nan=False, separators=(",", ":"))
        yield data
        text = json.dumps(data, allow_nan=False, separators=(",", ":"))
        if len(text) > MAX_BYTES:
            raise ValueError("Local state is full")
        if text != before:
            _atomic_write(str(path), text)


class AttemptLedger:
    """Persist a reservation *before* attempting a repair, even if the repair fails."""

    def __init__(self, directory: Path, clock: Callable[[], float] = time.time) -> None:
        self.path = directory / "repair-budget.json"
        self.clock = clock

    def reserve(self, step: str, budget: int, cooldown: int) -> str | None:
        try:
            with edit_record(self.path) as record:
                now = self.clock()
                if record and not {"last", "attempts", "latest"} <= record.keys():
                    raise ValueError
                if not math.isfinite(now) or now < record.get("last", 0):
                    return "skipped: repair budget clock moved backwards"
                all_times = record.get("attempts", [])
                recent = record.get("latest", {})
                if not isinstance(all_times, list) or not isinstance(recent, dict):
                    raise ValueError
                if any(
                    type(at) not in (float, int) or not 0 < at <= now
                    for at in [*all_times, *recent.values()]
                ):
                    raise ValueError
                attempts = [at for at in all_times if now - at < 3600]
                # The maximum supported cooldown is a day. Keep one timestamp
                # per step even if the configured duration changes on restart.
                latest = {k: at for k, at in recent.items() if now - at < 86400}
                record.update(last=now, attempts=attempts, latest=latest)
                if len(attempts) >= budget:
                    return "skipped: hourly repair budget exhausted"
                if step in latest and now - latest[step] < cooldown:
                    return "skipped: repair cooling down"
                attempts.append(now)
                latest[step] = now
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            return "skipped: cannot verify or persist repair budget"
        return None

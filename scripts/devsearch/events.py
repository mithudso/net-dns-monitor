"""Bounded native FSEvents handoff. The owner persists dirty paths and reconciles."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

# MustScanSubDirs, UserDropped, KernelDropped, EventIdsWrapped, RootChanged,
# Mount and Unmount. HistoryDone (0x10) is not a discontinuity.
_RESCAN = 0xEF
_LIMIT = 4096


class _Changes:
    """Collapse overflow to one root invalidation without blocking native callbacks."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.pending: dict[str, None] = {}
        self.ready = threading.Event()
        self.lock = threading.Lock()

    def collect(
        self, paths: list[bytes | str], inodes: list[int], flags: list[int], ids: list[int]
    ) -> None:
        with self.lock:
            if (
                len(paths) != len(flags)
                or len(paths) + len(self.pending) > _LIMIT
                or any(flag & _RESCAN for flag in flags)
            ):
                self.pending = {self.root: None}
            elif self.root not in self.pending:
                for path in paths:
                    name = os.path.normpath(os.fsdecode(path))
                    if not name.startswith(self.root + os.sep):
                        self.pending = {self.root: None}
                        break
                    self.pending[name] = None
            self.ready.set()

    def take(self) -> dict[str, None]:
        with self.lock:
            batch, self.pending = self.pending, {}
            self.ready.clear()
            return batch


def watch(root: Path, notify: Callable[[str], None]) -> Callable[[], None]:
    """Return an idempotent stop function. Startup failures reach the caller."""
    # Pin watchdog 6.0.0 for its four-array callback. Its higher-level emitter
    # synthesizes a recursive traversal on directory moves and hides stream loss.
    import _watchdog_fsevents as native

    return _watch(root, notify, native)


def _watch(root: Path, notify: Callable[[str], None], native: Any) -> Callable[[], None]:
    changes = _Changes(str(root.resolve(strict=True)))
    token = object()
    started = threading.Event()
    done = threading.Event()
    failures: list[str] = []

    def receive() -> None:
        while not done.is_set():
            try:
                native.add_watch(reader, token, changes.collect, [changes.root])
                if done.is_set():
                    with suppress(KeyError):
                        native.remove_watch(token)
                    return
                if started.is_set():
                    # Reconnected after a gap. Queue a walk with the new stream armed.
                    changes.collect([changes.root], [], [_RESCAN], [])
                started.set()
                native.read_events(reader)
            except Exception as exc:  # noqa: BLE001 - native exceptions cross the thread boundary
                if not started.is_set():
                    failures.append(type(exc).__name__)
                    started.set()
                    return
            if not done.is_set():
                with suppress(KeyError):
                    native.remove_watch(token)
                changes.collect([changes.root], [], [_RESCAN], [])
                done.wait(5)

    def deliver() -> None:
        last = time.time()
        while not done.is_set():
            changes.ready.wait(15)
            now = time.time()
            # Reconcile after sleep, even if the native stream stayed open.
            if now - last > 30:
                changes.collect([changes.root], [], [_RESCAN], [])
            last = now
            for name in changes.take():
                if done.is_set():
                    return
                try:
                    notify(name)
                except Exception:  # noqa: BLE001 - failed delivery invalidates the whole root
                    if not done.wait(1):
                        changes.collect([changes.root], [], [_RESCAN], [])
                    break

    reader = threading.Thread(target=receive, name="devsearch-fsevents", daemon=True)
    pump = threading.Thread(target=deliver, name="devsearch-delivery", daemon=True)
    reader.start()
    started.wait()
    if failures:
        raise OSError(f"FSEvents failed ({failures[0]})")
    pump.start()

    def stop() -> None:
        if done.is_set():
            return
        done.set()
        changes.ready.set()
        # A disconnected stream can already be unregistered.
        with suppress(KeyError):
            native.remove_watch(token)
        with suppress(KeyError):
            native.stop(reader)
        reader.join(timeout=2)
        if threading.current_thread() is not pump:
            pump.join(timeout=2)

    return stop

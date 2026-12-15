"""Cooperative admission and pacing for one background workspace worker."""

from __future__ import annotations

import ctypes
import os
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from pathlib import Path

MIB = 1 << 20
GIB = 1 << 30
TARGET_RSS = 1536 * MIB
MAX_RSS = 2 * GIB
MAX_STATE = 32 * GIB
STAGING = 8 * GIB
MIN_FREE = 96 * GIB
SAMPLE_SECONDS = 2.0
RECOVERY_SECONDS = 120.0


@dataclass(frozen=True)
class Sample:
    free: int
    used: int
    rss: int
    swap: int
    child_cpu: float
    idle: bool
    battery: bool = False
    low_power: bool = False
    thermal: bool = False
    pressure: bool = False


def _usage(state: Path) -> int:
    """Account only the private store, including WALs and scratch space."""
    size = 0
    with os.scandir(state) as entries:
        for item in entries:
            try:
                if item.is_dir(follow_symlinks=False):
                    size += _usage(Path(item.path))
                else:
                    size += item.stat(follow_symlinks=False).st_size
            except FileNotFoundError:
                # A WAL can disappear between enumeration and stat.
                continue
    return size


@cache
def _idle_seconds() -> Callable[[int, int], float]:
    graphics = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    seconds = graphics.CGEventSourceSecondsSinceLastEventType
    seconds.restype = ctypes.c_double
    seconds.argtypes = (ctypes.c_int32, ctypes.c_uint32)
    return seconds


def _pressure() -> bool:
    level = ctypes.c_int()
    length = ctypes.c_size_t(ctypes.sizeof(level))
    if ctypes.CDLL(None).sysctlbyname(
        b"kern.memorystatus_vm_pressure_level",
        ctypes.byref(level),
        ctypes.byref(length),
        None,
        0,
    ):
        raise OSError("memory pressure unavailable")
    # Darwin NORMAL=1, WARNING=2, CRITICAL=4. Unknown also prevents work.
    return level.value != 1


def sample(state: Path) -> Sample:
    import psutil
    from Foundation import NSProcessInfo

    power = NSProcessInfo.processInfo()
    battery = psutil.sensors_battery()
    worker = psutil.Process()
    rss = worker.memory_info().rss
    seconds = 0.0
    for child in worker.children(recursive=True):
        try:
            cpu = child.cpu_times()
            rss += child.memory_info().rss
            seconds += cpu.user + cpu.system
        except psutil.NoSuchProcess:
            continue
    return Sample(
        free=shutil.disk_usage(state).free,
        used=_usage(state),
        rss=rss,
        swap=psutil.swap_memory().used,
        child_cpu=seconds,
        # HID system state, any input event. Only the idle duration is read.
        idle=_idle_seconds()(1, 0xFFFFFFFF) >= 60,
        battery=battery is not None and not battery.power_plugged,
        low_power=bool(power.isLowPowerModeEnabled()),
        thermal=power.thermalState() >= 2,
        pressure=_pressure(),
    )


def _reason(s: Sample) -> str:
    for blocked, reason in (
        (s.free <= MIN_FREE, "less than 96 GiB free"),
        (s.used >= MAX_STATE, "32 GiB storage ceiling"),
        (s.used >= MAX_STATE - STAGING, "8 GiB staging reserve"),
        (s.rss >= MAX_RSS, "2 GiB memory ceiling"),
        (s.pressure, "memory pressure"),
        (s.thermal, "thermal pressure"),
        (s.low_power, "Low Power Mode"),
        (s.battery, "on battery"),
    ):
        if blocked:
            return reason
    return ""


class Governor:
    """Call check before admission and throttle after each bounded batch."""

    def __init__(
        self,
        state: Path,
        *,
        probe: Callable[[Path], Sample] = sample,
        clock: Callable[[], float] = time.monotonic,
        cpu: Callable[[], float] = time.process_time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.state = state
        self._probe, self._clock, self._cpu, self._sleep = probe, clock, cpu, sleep
        self._next = 0.0
        self._blocked = ""
        self._recover: float | None = None
        self._growth = 0
        self._swap: int | None = None
        self._child_cpu = 0.0
        self._child_debt = 0.0
        self._wall, self._spent = clock(), cpu()
        self._idle = False
        self.rss = 0
        self._embed_at = 0.0
        self._split = False

    def split_budget(self) -> None:
        """Reserve half the CPU for discovery so inference debt never stalls file events."""
        self._split = True

    def can_embed(self) -> bool:
        return self.rss <= TARGET_RSS and self._clock() >= self._embed_at

    def _update(self, s: Sample) -> str:
        self.rss = s.rss
        self._idle = s.idle and s.rss < TARGET_RSS
        # A new model process may reset its CPU counter.
        self._child_debt += max(0.0, s.child_cpu - self._child_cpu)
        self._child_cpu = s.child_cpu
        growing = self._swap is not None and s.swap > self._swap
        self._growth = self._growth + 1 if growing else 0
        self._swap = s.swap
        return _reason(s) or ("sustained swap growth" if self._growth >= 3 else "")

    def check(self) -> str:
        if (self.state / "paused").exists():
            return "paused by user"
        now = self._clock()
        if now >= self._next:
            self._next = now + SAMPLE_SECONDS
            try:
                reason = self._update(self._probe(self.state))
            except Exception as exc:  # noqa: BLE001 - native probe failures suspend bulk work
                reason = f"resource probe unavailable ({type(exc).__name__})"
            if reason:
                self._recover = None
                self._blocked = reason
            elif self._blocked:
                if self._recover is None:
                    self._recover = now
                if now - self._recover >= RECOVERY_SECONDS:
                    self._blocked = ""
                else:
                    self._blocked = "waiting for two stable minutes"
        return self._blocked

    def throttle(self, nbytes: int) -> None:
        """Repay CPU and read time in small increments so a pause can interrupt."""
        now, spent = self._clock(), self._cpu()
        duty, rate = (2.0, 40) if self._idle else (0.5, 10)
        elapsed = now - self._wall
        if self._split:
            duty /= 2
            if self._child_debt:
                self._embed_at = max(self._embed_at, now - SAMPLE_SECONDS) + self._child_debt / duty
        cost = spent - self._spent + (0 if self._split else self._child_debt)
        self._child_debt = 0.0
        self._spent = spent
        delay = max(nbytes / (rate * MIB), cost / duty) - elapsed
        while delay > 0 and not (self.state / "paused").exists():
            step = min(delay, 0.2)
            self._sleep(step)
            delay -= step
        self._wall = self._clock()

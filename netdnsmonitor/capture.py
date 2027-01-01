"""Read-only checks during slow diagnoses, marked stalls or sustained ping problems."""

from __future__ import annotations

import math
import queue
import threading
import time
from collections import deque
from itertools import pairwise

from netdnsmonitor.observations import number
from netdnsmonitor.prober import _lookup

DURATION = 60
INTERVAL = 5
COOLDOWN = 15 * 60
FIELDS = ("external_reachable", "internal_reachable", "dns_ok", "dns_ms")


class LimitedResolver:
    """Bound outstanding getaddrinfo calls even after the probe deadline."""

    def __init__(self, limit, lookup=_lookup):
        self._slots = threading.BoundedSemaphore(limit)
        self._lookup = lookup

    def __call__(self, domain, timeout):
        if not self._slots.acquire(blocking=False):
            # resolve_all treats a local resource error as unmeasured.
            raise OSError("Resolver busy")
        try:
            return self._lookup(domain, timeout)
        finally:
            self._slots.release()


def _context(app):
    profile = app.profiles
    return app.reliability.activity.generation, profile.key, profile._details


def _current(app, context):
    # A slow diagnosis can delay profile.refresh. Check the live local link
    # too before assigning measurements to a known network.
    return (
        app.reliability.activity.awake
        and context == _context(app)
        and (not context[1] or app.profiles._current() == context[2])
    )


def _enabled(app) -> bool:
    return app.config.get("adaptive_capture") is True and not app.config.get("low_power_mode")


class _HeartbeatWindow:
    """Use individual replies. Rolling loss can include one miss for many ticks."""

    def __init__(self):
        self._samples: deque[float | None] = deque(maxlen=4)
        self._at: float | None = None
        self._context = None

    def reset(self) -> None:
        self._samples.clear()
        self._context = None

    def observe(self, app, wall: float) -> str:
        context = _context(app)
        ping = app.ping_stats
        at = number(ping.get("at"), high=1e12)
        max_gap = 1.8 * app.config["ping_interval_seconds"]
        if (
            at is None
            or not 0 <= wall - at <= max_gap
            or at < app.reliability.activity.last_wake
            or app._peer_profile != context[1]
        ):
            self.reset()
            return ""
        if self._context != context:
            self.reset()
            self._context = context
        if self._at == at:
            return ""
        if self._at is not None and not 0 < at - self._at <= max_gap:
            self._samples.clear()
        self._at = at
        rtt = number(ping.get("rtt_ms"))
        if ping.get("reply") is False:
            self._samples.append(None)
        elif ping.get("reply") is True and rtt is not None:
            self._samples.append(rtt)
        else:
            # A failed hostname lookup or missing timing gives no path evidence.
            self._samples.clear()
        values = list(self._samples)
        if len(values) >= 3:
            if values[-3:].count(None) >= 2:
                return "Repeated missed pings"
            if all(v is not None and v >= 150 for v in values[-3:]):
                return "Sustained high latency"
        if len(values) == 4 and all(
            a is not None and b is not None and abs(a - b) >= 40 for a, b in pairwise(values)
        ):
            return "Uneven ping times"
        return ""


class Capture:
    """One outstanding observation, with all scheduling and delivery on the UI thread."""

    def __init__(self, *, clock=time.monotonic, wall=time.time):
        self._clock = clock
        self._wall = wall
        self._results = queue.Queue(maxsize=1)
        self._thread = None
        self._until = None
        self._context = None
        self._next = 0
        self._automatic = False
        self._window = _HeartbeatWindow()
        self._allowed_at = 0

    def status(self):
        if self._until is None:
            return ""
        left = max(0, math.ceil(self._until - self._clock()))
        label = "Automatic capture" if self._automatic else "Capturing connectivity"
        return f"{label} · {left} s left"

    def mark(self, app):
        activity = app.reliability.activity
        if activity.freeze:
            activity.end_freeze(app, self._wall())
            return
        if self._until is not None:
            activity.mark_during_capture(app, self._wall())
            return
        if self._begin(app, self._clock()):
            self.tick(app)

    def _begin(self, app, started: float, reason: str = "") -> bool:
        context = _context(app)
        if not _current(app, context):
            app.reliability.message = "Waiting for a current network check."
            self._window.reset()
            return False
        event = "Automatic capture" if reason else "Stall marked"
        at = self._wall()
        if not reason:
            app.reliability.activity.freeze = (at, context[1])
        app.reliability.activity.capture(app, at, None, event, INTERVAL)
        self._window.reset()
        self._automatic = bool(reason)
        self._allowed_at = started + COOLDOWN
        self._context = context
        self._next = started
        self._until = started + DURATION
        app.reliability.message = f"{reason or event}. Checking connectivity for one minute."
        return True

    def tick(self, app):
        now = self._clock()
        activity = app.reliability.activity
        disabled = self._automatic and not _enabled(app)
        interrupted = self._until is not None and (disabled or not _current(app, self._context))
        if self._thread is not None and not self._thread.is_alive():
            started, at, context, until, interval, probe = self._results.get_nowait()
            self._thread = None
            if (
                not interrupted
                and until == self._until
                and 0 <= now - started <= interval
                and _current(app, context)
            ):
                label = "Stall capture" if until else "Background check"
                activity.capture(app, at, probe, label, interval)

        if self._until is not None and (interrupted or now >= self._until):
            self._until = self._context = None
            self._automatic = False
            event = "Capture stopped" if interrupted else "Capture complete"
            app.reliability.message = (
                "Automatic capture stopped in Settings."
                if disabled
                else "Capture stopped because the network or sleep state changed."
                if interrupted
                else "Capture complete. Open History to replay it."
            )
            activity.capture(app, self._wall(), None, event, INTERVAL)
            return

        if self._until is None:
            if activity.awake and _enabled(app) and now >= self._allowed_at:
                reason = self._window.observe(app, self._wall())
                if reason:
                    self._begin(app, now, reason)
            else:
                self._window.reset()
        if not activity.awake or self._thread is not None or now < self._next:
            return
        interval = INTERVAL
        if self._until is None:
            interval = app.config["poll_interval_seconds"]
            if (
                app._poll_started is None
                or now - app._poll_started < interval
                or app._poll_thread is None
                or not app._poll_thread.is_alive()
            ):
                return
        # Keep ordinary timer jitter out of the next deadline. After a long
        # pause, resume from now without issuing catch-up checks.
        if now - self._next >= min(1, interval / 2):
            self._next = now
        self._next += interval
        self._start(app, now, interval)

    def _start(self, app, started, interval):
        context, until, at = _context(app), self._until, self._wall()

        def run():
            probe = {}
            try:
                if _current(app, context):
                    result = app.setup_probe()
                    probe = {k: result[k] for k in FIELDS if k in result}
            except Exception:  # noqa: BLE001 - absent coverage, never a failure or alert
                pass
            finally:
                self._results.put((started, at, context, until, interval, probe))

        self._thread = threading.Thread(target=run, name="connectivity-sample", daemon=True)
        try:
            self._thread.start()
        except RuntimeError:
            self._thread = None
            app.reliability.message = "Connectivity sample unavailable."

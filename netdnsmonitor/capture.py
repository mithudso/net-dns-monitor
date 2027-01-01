"""Read-only checks while a diagnosis is busy or someone marks a stall."""

from __future__ import annotations

import math
import queue
import threading
import time

from netdnsmonitor.prober import _lookup

DURATION = 60
INTERVAL = 5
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

    def status(self):
        if self._until is None:
            return ""
        left = max(0, math.ceil(self._until - self._clock()))
        return f"Capturing connectivity · {left} s left"

    def mark(self, app):
        if self._until is not None:
            return
        context = _context(app)
        if not _current(app, context):
            app.reliability.message = "Waiting for a current network check."
            return
        started = self._clock()
        app.reliability.activity.capture(app, self._wall(), None, "Stall marked", INTERVAL)
        self._context = context
        self._next = started
        self._until = started + DURATION
        app.reliability.message = "Stall marked. Checking connectivity for one minute."
        self.tick(app)

    def tick(self, app):
        now = self._clock()
        activity = app.reliability.activity
        interrupted = self._until is not None and not _current(app, self._context)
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
            event = "Capture stopped" if interrupted else "Capture complete"
            app.reliability.message = (
                "Capture stopped because the network or sleep state changed."
                if interrupted
                else "Capture complete. See What just happened? for recent checks."
            )
            activity.capture(app, self._wall(), None, event, INTERVAL)
            return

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

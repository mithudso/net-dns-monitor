"""Track missing ping replies, recent loss and when to warn.

ICMP can be filtered even on a working network. The app uses independent
address and DNS checks to decide whether connectivity failed. This class
tracks the heartbeat alone, with no I/O or AppKit dependencies.

The constructor defaults to warning on the first miss. The shipped policy
requires two consecutive misses so one dropped packet cannot trigger a
warning. A reply re-arms the warning. By default each uninterrupted run
of missed replies generates one warning. A positive alert_repeat_seconds
allows reminders while the target remains silent.
"""

from collections import deque
from typing import Optional


class PingMonitor:
    def __init__(
        self,
        failure_threshold: int = 1,
        loss_window: int = 12,
        alert_repeat_seconds: Optional[float] = 0,
    ):
        # A threshold of 0 or below behaves exactly like 1: _should_alert
        # returns early on a successful ping, so a healthy network cannot
        # alert either way. Clamp so the value reported is the value acted on.
        self.failure_threshold = max(1, failure_threshold)
        # A negative interval makes `now - last >= interval` true on every tick,
        # which would alert on every failing ping instead of once per outage.
        # `or 0` keeps a blank config value meaning "never", as it always has.
        self.alert_repeat_seconds = max(0, alert_repeat_seconds or 0)
        self.consecutive_failures = 0
        self.down = False
        self._window: deque[bool] = deque(maxlen=int(max(1, loss_window)))
        self._last_alert_at: Optional[float] = None

    def record(self, result: dict, now: float) -> dict:
        """Fold one ping result in and report what to display and whether to alert.

        Returns a snapshot: rtt_ms, loss_pct, down, alert, consecutive_failures,
        error. `alert` is true only on the tick the alert should actually fire.
        """
        if result.get("probed") is False:
            # No echo request was sent (the name did not resolve), so this is not
            # a sample of the path: leave the loss window and the failure streak
            # as they were, and never alert on it.
            return {
                "rtt_ms": None,
                "loss_pct": self.loss_pct,
                "down": self.down,
                "alert": False,
                "consecutive_failures": self.consecutive_failures,
                "error": result.get("error"),
            }
        ok = bool(result.get("ok"))
        self._window.append(ok)

        if ok:
            self.consecutive_failures = 0
            self.down = False
            # Re-arm, so the next outage alerts on its own edge.
            self._last_alert_at = None
        else:
            self.consecutive_failures += 1

        alert = self._should_alert(ok, now)
        if alert:
            self._last_alert_at = now

        return {
            "rtt_ms": result.get("rtt_ms") if ok else None,
            "loss_pct": self.loss_pct,
            "down": self.down,
            "alert": alert,
            "consecutive_failures": self.consecutive_failures,
            "error": None if ok else result.get("error"),
        }

    def _should_alert(self, ok: bool, now: float) -> bool:
        if ok or self.consecutive_failures < self.failure_threshold:
            return False

        if not self.down:
            self.down = True
            return True  # the failure edge

        # `> 0`, not truthiness: a negative repeat interval from YAML is truthy
        # and `now - last >= negative` is always true, which is the alert on
        # every failing tick this whole class exists to prevent.
        if self.alert_repeat_seconds > 0 and self._last_alert_at is not None:
            return now - self._last_alert_at >= self.alert_repeat_seconds
        return False

    @property
    def loss_pct(self) -> Optional[float]:
        """Loss across the recent window, or None before the first ping."""
        if not self._window:
            return None
        lost = sum(1 for ok in self._window if not ok)
        return 100.0 * lost / len(self._window)

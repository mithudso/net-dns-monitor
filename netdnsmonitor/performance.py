"""Local performance comparisons, independent of the incident and repair gates.

One worker owns a monitor. Only a keyed network fingerprint and numeric
measurements survive a restart. Medians adapt to the last 30 observations,
and each comparison uses the history *before* the new reading.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from statistics import mean, median

from netdnsmonitor import distribution
from netdnsmonitor.performance_probe import ActiveProbes, local_context
from netdnsmonitor.report_storage import _atomic_write

MIN_SAMPLES = 6
WINDOW = 30
MAX_NETWORKS = 12
MAX_AGE = 30 * 86400
MAX_FILE = 256 * 1024
# Absolute and relative margins keep a 1 ms increase over a 1 ms baseline
# from looking like a crisis. The MAD term also accounts for noisy links.
SIGNALS = {
    "rtt_ms": ("RTT", "ms", 20, 0.75),
    "loss_pct": ("Loss", "%", 10, 0.5),
    "dns_ms": ("DNS", "ms", 50, 1.0),
    "jitter_ms": ("Jitter", "ms", 15, 1.0),
}
METRICS = {
    "rtt_ms": "rtt",
    "jitter_ms": "rtt",
    "idle_rtt_ms": "rtt",
    "loss_pct": "loss",
    "dns_ms": "dns",
    "down_bps": "throughput",
    "up_bps": "throughput",
}


def _number(value: object, low: float = 0, high: float = 1e15) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not low <= value <= high or not math.isfinite(value):
        return None
    return float(value)


def _flag(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _snapshot(status: str, summary: str) -> dict:
    return dict(
        status=status,
        summary=summary,
        diagnostics=[],
        warnings=[],
        alert=None,
        metrics={},
        baseline={},
    )


def _load(path: Path) -> tuple[bytes, dict]:
    # No symlinks, special files, shared histories or unbounded input.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        attrs = os.fstat(fd)
        if (
            not stat.S_ISREG(attrs.st_mode)
            or attrs.st_nlink != 1
            or attrs.st_uid != os.getuid()
            or attrs.st_mode & 0o077
        ):
            raise PermissionError
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError
    obj = json.loads(data)
    if obj["version"] != 1:
        raise ValueError
    salt = bytes.fromhex(obj["salt"])
    records = obj["networks"]
    if len(salt) != 32 or not isinstance(records, dict) or len(records) > MAX_NETWORKS:
        raise ValueError
    for name, record in records.items():
        if len(name) != 32 or len(bytes.fromhex(name)) != 16:
            raise ValueError
        if not isinstance(record, dict) or _number(record.get("seen")) is None:
            raise ValueError
        for key, values in record.items():
            if key == "seen":
                continue
            if (
                key not in METRICS
                or not isinstance(values, list)
                or len(values) > WINDOW
                or any(_number(v, high=100 if key == "loss_pct" else 1e15) is None for v in values)
            ):
                raise ValueError
    return salt, records


def _radio(context: dict, values: dict, notes: list[str]) -> None:
    signal = values["rssi_dbm"] = _number(context.get("rssi_dbm"), -127, -1)
    noise = values["noise_dbm"] = _number(context.get("noise_dbm"), -127, -1)
    channel = values["channel"] = _number(context.get("channel"), 1, 233)
    load = values["channel_load_pct"] = _number(context.get("channel_load_pct"), 0, 100)
    values["snr_db"] = signal - noise if signal is not None and noise is not None else None
    radio = []
    if channel:
        radio.append(f"channel {channel:g}")
    if signal is not None:
        radio.append(f"signal {signal:g} dBm" + (" (weak)" if signal <= -75 else ""))
    if noise is not None:
        radio.append(f"noise {noise:g} dBm")
    if values["snr_db"] is not None:
        radio.append(f"SNR {values['snr_db']:g} dB")
    if load is not None:
        radio.append(f"cached channel use {load:g}%" + (" (busy)" if load >= 75 else ""))
    if radio:
        notes.append("Wi-Fi · " + ", ".join(radio))
    if values.get("roamed"):
        notes.append("Wi-Fi access point changed on this network. A brief pause may be roaming.")
    values["vpn_connected"] = _flag(context.get("vpn_connected"))
    values["tunnel_default"] = _flag(context.get("tunnel_default"))
    if values["vpn_connected"]:
        notes.append("macOS reports a connected VPN service. Check VPN routing for slow paths.")
    if values["tunnel_default"]:
        notes.append("Default route uses a tunnel. This alone cannot identify a VPN.")


def _active(readings: dict, values: dict, notes: list[str]) -> None:
    descriptions = []
    for family in ("ipv4", "ipv6"):
        observed = values[family] = _flag(readings.get(family))
        timing = values[family + "_ms"] = (
            _number(readings.get(family + "_ms")) if observed else None
        )
        label = {None: "unknown", False: "no reply", True: "answered"}[observed]
        if timing is not None:
            label += f" in {timing:g} ms"
        descriptions.append(f"IPv{family[-1]} {label}")
    notes.append("TCP targets · " + ", ".join(descriptions))
    if {values["ipv4"], values["ipv6"]} == {False, True}:
        notes.append("Only one target answered. These checks may use different servers.")
    portal = values["captive_portal"] = _flag(readings.get("captive_portal"))
    if portal:
        notes.append("Possible captive portal or filtering. Check for a network sign-in page.")
    elif portal is False:
        notes.append("Apple's connectivity check returned its expected page.")
    else:
        notes.append("Captive portal check inconclusive.")


def _compare(
    values: dict, reference: dict, record: dict, sensitivity: float, recent: dict[str, list[float]]
) -> dict[str, str]:
    warnings = {}
    for key, (label, unit, floor, factor) in SIGNALS.items():
        value, base = values.get(key), reference.get(key)
        if value is None or base is None:
            recent.pop(key, None)
            continue
        deviations = [abs(v - base) for v in record[key]]
        margin = max(floor, base * factor, 3 * median(deviations)) / sensitivity
        trend = recent[key] = [*recent.get(key, [])[-3:], value]
        comparison = f"{label} {value:.1f}{unit}, usually {base:.1f}{unit}"
        if value - base >= margin:
            warnings[key] = comparison
        elif (
            len(trend) == 4
            and trend[0] < trend[1] < trend[2] < trend[3]
            and value - base >= 0.6 * margin
            and value - trend[0] >= 0.4 * margin
        ):
            # A sustained slope can give early notice below the outlier
            # threshold. A single noisy sample cannot establish a trend.
            warnings[key] = f"Rising {comparison}"
    idle = reference.get("idle_rtt_ms")
    values["loaded_delay_ms"] = None
    if idle is not None and values["rtt_ms"] is not None and values["load_bps"] is not None:
        usual = reference.get("down_bps", 0) + reference.get("up_bps", 0)
        if values["load_bps"] >= max(2_000_000, 2 * usual):
            delay = values["loaded_delay_ms"] = round(values["rtt_ms"] - idle, 2)
            if delay >= max(40, idle) / sensitivity:
                warnings["loaded_delay_ms"] = (
                    f"RTT {delay:g} ms above idle during traffic (possible bufferbloat)"
                )
    return warnings


def _describe(values: dict, reference: dict) -> str:
    parts = []
    for key, (label, unit, _, _) in SIGNALS.items():
        value = values[key]
        if value is None:
            continue
        suffix = f" (usual {reference[key]:.1f})" if key in reference else ""
        parts.append(f"{label} {value:.1f}{unit}{suffix}")
    for key, label in (("down_bps", "Down"), ("up_bps", "Up")):
        if values[key] is not None:
            usual = f" (usual {reference[key] / 1e6:.2f})" if key in reference else ""
            parts.append(f"{label} {values[key] / 1e6:.2f} Mbps{usual}")
    return " · ".join(parts)


class PerformanceMonitor:
    def __init__(
        self,
        history_path: Path | str | None = None,
        *,
        local_fn: Callable = local_context,
        active_fn: Callable | None = None,
        clock: Callable = time.time,
        writer: Callable = _atomic_write,
    ) -> None:
        self.path = Path(history_path).expanduser() if history_path else None
        self.local = local_fn
        self.active = active_fn or ActiveProbes()
        self.clock = clock
        self.writer = writer
        self._salt = b""
        self._records: dict = {}
        self._storage_error = False
        self._last_ping: float | None = None
        self._loss_after = 0.0
        self._reset()

    def _reset(self) -> None:
        self._network: str | None = None
        self._last_sample = 0.0
        self._rtt: float | None = None
        self._deltas: list[float] = []
        self._ap: str | None = None
        self._trends: dict[str, list[float]] = {}
        self._previous: set[str] = set()
        self._alerted = False

    def _fingerprint(self, value: object) -> str:
        if not self._salt:
            self._salt = os.urandom(32)
            if self.path is not None:
                try:
                    self._salt, self._records = _load(self.path)
                except FileNotFoundError:
                    pass
                except (OSError, KeyError, ValueError, TypeError, RecursionError):
                    # Keep a corrupt or untrusted history intact for inspection.
                    self._storage_error = True
        return hashlib.blake2b(
            json.dumps(value).encode(), key=self._salt, digest_size=16
        ).hexdigest()

    def _persist(self) -> bool:
        if self._storage_error or self.path is None:
            return not self._storage_error
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = {"version": 1, "salt": self._salt.hex(), "networks": self._records}
            self.writer(str(self.path), json.dumps(data, allow_nan=False))
            return True
        except (OSError, ValueError):
            return False

    def sample(
        self,
        ping_stats: Mapping | None,
        probe: Mapping | None,
        config: Mapping,
        *,
        capabilities: distribution.Capabilities | None = None,
    ) -> dict:
        """Sample once per poll on a worker. The caller owns any local notification."""
        if config.get("performance_enabled") is not True:
            self._reset()
            return _snapshot("disabled", "Performance monitoring is off.")
        try:
            return self._sample(
                ping_stats or {}, probe or {}, config, capabilities or distribution.detect()
            )
        except Exception:  # noqa: BLE001 - optional diagnostics must not interrupt incident handling
            self._reset()
            return _snapshot("unavailable", "Performance measurements unavailable.")

    def _sample(
        self,
        ping: Mapping,
        probe: Mapping,
        config: Mapping,
        caps: distribution.Capabilities,
    ) -> dict:
        now = self.clock()
        result = _snapshot("learning", "Learning the usual performance of this network.")
        notes = result["diagnostics"]
        values = result["metrics"]
        context = {}
        if not caps.is_app_store and not caps.sandboxed:
            try:
                context = self.local()
            except Exception:  # noqa: BLE001 - retain other partial measurements
                notes.append("Local network information unavailable.")
        else:
            notes.append("Local route and Wi-Fi information unavailable in the App Store edition.")

        identity = self._fingerprint(context["network"]) if context.get("network") else None
        at = _number(ping.get("at"))
        interval = _number(config.get("ping_interval_seconds")) or 5
        changed = self._network is not None and self._network != identity
        if changed:
            # PingMonitor's loss window and the last byte-counter delta span
            # the old connection. Don't train the new link on those values.
            self._loss_after = now + interval * (_number(config.get("ping_loss_window")) or 12)
        if self._last_ping is not None and now < self._last_ping:
            self._last_ping = None
            self._loss_after = 0.0
        fresh = (
            at is not None
            and 0 <= now - at <= max(10, 2 * interval)
            and (self._last_ping is None or at > self._last_ping)
        )
        if fresh:
            self._last_ping = at
        else:
            notes.append("Waiting for a fresh heartbeat.")
        for key in ("rtt_ms", "loss_pct", "down_bps", "up_bps"):
            values[key] = (
                _number(ping.get(key), high=100 if key == "loss_pct" else 1e15) if fresh else None
            )
        if changed:
            values["down_bps"] = values["up_bps"] = None
        if fresh and at < self._loss_after:
            values["loss_pct"] = None
            notes.append("Waiting for a full loss window on the new connection.")
        down, up = values["down_bps"], values["up_bps"]
        values["load_bps"] = down + up if down is not None and up is not None else None
        values["dns_ms"] = _number(probe.get("dns_ms")) if probe.get("dns_ok") is True else None
        if config.get("performance_active_probes") is True:
            try:
                readings = self.active(config)
            except Exception:  # noqa: BLE001 - no exception detail or targets in the result
                readings = {}
            _active(readings, values, notes)
            if readings.get("dns") is True:
                values["dns_ms"] = _number(readings.get("dns_ms"))
            if values["dns_ms"] is None:
                notes.append("No DNS timing available.")
        else:
            notes.append("Additional DNS, TCP and captive portal checks are off.")

        key = identity
        gap = max(60, 2.5 * (_number(config.get("poll_interval_seconds")) or 30))
        if key is None or key != self._network or not 0 <= now - self._last_sample <= gap:
            self._reset()
        self._network, self._last_sample = key, now
        ap = self._fingerprint(context["bssid"]) if key and context.get("bssid") else None
        values["roamed"] = ap != self._ap if ap and self._ap else None
        self._ap = ap
        _radio(context, values, notes)
        if not key:
            result.update(
                status="unavailable",
                summary="Network identity unavailable. No baseline comparison.",
            )
            notes.append("No history saved for an unidentified network.")
        if not fresh and (self._last_ping is None or now - self._last_ping > gap):
            self._rtt = None
            self._previous.clear()
        if fresh:
            rtt = values["rtt_ms"]
            if key and rtt is not None and self._rtt is not None:
                self._deltas = [*self._deltas[-5:], abs(rtt - self._rtt)]
            else:
                self._deltas = []
            self._rtt = rtt
        values["jitter_ms"] = round(mean(self._deltas), 2) if fresh and self._deltas else None
        values["idle_rtt_ms"] = (
            values["rtt_ms"]
            if values["load_bps"] is not None and values["load_bps"] <= 128_000
            else None
        )

        self._records = {k: v for k, v in self._records.items() if 0 <= now - v["seen"] <= MAX_AGE}
        record = self._records.get(key, {})
        enabled = {
            metric
            for metric, group in METRICS.items()
            if config.get("performance_baseline_" + group, True) is True
        }
        if "down_bps" not in enabled:
            enabled.discard("idle_rtt_ms")
        reference = result["baseline"] = {
            field: median(record[field])
            for field in enabled
            if len(record.get(field, ())) >= MIN_SAMPLES
        }
        if description := _describe(values, reference):
            notes.insert(0, description)
        sensitivity = _number(config.get("performance_sensitivity"), 0.5, 2) or 1.0
        outage = (fresh and ping.get("down") is True) or probe.get("external_reachable") is False
        if outage:
            self._trends.clear()
            self._previous.clear()
            self._rtt = None
            warnings = {}
            values["loaded_delay_ms"] = None
        else:
            warnings = _compare(values, reference, record, sensitivity, self._trends)
        if key and not enabled:
            result.update(status="disabled", summary="All performance baselines are off.")
        elif key and outage:
            result.update(
                status="paused", summary="Performance learning paused during connectivity loss."
            )
        elif reference:
            result.update(
                status="monitoring", summary="Comparing with this network’s usual performance."
            )
        if warnings:
            result["warnings"] = list(warnings.values())
            result.update(
                status="watch", summary="Performance watch · " + " · ".join(warnings.values())
            )
        # A stale heartbeat cannot confirm or clear a previous warning.
        # Do not promote an outage to another predictive alert.
        if fresh and not outage:
            confirmed = self._previous.intersection(warnings)
            if confirmed and not self._alerted:
                result["alert"] = "Performance degrading · " + " · ".join(
                    reason for field, reason in warnings.items() if field in confirmed
                )
                self._alerted = True
            if not warnings and any(values.get(field) is not None for field in reference):
                self._alerted = False
            self._previous = set(warnings)
        if key and enabled and not outage:
            captured = {field: values[field] for field in enabled if values[field] is not None}
            if captured:
                for field, value in captured.items():
                    record[field] = [*record.get(field, [])[-(WINDOW - 1) :], value]
                record["seen"] = now
                self._records[key] = record
                if len(self._records) > MAX_NETWORKS:
                    del self._records[min(self._records, key=lambda k: self._records[k]["seen"])]
                if not self._persist():
                    notes.append("Performance history unavailable on disk. Using memory only.")
        return result

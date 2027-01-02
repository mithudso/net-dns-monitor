"""Local readiness estimates from recent ordinary checks, with no new traffic.

Scores describe a path to the configured probes. They cannot measure bandwidth,
application availability or packet-to-packet jitter inside an actual call.
"""

from __future__ import annotations

from collections.abc import Reversible, Sequence
from dataclasses import dataclass
from itertools import pairwise
from statistics import median

from netdnsmonitor.observations import INTERRUPTED, OBSERVED, continuous, number
from netdnsmonitor.replay import peer_comparison

# Heuristic comfort and severe ranges for RTT (ms), variation between sampled
# RTTs (ms), rolling ping loss (%) and DNS time (ms). The weakest measured
# dimension limits each estimate. A fast lookup cannot offset heavy loss.
_RANGES = {
    "Video calls": ((100, 400), (20, 100), (1, 10), (200, 1200)),
    "Gaming": ((40, 200), (10, 70), (0, 6), (200, 1200)),
    "Browsing": ((150, 650), (80, 300), (2, 20), (80, 600)),
    "Remote work": ((80, 350), (30, 140), (1, 12), (120, 800)),
}


@dataclass(frozen=True, slots=True)
class Score:
    label: str
    score: int | None
    confidence: str
    detail: str

    @property
    def text(self) -> str:
        value = "Waiting" if self.score is None else f"{self.score}/100"
        return f"{self.label} · {value} · {self.confidence} confidence"


@dataclass(frozen=True, slots=True)
class Assessment:
    scores: tuple[Score, ...]
    cause: str
    evidence: str
    conflicts: str
    next_step: str
    cause_confidence: str = "Low"

    @property
    def lines(self) -> tuple[str, ...]:
        return (
            f"Most likely · {self.cause} · {self.cause_confidence} confidence",
            f"Evidence · {self.evidence}",
            f"Limits · {self.conflicts}",
            f"Next · {self.next_step}",
        )


def _window(recent: Reversible[dict], network: str | None, now: float) -> list[dict]:
    # Walk backwards from the latest check. Filtering by network first would
    # silently bridge a round trip to a different network or a sleep marker.
    rows = []
    for row in reversed(recent):
        at = number(row.get("at"), high=1e12)
        cadence = number(row.get("cadence"))
        if (
            at is None
            or not cadence
            or row.get("network") != network
            or row.get("status") not in OBSERVED
            or not 0 <= now - at <= 300
            or (not rows and now - at > min(120, 1.6 * cadence))
            or (rows and not continuous(row, rows[-1]))
        ):
            break
        rows.append(row)
        if len(rows) == 12:
            break
    return rows


def _unavailable(reason: str) -> tuple[Score, ...]:
    return tuple(Score(label, None, "Unknown", reason) for label in _RANGES)


def _timings(rows: list[dict]) -> list[float]:
    times = []
    previous = None
    for row in rows:
        rtt = number(row.get("rtt_ms"))
        if row["status"] != "healthy" or rtt is None:
            break
        # The polling timer can run faster than the heartbeat.
        at = row.get("ping_at", row["at"])
        if number(at, high=1e12) is None:
            break
        if previous is not None and at > previous:
            break
        if previous is None or at < previous:
            times.append(rtt)
            previous = at
    return times


def _scores(latest: dict, times: list[float], variation: float | None) -> tuple[Score, ...]:
    if latest["status"] in INTERRUPTED:
        return _unavailable("Waiting for connectivity and DNS checks to recover.")
    if latest["status"] == "degraded":
        return _unavailable("Waiting for the DNS warning to clear.")
    loss = number(latest.get("loss_pct"), high=100)
    # The sandbox has no network identity. A single current snapshot can
    # describe this check, but cannot establish cross-check variation.
    if not times or loss is None or (latest.get("network") and len(times) < 3):
        return _unavailable(
            "Need three timed ping replies across successful checks and a loss reading."
            if latest.get("network")
            else "Waiting for a timed ping reply and a loss reading."
        )
    rtt = max(median(times), times[0])
    dns = number(latest.get("dns_ms"))
    metrics = (rtt, variation, loss, dns)
    span = "Latest reply" if len(times) == 1 else f"{len(times)} replies"
    change = "variation unknown" if variation is None else f"typical change {variation:.0f} ms"
    lookup = "DNS timing unavailable" if dns is None else f"DNS {dns:.0f} ms"
    detail = f"{span} · ping {rtt:.0f} ms · {change} · loss {loss:.1f}% · {lookup}"
    confidence = (
        "Medium" if len(times) >= 5 and latest.get("network") and dns is not None else "Low"
    )
    if not latest.get("network"):
        detail += " · network continuity unknown"
    scores = []
    for label, ranges in _RANGES.items():
        pressure, index = max(
            ((value - comfort) / (severe - comfort), i)
            for i, (value, (comfort, severe)) in enumerate(zip(metrics, ranges, strict=True))
            if value is not None
        )
        value = max(0, min(100, round(100 * (1 - pressure))))
        name = ("Latency", "Variation", "Loss", "DNS time")[index]
        unit = "%" if index == 2 else " ms"
        factor = (
            f"{name} above {ranges[index][0]}{unit}" if pressure > 0 else "Within measured targets"
        )
        scores.append(Score(label, value, confidence, f"{factor} · {detail}"))
    return tuple(scores)


def assess(
    recent: Reversible[dict],
    network: str | None,
    now: float,
    *,
    awake: bool = True,
    services: Sequence[dict] = (),
) -> Assessment:
    """Use only current, eligible services supplied by the caller."""
    rows = _window(recent, network, now) if awake else []
    if not rows:
        reason = "No fresh, complete check." if awake else "Monitoring paused for sleep."
        return Assessment(
            _unavailable(reason),
            "Cause unknown",
            reason,
            "Earlier checks may describe a different connection.",
            "Wait for the next check or run Check setup." if awake else "Check again after wake.",
            cause_confidence="Unknown",
        )
    latest = rows[0]
    times = _timings(rows)
    variation = median(abs(a - b) for a, b in pairwise(times)) if len(times) >= 3 else None
    scores = _scores(latest, times, variation)
    status = latest["status"]
    repeated = len(rows) >= 2 and rows[1]["status"] == status
    rtt = number(latest.get("rtt_ms"))
    loss = number(latest.get("loss_pct"), high=100)
    dns = number(latest.get("dns_ms"))
    if status == "network":
        local = latest.get("lan") == 0
        evidence = (
            "Local and external checks failed." if local else "External address checks failed."
        )
        conflicts = []
        if latest.get("lan") == 1:
            conflicts.append("The local target answered.")
        peers = peer_comparison([latest])
        if peers:
            if peers.reachable:
                conflicts.append(peers.counts + ".")
            else:
                evidence += " " + peers.counts + "."
            conflicts.append("Nearby reports cannot identify the cause.")
        if rtt is not None:
            conflicts.append("A ping target replied.")
        return Assessment(
            scores,
            peers.hint
            if peers
            else "Possible local link or router issue"
            if local
            else "Trouble reaching external addresses",
            evidence,
            " ".join(conflicts)
            or "These checks alone cannot identify the responsible device or provider.",
            peers.step
            if peers
            else "Check this Mac’s link, then compare another device on the same network.",
            cause_confidence="Medium" if repeated and not conflicts else "Low",
        )
    if status in ("dns", "degraded"):
        return Assessment(
            scores,
            "Name resolution problem" if status == "dns" else "Partial DNS issue",
            "DNS checks failed." if status == "dns" else "DNS returned a warning.",
            "The address check passed. The resolver or a specific name could be responsible.",
            "Compare DNS settings and VPN status with another device.",
            cause_confidence="Medium" if repeated and status == "dns" else "Low",
        )
    if status == "ping":
        return Assessment(
            scores,
            "Ping target or filtering issue",
            "The heartbeat missed replies.",
            "Address and DNS checks passed. Some networks filter pings.",
            "Compare another ping target before changing network settings.",
        )
    failures = [row for row in services if row.get("ok") is False]
    if failures:
        stages = {row.get("stage") for row in failures}
        phases = ", ".join(s for s in ("DNS", "TCP", "TLS", "HTTP") if s in stages)
        count = len(failures)
        return Assessment(
            scores,
            "Service or route issue",
            f"{count} service check{'s' if count != 1 else ''} failed."
            + (f" Affected stages · {phases}." if phases else ""),
            "Address and DNS checks passed. The service may use a different route.",
            "Choose Test again to recheck the affected services. Compare with another device before changing network settings.",
        )
    passed = "Address and DNS checks passed."
    if (
        (loss is not None and loss >= 2)
        or (rtt is not None and rtt >= 100)
        or (variation is not None and variation >= 40)
    ):
        signal = number(latest.get("signal"), -127, -1)
        weak = signal is not None and signal <= -72
        evidence = []
        if weak:
            evidence.append(f"Wi-Fi {signal:g} dBm")
        if rtt is not None:
            evidence.append(f"ping {rtt:g} ms")
        if variation is not None and variation >= 40:
            evidence.append(f"typical change {variation:g} ms")
        if loss is not None:
            evidence.append(f"ping loss {loss:.1f}%")
        return Assessment(
            scores,
            "Weak Wi-Fi may contribute" if weak else "Delay or loss on the ping path",
            " · ".join(evidence),
            f"{passed} Ping traffic can be deprioritized.",
            "Try closer to the access point."
            if weak
            else "Pause large transfers and compare again.",
        )
    if dns is not None and dns >= 150:
        return Assessment(
            scores,
            "Slow name resolution",
            f"DNS took {dns:g} ms.",
            passed,
            "Compare the next DNS check before changing resolvers.",
        )
    return Assessment(
        scores,
        "No clear fault in the latest checks",
        passed,
        "A recent failure preceded this check."
        if any(row["status"] in INTERRUPTED for row in rows)
        else "Short stalls and problems inside an app may escape these checks.",
        "Mark a stall if the problem returns.",
    )

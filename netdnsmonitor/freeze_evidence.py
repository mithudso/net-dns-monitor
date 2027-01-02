"""Compare observations around a user-reported freeze without changing recovery decisions."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor import observations as obs
from netdnsmonitor import replay

AFTER_SECONDS = 60


@dataclass
class Phase:
    label: str
    checks: list[dict] = field(default_factory=list)
    beats: list[dict] = field(default_factory=list)
    services: dict[str, list[timeline.Event]] = field(default_factory=lambda: defaultdict(list))

    def metrics(self, *, include_missing: bool = True) -> str:
        metrics = []
        readings = self.checks + self.beats
        for label, key, unit in (
            ("Latency", "rtt_ms", " ms"),
            ("Loss", "loss_pct", "%"),
            ("DNS", "dns_ms", " ms"),
            ("Wi-Fi", "signal", " dBm"),
        ):
            value = replay.span(readings, key, unit)
            if value or include_missing:
                metrics.append(f"{label} {value or 'unknown'}")
        return " · ".join(metrics)

    def lines(self, names: dict) -> list[str]:
        if not self.checks and not self.beats and not self.services:
            return [f"{self.label} · No readings"]
        counts = f"{self.label} · {len(self.checks)} scheduled · {len(self.beats)} heartbeats"
        if missed := sum(b.get("down") is True for b in self.beats):
            counts += f" · {missed} with ping loss"
        lines = [counts, self.metrics()]
        if not self.services:
            lines.append("Apps · No scheduled readings")
        for token, events in self.services.items():
            failed = sum(timeline.failed_service_result(e.result) for e in events)
            passed = sum(e.result == "Passed" for e in events)
            counts = f"{passed} passed · {failed} failed"
            if unknown := len(events) - passed - failed:
                counts += f" · {unknown} inconclusive"
            elapsed = replay.span([{"ms": e.elapsed} for e in events], "ms", " ms")
            lines.append(f"{names[token]} · {counts} · Response {elapsed or 'unknown'}")
        return lines


@dataclass
class Comparison:
    before: Phase
    during: Phase
    after: Phase
    seconds: float
    periods: dict[str | None, obs.Period]
    network: str | None
    diagnosis: str
    step: str

    def details(self, names: dict) -> str:
        return "\n".join(
            [
                "Observed ranges · Heartbeats may cover only part of a long freeze.",
                "Missing readings remain unknown. Ping loss cannot establish downtime.",
                *self.before.lines(names),
                *self.during.lines(names),
                *self.after.lines(names),
            ]
        )

    def summary(self) -> str:
        if self.network:
            measured = self.periods[self.network].durations
            missing = max(0, self.seconds - measured["covered"])
            coverage = f"{measured['down']:.0f} s measured downtime"
            if missing:
                coverage += f" · {missing:.0f} s without continuous readings"
        else:
            coverage = "Network unidentified · Measured downtime unavailable"
        peers = replay.peer_comparison(self.during.checks)
        evidence = (
            f"Peak per failed check · {peers.counts}"
            if peers
            else self.during.metrics(include_missing=False)
        )
        return "\n".join(
            filter(
                None,
                (
                    f"{self.seconds:.0f} s reported · {coverage}",
                    self.diagnosis,
                    evidence,
                    f"Next · {self.step}",
                ),
            )
        )


def _diagnosis(phase: Phase) -> tuple[str, str]:
    counts = Counter(row["status"] for row in phase.checks)
    if counts["network"]:
        if peers := replay.peer_comparison(phase.checks):
            return (
                f"{peers.hint} · Low confidence",
                peers.step,
            )
        if any(r.get("lan") == 0 and r["status"] == "network" for r in phase.checks):
            return (
                "Local and external checks failed together · Possible link or router issue",
                "Check the connection between this Mac and its router before contacting the provider.",
            )
        return (
            "External address checks failed · Cause unconfirmed",
            "Compare the router and another device before contacting the provider.",
        )
    if counts["dns"] or counts["degraded"]:
        result = "Name resolution failed" if counts["dns"] else "Partial or incomplete DNS checks"
        return (
            f"{result} · Cause unconfirmed",
            "Compare DNS with another resolver and check whether a VPN was active.",
        )
    failures = sum(
        timeline.failed_service_result(e.result)
        for events in phase.services.values()
        for e in events
    )
    if failures:
        return (
            f"Failed application checks · {failures} · Service or route issue possible",
            "Compare the affected application with a second service. Review its scheduled checks.",
        )
    readings = phase.checks + phase.beats
    if counts["ping"] or any(
        row.get("down") is True
        or (obs.number(row.get("rtt_ms")) or 0) >= 100
        or (obs.number(row.get("loss_pct"), high=100) or 0) >= 2
        for row in readings
    ):
        if any(obs.number(row.get("signal"), -127, -72) is not None for row in phase.checks):
            return (
                "Weak Wi-Fi and ping delay or loss · A local link issue is possible",
                "Move closer to the access point and compare the next readings.",
            )
        return (
            "Ping delay or loss · Ping alone cannot establish an outage",
            "Compare another target and check for large transfers.",
        )
    return (
        "No clear cause in the available readings. Problems can fall between checks.",
        "Compare the affected application with a second service and check for gaps.",
    )


def compare(
    marker: float,
    reported: float,
    now: float,
    network: str | None,
    rows: list[dict],
    beats: list[dict],
    events: list[timeline.Event],
) -> Comparison:
    """The two endpoints belong to During. Later passes never close the measured interval."""
    before = Phase("Before · prior 5 min")
    during = Phase("During · reported freeze")
    after = Phase(
        "After · first minute" + (" (in progress)" if now < reported + AFTER_SECONDS else "")
    )
    # A return to the previous network is a different visit, even on the same SSID.
    boundaries = [
        r["at"]
        for r in rows
        if r.get("network") != network or r["status"] == "sleep" or r.get("event") == "Wake"
    ] + [e.at for e in events if e.network != network]
    left = max((at for at in boundaries if at < marker), default=-float("inf"))
    right = min((at for at in boundaries if at > reported), default=float("inf"))

    def phase(at: float) -> Phase | None:
        if not left < at < right or at > now:
            return None
        if round(at - marker, 6) < 0:
            return before
        return after if round(at - reported, 6) > 0 else during

    for row in rows:
        if row.get("network") == network and row.get("cadence") and (bucket := phase(row["at"])):
            bucket.checks.append(row)
    for beat in beats:
        if bucket := phase(beat["at"]):
            bucket.beats.append(beat)
    for event in events:
        if (
            event.network == network
            and event.name == "Service"
            and event.service
            and event.sample_kind == "regular"
            and (bucket := phase(event.at))
        ):
            bucket.services[event.service].append(event)
    periods = obs.periods(
        obs.through(rows, reported), marker, reported, split=True, include_sleep=True
    )
    diagnosis, step = _diagnosis(during)
    return Comparison(before, during, after, reported - marker, periods, network, diagnosis, step)

"""Read-only connection recap and measured comparisons. Never initiate a repair."""

from __future__ import annotations

from datetime import datetime
from statistics import median
from typing import NamedTuple

from netdnsmonitor.observations import INTERRUPTED, OBSERVED, continuous, number, peer_count

_LATEST = object()


class PeerComparison(NamedTuple):
    counts: str
    hint: str
    step: str
    reachable: int


def peer_comparison(checks: list[dict]) -> PeerComparison | None:
    """Use only peer responses at failed address checks, never silence or other polls."""
    failures = [row for row in checks if row["status"] == "network"]
    if not failures:
        return None
    reachable = max(peer_count(r.get("peers")) or 0 for r in failures)
    failed = max(peer_count(r.get("peers_failed")) or 0 for r in failures)
    if not reachable and not failed:
        return None
    parts = []
    for count, outcome in ((reachable, "access"), (failed, "no access")):
        if count:
            noun = "Mac" if count == 1 else "Macs"
            parts.append(f"{count} nearby {noun} reported {outcome}")
    if reachable and failed:
        hint = "Mixed reports of external access"
        step = "Nearby reports varied. Compare this Mac's routes and VPN with the shared router."
    elif reachable:
        hint = "Possible local route or link problem reaching external addresses"
        step = "Check this Mac's Wi-Fi, VPN and routes first."
    else:
        hint = "Possible shared loss of external access"
        step = "A shared problem is possible. Check the router and modem before contacting the provider."
    return PeerComparison(" · ".join(parts), hint, step, reachable)


def boundaries(rows: list[dict]) -> list[float]:
    """An application that passes after a change may be using another path."""
    return [
        right["at"]
        for left, right in zip(rows, rows[1:], strict=False)
        if not continuous(left, right)
    ]


def recovered(left: dict, right: dict) -> bool:
    return (
        left["status"] in (*INTERRUPTED, "degraded")
        and right["status"] == "healthy"
        and continuous(left, right)
    )


def path_summary(rows: list[dict], network: str | None, labels: dict) -> str:
    """Describe other connections separately without exposing a network key."""
    paths = {}
    for r in rows:
        if not r.get("cadence"):
            continue
        key = r.get("network")
        paths.setdefault(key, []).append(r)
    paths.pop(network, None)
    lines = []
    for key, checks in list(paths.items())[-3:]:
        count = sum(r["status"] in INTERRUPTED for r in checks)
        name = labels.get(key, "Another network") if key else "Unidentified network"
        start = datetime.fromtimestamp(checks[0]["at"])
        end = datetime.fromtimestamp(checks[-1]["at"])
        lines.append(
            f"{start:%H:%M:%S}–{end:%H:%M:%S} · {name} · {len(checks)} checks · "
            f"{count} confirmed failures"
        )
    return "\n".join(lines)


def span(values, key, unit):
    points = [
        r[key] for r in values if number(r.get(key), -127 if key == "signal" else 0) is not None
    ]
    if not points:
        return ""
    if min(points) == max(points):
        return f"{points[0]:g}{unit}"
    return f"{min(points):g}–{max(points):g}{unit}"


def recap(
    rows,
    heartbeats,
    now,
    *,
    service="",
    notice="",
    verdict=None,
    start=None,
    network=_LATEST,
    labels=None,
):
    start = now - 300 if start is None else start
    window = [r for r in rows if start <= r["at"] <= now]
    inferred = network is _LATEST
    if inferred:
        network = window[-1].get("network") if window else None
    checks = [r for r in window if r.get("network") == network]
    others = path_summary(window, network, labels or {})
    scope = "Selected network" if network else "Unidentified network · continuity unknown"
    beats = []
    for beat in heartbeats:
        try:
            at = datetime.fromisoformat(beat["at"]).timestamp()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
        if (
            start <= at <= now
            and beat.get("network") == network
            and (inferred or "network" in beat)
        ):
            beats.append(beat)
    if not checks and not beats and not service:
        return "\n".join(
            filter(
                None,
                [
                    "No observations on this network in the last five minutes. Run Check setup to see current reachability.",
                    others,
                ],
            )
        )
    net = [r for r in checks if r["status"] in INTERRUPTED]
    ping_only = any(r.get("down") for r in beats) or any(r["status"] == "ping" for r in checks)
    evidence = []
    if net:
        r = net[-1]
        when = datetime.fromtimestamp(r["at"]).strftime("%H:%M:%S")
        if r["status"] == "dns":
            title = f"DNS failed at {when} while the address check passed."
            action = "Compare the resolver and VPN on another device."
        elif peers := peer_comparison([r]):
            title = f"{peers.hint} at {when}."
            action = peers.step
            evidence.append(peers.counts)
            if r.get("lan") == 0:
                evidence.append("Local target also failed")
        elif r.get("lan") == 0:
            title = f"Local and external checks failed at {when}."
            action = "Check this Mac’s link and router before contacting your provider."
        else:
            title = f"Internet reachability failed at {when}."
            action = "Compare a second device and router. The provider is unconfirmed."
        evidence.append(f"{len(net)} failed check" + ("s" if len(net) != 1 else ""))
    elif ping_only:
        title = "Ping replies stopped. Ping alone cannot establish an internet outage."
        action = "Compare the DNS and application checks. Some networks filter ping."
    elif any(r["status"] in ("sleep", "unknown") for r in checks) or not checks:
        title = "The monitor has incomplete readings."
        action = "Review gaps and run Check setup."
    elif service and "Responding again" in service:
        title = "A service failed and later responded. Review the timeline for current status."
        action = "Compare the timestamps with the stall you experienced."
    elif (
        service
        and ("Stall" in service or "Background check" in service or "Automatic capture" in service)
        and not notice
    ):
        title = "Additional checks recorded. These do not confirm an outage."
        action = "Open History to inspect the sequence."
    elif any(r["status"] == "degraded" for r in checks):
        title = "DNS passed overall, but individual results failed or were incomplete."
        action = "Compare the affected names with another resolver."
    elif notice or "failed" in service.lower():
        title = "The wider connection responded. A specific check needs attention."
        action = "Compare the affected service with another site."
    else:
        title = "No interruption was detected in the available checks."
        action = "Check the affected service. Short stalls can fall between measurements."
    for label, rows_for_metric, key, unit in [
        ("Latency", beats or checks, "rtt_ms", " ms"),
        ("Loss", beats or checks, "loss_pct", "%"),
        ("DNS", checks, "dns_ms", " ms"),
        ("Wi-Fi", checks, "signal", " dBm"),
    ]:
        if value := span(rows_for_metric, key, unit):
            evidence.append(f"{label} {value}")
    events = [r["event"] for r in checks if r.get("event")]
    for i, row in enumerate(window):
        if row.get("network") != network:
            continue
        if row["status"] == "degraded" and (i == 0 or window[i - 1]["status"] != "degraded"):
            events.append(
                f"{datetime.fromtimestamp(row['at']):%H:%M:%S} · Partial or incomplete DNS checks"
            )
        if i and recovered(window[i - 1], row):
            events.append(f"{datetime.fromtimestamp(row['at']):%H:%M:%S} · Checks passed again")
    confidence = "Cause unconfirmed"
    if verdict and (net or ping_only):
        confidence = f"Peer evidence · {verdict['confidence']} confidence · {verdict['summary']}"
    return "\n".join(
        filter(
            None,
            [
                title,
                scope if others or not network else "",
                ("Last 5 min" if now - start <= 300 else "5 min before marker and capture")
                + f" · {len(checks)} observations · {len(beats)} heartbeats",
                " · ".join(evidence),
                *events[-3:],
                notice,
                service,
                confidence,
                action,
                others,
            ],
        )
    )


def compare(rows):
    for idx in range(len(rows) - 1, -1, -1):
        event = rows[idx]
        event_label = event.get("event")
        if not isinstance(event_label, str) or not event_label.startswith("Repair"):
            continue

        def window(items, event=event):
            neighbors = []
            prior = event
            for row in items:
                left, right = (prior, row) if prior["at"] < row["at"] else (row, prior)
                if abs(row["at"] - event["at"]) > 300 or not continuous(left, right):
                    break
                if row["status"] in OBSERVED:
                    neighbors.append(row)
                prior = row
                if len(neighbors) == 4:
                    break
            return neighbors

        before = window(reversed(rows[:idx]))[::-1]
        after = window(rows[idx + 1 :])
        answer = [datetime.fromtimestamp(event["at"]).strftime("%H:%M:%S") + " · " + event_label]
        if not before or not after:
            return answer[0] + " · Need measured checks on both sides within five minutes."
        answer.append(f"Before → after · {before[-1]['status']} → {after[-1]['status']}")
        for key, label, unit in (
            ("rtt_ms", "Latency", " ms"),
            ("loss_pct", "Loss", "%"),
            ("dns_ms", "DNS", " ms"),
        ):
            groups = [
                [r[key] for r in group if r.get(key) is not None] for group in (before, after)
            ]
            if all(groups):
                answer.append(f"{label} · {median(groups[0]):g} → {median(groups[1]):g}{unit}")
        return "\n".join(
            [*answer, "Medians around the attempt. Timing alone cannot identify the cause."]
        )
    return "No recent repair attempt to compare."


def sparkline(samples):
    def series(name, scale):
        return "".join(
            "·" if number(s.get(name)) is None else "▁▂▃▄▅▆▇█"[min(7, int(7 * s[name] / scale))]
            for s in samples[-8:]
        )

    return f" RTT {series('rtt_ms', 200)} Loss {series('loss_pct', 100)}" if samples else ""

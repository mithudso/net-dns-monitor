"""Read-only connection recap and measured comparisons. Never initiate a repair."""

from __future__ import annotations

from datetime import datetime
from statistics import median

from netdnsmonitor.observations import INTERRUPTED, number


def _span(values, key, unit):
    points = [
        r[key] for r in values if number(r.get(key), -127 if key == "signal" else 0) is not None
    ]
    if not points:
        return ""
    if len(points) == 1:
        return f"{points[0]:g}{unit}"
    return f"{min(points):g}–{max(points):g}{unit}"


def recap(rows, heartbeats, now, *, service="", notice="", verdict=None, start=None):
    start = now - 300 if start is None else start
    checks = [r for r in rows if start <= r["at"] <= now]
    beats = []
    for beat in heartbeats:
        try:
            at = datetime.fromisoformat(beat["at"]).timestamp()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
        if start <= at <= now:
            beats.append(beat)
    if not checks and not beats and not service:
        return (
            "No observations in the last five minutes. Run Check setup to see current reachability."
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
        elif r.get("lan") == 0:
            title = f"Local and external checks failed at {when}."
            action = "Check this Mac’s link and router before contacting your provider."
        elif r.get("peers"):
            title = f"At {when} this Mac lost reachability while a nearby Mac reported access."
            action = "Compare this Mac’s VPN, link and routes."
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
    elif service and ("Stall" in service or "Background check" in service) and not notice:
        title = "Additional checks recorded. These do not confirm an outage."
        action = "Open History to inspect the sequence."
    elif any(r["status"] == "degraded" for r in checks):
        title = "Some names failed while other DNS checks passed."
        action = "Compare the affected names with another resolver."
    elif service or notice:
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
        if value := _span(rows_for_metric, key, unit):
            evidence.append(f"{label} {value}")
    events = [r["event"] for r in checks if r.get("event")]
    for i, row in enumerate(checks):
        if row["status"] == "degraded" and (i == 0 or checks[i - 1]["status"] != "degraded"):
            events.append(f"{datetime.fromtimestamp(row['at']):%H:%M:%S} · Individual names failed")
        if (
            i
            and checks[i - 1]["status"] in (*INTERRUPTED, "degraded")
            and row["status"] == "healthy"
            and row.get("network") == checks[i - 1].get("network")
        ):
            events.append(f"{datetime.fromtimestamp(row['at']):%H:%M:%S} · Checks passed again")
    confidence = "Cause unconfirmed"
    if verdict and (net or ping_only):
        confidence = f"Peer evidence · {verdict['confidence']} confidence · {verdict['summary']}"
    return "\n".join(
        filter(
            None,
            [
                title,
                ("Last 5 min" if now - start <= 300 else "5 min before marker and capture")
                + f" · {len(checks)} observations · {len(beats)} heartbeats",
                " · ".join(evidence),
                *events[-3:],
                notice,
                service,
                confidence,
                action,
            ],
        )
    )


def compare(rows):
    for idx in range(len(rows) - 1, -1, -1):
        event = rows[idx]
        if not event.get("event", "").startswith("Repair"):
            continue

        def window(items, event=event):
            return [
                r
                for r in items
                if r.get("network") == event.get("network")
                and abs(r["at"] - event["at"]) <= 300
                and r["status"] not in {"sleep", "unknown"}
            ]

        before = window(rows[:idx])[-4:]
        after = window(rows[idx + 1 :])[:4]
        answer = [datetime.fromtimestamp(event["at"]).strftime("%H:%M:%S") + " · " + event["event"]]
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

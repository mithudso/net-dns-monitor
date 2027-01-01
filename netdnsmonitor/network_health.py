"""On-device comparisons. Labels are for the local view only.

Exports use observations.coverage_report, which never accepts a display name.
Pass chronological, unfiltered polls so network switches stay visible.
"""

from __future__ import annotations

from collections import Counter, defaultdict

from . import observations as obs

_WEEK = 7 * obs.DAY


def warning_summary(rows, network=None, *, since=None):
    """Score warnings forward and check for missed interruption onsets backward.

    Only count a miss with ten uninterrupted minutes of trend monitoring.
    Older samples lack that flag and can still document a warning's outcome.
    """
    hits = false = incomplete = missed = 0
    warned = set()
    for outcome in obs.warning_outcomes(rows):
        key, _ = outcome.key
        if network is not None and network != key:
            continue
        if outcome.hit_at is not None:
            warned.add((key, outcome.hit_at))
        if since is not None and outcome.at < since:
            continue
        if outcome.hit_at is not None:
            hits += 1
        elif not outcome.complete:
            incomplete += 1
        else:
            false += 1

    start = None
    prev = None
    for r in rows:
        key = r.get("network")
        if not key or (network is not None and network != key) or r.get("tracking") != 1:
            start = prev = None
            continue
        if prev is None or not obs.continuous(prev, r, allow_pending=True):
            start = r["at"]
        elif (
            r["status"] in obs.INTERRUPTED
            and prev["status"] not in obs.INTERRUPTED
            and (since is None or r["at"] >= since)
            and r["at"] - start >= obs.HORIZON
            and (key, r["at"]) not in warned
        ):
            missed += 1
        prev = r
    if not (hits or false or incomplete or missed):
        return "No warnings or missed interruptions with enough data to score."
    return (
        f"10-minute warnings · {hits} hit{'s' if hits != 1 else ''} · "
        f"{false} false alarm{'s' if false != 1 else ''} · {missed} missed · "
        f"{incomplete} incomplete. Misses require continuous monitoring."
    )


_ADVICE = {
    "Weak signal": "Repeat the check closer to the access point.",
    "Low signal-to-noise ratio": "Compare the same location on another Wi-Fi band.",
    "Busy channel": "Compare another channel or a quieter time.",
    "Roaming": "Repeat the check while stationary near one access point.",
    "Delay during traffic": "Pause large transfers and compare the latency.",
}


def _conditions(r):
    signal, noise = r.get("signal"), r.get("noise")
    if signal is not None:
        yield "Weak signal", signal <= -75
        if noise is not None:
            yield "Low signal-to-noise ratio", signal - noise < 20
    if r.get("channel_load") is not None:
        yield "Busy channel", r["channel_load"] >= 75
    if r.get("roamed") is not None:
        yield "Roaming", bool(r["roamed"])
    radio = signal is not None or r.get("channel_load") is not None or r.get("roamed") is not None
    if radio and r.get("loaded_delay") is not None:
        yield "Delay during traffic", r["loaded_delay"] >= 40


def wifi_advice(rows, network):
    """Compare problem rates with and without each measured radio condition."""
    if not network:
        return ""
    totals, poor = Counter(), Counter()
    for row in rows:
        if row.get("network") != network or row["status"] not in obs.OBSERVED:
            continue
        problem = (
            row["status"] != "healthy"
            or row.get("risk")
            or (row.get("loss_pct") or 0) >= 8
            or (row.get("rtt_ms") or 0) >= 80
            or (row.get("dns_ms") or 0) >= 150
        )
        for pair in _conditions(row):
            totals[pair] += 1
            if problem:
                poor[pair] += 1
    lines = []
    for name, action in _ADVICE.items():
        with_issue, without = (name, True), (name, False)
        if not poor[with_issue]:
            continue
        if (
            totals[without]
            and poor[with_issue] / totals[with_issue] <= poor[without] / totals[without]
        ):
            continue
        contrast = (
            f"{poor[without]}/{totals[without]} without"
            if totals[without]
            else "no comparison checks"
        )
        lines.append(
            f"{name} · problems on {poor[with_issue]}/{totals[with_issue]} checks with this condition, "
            f"{contrast}. Next step · {action}"
        )
    if lines:
        lines.append("These overlaps do not establish a cause.")
    return "\n".join(lines)


def _summary(group, span):
    count = group.counts["incidents"]
    covered = group.durations["covered"]
    if not group.counts["identified"] and not covered:
        return (
            f"reliability unavailable · {group.counts['unidentified']} unidentified checks · "
            f"median latency {group.latency} · interruption count and coverage unavailable"
        )
    return (
        f"{group.uptime} · {count} interruption{'s' if count != 1 else ''} · "
        f"{group.durations['down'] / 60:,.1f} min down · median latency {group.latency} · "
        f"{covered / 60:,.1f} min measured ({obs.percent(covered / span)} coverage)"
    )


def _name(key, index, labels):
    if not key:
        return "Unidentified"
    label = (labels or {}).get(key)
    if isinstance(label, str) and label.strip() and label != key:
        return " ".join(label.split())
    return f"Network {index}"


def compare_networks(rows, now, days=7, *, labels=None):
    """Compare only measured intervals. Unidentified checks have no profile."""
    span = days * obs.DAY
    groups = obs.periods(obs.through(rows, now), now - span, now, split=True)
    if not any(groups):
        return "No identified network checks for this period."
    window = "Last 1 day" if days == 1 else f"Last {days} days"
    return f"{window} · Reliability uses measured time only.\n" + "\n".join(
        f"{_name(key, index, labels)} · {_summary(group, span)}"
        for index, (key, group) in enumerate(groups.items(), 1)
    )


def _patterns(group):
    counts = group.counts
    recurring = [
        f"{name} ({counts[kind + '_starts']} times)"
        for kind, name in (
            ("dns", "DNS failure"),
            ("network", "Address check failure"),
            ("ping", "Ping-only loss"),
            ("degraded", "Partial DNS failure"),
        )
        if counts[kind + "_starts"] > 1
    ]
    hours = ", ".join(
        f"{hour:02d}:00 ({count}/{group.hourly[hour]} checks)"
        for hour, count in group.degraded_hours.most_common(3)
    )
    return (
        f"Recurring problems · {', '.join(recurring) or 'none observed'}\n"
        f"Worst local hours by number of problem checks · {hours or 'none observed'}"
    )


def _recommend(group):
    c = group.counts
    if c["lan"]:
        return "Check the local link and router first. A local check also failed."
    if c["dns"] or c["degraded"]:
        return "Compare DNS responses for multiple names during the next failure."
    if c["network"]:
        return "Compare another device on the same connection during the next interruption."
    if c["ping"]:
        return "Compare ping loss with DNS and reachability before reporting an outage."
    if group.degraded_hours:
        return "Compare latency and packet loss during the busiest problem hour."
    if not group.durations["covered"]:
        return "Keep monitoring to collect consecutive checks."
    return "Keep monitoring and compare measured coverage next week."


def _delta(current, previous):
    if current.reliability is None or previous.reliability is None:
        return "Reliability change unavailable without measured time in both weeks."
    delta = 100 * (current.reliability - previous.reliability)
    return f"Reliability change {delta:+.1f} percentage points."


def _overall(groups):
    combined = obs.Period()
    for group in groups.values():
        combined.counts.update(group.counts)
        combined.durations.update(group.durations)
        combined.degraded_hours.update(group.degraded_hours)
        combined.hourly.update(group.hourly)
        combined.peak.extend(group.peak)
        combined.off.extend(group.off)
    return combined


def weekly_report(rows, now, *, labels=None, network=None):
    """Rolling seven days against the preceding seven, scoped before rendering."""
    start = now - _WEEK
    samples = obs.through(rows, now)
    this_week = obs.periods(samples, start, now, split=True)
    last_week = obs.periods(samples, start - _WEEK, start, split=True)
    if network is None:
        current, previous = _overall(this_week), _overall(last_week)
    else:
        current, previous = this_week[network], last_week[network]
    lines = [
        f"Last 7 days · {_summary(current, _WEEK)}",
        f"Previous 7 days · {_summary(previous, _WEEK)}",
        _delta(current, previous),
        _patterns(current),
        warning_summary(samples, network, since=start),
        f"Next step · {_recommend(current)}",
    ]
    recent = defaultdict(list)
    for r in samples:
        key = r.get("network")
        if key and (network is None or key == network) and start <= r["at"] < now:
            recent[key].append(r)
    for index, key in enumerate(dict.fromkeys((*this_week, *last_week)), 1):
        if network is not None and key != network:
            continue
        name = _name(key, index, labels)
        if network is None:
            if key in this_week:
                lines.append(f"{name} · Last 7 days · {_summary(this_week[key], _WEEK)}")
            if key in last_week:
                lines.append(f"{name} · Previous 7 days · {_summary(last_week[key], _WEEK)}")
        if key in recent and (advice := wifi_advice(recent[key], key)):
            lines.append(f"{name} · {advice}")
    return "\n".join(lines)

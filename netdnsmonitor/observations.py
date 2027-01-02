"""Local, time-bounded observations. Only the poll can confirm an outage.

Rows are allowlisted measurements, not reports, endpoints or network names.
The writer and expensive period comparisons run outside the main thread.
"""

from __future__ import annotations

import math
import os
import sqlite3
import stat
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from statistics import median

from netdnsmonitor.manual_checks import dns_status
from netdnsmonitor.peers import MAX_PEERS

DAY = 86400
HORIZON = 600
_PENDING = "Failed check awaiting confirmation"
INTERRUPTED = {"network", "dns"}
OBSERVED = INTERRUPTED | {"healthy", "degraded", "ping"}
_ADDITIONS = {
    "noise": "REAL",
    "channel_load": "REAL",
    "roamed": "INTEGER",
    "loaded_delay": "REAL",
    "tracking": "INTEGER",
    "peers_failed": "INTEGER",
}
FIELDS = (
    "at",
    "status",
    "cadence",
    "network",
    "rtt_ms",
    "loss_pct",
    "dns_ms",
    "signal",
    "lan",
    "peers",
    "event",
    "risk",
    *_ADDITIONS,
)
# Bound storage even if a laptop polls every second. Short retention is
# visible as unknown time, never filled with synthetic healthy samples.
LIMIT = 180_000


def number(value, low=0, high=1e7):
    if type(value) in (int, float) and low <= value <= high and math.isfinite(value):
        return value
    return None


def peer_count(value: object) -> int | None:
    """Only anonymous counts can enter the archive or a shared report."""
    return value if type(value) is int and 0 <= value <= MAX_PEERS else None


def reading(
    at,
    cadence,
    probe,
    ping,
    metrics,
    *,
    confirmed,
    network=None,
    peers=None,
    peers_failed=None,
    event="",
    tracking=None,
):
    external, dns = probe.get("external_reachable"), probe.get("dns_ok")
    status = "unknown"
    if external is True and dns is True:
        status = "ping" if ping.get("down") else "healthy"
        if dns_status(probe) != "passed":
            status = "degraded"
    elif confirmed and external is False:
        status = "network"
    elif confirmed and dns is False and external is True:
        status = "dns"
    elif not confirmed and (external is False or (external is True and dns is False)):
        # A failed check is evidence for the warning window, but the gate
        # has not yet established downtime. Leave coverage unknown.
        event = event or _PENDING
    lan = probe.get("internal_reachable")
    roamed = metrics.get("roamed")
    return dict(
        at=at,
        cadence=cadence,
        status=status,
        network=network,
        rtt_ms=number(ping.get("rtt_ms")),
        loss_pct=number(ping.get("loss_pct"), 0, 100),
        dns_ms=number(probe.get("dns_ms", metrics.get("dns_ms"))),
        signal=number(metrics.get("rssi_dbm"), -127, -1),
        noise=number(metrics.get("noise_dbm"), -127, -1),
        channel_load=number(metrics.get("channel_load_pct"), 0, 100),
        roamed=int(roamed) if isinstance(roamed, bool) else None,
        loaded_delay=number(metrics.get("loaded_delay_ms"), -1e7),
        tracking=int(tracking) if tracking in (0, 1) else None,
        lan=int(lan) if isinstance(lan, bool) else None,
        peers=peer_count(peers),
        peers_failed=peer_count(peers_failed),
        event=event,
        risk="",
    )


def marker(at, status, event):
    return {"at": at, "status": status, "event": event, "cadence": 0, "risk": ""}


def continuous(left, right, *, allow_pending=False):
    """Whether adjacent checks bound measured time, or a warning follow-up."""
    for row in (left, right):
        if row["status"] in OBSERVED:
            continue
        if not (allow_pending and row["status"] == "unknown" and row.get("event") == _PENDING):
            return False
    return (
        bool(left.get("network"))
        and left.get("network") == right.get("network")
        and 0 < right["at"] - left["at"] <= 1.6 * left.get("cadence", 0)
    )


def _threshold(rows, key, floor, rise):
    """Learn only from earlier healthy polls outside the four-check trend."""
    first = rows[-4]
    history = [
        r[key]
        for r in rows[-512:-4]
        if r.get("network") == first["network"]
        and first["at"] - 7 * DAY <= r["at"] < first["at"]
        and r.get("tracking") == 1
        and r["status"] == "healthy"
        and not r.get("risk")
        and number(r.get(key)) is not None
    ]
    if len(history) < 24:
        return floor
    center = median(history)
    spread = median(abs(value - center) for value in history)
    return max(0.75 * floor, center + max(rise, 3 * spread))


def risk_signal(rows):
    """Require four worsening samples on one path. No label from future data."""
    recent = rows[-4:]
    if (
        len(recent) < 4
        or not recent[-1].get("network")
        or any(r["status"] not in ("healthy", "degraded") or r.get("tracking") == 0 for r in recent)
        or not all(continuous(a, b) for a, b in zip(recent, recent[1:], strict=False))
    ):
        return ""
    for key, floor, rise, label in (
        ("loss_pct", 8, 5, "Packet loss"),
        ("rtt_ms", 80, 40, "Latency"),
        ("dns_ms", 150, 100, "DNS time"),
    ):
        values = [r.get(key) for r in recent]
        if (
            all(v is not None for v in values)
            and values[-1] - values[0] >= rise
            and all(b > a for a, b in zip(values, values[1:], strict=False))
            and values[-1] >= _threshold(rows, key, floor, rise)
        ):
            return label
    return ""


@dataclass(frozen=True, slots=True)
class WarningOutcome:
    key: tuple[str, str]
    at: float
    complete: bool
    hit_at: float | None = None


def warning_outcomes(rows):
    """Score distinct signals against ten subsequent observed minutes.

    Gaps, changed networks and incomplete horizons are censored. Stop early
    on a confirmed incident. Deduplicate the same signal within each window.
    """
    next_allowed = {}
    for index, r in enumerate(rows):
        key = (r.get("network"), r.get("risk"))
        if not all(key) or r["at"] < next_allowed.get(key, 0):
            continue
        until = r["at"] + HORIZON
        next_allowed[key] = until
        outcome = WarningOutcome(key, r["at"], False)
        for j in range(index + 1, len(rows)):
            curr = rows[j]
            if not continuous(rows[j - 1], curr, allow_pending=True):
                # A new session can produce a separate warning, even when
                # this one never received enough follow-up to score.
                next_allowed[key] = curr["at"]
                break
            if curr["at"] <= until and curr["status"] in INTERRUPTED:
                outcome = WarningOutcome(key, r["at"], True, curr["at"])
                next_allowed[key] = curr["at"]
                break
            if curr["at"] >= until:
                outcome = WarningOutcome(key, r["at"], True)
                break
        yield outcome


def track_record(rows):
    hits, total = Counter(), Counter()
    for outcome in warning_outcomes(rows):
        if outcome.complete:
            total[outcome.key] += 1
            if outcome.hit_at is not None:
                hits[outcome.key] += 1
    return {k: (hits[k], total[k]) for k in total}


def forecast(row, scores):
    signal = row.get("risk")
    if not signal:
        return ""
    hits, total = scores.get((row["network"], signal), (0, 0))
    current = {
        "Packet loss": ("loss_pct", "%"),
        "Latency": ("rtt_ms", " ms"),
        "DNS time": ("dns_ms", " ms"),
    }
    metric, unit = current[signal]
    lead = f"{signal} rose over four checks to {row[metric]:g}{unit}."
    if not total:
        return lead + " No comparable warning has a fully observed outcome yet."
    return (
        f"{lead} On this network, {hits} of {total} earlier warnings "
        f"({hits / total:.0%}) preceded an interruption within 10 minutes. "
        "Past outcomes cannot predict this check with certainty."
    )


class Log:
    def __init__(self, path):
        self.path = path
        self._last_trim = None

    @contextmanager
    def _db(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            s = os.fstat(fd)
            if (
                not stat.S_ISREG(s.st_mode)
                or s.st_uid != os.getuid()
                or s.st_nlink != 1
                or s.st_mode & 0o077
            ):
                raise ValueError("Unsafe measurement file")
        finally:
            os.close(fd)
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("""CREATE TABLE IF NOT EXISTS samples(
                at REAL PRIMARY KEY, status TEXT, cadence REAL, network TEXT,
                rtt_ms REAL, loss_pct REAL, dns_ms REAL, signal REAL, lan INTEGER,
                peers INTEGER, event TEXT, risk TEXT)""")
            # Check again under a write lock in case a second reader is
            # upgrading the same file. NULL preserves unknown past readings.
            if set(_ADDITIONS).difference(
                r["name"] for r in db.execute("PRAGMA table_info(samples)")
            ):
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    columns = {r["name"] for r in db.execute("PRAGMA table_info(samples)")}
                    for name, kind in _ADDITIONS.items():
                        if name not in columns:
                            db.execute(f"ALTER TABLE samples ADD COLUMN {name} {kind}")
            yield db

    def append(self, rows):
        if not rows:
            return
        now = rows[-1]["at"]
        trim = self._last_trim is None or abs(now - self._last_trim) >= 3600
        with self._db() as db, db:
            db.executemany(
                f"INSERT OR REPLACE INTO samples({','.join(FIELDS)}) VALUES({','.join('?' for _ in FIELDS)})",
                [tuple(r.get(f) for f in FIELDS) for r in rows],
            )
            if trim:
                db.execute("DELETE FROM samples WHERE at<? OR at>?", (now - 61 * DAY, now + 60))
                db.execute(
                    "DELETE FROM samples WHERE at <= (SELECT at FROM samples ORDER BY at DESC LIMIT 1 OFFSET ?)",
                    (LIMIT,),
                )
        if trim:
            self._last_trim = now

    def network_keys(self, now):
        """Preserve label numbering for the full two-month report range."""
        with self._db() as db:
            return [
                dict(row)
                for row in db.execute(
                    """SELECT network FROM samples WHERE at BETWEEN ? AND ?
                       AND network IS NOT NULL GROUP BY network ORDER BY min(at)""",
                    (now - 60 * DAY, now),
                )
            ]

    def read(self, now, days=30, *, predecessor=False):
        if not self.path.exists():
            return []
        with self._db() as db:
            earlier = []
            if predecessor:
                row = db.execute(
                    "SELECT * FROM samples WHERE at < ? ORDER BY at DESC LIMIT 1",
                    (now - days * DAY,),
                ).fetchone()
                if row:
                    earlier.append(dict(row))
            # Use the names from the projection once. Looking up every key
            # in a sqlite3.Row walks its columns for every field of every poll.
            cursor = db.execute(
                "SELECT * FROM samples WHERE at BETWEEN ? AND ? ORDER BY at",
                (now - days * DAY, now),
            )
            columns = tuple(field[0] for field in cursor.description)
            cursor.row_factory = None
            earlier.extend(dict(zip(columns, row, strict=True)) for row in cursor)
            return earlier


def compact(rows, now):
    """Keep detailed recent readings, bucket older samples by worst status."""
    out = {}
    priority = {
        "healthy": 0,
        "unknown": 1,
        "sleep": 2,
        "ping": 3,
        "degraded": 4,
        "dns": 5,
        "network": 6,
    }
    prev = None
    for r in rows:
        if prev and prev["status"] in OBSERVED and r["at"] - prev["at"] > 1.6 * prev["cadence"]:
            at = prev["at"] + prev["cadence"]
            out[at] = marker(at, "unknown", "Monitoring gap")
        # Keep a representative reading for each network when a bucket spans a switch.
        # Preserve the exact time of a repair even if a worse interruption
        # wins the same 15-minute bucket on the chart.
        exact = now - r["at"] < 3600 or (r.get("event") or "").startswith("Repair · ")
        key = r["at"] if exact else (int(r["at"] // 900), r.get("network"))
        if key not in out or priority.get(r["status"], 1) + bool(r["event"]) >= priority.get(
            out[key]["status"], 1
        ) + bool(out[key]["event"]):
            out[key] = r
        prev = r
    return sorted(out.values(), key=lambda r: r["at"])


def percent(fraction):
    """Keep non-zero durations visible when rounding to one decimal."""
    if 0 < fraction < 0.001:
        return "<0.1%"
    if 0.999 < fraction < 1:
        return ">99.9%"
    return f"{fraction:.1%}"


@dataclass(slots=True)
class Period:
    counts: Counter = field(default_factory=Counter)
    durations: Counter = field(default_factory=Counter)
    degraded_hours: Counter = field(default_factory=Counter)
    hourly: Counter = field(default_factory=Counter)
    peak: list = field(default_factory=list)
    off: list = field(default_factory=list)

    @property
    def reliability(self):
        covered = self.durations["covered"]
        return 1 - self.durations["down"] / covered if covered else None

    @property
    def uptime(self):
        if self.reliability is None:
            return "reliability unavailable"
        return f"{percent(self.reliability)} reliability"

    @property
    def latency(self):
        values = self.peak + self.off
        return f"{median(values):.0f} ms" if values else "unavailable"


def through(rows, now):
    """Bound sorted observations without copying the usual already-bounded log."""
    if rows and rows[-1]["at"] > now:
        return [r for r in rows if r["at"] <= now]
    return rows


def periods(rows, start, end, *, split=False, include_sleep=False):
    """Attribute each bounded interval before grouping, even across a period edge."""
    groups = defaultdict(Period)
    for idx, r in enumerate(rows):
        at = r["at"]
        if at >= end:
            break
        kind = r["status"]
        other = rows[idx + 1] if idx + 1 < len(rows) else None
        until = min(end, other["at"] if other else end)
        elapsed = max(0, until - max(start, at))
        if at < start and not elapsed:
            continue
        if kind == "sleep":
            if (not split or include_sleep) and other and other.get("event") == "Wake":
                groups[None].durations["sleep"] += elapsed
            continue
        if kind not in OBSERVED:
            continue
        bounded = other and continuous(r, other)
        if at < start and not bounded:
            continue
        group = groups[r.get("network") if split else None]
        durations, counts = group.durations, group.counts
        if bounded:
            durations["covered"] += elapsed
            if kind in INTERRUPTED:
                durations["down"] += elapsed
            if kind == "ping":
                durations["ping"] += elapsed
        if at < start:
            continue
        hour = datetime.fromtimestamp(at).hour
        group.hourly[hour] += 1
        if kind != "healthy" or r.get("risk"):
            group.degraded_hours[hour] += 1
        counts[kind] += 1
        # Unidentified checks show individual failures. Without an identity
        # there is no basis for inferring distinct onsets or recoveries.
        counts["identified" if r.get("network") else "unidentified"] += 1
        prev = rows[idx - 1] if idx else None
        if kind != "healthy" and r.get("network"):
            prior = prev["status"] if prev and continuous(prev, r) else None
            if prior != kind:
                counts[kind + "_starts"] += 1
            if kind in INTERRUPTED and prior not in INTERRUPTED:
                counts["incidents"] += 1
        if kind == "network":
            if r.get("lan") == 0:
                counts["lan"] += 1
            elif r.get("lan") == 1:
                counts["external"] += 1
        if number(r.get("rtt_ms")) is not None:
            (group.peak if 18 <= hour < 23 else group.off).append(r["rtt_ms"])
    return groups


def _period(rows, start, end, network):
    groups = periods(rows, start, end, split=network is not None, include_sleep=True)
    group = groups[network]
    counts, durations = group.counts, group.durations
    degraded_hours = group.degraded_hours

    def typical(items):
        return f"{median(items):.0f} ms ({len(items)} readings)" if items else "no readings"

    recurring = ", ".join(
        f"{hour:02d}:00 ({count} checks)"
        for hour, count in degraded_hours.most_common(3)
        if count > 1
    )
    span = end - start
    coverage = durations["covered"]

    def minutes(seconds):
        return f"{seconds / 60:,.1f} min"

    elsewhere = sum(g.durations["covered"] for key, g in groups.items() if key != network)
    other = f"{minutes(elsewhere)} on other networks · " if network else ""
    asleep = groups[None].durations["sleep"]
    missing = max(0, span - coverage - elsewhere - asleep)
    if counts["identified"] or coverage:
        summary = [
            f"Monitoring coverage {percent(coverage / span)} · {minutes(coverage)} measured · "
            f"{minutes(asleep)} asleep · {other}{minutes(missing)} unobserved",
            f"{group.uptime} during measured time · median latency {group.latency}",
            f"Confirmed interruptions {counts['incidents']} · measured downtime {minutes(durations['down'])} · "
            f"ping-only loss {minutes(durations['ping'])}",
        ]
        if counts["unidentified"]:
            summary.append(
                "Only identified networks contribute to interruption counts and durations."
            )
    else:
        summary = [
            f"Monitoring coverage unavailable · {minutes(asleep)} asleep",
            "Interruption count and downtime unavailable without identified checks.",
        ]
    return [
        *summary,
        "Repeated failures or degradation by local hour · " + (recurring or "none observed"),
        f"Median latency · 18:00–23:00 local {typical(group.peak)} · other hours {typical(group.off)}",
        f"Failed checks · DNS {counts['dns']} · address {counts['network']} "
        f"(LAN also failed {counts['lan']}, LAN answered {counts['external']})",
    ]


def coverage_report(rows, now, days, *, network=None):
    rows = through(rows, now)
    span = days * DAY
    scope = "All connection checks" if network is None else "Selected network"
    interval = "1 day" if days == 1 else f"{days} days"
    return "\n".join(
        [
            f"{scope} · independent of the incident search",
            f"Last {interval}",
            *_period(rows, now - span, now, network),
            f"Previous {interval}",
            *_period(rows, now - 2 * span, now - span, network),
            "Durations cover adjacent readings on the same connection. Missing checks are excluded.",
            "LAN failure suggests checking the local link. A reachable LAN alone cannot prove an ISP fault.",
        ]
    )

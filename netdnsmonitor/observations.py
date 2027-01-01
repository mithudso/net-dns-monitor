"""Local, time-bounded observations. Only the poll can confirm an outage.

Rows are allowlisted measurements, not reports, endpoints or network names.
The writer and expensive period comparisons run outside the main thread.
"""

from __future__ import annotations

import math
import os
import sqlite3
import stat
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime
from statistics import median

DAY = 86400
HORIZON = 600
_PENDING = "Failed check awaiting confirmation"
INTERRUPTED = {"network", "dns"}
OBSERVED = INTERRUPTED | {"healthy", "degraded", "ping"}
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
)
# Bound storage even if a laptop polls every second. Short retention is
# visible as unknown time, never filled with synthetic healthy samples.
LIMIT = 180_000


def number(value, low=0, high=1e7):
    if type(value) in (int, float) and low <= value <= high and math.isfinite(value):
        return value
    return None


def reading(at, cadence, probe, ping, metrics, *, confirmed, network=None, peers=None, event=""):
    external, dns = probe.get("external_reachable"), probe.get("dns_ok")
    status = "unknown"
    if external is True and dns is True:
        status = (
            "ping" if ping.get("down") else "degraded" if probe.get("dns_notice") else "healthy"
        )
    elif confirmed and external is False:
        status = "network"
    elif confirmed and dns is False and external is True:
        status = "dns"
    elif not confirmed and (external is False or (external is True and dns is False)):
        # A failed check is evidence for the warning window, but the gate
        # has not yet established downtime. Leave coverage unknown.
        event = event or _PENDING
    lan = probe.get("internal_reachable")
    return dict(
        at=at,
        cadence=cadence,
        status=status,
        network=network,
        rtt_ms=number(ping.get("rtt_ms")),
        loss_pct=number(ping.get("loss_pct"), 0, 100),
        dns_ms=number(probe.get("dns_ms", metrics.get("dns_ms"))),
        signal=number(metrics.get("rssi_dbm"), -127, -1),
        lan=int(lan) if isinstance(lan, bool) else None,
        peers=peers,
        event=event,
        risk="",
    )


def marker(at, status, event):
    return {"at": at, "status": status, "event": event, "cadence": 0, "risk": ""}


def _continuous(left, right, *, allow_pending=False):
    for row in (left, right):
        if row["status"] in OBSERVED:
            continue
        if not (allow_pending and row["status"] == "unknown" and row.get("event") == _PENDING):
            return False
    return (
        left.get("network") == right.get("network")
        and 0 < right["at"] - left["at"] <= 1.6 * left["cadence"]
    )


def risk_signal(rows):
    """Require four worsening samples on one path. No label from future data."""
    recent = rows[-4:]
    if (
        len(recent) < 4
        or not recent[-1].get("network")
        or any(r["status"] not in ("healthy", "degraded") for r in recent)
        or not all(_continuous(a, b) for a, b in zip(recent, recent[1:], strict=False))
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
            and values[-1] >= floor
            and values[-1] - values[0] >= rise
            and all(b > a for a, b in zip(values, values[1:], strict=False))
        ):
            return label
    return ""


def track_record(rows):
    """Score distinct signals against ten subsequent observed minutes.

    Gaps, changed networks and incomplete horizons are censored. Stop early
    on a confirmed incident. Never count multiple labels for one warning.
    """
    hits, total = Counter(), Counter()
    next_allowed = {}
    for index, r in enumerate(rows):
        key = (r.get("network"), r.get("risk"))
        if not all(key) or r["at"] < next_allowed.get(key, 0):
            continue
        until = r["at"] + HORIZON
        next_allowed[key] = until
        for j in range(index + 1, len(rows)):
            curr = rows[j]
            if not _continuous(rows[j - 1], curr, allow_pending=True):
                break
            if curr["at"] <= until and curr["status"] in INTERRUPTED:
                hits[key] += 1
                total[key] += 1
                break
            if curr["at"] >= until:
                total[key] += 1
                break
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
            yield db

    def append(self, rows):
        if not rows:
            return
        now = rows[-1]["at"]
        trim = self._last_trim is None or abs(now - self._last_trim) >= 3600
        with self._db() as db, db:
            db.executemany(
                "INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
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
            return earlier + [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM samples WHERE at BETWEEN ? AND ? ORDER BY at",
                    (now - days * DAY, now),
                )
            ]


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
        key = r["at"] if now - r["at"] < 3600 else int(r["at"] // 900) * 900
        if key not in out or priority.get(r["status"], 1) + bool(r["event"]) >= priority.get(
            out[key]["status"], 1
        ) + bool(out[key]["event"]):
            out[key] = r
        prev = r
    return sorted(out.values(), key=lambda r: r["at"])


def _period(rows, start, end):
    counts = Counter()
    durations = Counter()
    degraded_hours = Counter()
    metrics = {"peak": [], "off": []}
    for idx, r in enumerate(rows):
        at = r["at"]
        if at >= end:
            continue
        kind = r["status"]
        other = rows[idx + 1] if idx + 1 < len(rows) else None
        until = min(end, other["at"] if other else end)
        elapsed = max(0, until - max(start, at))
        if at < start and not elapsed:
            continue
        if kind == "sleep":
            if other and other["event"] == "Wake":
                durations["sleep"] += elapsed
            continue
        if kind not in OBSERVED:
            continue
        # Only bound time bracketed by adjacent checks. Never extend the
        # final sample to the present, across a stop, or through sleep.
        if other and _continuous(r, other):
            durations["covered"] += elapsed
            if kind in INTERRUPTED:
                durations["down"] += elapsed
            if kind == "ping":
                durations["ping"] += elapsed
        if at < start:
            continue
        if kind in INTERRUPTED or kind == "degraded" or r.get("risk"):
            degraded_hours[datetime.fromtimestamp(at).hour] += 1
        if kind in INTERRUPTED:
            if (
                not idx
                or rows[idx - 1]["status"] not in INTERRUPTED
                or not _continuous(rows[idx - 1], r)
            ):
                counts["incidents"] += 1
            if kind == "network":
                if r.get("lan") == 0:
                    counts["lan"] += 1
                elif r.get("lan") == 1:
                    counts["external"] += 1
            counts[kind] += 1
        if r.get("rtt_ms") is not None:
            metrics["peak" if 18 <= datetime.fromtimestamp(at).hour < 23 else "off"].append(
                r["rtt_ms"]
            )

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

    return [
        f"Monitoring coverage {coverage / span:.1%} · {minutes(coverage)} measured · "
        f"{minutes(durations['sleep'])} asleep · {minutes(max(0, span - coverage - durations['sleep']))} unobserved",
        f"Confirmed interruptions {counts['incidents']} · measured downtime {minutes(durations['down'])} · "
        f"ping-only loss {minutes(durations['ping'])}",
        "Repeated failures or degradation by local hour · " + (recurring or "none observed"),
        f"Median latency · 18:00–23:00 local {typical(metrics['peak'])} · other hours {typical(metrics['off'])}",
        f"Failed checks · DNS {counts['dns']} · address {counts['network']} "
        f"(LAN also failed {counts['lan']}, LAN answered {counts['external']})",
    ]


def coverage_report(rows, now, days):
    span = days * DAY
    interval = "1 day" if days == 1 else f"{days} days"
    return "\n".join(
        [
            "All connection checks · independent of the incident search",
            f"Last {interval}",
            *_period(rows, now - span, now),
            f"Previous {interval}",
            *_period(rows, now - 2 * span, now - span),
            "Durations cover adjacent readings on the same connection. Missing checks are excluded.",
            "LAN failure suggests checking the local link. A reachable LAN alone cannot prove an ISP fault.",
        ]
    )

"""Bounded private history of endpoint and diagnostic observations.

Supplementary checks never advance the incident gate. Keep control-plane
events separate from ordinary samples so they cannot break or extend coverage.
"""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import astuple, dataclass
from datetime import datetime

from netdnsmonitor.observations import DAY, Log, number
from netdnsmonitor.service_monitor import _PRESETS, _target

PRESETS = {label for label, _ in _PRESETS.values()}
MAX_EVENTS = 400_000
STAGES = {"DNS", "TCP", "TLS", "HTTP", "VPN", "Check"}


@dataclass(frozen=True, slots=True)
class Event:
    at: float
    network: str | None
    name: str
    result: str
    service: str = ""
    elapsed: float | None = None

    def describe(self, aliases: dict[str, str]) -> str:
        who = aliases.get(self.service, "Custom service") if self.service else self.name
        delay = "" if self.elapsed is None else f" · {self.elapsed:g} ms"
        return f"{who} · {self.result}{delay}"


def service_ids(items: list[str]) -> dict[str, str]:
    """Keep addresses and labels of custom services out of saved events."""
    result = {}
    for i, item in enumerate(items, 1):
        target = _target(item)
        token = hashlib.sha256(f"{target.kind}/{target.host}/{target.port}".encode()).hexdigest()
        result[token] = target.label if target.label in PRESETS else f"Custom service {i}"
    return result


def observer_event(at: float, network: str | None, probe: dict | None, event: str) -> Event:
    if probe is None:
        return Event(at, network, "Capture", event)

    def part(key: str) -> str:
        value = probe.get(key)
        return "passed" if value is True else "failed" if value is False else "unknown"

    return Event(
        at,
        network,
        event,
        f"Address {part('external_reachable')} · DNS {part('dns_ok')}",
        elapsed=number(probe.get("dns_ms")),
    )


def _stamp(at: float) -> str:
    return datetime.fromtimestamp(at).strftime("%b %d %H:%M:%S")


def transitions(
    events: list[Event], aliases: dict[str, str], *, short=False
) -> list[tuple[float, str]]:
    previous = {}
    missing = set()
    result = []
    for item in events:
        if not item.service:
            result.append((item.at, item.describe(aliases)))
            continue
        key = item.network, item.service
        last = previous.get(key)
        if item.result == "Unavailable":
            if not short and key not in missing:
                result.append((item.at, item.describe(aliases)))
            missing.add(key)
            continue
        missing.discard(key)
        previous[key] = item.result
        if last == item.result:
            continue
        if item.result == "Passed":
            if last is None:
                continue
            text = aliases.get(item.service, "Custom service") + " · Responding again"
        else:
            text = item.describe(aliases)
        result.append((item.at, text))
    return result


class Timeline:
    def __init__(self, log: Log):
        self.log = log
        self.recent: deque[Event] = deque(maxlen=8192)
        self.waiting: deque[Event] = deque(maxlen=1024)
        self.streaks: dict[str, tuple[int, float]] = {}
        self._trim = None
        self.revision = 0

    def add(self, event: Event) -> None:
        self.recent.append(event)
        self.waiting.append(event)
        self.revision += 1

    def samples(
        self,
        at: float,
        network: str | None,
        aliases: dict[str, str],
        rows: list[dict],
        cadence: float,
        *,
        extra: bool = False,
    ) -> list[str]:
        """A delayed or missing sample cannot supply the second failed reading."""
        notices = []
        self.streaks = {k: v for k, v in self.streaks.items() if k in aliases}
        for token, row in zip(aliases, rows, strict=False):
            stage = row.get("stage")
            ok = row.get("ok")
            result = (
                "Unavailable"
                if ok is None
                else "Passed"
                if ok
                else f"{stage if stage in STAGES else 'Check'} failed"
            )
            if ok is False and (
                row.get("description") == "Timed out"
                or "timed out" in str(row.get("summary", "")).lower()
            ):
                result += " · Timed out"
            elapsed = number(row.get("elapsed_ms"))
            self.add(Event(at, network, "Service", result, token, elapsed))
            if extra:
                continue
            n, prior = self.streaks.get(token, (0, 0))
            title = aliases[token]
            if not 0 < at - prior <= 1.6 * cadence:
                n = 0
            if ok is True and n >= 2:
                notices.append(f"{title} responded again.")
            elif ok is False and n == 1:
                notices.append(f"{title} failed two checks. Open History for details.")
            self.streaks[token] = (n + 1 if ok is False else 0, at)
        return notices

    def recap(self, now: float, network: str | None, aliases: dict[str, str], *, start=None) -> str:
        start = now - 300 if start is None else start
        recent = [
            e
            for e in self.recent
            if start <= e.at <= now
            and e.network == network
            and (not e.service or e.service in aliases)
        ]
        # Preserve the latest failed probe and its first recovery, even
        # if a minute of extra probes all succeed afterwards.
        probes = []
        events = []
        for e in sorted(recent, key=lambda x: x.at):
            if e.name not in ("Stall capture", "Background check"):
                events.append(e)
            elif "failed" in e.result:
                probes = [e]
            elif e.result == "Address passed · DNS passed" and len(probes) == 1:
                probes.append(e)
        changes = transitions(events, aliases, short=True)
        visible = sorted(changes[-24:] + [(e.at, e.describe(aliases)) for e in probes])
        return "\n".join(f"{datetime.fromtimestamp(t):%H:%M:%S} · {s}" for t, s in visible)

    def save(self, batch: list[Event], now: float, *, reload: bool = False) -> list[Event]:
        if not batch and not reload:
            return []
        trim = self._trim is None or abs(now - self._trim) >= 3600
        with self.log._db() as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS timeline(
                at REAL, network TEXT, name TEXT, result TEXT, service TEXT, elapsed REAL)""")
            db.execute("CREATE INDEX IF NOT EXISTS timeline_at ON timeline(at)")
            db.executemany("INSERT INTO timeline VALUES(?,?,?,?,?,?)", [astuple(e) for e in batch])
            if trim:
                db.execute("DELETE FROM timeline WHERE at<? OR at>?", (now - 30 * DAY, now + 60))
                db.execute(
                    """DELETE FROM timeline WHERE rowid IN (
                    SELECT rowid FROM timeline ORDER BY at DESC LIMIT -1 OFFSET ?)""",
                    (MAX_EVENTS,),
                )
            result = []
            if reload:
                result = [
                    Event(*row)
                    for row in db.execute(
                        """SELECT at,network,name,result,service,elapsed FROM (
                            SELECT *, lag(result) OVER (
                                PARTITION BY network,service ORDER BY at
                            ) AS prior FROM timeline WHERE at BETWEEN ? AND ?
                        ) WHERE service='' OR result IS NOT prior OR at>=?
                        ORDER BY at DESC LIMIT 8192""",
                        (now - 30 * DAY, now, now - 360),
                    )
                ]
        if trim:
            self._trim = now
        return result[::-1]

    def restore(self, rows: list[Event]) -> None:
        # The worker reloaded the committed transitions. Only newer writes
        # can be missing. Old, repeated successes must not evict them again.
        pending = self.waiting if rows else self.recent
        ordered = sorted(dict.fromkeys([*rows, *pending]), key=lambda e: e.at)
        self.recent = deque(ordered, maxlen=self.recent.maxlen)
        self.revision += 1

    def service_stats(self, now: float, network: str | None, aliases: dict[str, str]) -> dict:
        """Aggregate in SQLite. Only a fixed number of hourly points reach AppKit."""
        if not aliases or not self.log.path.exists():
            return {}
        query = """SELECT service, CAST((?-at)/3600 AS INTEGER), count(*),
            sum(result='Passed'), sum(result='Unavailable'),
            avg(CASE WHEN result='Passed' THEN elapsed END)
            FROM timeline WHERE at>? AND at<=?"""
        params = [now, now - 7 * DAY, now]
        if network is not None:
            query += " AND network=?"
            params.append(network)
        query += " GROUP BY 1,2"
        with self.log._db() as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='timeline'"
            ).fetchone():
                return {}
            stats = {}
            for token, bucket, count, passed, unknown, avg in db.execute(query, params):
                if token not in aliases:
                    continue
                row = stats.setdefault(
                    token, dict(passed=0, total=0, unknown=0, points=[None] * 168)
                )
                row["passed"] += passed
                row["total"] += count - unknown
                row["unknown"] += unknown
                if 0 <= bucket < 168:
                    row["points"][167 - bucket] = avg
        return stats


def describe_history(
    rows: list[dict],
    events: list[Event],
    aliases: dict[str, str],
    network: str | None,
    labels: dict[str, str],
) -> list[tuple[float, str]]:
    """Merge events chronologically. Never infer an incident from an extra check."""
    entries = []
    previous = None
    for r in rows:
        if network is not None and r.get("network") != network:
            previous = None
            continue
        state = r.get("status", "unknown")
        event = r.get("event") or ""
        if state != previous or event or r.get("risk"):
            name = {
                "healthy": "Checks passed",
                "dns": "DNS interruption",
                "network": "Address interruption",
                "degraded": "Individual names failed",
                "unknown": "No confirmed result",
                "sleep": "Asleep",
                "ping": "Ping loss only",
            }.get(state, "No reading")
            line = " · ".join(filter(None, (name, event, r.get("risk"))))
            if "at" in r:
                entries.append((r["at"], r.get("network"), line))
        previous = state
    streams: dict[str | None, list[Event]] = {}
    for e in events:
        if network is None or e.network == network:
            streams.setdefault(e.network, []).append(e)
    for key, stream in streams.items():
        entries.extend((t, key, line) for t, line in transitions(stream, aliases))
    return [
        (at, f"{_stamp(at)} · {labels.get(key, 'Unidentified')} · {line}")
        for at, key, line in sorted(entries, key=lambda x: x[0])
    ]


def names(rows: list[dict], known: dict[str, str]) -> dict[str, str]:
    keys = dict.fromkeys(r["network"] for r in rows if r.get("network"))
    labels = {}
    used = {"All networks"}
    for i, key in enumerate(keys, 1):
        label = known.get(key) or f"Network {i}"
        if label in used:
            label = f"{label} ({i})"
            while label in used:
                label += "*"
        used.add(label)
        labels[key] = label
    return labels


def weekly_snapshot(log: Log, now: float, report: str) -> str:
    """One local report per calendar week, refreshed while that week is active."""
    week = datetime.fromtimestamp(now).strftime("%G-W%V")
    with log._db() as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS weekly_health(
            week TEXT PRIMARY KEY, at REAL, report TEXT)""")
        db.execute("INSERT OR REPLACE INTO weekly_health VALUES(?,?,?)", (week, now, report))
        db.execute("DELETE FROM weekly_health WHERE at<? OR at>?", (now - 61 * DAY, now + 60))
        return "\n\n".join(
            f"{datetime.fromtimestamp(at):%b %d, %Y} · all networks\n{text}"
            for at, text in db.execute(
                "SELECT at,report FROM weekly_health ORDER BY at DESC LIMIT 9"
            )
        )

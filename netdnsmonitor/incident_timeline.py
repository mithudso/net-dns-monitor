"""Bounded private history of endpoint and diagnostic observations.

Supplementary checks never advance the incident gate. Keep control-plane
events separate from ordinary samples so they cannot break or extend coverage.
"""

from __future__ import annotations

import hashlib
import re
from array import array
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from dataclasses import astuple, dataclass, fields, replace
from datetime import datetime
from itertools import pairwise
from sqlite3 import Connection
from typing import NamedTuple

from netdnsmonitor.manual_checks import DNS_OUTCOMES, DNS_STATES, dns_status, dns_verdict
from netdnsmonitor.observations import DAY, Log, continuous, number
from netdnsmonitor.service_monitor import _PRESETS, _target, http_reply

PRESETS = {label for label, _ in _PRESETS.values()}
MAX_EVENTS = 400_000
STAGES = {"DNS", "TCP", "TLS", "HTTP", "VPN", "Check"}
_TIMINGS = ("dns_ms", "tcp_ms", "tls_ms", "http_ms")
_PAUSED = "Paused · VPN unconfirmed"
_PROFILE_STATES = {"Needs attention", "Incomplete", "Selected checks passed", "Test unavailable"}
_PROFILE_SKIPS = {"not selected in Settings", "checks paused on this network"}
_PROFILE_DETAILS = {
    "Internet skipped · restart to use the saved targets",
    "DNS skipped · restart to use the saved targets",
    "VPN · connection detected. The route to your service is unconfirmed",
    "VPN unmeasured · unavailable in this edition",
    "VPN unmeasured · no confirmed VPN connection",
}
# Pre-1.4 events collapsed every neutral result into Unavailable. Do not
# reinterpret those rows as unmeasured or infer the original HTTP outcome.
_OUTCOMES = {
    "Passed": "passed",
    "Unavailable": "unavailable",
    _PAUSED: "paused",
    "Unmeasured": "unmeasured",
    **{f"{stage} failed{suffix}": "failed" for stage in STAGES for suffix in ("", " · Timed out")},
    **{f"HTTP failed · {status}": "failed" for status in range(500, 600)},
    **dict(http_reply(status) for status in range(100, 500) if not 200 <= status < 300),
}


def safe_service_result(result: str) -> str | None:
    """Reject arbitrary saved text before including a service outcome in an export."""
    return result if isinstance(result, str) and result in _OUTCOMES else None


def safe_comparison(value: str) -> str | None:
    if isinstance(value, str):
        before, _, after = value.partition(" → ")
        if safe_service_result(before) and safe_service_result(after):
            return value
    return None


def failed_service_result(result: str | None) -> bool:
    return _OUTCOMES.get(result) == "failed"


def intermediate_reply(result: str) -> bool:
    """These HTTP responses show contact but do not confirm a successful check."""
    return _OUTCOMES.get(result) in {"redirected", "auth", "denied", "replied"}


def service_result(row: dict) -> str:
    ok = row.get("ok")
    if ok is True:
        return "Passed"
    stage = row.get("stage")
    if not isinstance(stage, str) or stage not in STAGES:
        stage = "Check"
    status = row.get("status") if stage == "HTTP" else None
    if ok is False:
        if type(status) is int and 500 <= status < 600:
            return f"HTTP failed · {status}"
        timed_out = (
            row.get("description") == "Timed out"
            or "timed out" in str(row.get("summary", "")).lower()
        )
        return f"{stage} failed" + (" · Timed out" if timed_out else "")
    if stage == "VPN":
        return _PAUSED
    if type(status) is int and 100 <= status < 500 and not 200 <= status < 300:
        return http_reply(status)[0]
    return "Unmeasured"


def outcome_summary(counts: dict[str, int]) -> str:
    labels = {
        "passed": "passed",
        "failed": "failed",
        "redirected": "redirected",
        "auth": "authentication required",
        "denied": "access denied",
        "replied": "other HTTP reply" if counts.get("replied") == 1 else "other HTTP replies",
        "paused": "paused (VPN unconfirmed)",
        "unmeasured": "unmeasured",
        "unavailable": "unavailable",
    }
    return " · ".join(f"{counts[key]} {text}" for key, text in labels.items() if counts.get(key))


def service_summary(rows: list[dict]) -> str:
    """Use the same outcome labels in the live panel and saved history."""
    return outcome_summary(Counter(_OUTCOMES[service_result(row)] for row in rows)) or "Unavailable"


@dataclass(frozen=True, slots=True)
class Event:
    at: float
    network: str | None
    name: str
    result: str
    service: str = ""
    elapsed: float | None = None
    sample_kind: str = "legacy"
    dns_ms: float | None = None
    tcp_ms: float | None = None
    tls_ms: float | None = None
    http_ms: float | None = None
    # Snapshot the live alert gate before each regular reading. A reset on
    # reload or pause cannot be reconstructed reliably from timestamps.
    prior_failures: int | None = None
    # Ties follow-ups to their opening marker. For regular service checks,
    # a neutral HTTP reply breaks the consecutive count but keeps this link.
    incident_at: float | None = None

    def profile_line(self, aliases: dict[str, str]) -> str:
        """Only fixed reasons and local aliases may describe a profile check."""
        if not isinstance(self.result, str):
            return ""
        if (
            self.name == "Profile test"
            and self.result in _PROFILE_STATES
            and isinstance(self.service, str)
            and re.fullmatch(r"profile-[0-9a-f]{64}", self.service)
        ):
            label = aliases.get(self.service)
            title = f"Profile test · {label}" if label else "Profile test"
            return f"{title} · {self.result}"
        if self.name == "Profile check":
            if self.service and self.result in _PROFILE_SKIPS:
                label = aliases.get(self.service, "Endpoint")
                return f"{label} skipped · {self.result}"
            if not self.service and self.result in _PROFILE_DETAILS:
                return self.result
        return ""

    def describe(self, aliases: dict[str, str]) -> str:
        if self.name in {"Profile test", "Profile check"}:
            return self.profile_line(aliases) or "Profile diagnostic unavailable"
        who = aliases.get(self.service, "Custom service") if self.service else self.name
        if self.name == "Test again" and self.service:
            return f"{who} · Diagnostic retest · {safe_comparison(self.result) or 'Unavailable'}"
        outcome = (
            (safe_service_result(self.result) or "Unavailable") if self.service else self.result
        )
        elapsed = number(self.elapsed)
        delay = "" if elapsed is None else f" · {elapsed:g} ms"
        kind = " · Diagnostic" if self.sample_kind == "diagnostic" else ""
        return f"{who}{kind} · {outcome}{delay}"


_COLUMNS = ",".join(f.name for f in fields(Event))
_ADDITIONS = {
    "sample_kind": "TEXT NOT NULL DEFAULT 'legacy'",
    **dict.fromkeys(_TIMINGS, "REAL"),
    "prior_failures": "INTEGER",
    "incident_at": "REAL",
}


def ensure_timeline(db: Connection) -> None:
    """Upgrade the private database in place, including on first read after update."""
    db.execute("""CREATE TABLE IF NOT EXISTS timeline(
        at REAL, network TEXT, name TEXT, result TEXT, service TEXT, elapsed REAL,
        sample_kind TEXT NOT NULL DEFAULT 'legacy', dns_ms REAL, tcp_ms REAL, tls_ms REAL, http_ms REAL,
        prior_failures INTEGER, incident_at REAL)""")
    db.execute("CREATE INDEX IF NOT EXISTS timeline_at ON timeline(at)")
    if set(_ADDITIONS).difference(r[1] for r in db.execute("PRAGMA table_info(timeline)")):
        # The history reader and the recorder may both be the first opener.
        with db:
            db.execute("BEGIN IMMEDIATE")
            present = {r[1] for r in db.execute("PRAGMA table_info(timeline)")}
            for column, kind in _ADDITIONS.items():
                if column not in present:
                    db.execute(f"ALTER TABLE timeline ADD COLUMN {column} {kind}")
    # Seek directly to the readings for one service when searching by
    # failure stage. Diagnostic retests and unrelated services stay out.
    db.execute("""CREATE INDEX IF NOT EXISTS timeline_service_at ON timeline(service,at)
        WHERE name='Service' AND sample_kind='regular'""")
    # History opens often. Index only possible incident confirmations instead
    # of scanning hundreds of thousands of healthy checks on every refresh.
    db.execute("""CREATE INDEX IF NOT EXISTS timeline_confirmations ON timeline(at)
        WHERE sample_kind='regular' AND result GLOB '* failed*'
        AND (prior_failures=1 OR prior_failures IS NULL)""")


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
        f"Address {part('external_reachable')} · DNS {dns_status(probe)}",
        elapsed=number(probe.get("dns_ms")),
    )


def _stamp(at: float) -> str:
    return datetime.fromtimestamp(at).strftime("%b %d %H:%M:%S")


def diagnostic_dns(events: list[Event]) -> list[Event]:
    """Correct legacy aggregate passes only when that retest retained per-name evidence."""
    batches = {}
    for event in events:
        if event.name != "Test again" or event.service or not isinstance(event.result, str):
            continue
        label, _, comparison = event.result.partition(" · ")
        if not re.fullmatch(r"(?:Control|Name) [1-9][0-9]{0,4}", label):
            continue
        before, _, after = comparison.partition(" → ")
        if before in DNS_OUTCOMES and after in DNS_OUTCOMES:
            old, new = batches.setdefault((event.at, event.network), (set(), set()))
            old.add(before)
            new.add(after)
    if not batches:
        return events
    revised = list(events)
    for i, event in enumerate(events):
        if event.name != "Test again" or event.service or not isinstance(event.result, str):
            continue
        if not event.result.startswith("DNS · "):
            continue
        batch = batches.get((event.at, event.network))
        left, _, right = event.result.removeprefix("DNS · ").partition(" → ")
        if batch and left in DNS_STATES and right in DNS_STATES:
            if left == "passed":
                left = dns_verdict(True, batch[0])
            if right == "passed":
                right = dns_verdict(True, batch[1])
            revised[i] = replace(event, result=f"DNS · {left} → {right}")
    return revised


def transitions(
    events: list[Event],
    aliases: dict[str, str],
    *,
    short: bool = False,
    switch_times: list[float] | None = None,
) -> list[tuple[float, str]]:
    """Recovery requires a failed reading in the same uninterrupted network visit."""
    previous = {}
    awaiting = {}
    result = []
    switches = sorted(switch_times or ())
    segment = None
    for item in diagnostic_dns(events):
        current = item.network, bisect_right(switches, item.at)
        if current != segment:
            previous.clear()
            awaiting.clear()
            segment = current
        if not item.service or item.name in {"Test again", "Profile test", "Profile check"}:
            result.append((item.at, item.describe(aliases)))
            continue
        key = item.service, item.sample_kind
        last = previous.get(key)
        previous[key] = item.result
        if item.incident_at is None or awaiting.get(key) != item.incident_at:
            awaiting.pop(key, None)
        if (
            item.incident_at is not None
            and intermediate_reply(item.result)
            and failed_service_result(last)
        ):
            awaiting[key] = item.incident_at
        if item.prior_failures == 0 and _OUTCOMES.get(last) == "failed":
            # Network/configuration changes, missing polls or a restart can
            # end the alert streak even while the visible path looks stable.
            last = None
        if last == item.result:
            continue
        if item.result == "Passed":
            uncertain = awaiting.pop(key, None) is not None
            if not item.network or not (uncertain or failed_service_result(last)):
                continue
            text = aliases.get(item.service, "Custom service")
            if item.sample_kind == "diagnostic":
                text += " · Diagnostic"
            text += " · Responding again"
            if uncertain:
                text += " · Recovery time uncertain"
        elif short and item.result in ("Unavailable", "Unmeasured"):
            continue
        else:
            text = item.describe(aliases)
        result.append((item.at, text))
    return result


class _Hourly:
    """Seven days of elapsed response times. A zero reading is a measurement."""

    def __init__(self):
        self.totals = [0.0] * 168
        self.counts = [0] * 168

    def add(self, bucket: int, ms: float) -> None:
        if 0 <= bucket < 168:
            self.totals[167 - bucket] += ms
            self.counts[167 - bucket] += 1

    def means(self) -> list[float | None]:
        return [total / n if n else None for total, n in zip(self.totals, self.counts, strict=True)]


def _distribution(samples: array) -> dict:
    """Exact median and nearest-rank p95 across measurements, never hourly means."""
    values = sorted(samples)
    n = len(values)
    return {
        "count": n,
        "median": (values[(n - 1) // 2] + values[n // 2]) / 2,
        "p95": values[n - 1 - n // 20],
    }


class _ServiceGroup:
    def __init__(self):
        self.counts = Counter()
        self.points = _Hourly()
        # Packed doubles use about 16 MiB for five measurements per sample
        # at the full 400,000 event limit. Only summaries go back to AppKit.
        self.timings = defaultdict(lambda: array("d"))

    def add(self, outcome: str, bucket: int, elapsed: float | None, stages: list) -> None:
        self.counts[outcome] += 1
        if outcome in ("paused", "unavailable"):
            return
        # A TCP refusal has no response time, but the preceding DNS lookup
        # still completed. A 5xx response is timed even though the check failed.
        for key, value in zip(_TIMINGS, stages, strict=True):
            measured = number(value)
            if measured is not None:
                self.timings[key].append(measured)
        if (
            elapsed is None
            or outcome == "unmeasured"
            or (outcome == "failed" and number(stages[-1]) is None)
        ):
            return
        self.points.add(bucket, elapsed)
        self.timings["elapsed"].append(elapsed)

    def summary(self) -> dict:
        return {
            "counts": dict(self.counts),
            "points": self.points.means(),
            "timings": {key: _distribution(values) for key, values in self.timings.items()},
        }


class _Streak(NamedTuple):
    failures: int = 0
    at: float = 0
    network: str | None = None
    incident_at: float | None = None
    uncertain: bool = False


class Timeline:
    def __init__(self, log: Log):
        self.log = log
        self.recent: deque[Event] = deque(maxlen=8192)
        self.waiting: deque[Event] = deque(maxlen=1024)
        self.streaks: dict[str, _Streak] = {}
        self.notice_markers: list[tuple[float, str]] = []
        self._trim = None
        self.revision = 0

    def add(self, event: Event) -> None:
        self.recent.append(event)
        self.waiting.append(event)
        self.revision += 1

    def reset(self) -> None:
        self.streaks.clear()
        self.notice_markers.clear()

    def failure_starts(self) -> dict[str, float]:
        return {
            token: state.at if state.incident_at is None else state.incident_at
            for token, state in self.streaks.items()
            if state.failures or state.incident_at is not None
        }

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
        self.notice_markers = []
        if not extra:
            observed = set(list(aliases)[: len(rows)])
            self.streaks = {k: v for k, v in self.streaks.items() if k in observed}
        for token, row in zip(aliases, rows, strict=False):
            ok = row.get("ok")
            result = service_result(row)
            elapsed = None if result in (_PAUSED, "Unmeasured") else number(row.get("elapsed_ms"))
            prior = self.streaks.get(token, _Streak())
            if (
                extra
                or not network
                or network != prior.network
                or not 0 < at - prior.at <= 1.6 * cadence
            ):
                prior = _Streak()
            opened = prior.incident_at
            if not extra and ok is False and prior.failures == 1 and opened is None:
                opened = prior.at
                notices.append(f"{aliases[token]} failed two checks. Open History for details.")
                self.notice_markers.append((opened, token))
            elif ok is True and opened is not None:
                suffix = " Recovery time uncertain." if prior.uncertain else ""
                notices.append(f"{aliases[token]} responded again.{suffix}")
                self.notice_markers.append((opened, token))
            elif ok is not False and not intermediate_reply(result):
                # VPN pauses and missing measurements end the observation.
                opened = None
            self.add(
                Event(
                    at,
                    network,
                    "Service",
                    result,
                    token,
                    elapsed,
                    "diagnostic" if extra else "regular",
                    *(None if result == _PAUSED else number(row.get(key)) for key in _TIMINGS),
                    prior_failures=None if extra else prior.failures,
                    incident_at=opened,
                )
            )
            if extra:
                continue
            pending = opened if ok is not True else None
            self.streaks[token] = _Streak(
                prior.failures + 1 if ok is False else 0,
                at,
                network,
                pending,
                pending is not None and (prior.uncertain or intermediate_reply(result)),
            )
        return notices

    def recap(
        self,
        now: float,
        network: str | None,
        aliases: dict[str, str],
        *,
        start=None,
        switch_times: list[float] | None = None,
    ) -> str:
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
        switches = [
            *(switch_times or []),
            *(e.at for e in self.recent if start <= e.at <= now and e.network != network),
        ]
        changes = transitions(events, aliases, short=True, switch_times=switches)
        visible = sorted(changes[-24:] + [(e.at, e.describe(aliases)) for e in probes])
        return "\n".join(f"{datetime.fromtimestamp(t):%H:%M:%S} · {s}" for t, s in visible)

    def save(self, batch: list[Event], now: float, *, reload: bool = False) -> list[Event]:
        if not batch and not reload:
            return []
        trim = self._trim is None or abs(now - self._trim) >= 3600
        with self.log._db() as db, db:
            ensure_timeline(db)
            db.executemany(
                f"INSERT INTO timeline({_COLUMNS}) VALUES({','.join('?' for _ in fields(Event))})",
                (astuple(e) for e in batch),
            )
            if trim:
                db.execute("DELETE FROM timeline WHERE at<? OR at>?", (now - 30 * DAY, now + 60))
                db.execute(
                    """DELETE FROM timeline WHERE rowid IN (
                    SELECT rowid FROM timeline ORDER BY at DESC, rowid DESC LIMIT -1 OFFSET ?)""",
                    (MAX_EVENTS,),
                )
            result = []
            if reload:
                result = [
                    Event(*row)
                    for row in db.execute(
                        f"""SELECT {_COLUMNS} FROM (
                            SELECT *, rowid AS seq, lag(result) OVER (
                                PARTITION BY network,service,sample_kind,name ORDER BY at,rowid
                            ) AS prior FROM timeline WHERE at BETWEEN ? AND ?
                        ) WHERE service='' OR result IS NOT prior OR at>=?
                        ORDER BY at DESC, seq DESC LIMIT 8192""",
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
        """Compute weekly summaries off the main thread for the selected network."""
        if not aliases or not self.log.path.exists():
            return {}
        query = f"""SELECT service, sample_kind, CAST((?-at)/3600 AS INTEGER),
            result, elapsed, dns_ms, tcp_ms, tls_ms, http_ms
            FROM timeline WHERE name='Service' AND at>? AND at<=? AND service IN ({",".join("?" for _ in aliases)})"""
        params = [now, now - 7 * DAY, now, *aliases]
        if network is not None:
            query += " AND network=?"
            params.append(network)
        groups = defaultdict(lambda: defaultdict(_ServiceGroup))
        successes = defaultdict(_Hourly)
        with self.log._db() as db:
            ensure_timeline(db)
            for token, kind, bucket, result, elapsed, *stages in db.execute(query, params):
                if kind not in ("regular", "diagnostic"):
                    kind = "legacy"
                outcome = _OUTCOMES.get(result, "unavailable")
                elapsed = number(elapsed)
                groups[token][kind].add(outcome, bucket, elapsed, stages)
                if outcome == "passed" and elapsed is not None:
                    successes[token].add(bucket, elapsed)
        stats = {}
        for token, by_kind in groups.items():
            # Preserve the old totals and successful-only hourly means for
            # callers that do not yet distinguish the three sampling modes.
            counts = sum((group.counts for group in by_kind.values()), Counter())
            total = counts["passed"] + counts["failed"]
            stats[token] = {
                "passed": counts["passed"],
                "total": total,
                "unknown": counts.total() - total,
                "points": successes[token].means(),
                "groups": {kind: group.summary() for kind, group in by_kind.items()},
            }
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
        status = r.get("status", "unknown")
        state = (r.get("network"), status)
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
            }.get(status, "No reading")
            line = " · ".join(filter(None, (name, event, r.get("risk"))))
            if "at" in r:
                entries.append((r["at"], r.get("network"), line))
        previous = state
    switches = [
        r["at"]
        for prev, r in pairwise(rows)
        if "at" in r
        and (
            prev.get("network") != r.get("network")
            or ("at" in prev and "status" in prev and "status" in r and not continuous(prev, r))
        )
    ]
    switches += [r.at for prev, r in pairwise(events) if prev.network != r.network]
    streams: dict[str | None, list[Event]] = {}
    for e in events:
        if network is None or e.network == network:
            streams.setdefault(e.network, []).append(e)
    for key, stream in streams.items():
        entries.extend(
            (t, key, line) for t, line in transitions(stream, aliases, switch_times=switches)
        )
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

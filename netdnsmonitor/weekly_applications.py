"""Summarize recorded application checks and reported freezes on the record worker."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from math import nextafter
from sqlite3 import Connection
from statistics import median

from netdnsmonitor import incident_evidence as evidence
from netdnsmonitor import incident_replay as replay
from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor.observations import DAY


def _count(n, singular):
    return f"{n} {singular}" + ("" if n == 1 else "s")


@dataclass
class Service:
    checks: int = 0
    failed: int = 0
    unknown: int = 0
    unidentified: int = 0
    incidents: int = 0
    crossed: int = 0
    continued: int = 0
    later_passes: list[float] = field(default_factory=list)
    later_uncertain: int = 0
    stages: Counter = field(default_factory=Counter)
    recoveries: list[float] = field(default_factory=list)
    uncertain: int = 0

    def summary(self):
        if not self.checks:
            return "no scheduled readings"
        text = f"{_count(self.incidents, 'incident')} · {_count(self.failed, 'failed check')} of {self.checks} scheduled"
        if self.unknown:
            text += f" · {self.unknown} inconclusive"
        if self.unidentified:
            text += f" · {self.unidentified} on unidentified networks"
        if self.crossed:
            text += f" · {self.crossed} confirmed after starting in the prior period"
        if self.continued:
            text += f"\n  Continued from earlier · {_count(self.continued, 'incident')}"
            for seconds in self.later_passes:
                text += f" · scheduled pass after {seconds:g} s"
            if self.later_uncertain:
                text += " · scheduled pass after HTTP replies, recovery time uncertain"
            if self.continued > len(self.later_passes) + self.later_uncertain:
                text += " · recovery unconfirmed"
        return text

    def duration(self):
        parts = []
        if self.recoveries:
            parts.append(
                f"median to next pass {median(self.recoveries):g} s ({len(self.recoveries)} observed)"
            )
        if self.uncertain:
            parts.append(f"{self.uncertain} uncertain after HTTP replies")
        missing = self.incidents - len(self.recoveries) - self.uncertain
        if missing:
            parts.append(f"{missing} without a confirmed recovery by period end")
        return " · ".join(parts)


@dataclass
class Week:
    apps: dict[str, Service] = field(default_factory=lambda: defaultdict(Service))
    freezes: int = 0
    durations: list[float] = field(default_factory=list)
    changes: set = field(default_factory=set)

    def context(self, db, network, at, saved=()):
        if not network:
            return
        # Count distinct changes once even when several apps failed together.
        events = evidence.context_events(db, network, at, at, at, marked=bool(saved), saved=saved)
        self.changes.update(
            (e.at, network, e.result)
            for e in events
            if e.name == "Network change" and e.result in evidence._CHANGES
        )

    def symptoms(self):
        text = _count(self.freezes, "reported freeze")
        if self.durations:
            text += f" · median reported duration {median(self.durations):g} s"
        if self.freezes > len(self.durations):
            text += f" · {self.freezes - len(self.durations)} with no confirmed end"
        return text


def _period(db: Connection, start: float, end: float, links: set[replay.WeeklyMarker]) -> Week:
    week = Week()
    earliest = start
    for token, result, unidentified, count, opening in db.execute(
        """SELECT service, result, network IS NULL OR network='', count(*), min(incident_at)
           FROM timeline
           WHERE at BETWEEN ? AND ? AND name='Service' AND sample_kind='regular' AND service<>''
           GROUP BY service, result, network IS NULL OR network=''""",
        (start, end),
    ):
        # A later scheduled pass may point to a previously confirmed incident.
        # Look back only as far as needed and revalidate the whole sequence.
        if isinstance(opening, (int, float)) and end - 30 * DAY <= opening < earliest:
            earliest = opening
        stats = week.apps[token]
        stats.checks += count
        if unidentified:
            stats.unidentified += count
        if timeline.failed_service_result(result):
            stats.failed += count
        elif result != "Passed":
            stats.unknown += count

    for incident in replay._service_choices(db, earliest, end, None):
        readings = replay._service_sequence(db, incident, end)
        first = next(readings, None)
        second = next(readings, None)
        if not first or not second:
            continue
        last = second
        uncertain = False
        for event in readings:
            last = event
            uncertain |= timeline.intermediate_reply(event.result)
        if last.at < start:
            continue
        links.add(replay.WeeklyMarker(first.at, first.service, first.network, second.at))
        stats = week.apps[incident.service]
        if second.at < start:
            # Never count this as a new failure, or backdate the recovery to
            # a report that ended before this scheduled reading arrived.
            stats.continued += 1
            if last.result == "Passed":
                if uncertain:
                    stats.later_uncertain += 1
                else:
                    stats.later_passes.append(round(last.at - first.at))
            continue
        stats.incidents += 1
        stats.crossed += first.at < start
        stats.stages[first.result.split(" ", 1)[0]] += 1
        if last.result == "Passed":
            if uncertain:
                stats.uncertain += 1
            else:
                stats.recoveries.append(round(last.at - first.at))
        week.context(db, incident.network, first.at)

    for marker, network, data in db.execute(
        """WITH openings AS (
            SELECT at, network FROM timeline WHERE at BETWEEN ? AND ? AND
                ((name='Capture' AND result='Stall marked') OR
                 (name='Symptom' AND result='Freeze reported'))
            UNION SELECT at, network FROM marked_windows WHERE at BETWEEN ? AND ?
               AND kind IN ('Stall marked','Freeze reported')
        ) SELECT o.at, o.network, m.observations FROM openings o LEFT JOIN marked_windows m
          ON o.at=m.at AND o.network IS m.network""",
        (start, end, start, end),
    ):
        saved = []
        if data:
            try:
                saved = [timeline.Event(**row) for row in json.loads(data)[1]]
            except (TypeError, ValueError, IndexError, KeyError):
                # A damaged old snapshot cannot establish an end time.
                saved = []
        week.freezes += 1
        closed = evidence.freeze_end(db, network, marker, end, saved)
        if closed and closed.result != "End unconfirmed":
            week.durations.append(round(closed.at - marker))
        week.context(db, network, marker, saved)
    return week


def report(log, now, aliases, *, links: list[replay.WeeklyMarker] | None = None) -> str:
    """Count confirmations once and keep exact replay links out of saved text."""
    cutoff = now - 7 * DAY
    markers: set[replay.WeeklyMarker] = set()
    with log._db() as db:
        timeline.ensure_timeline(db)
        replay._schema(db)
        db.execute("BEGIN")
        current = _period(db, cutoff, now, markers)
        prior = _period(db, cutoff - 7 * DAY, nextafter(cutoff, -float("inf")), markers)
    if links is not None:
        links.extend(sorted(markers, key=lambda m: (m.confirmed_at, m.service), reverse=True))
    lines = ["Application reliability · last 7 days vs previous 7 days"]
    names = dict(aliases)
    for token in sorted((current.apps.keys() | prior.apps.keys()) - names.keys()):
        names[token] = f"Archived service {len(names) + 1}"
    if not names:
        lines.append("No scheduled application checks recorded.")
    for token in sorted(
        names, key=lambda k: (-current.apps[k].incidents, -current.apps[k].failed, names[k])
    ):
        stats = current.apps[token]
        lines.append(f"{names[token]} · {stats.summary()}")
        if stats.incidents:
            stages = ", ".join(f"{name} {n}" for name, n in stats.stages.most_common())
            lines.append(f"  First failure · {stages} · {stats.duration()}")
        previous = prior.apps[token]
        lines.append(
            f"  Previous · {previous.summary()}"
            + (f" · {previous.duration()}" if previous.incidents else "")
        )
    lines.append(f"{current.symptoms()} · Previous · {prior.symptoms()}")
    counts = Counter(label for _, _, label in current.changes)
    if counts:
        changes = ", ".join(
            f"{key} ({counts[key]})" for key in sorted(counts, key=lambda k: (-counts[k], k))
        )
        lines.append(
            f"Changes within 5 min before an incident or freeze · {changes}. Cause unconfirmed."
        )
    if names:
        if any(app.incidents >= 2 for app in current.apps.values()):
            lines.append(
                "For recurring failures, search History for the app and first failure stage to compare incidents."
            )
        lines.append(
            "An incident counts when the second linked check fails on the same identified network. "
            "Times run from first failure to scheduled pass. Gaps, manual tests and freezes cannot establish downtime."
        )
    return "\n".join(lines)

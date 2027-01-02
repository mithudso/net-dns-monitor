"""Select and replay one saved incident from unbucketed local measurements.

Storage access runs on the record and History workers. A marker uses the
original SQLite timestamp and, for simultaneous application failures, a
private service token. Reports contain measured numbers and fixed descriptions.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import datetime
from itertools import islice
from sqlite3 import Connection, Cursor, Row
from typing import NamedTuple

from netdnsmonitor import (
    freeze_evidence,
    freeze_tags,
    incident_evidence,
    notification_links,
    replay,
)
from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor import observations as obs

_OPEN = ("Stall marked", "Automatic capture")
_CLOSE = ("Capture complete", "Capture stopped")
_MARKED = (*_OPEN, "Freeze reported", "Diagnostic retest")
_FREEZES = ("Stall marked", "Freeze reported")


class WeeklyMarker(NamedTuple):
    """Identity of one confirmed application incident in a local weekly snapshot."""

    at: float
    service: str
    network: str
    confirmed_at: float


type Marker = float | tuple[float, str] | WeeklyMarker
_PROBES = {
    f"Address {address} · DNS {dns}"
    for address in ("passed", "failed", "unknown")
    for dns in ("passed", "failed", "unknown", "partly available", "incomplete")
}
_STATUS = {
    "network": "Address interruption",
    "dns": "DNS interruption",
    "degraded": "Partial or incomplete DNS checks",
    "ping": "Ping loss only",
    "healthy": "Checks passed",
    "sleep": "Asleep",
    "unknown": "No confirmed result",
}


def _clock(at: float) -> str:
    return datetime.fromtimestamp(at).strftime("%H:%M:%S")


@dataclass(frozen=True)
class Incident:
    at: float
    network: str | None
    kind: str
    service: str = ""

    def title(self, labels: dict, names: dict) -> str:
        label = labels.get(self.network, "Network") if self.network else "Unidentified"
        kind = f"{names[self.service]} · {self.kind}" if self.service else self.kind
        return f"{datetime.fromtimestamp(self.at):%b %d %H:%M:%S} · {kind} · {label}"


def _schema(db: Connection) -> None:
    freeze_tags.ensure(db)
    db.execute("""CREATE TABLE IF NOT EXISTS marked_windows (
        at REAL PRIMARY KEY, network TEXT, kind TEXT, observations TEXT
    )""")
    db.execute("""CREATE INDEX IF NOT EXISTS timeline_freeze_end ON timeline(incident_at, at)
        WHERE name='Symptom'""")


def _path(db: Connection, start: float, end: float) -> Cursor:
    return db.execute(
        """SELECT at, network, status, cadence, rtt_ms, loss_pct, dns_ms, signal, lan, peers, peers_failed,
               CASE WHEN event='Wake' THEN 'Wake' WHEN event LIKE 'Repair · %' THEN 'Repair · attempted'
                    ELSE '' END AS event
           FROM samples WHERE at BETWEEN ? AND ? ORDER BY at""",
        (start, end),
    )


def _window(
    db: Connection, incident: Incident, now: float, *, through: float | None = None
) -> tuple[list[dict], list[dict]]:
    marked = incident.kind in _MARKED
    start = incident.at - 300 if marked else incident.at
    end = min(now, through if through is not None else incident.at + 60) if marked else now
    checks = []
    for item in _path(db, start, end):
        row = dict(item)
        # The marked window includes gaps. A single interruption stops
        # at its first result or break in observation.
        if not marked and checks:
            prior = checks[-1]
            if incident.network:
                if not obs.continuous(prior, row):
                    break
            elif (
                row["network"] is not None
                or row["status"] not in obs.INTERRUPTED
                or row["at"] - prior["at"] > 1.6 * prior["cadence"]
            ):
                # Group neighboring unidentified failures for display only.
                # They cannot establish duration, a common path or recovery.
                break
        checks.append(row)
        if not marked and row["status"] not in obs.INTERRUPTED:
            break
    if not marked and checks:
        end = checks[-1]["at"]
    events = [
        dict(row)
        for row in db.execute(
            "SELECT at, network, name, result, service, elapsed, sample_kind, prior_failures, "
            "incident_at FROM timeline "
            "WHERE at BETWEEN ? AND ? ORDER BY at, rowid LIMIT 8192",
            (start, end),
        )
    ]
    return checks, events


def _marked_window(
    db: Connection, incident: Incident, now: float
) -> tuple[list[dict], list[timeline.Event], list[dict], float, timeline.Event | None]:
    """Extend even a 1.6 snapshot with routine evidence up to a matching user report."""
    snapshot = db.execute(
        "SELECT observations FROM marked_windows WHERE at=? AND network IS ? AND kind=?",
        (incident.at, incident.network, incident.kind),
    ).fetchone()
    retained, saved, beats = json.loads(snapshot[0]) if snapshot else ([], [], [])
    events = [timeline.Event(**row) for row in saved if row["at"] <= now]
    symptom = None
    end = incident.at + 60
    if incident.kind in _FREEZES:
        symptom = incident_evidence.freeze_end(db, incident.network, incident.at, now, events)
        if symptom and symptom.result != "End unconfirmed":
            end = symptom.at + freeze_evidence.AFTER_SECONDS
    # A close event and its last scheduled poll can arrive in separate
    # writer batches. Merge by timestamp without losing rolled-off readings.
    rows, current = _window(db, incident, now, through=end)
    if retained:
        samples = {r["at"]: r for r in rows}
        samples.update((r["at"], r) for r in retained if r["at"] <= min(end, now))
        rows = [samples[at] for at in sorted(samples)]
    events.extend(timeline.Event(**row) for row in current)
    if symptom:
        events.append(symptom)  # Keep the end even beyond the timeline display limit.
    return rows, sorted(dict.fromkeys(events), key=lambda e: e.at), beats, end, symptom


def _heartbeats(samples: list[dict], marker: float, network: str | None, end: float) -> list[dict]:
    result = []
    for sample in samples:
        if "network" not in sample or sample["network"] != network:
            continue
        try:
            at = datetime.fromisoformat(sample["at"]).timestamp()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
        # Heartbeats have ISO microsecond precision. Round the clock with
        # the same conversion before testing either inclusive endpoint.
        if round(at - marker, 6) >= -300 and round(at - end, 6) <= 0:
            result.append(
                dict(
                    at=at,
                    rtt_ms=obs.number(sample.get("rtt_ms")),
                    loss_pct=obs.number(sample.get("loss_pct"), 0, 100),
                    down=sample.get("down") is True,
                )
            )
    return result


def retain(log: obs.Log, closing: list[timeline.Event], beats: list[dict], now: float) -> None:
    """Keep completed captures when high-volume polls or service checks roll off.

    The write worker has already committed the marker, checks and close event.
    Capture completion can lag the 60-second deadline by a timer tick.
    """
    with log._db() as db, db:
        _schema(db)
        notification_links.trim(db, now)
        freeze_tags.trim(db, now)
        for close in closing:
            if close.name == "Symptom":
                # A later capture may already have begun. Only the original
                # opening on this network can own this symptom ending.
                marker = db.execute(
                    """SELECT at, result FROM timeline WHERE at=? AND network IS ?
                       AND ((name='Capture' AND result='Stall marked')
                            OR (name='Symptom' AND result='Freeze reported'))
                       UNION SELECT at, kind FROM marked_windows WHERE at=? AND network IS ?
                       AND kind IN ('Stall marked', 'Freeze reported')""",
                    (close.incident_at, close.network, close.incident_at, close.network),
                ).fetchone()
            else:
                marker = db.execute(
                    """SELECT at, result FROM timeline
                    WHERE name='Capture' AND network IS ? AND result IN (?,?)
                      AND at BETWEEN ? AND ? ORDER BY at DESC, rowid DESC LIMIT 1""",
                    (close.network, *_OPEN, max(now - 30 * obs.DAY, close.at - 300), close.at),
                ).fetchone()
            if not marker:
                continue
            at, kind = marker
            rows, events, prior, end, _ = _marked_window(db, Incident(at, close.network, kind), now)
            if close.name == "Capture" and close not in events:
                events.append(close)
            # The heartbeat ring rolls over. Preserve pre-roll as the freeze
            # ends and merge each later batch, including the follow-up minute.
            saved = {b["at"]: b for b in prior}
            for beat in _heartbeats(beats, at, close.network, min(now, end)):
                saved.setdefault(beat["at"], beat)
            data = json.dumps(
                (rows, [asdict(e) for e in events], [saved[t] for t in sorted(saved)]),
                separators=(",", ":"),
            )
            db.execute(
                "INSERT OR REPLACE INTO marked_windows VALUES(?,?,?,?)",
                (at, close.network, kind, data),
            )
        db.execute("DELETE FROM marked_windows WHERE at<? OR at>?", (now - 30 * obs.DAY, now + 60))
        db.execute("""DELETE FROM marked_windows WHERE at IN (
            SELECT at FROM marked_windows ORDER BY at DESC LIMIT -1 OFFSET 100)""")


def _poll(db: Connection, at: float, network: str) -> Row | None:
    """The completed service check ordinarily trails its initiating poll."""
    row = db.execute(
        "SELECT at, network, cadence FROM samples WHERE at<=? ORDER BY at DESC LIMIT 1",
        (at,),
    ).fetchone()
    if (
        row
        and row["network"] == network
        and 0 <= at - row["at"] < (obs.number(row["cadence"]) or 0)
    ):
        return row
    return None


def _linked(db: Connection, left: Row, right: Row) -> bool:
    if right["network"] != left["network"] or right["at"] <= left["at"]:
        return False
    if right["prior_failures"] is None:
        # 1.4 recorded the mode, but not the gate. Require an identified
        # routine poll for each reading and use its historical cadence.
        poll = _poll(db, right["at"], right["network"])
        if (
            not poll
            or poll["at"] <= left["at"]
            or right["at"] - left["at"] > 1.6 * poll["cadence"]
            or not _poll(db, left["at"], left["network"])
        ):
            return False
    elif not right["prior_failures"]:
        # Only a confirmed follow-up may cross a zero streak. Older rows
        # cannot distinguish a redirect from a restart after a redirect.
        if not (
            timeline.intermediate_reply(left["result"])
            and left["incident_at"] is not None
            and left["incident_at"] == right["incident_at"]
        ):
            return False
    return not db.execute(
        """SELECT 1 FROM samples WHERE at>? AND at<=?
           AND (network IS NOT ? OR status='sleep' OR event='Wake') LIMIT 1""",
        (left["at"], right["at"], right["network"]),
    ).fetchone()


def _prior_failure(db: Connection, row: Row) -> Row | None:
    prior = db.execute(
        """SELECT at, network, service, result, prior_failures, incident_at FROM timeline
           WHERE at<? AND service=? AND sample_kind='regular' AND name='Service'
           ORDER BY at DESC, rowid DESC LIMIT 1""",
        (row["at"], row["service"]),
    ).fetchone()
    if prior and timeline.failed_service_result(prior["result"]) and _linked(db, prior, row):
        return prior
    return None


def _service_choices(
    db: Connection, start: float, end: float, scope: str | None
) -> Iterator[Incident]:
    """Select by confirmation time, keeping the first failure for replay even across a cutoff."""
    for row in db.execute(
        """SELECT at, network, service, result, prior_failures, incident_at FROM timeline
           WHERE at BETWEEN ? AND ? AND (? IS NULL OR network=?)
           AND name='Service' AND sample_kind='regular' AND result GLOB '* failed*'
           AND (prior_failures=1 OR prior_failures IS NULL) ORDER BY at DESC, rowid DESC""",
        (start, end, scope, scope),
    ):
        if (
            not row["network"]
            or not row["service"]
            or not timeline.failed_service_result(row["result"])
        ):
            continue
        first = _prior_failure(db, row)
        if not first:
            continue
        if row["incident_at"] is not None and row["incident_at"] != first["at"]:
            # Another pair of failures after a neutral HTTP response
            # belongs to the still-open incident.
            continue
        if row["prior_failures"] is None and _prior_failure(db, first):
            continue
        yield Incident(first["at"], first["network"], "Application incident", first["service"])


def _service_sequence(db: Connection, incident: Incident, now: float) -> Iterator[timeline.Event]:
    """Use the same validated regular sequence for search, weekly summaries and replay."""
    prior = None
    failures = 0
    readings = db.execute(
        """SELECT at, network, name, result, service, elapsed, sample_kind, prior_failures, incident_at
           FROM timeline WHERE at BETWEEN ? AND ? AND name='Service'
           AND sample_kind='regular' AND service=? ORDER BY at, rowid""",
        (incident.at, now, incident.service),
    )
    for count, row in enumerate(readings):
        if row["network"] != incident.network or (prior and not _linked(db, prior, row)):
            break
        if row["incident_at"] is not None and row["incident_at"] != incident.at:
            break
        if row["prior_failures"] is not None and row["prior_failures"] != failures:
            break
        if timeline.failed_service_result(row["result"]):
            failures += 1
        elif count < 2:
            break
        elif timeline.intermediate_reply(row["result"]) and row["incident_at"] is not None:
            failures = 0
        elif row["result"] != "Passed":
            break
        yield timeline.Event(**row)
        if row["result"] == "Passed":
            break
        prior = row


def _service_window(
    db: Connection, incident: Incident, now: float
) -> tuple[list[dict], list[timeline.Event]]:
    events = list(islice(_service_sequence(db, incident, now), 8192))
    if len(events) < 2:
        return [], []
    poll = _poll(db, incident.at, incident.network)
    start = poll["at"] if poll else incident.at
    rows = [dict(row) for row in _path(db, start, events[-1].at)]
    return rows, events


def _matches(
    db: Connection, item: Incident, terms: list[str], end: float, labels: dict, names: dict
) -> bool:
    """Match local terms against a single incident, never across simultaneous apps."""
    if not terms:
        return True
    stamp = datetime.fromtimestamp(item.at)
    label = labels.get(item.network, "Network") if item.network else "Unidentified"
    keywords = [item.kind, label, stamp.strftime("%Y-%m-%d %b %d %H:%M:%S")]
    if item.service:
        keywords.append(names.get(item.service, "Archived service"))
    if item.kind in ("Freeze reported", "Stall marked"):
        keywords.append("freeze stall reported")
    if item.kind in ("Address interruption", "DNS interruption", "Failed checks"):
        keywords.append("network connection internet")
    if item.kind == "Diagnostic retest":
        keywords.append("test again")
    text = " ".join(keywords).casefold()
    missing = {term for term in terms if term not in text}
    if missing and item.kind == "Diagnostic retest":
        return incident_evidence.diagnostic_match(db, item.at, item.network, names, missing)
    if missing and item.service:
        for event in _service_sequence(db, item, end):
            stage = event.result.casefold()
            missing = {term for term in missing if term not in stage}
            if not missing:
                break
    return not missing


def _choices(
    db: Connection,
    start: float,
    end: float,
    scope: str | None,
    *,
    query: str = "",
    labels: dict | None = None,
    aliases: dict | None = None,
    tags: dict | None = None,
) -> dict[Marker, Incident]:
    """Filter before limiting the menu, including when a match is older than 100 rows."""
    terms = query.casefold().split()

    def matches(item: Incident) -> bool:
        missing = terms
        if tags and item.kind in _FREEZES:
            app = tags.get((item.at, item.network, item.kind), "").casefold()
            missing = [word for word in terms if word not in app]
        return _matches(db, item, missing, end, labels or {}, aliases or {})

    # Inspect the actual predecessor *before* filtering by network. A return
    # to an interrupted network starts a new visit even at a short interval.
    result = {}
    for row in db.execute(
        """SELECT at, network, status FROM samples s
        WHERE at BETWEEN ? AND ? AND (? IS NULL OR network=?)
          AND status IN ('network', 'dns')
          AND NOT EXISTS (
            SELECT 1 FROM samples p WHERE p.at=(SELECT max(at) FROM samples WHERE at<s.at)
              AND p.network IS s.network AND p.status IN ('network', 'dns')
              AND s.at-p.at<=1.6*p.cadence)
        ORDER BY at DESC""",
        (start, end, scope, scope),
    ):
        at, network, status = row
        item = Incident(at, network, _STATUS[status] if network else "Failed checks")
        if matches(item):
            result[at] = item
            if len(result) >= 100:
                break
    marked = 0
    for at, network, kind in db.execute(
        """SELECT * FROM (
            SELECT at, network, result FROM timeline WHERE name='Capture' AND result IN (?,?)
            UNION SELECT at, network, kind FROM marked_windows WHERE kind IN (?,?,'Freeze reported')
            UNION SELECT at, network, result FROM timeline WHERE name='Symptom' AND result='Freeze reported'
            UNION SELECT at, network, 'Diagnostic retest' FROM timeline WHERE name IN ('Test again','Profile test')
        ) WHERE at BETWEEN ? AND ? AND (? IS NULL OR network=?) ORDER BY at DESC""",
        (*_OPEN, *_OPEN, start, end, scope, scope),
    ):
        item = Incident(at, network, kind)
        if matches(item):
            result[at] = item
            marked += 1
            if marked == 100:
                break
    applications = _service_choices(db, start, end, scope)
    for item in islice(filter(matches, applications), 100):
        # All endpoints in a single sampling round share the same timestamp.
        result[item.at, item.service] = item
    return result


class CheckSummary(NamedTuple):
    lines: list[tuple[float, str]]
    recovery: str
    overlaps: set[float]


def _checks(rows: list[dict], incident: Incident, reported: float | None) -> CheckSummary:
    """Keep other connections in the sequence as breaks, never as evidence."""
    lines = []
    last = None
    previous = None
    opening = None
    overlaps = set()
    recovery = "No confirmed interruption in the selected readings."
    for row in rows:
        at = row["at"]
        network = row.get("network")
        status = row["status"]
        in_freeze = reported is not None and incident.at <= at <= reported
        if opening is not None:
            if not obs.continuous(previous, row):
                opening = None
            elif reported is not None and previous["at"] < reported and at > incident.at:
                overlaps.add(opening)
                recovery = "Recovery unconfirmed on this network in the selected window."
        if status == "sleep" or row.get("event") == "Wake":
            lines.append((at, "Asleep" if status == "sleep" else "Wake"))
            last = None
        elif network != incident.network:
            if previous and previous.get("network") == incident.network:
                lines.append((at, "Other network" if network else "Network unidentified"))
            last = None
        else:
            if last and not obs.continuous(last, row) and incident.network:
                lines.append((at, "Gap in confirmed readings"))
                last = None
            if status in obs.INTERRUPTED:
                if opening is None:
                    opening = at
                if in_freeze:
                    overlaps.add(opening)
                if reported is None or in_freeze:
                    recovery = "Recovery unconfirmed on this network in the selected window."
            else:
                opening = None
            if last and replay.recovered(last, row):
                message = "Checks passed again"
                if last["status"] in obs.INTERRUPTED and (
                    reported is None or (in_freeze and at > incident.at)
                ):
                    recovery = (
                        f"Address and DNS checks passed again at {_clock(at)} on the same network."
                    )
            elif not last or last["status"] != status:
                message = _STATUS.get(status, "No confirmed result")
            else:
                message = ""
            if message:
                lines.append((at, message))
            if str(row.get("event", "")).startswith("Repair · "):
                lines.append((at, "Repair attempted"))
            last = row
        previous = row
    return CheckSummary(lines, recovery, overlaps)


def _related(
    db: Connection,
    incident: Incident,
    reported: float,
    choices: dict[Marker, Incident],
    openings: set[float],
    events: list[timeline.Event],
) -> set[Marker]:
    """Only offer selectable incidents confirmed on the marked network."""
    links: set[Marker] = set()
    active = {
        (e.service, e.incident_at)
        for e in events
        if e.network == incident.network
        and e.name == "Service"
        and e.sample_kind == "regular"
        and incident.at <= e.at <= reported
    }
    for key, item in choices.items():
        if item.network != incident.network or item.at > reported:
            continue
        if item.service:
            if (
                item.at < incident.at
                and (item.service, item.at) not in active
                and (item.service, None) not in active
            ):
                continue
            for n, event in enumerate(_service_sequence(db, item, reported), 1):
                if n >= 2 and event.at >= incident.at:
                    links.add(key)
                    break
        elif item.kind not in _MARKED and item.at in openings:
            links.add(key)
    return links


def _peer_evidence(checks: list[dict]) -> tuple[str, str]:
    """Report peaks per failed poll. Repeated reports need not be distinct devices."""
    failures = [row for row in checks if row["status"] == "network"]
    if not failures:
        return "", ""
    peers = replay.peer_comparison(failures)
    if not peers:
        return "Nearby Macs · Internet access unknown during the failed address checks.", ""
    return "During failed address checks (peak per poll) · " + peers.counts, peers.step


def _events(
    events: list[timeline.Event], incident: Incident, aliases: dict, rows: list[dict]
) -> list[tuple[float, str]]:
    lines = []
    services = []
    for event in events:
        if event.network != incident.network:
            continue
        if event.name == "Service" and event.service and timeline.safe_service_result(event.result):
            services.append(event)
        elif event.name in ("Stall capture", "Background check") and event.result in _PROBES:
            delay = obs.number(event.elapsed)
            detail = f" · DNS {delay:g} ms" if delay is not None else ""
            lines.append((event.at, f"{event.name} · {event.result}{detail}"))
        elif event.name == "Capture" and event.result in (*_OPEN, *_CLOSE):
            lines.append((event.at, event.result))
    switches = replay.boundaries(rows) + [e.at for e in events if e.network != incident.network]
    lines.extend(timeline.transitions(services, aliases, switch_times=switches))
    return lines


def _report(
    incident: Incident,
    rows: list[dict],
    events: list[timeline.Event],
    now: float,
    beats: list[dict],
    summary: CheckSummary,
    aliases: dict | None = None,
    context: list[timeline.Event] | None = None,
    reported: float | None = None,
    comparison: freeze_evidence.Comparison | None = None,
) -> str:
    """Only the local view receives aliases. Exports cannot access profile labels."""
    marker = incident.at
    marked = incident.kind in _MARKED
    start = marker - 300 if marked else marker
    if reported is not None:
        end = reported
    elif incident.service:
        start = min(rows[0]["at"], marker) if rows else marker
        end = events[-1].at
    else:
        end = marker + 60 if marked else rows[-1]["at"]
    checks = [
        r
        for r in rows
        if r.get("network") == incident.network
        and r.get("cadence")
        and (reported is None or marker <= r["at"] <= reported)
    ]
    counts = Counter(r["status"] for r in checks)
    base, recovery, overlaps = summary
    lines = base.copy()
    tokens = dict.fromkeys(
        e.service
        for e in (*events, *(context or ()))
        if e.network == incident.network and e.service and e.name != "Profile test"
    )
    if comparison:
        for token in comparison.after.services:
            tokens.setdefault(token)
    names = {key: (aliases or {}).get(key, f"Service {i}") for i, key in enumerate(tokens, 1)}
    path = (
        "Selected network"
        if incident.network
        else "Unidentified network · readings may span connections. Continuity unknown."
    )
    if incident.service:
        # Always show both readings that opened this incident, even if the
        # stage repeated. Only a subsequent regular pass can close it.
        for i, event in enumerate(events):
            if i < 2 or event.result != events[i - 1].result or i == len(events) - 1:
                lines.append((event.at, event.describe(names)))
        passed = events[-1].result == "Passed"
        recovery = (
            f"{names[incident.service]} responded again at {_clock(end)} on the same network."
            if passed
            else "Recovery unconfirmed. No subsequent pass in the continuous regular checks shown."
        )
        replies = sum(timeline.intermediate_reply(e.result) for e in events)
        failures = len(events) - int(passed) - replies
        if replies:
            interval = (
                f"{names[incident.service]} · {failures} failed regular checks. "
                "Intermediate HTTP replies did not confirm a pass."
            )
            if passed:
                recovery += " Recovery time uncertain."
        else:
            interval = f"{names[incident.service]} · {failures} consecutive failed regular checks."
        coverage = "Application failures alone do not establish provider downtime."
    elif incident.network:
        # Pre-roll is timeline context. A passing check before a freeze
        # cannot stand in for a missing check during the freeze.
        left, right = (marker, reported) if reported is not None else (start, end)
        groups = (
            comparison.periods
            if comparison
            else obs.periods(rows, left, right, split=True, include_sleep=True)
        )
        measured = groups[incident.network].durations
        elsewhere = sum(
            g.durations["covered"] for key, g in groups.items() if key != incident.network
        )
        asleep = groups[None].durations["sleep"]
        missing = max(0, min(right, now) - left - measured["covered"] - elsewhere - asleep)
        interval = "Contiguous checks from the first confirmed failure."
        coverage = (
            f"{measured['covered']:.0f} s measured · {measured['down']:.0f} s measured downtime\n"
            f"{elsewhere:.0f} s on other networks · {asleep:.0f} s asleep · {missing:.0f} s unobserved"
        )
        if reported is not None:
            coverage = f"During the reported freeze · {coverage}"
            if overlaps:
                coverage += "\nOverlapping interruptions · " + ", ".join(
                    _clock(at) for at in sorted(overlaps)
                )
    else:
        interval = "Neighboring failed checks grouped by time."
        coverage = "Monitoring coverage, interruption count and downtime unavailable."
        recovery = "Recovery unconfirmed because the network could not be identified."
    if not incident.service:
        lines.extend(_events(events, incident, names, rows))
    extra = incident_evidence.context_lines(
        context or [], marker, incident.service, (aliases or {}) | names
    )
    if aliases is None:
        # Preview and PDF must agree exactly. The PDF's WinAnsi fonts lack
        # the live comparison arrow, so spell it out before review.
        extra = [(at, text.replace(" → ", " to ")) for at, text in extra]
    lines.extend(extra)
    stamp = datetime.fromtimestamp(marker).astimezone()
    symptoms = f"Failed address checks {counts['network']} · Failed DNS checks {counts['dns']} · Ping loss only {counts['ping']}"
    if counts["degraded"]:
        symptoms += f" · Partial or incomplete DNS checks {counts['degraded']}"
    if (incident.service or reported is not None) and not checks:
        symptoms = "No concurrent address or DNS readings available."
    local_failures = sum(r["status"] == "network" and r.get("lan") == 0 for r in checks)
    peers, advice = _peer_evidence(checks)
    if comparison:
        step = comparison.step
    elif advice:
        step = advice
    elif local_failures:
        step = (
            "Check the connection between this Mac and its router before contacting the provider."
        )
    elif counts["dns"] or counts["degraded"]:
        step = "Compare DNS with another resolver and check whether a VPN was active."
    elif counts["network"]:
        step = "Compare the router and another device before contacting the provider."
    else:
        step = "Compare the affected application with a second service and check for gaps."
    evidence = []
    if incident.service and events[-1].result == "Passed":
        evidence.append(f"{end - marker:.0f} s between first failure and next scheduled pass")
    if checks and counts["healthy"] == len(checks) and not overlaps:
        evidence.append("The recorded address and DNS checks passed")
    if local_failures:
        frequency = "once" if local_failures == 1 else f"{local_failures} times"
        evidence.append(f"Local and external checks failed together {frequency}")
    if comparison:
        evidence.append(comparison.diagnosis)
    else:
        if beats:
            evidence.append(
                f"{len(beats)} heartbeats · {sum(b['down'] is True for b in beats)} with ping loss"
            )
        evidence.append(freeze_evidence.Phase("", checks, beats).metrics(include_missing=False))
    return "\n".join(
        filter(
            None,
            [
                f"{incident.kind} · {stamp:%Y-%m-%d %H:%M:%S %z}",
                f"{path} · {_clock(start)}–{_clock(end)} local",
                "Five minutes before the mark through Working again. Extra checks last up to one minute."
                if comparison
                else "Five minutes before and one minute after the event."
                if marked
                else interval,
                "Window still in progress. Refresh for later readings."
                if now < end
                and not any(
                    e.result in _CLOSE and e.at >= marker and e.network == incident.network
                    for e in events
                )
                else "",
                "Showing the first 8,192 events." if len(events) >= 8192 else "",
                "Symptoms",
                symptoms,
                "Evidence",
                f"{len(checks)} routine reading{'' if len(checks) == 1 else 's'} · {counts['unknown']} unconfirmed",
                " · ".join(filter(None, evidence)),
                peers,
                coverage,
                comparison.details(names) if comparison else "",
                "Context includes the preceding five minutes. Changes alone cannot establish a cause."
                if extra
                else "",
                "Reported symptoms and manual tests do not determine downtime or recovery."
                if extra
                else "",
                "Timeline",
                *(f"{_clock(t)} · {line}" for t, line in sorted(lines, key=lambda x: x[0])),
                "Recovery",
                recovery,
                "Next step",
                step,
                "Extra checks cannot establish downtime. The cause remains unconfirmed.",
            ],
        )
    )


def _linked_choice(
    db: Connection, marker: Marker, start: float, now: float, scope: str | None
) -> Incident | None:
    """Revalidate an exact shortcut beyond the newest 100 results per category."""
    at = marker[0] if isinstance(marker, tuple) else marker
    if not isinstance(marker, tuple):
        if not start <= at <= now:
            return None
        item = _choices(db, at, at, scope).get(marker)
        if item and item.kind in _FREEZES:
            return item
        if item and item.kind not in _MARKED and notification_links.linked(db, marker, now):
            return item
        return None
    if isinstance(marker, WeeklyMarker):
        if not marker.network or scope not in (None, marker.network):
            return None
        scope = marker.network
    elif not notification_links.linked(db, marker, now):
        return None
    # An application incident needs a second regular reading. Use the same
    # checks as the picker and bound the lookup to the first pair.
    second = db.execute(
        """SELECT at FROM timeline WHERE at>? AND at<=? AND service=?
           AND name='Service' AND sample_kind='regular' ORDER BY at LIMIT 1""",
        (at, now, marker[1]),
    ).fetchone()
    if second and second["at"] >= start:
        if isinstance(marker, WeeklyMarker) and second["at"] != marker.confirmed_at:
            return None
        for item in _service_choices(db, at, second["at"], scope):
            if (item.at, item.service) == marker[:2]:
                return item
    return None


def read(
    log: obs.Log,
    now: float,
    days: int,
    scope: str | None,
    marker: Marker | None,
    labels: dict,
    aliases: dict,
    *,
    preview: bool,
    query: str = "",
) -> dict:
    """Bound the selector and retrieve only the selected incident or capture."""
    unavailable = dict(
        history="This incident is unavailable for the current network and period.",
        history_status="Choose another incident.",
        preview="",
    )
    if not log.path.exists():
        return dict(captures=[], **(unavailable if marker is not None else {}))
    if not query and isinstance(marker, tuple) and notification_links.valid(marker[1]):
        return notification_links.review_group(
            log, now, marker, labels, aliases, preview=preview, days=days, scope=scope
        )
    with log._db() as db:
        timeline.ensure_timeline(db)
        _schema(db)
        db.execute("BEGIN")
        tags = freeze_tags.labels(db, now - days * obs.DAY, now)
        choices = _choices(
            db,
            now - days * obs.DAY,
            now,
            scope,
            query=query,
            labels=labels,
            aliases=aliases,
            tags=tags,
        )
        if not query and marker is not None and marker not in choices:
            linked = _linked_choice(db, marker, now - days * obs.DAY, now, scope)
            if linked is not None:
                if isinstance(marker, WeeklyMarker):
                    choices.pop(marker[:2], None)
                choices[marker] = linked
        names = dict(aliases)
        captures = []
        for key, item in sorted(choices.items(), key=lambda pair: pair[1].at, reverse=True):
            if item.service and item.service not in names:
                names[item.service] = f"Archived service {len(names) + 1}"
            title = item.title(labels, names)
            extra = tags.get((item.at, item.network, item.kind))
            if item.kind == "Diagnostic retest":
                extra = incident_evidence.profile_title(db, item.at, item.network, names)
            captures.append((key, f"{title} · {extra}" if extra else title))
        data = dict(captures=captures)
        if marker is None:
            return data
        incident = choices.get(marker)
        if not incident:
            return {**data, **unavailable}
        marked = incident.kind in _MARKED
        reported = None
        comparison = None
        if marked:
            rows, events, beats, end, symptom = _marked_window(db, incident, now)
            if symptom and symptom.result != "End unconfirmed":
                reported = symptom.at
                comparison = freeze_evidence.compare(
                    incident.at, reported, now, incident.network, rows, beats, events
                )
                data["freeze_summary"] = comparison.summary()
                # After readings are context only. A later success must not
                # rewrite an unknown ending or backfill unmeasured time.
                end = reported
                rows = [r for r in rows if r["at"] <= end]
                events = [e for e in events if e.at <= end]
        elif incident.service:
            rows, events = _service_window(db, incident, now)
            if not events:
                return {**data, **unavailable}
            beats = []
            end = events[-1].at
        else:
            rows, saved = _window(db, incident, now)
            beats = []
            events = [timeline.Event(**row) for row in saved]
            end = rows[-1]["at"]
        summary = _checks(rows, incident, reported)
        if reported is not None and incident.network:
            links = _related(db, incident, reported, choices, summary.overlaps, events)
            data["related"] = [(key, title) for key, title in captures if key in links]
        # Show a diagnostic test run while waiting for the next scheduled
        # result without extending the measured interval or claiming a pass.
        if (
            not marked
            and incident.network
            and (
                events[-1].result != "Passed"
                if incident.service
                else rows[-1]["status"] in obs.INTERRUPTED
            )
        ):
            poll = _poll(db, end, incident.network)
            if poll:
                boundary = db.execute("SELECT min(at) FROM samples WHERE at>?", (end,)).fetchone()[
                    0
                ]
                end = min(end + poll["cadence"], boundary or now)
        context = incident_evidence.context_events(
            db, incident.network, incident.at, end, now, marked=marked, saved=events, samples=rows
        )
        if incident.kind == "Diagnostic retest":

            def selected(e: timeline.Event) -> bool:
                return e.at == incident.at or (
                    e.sample_kind != "diagnostic"
                    and e.name not in ("Test again", "Profile test", "Profile check")
                )

            events = [e for e in events if selected(e)]
            context = [e for e in context if selected(e)]
        if incident.kind in _FREEZES:
            # Adjacent reports can share the five-minute context. Pair the
            # selected mark only with its own validated ending.
            context = [
                e
                for e in context
                if e.name != "Symptom" or e.result == "Freeze reported" or e == symptom
            ]
    data.update(
        history_status=f"{incident.title(labels, names)} · Single incident",
        history=_report(
            incident, rows, events, now, beats, summary, names, context, reported, comparison
        ),
        preview=_report(
            incident,
            rows,
            events,
            now,
            beats,
            summary,
            context=context,
            reported=reported,
            comparison=comparison,
        )
        if preview
        else "",
    )
    if incident.kind in _FREEZES:
        tag_key = (incident.at, incident.network, incident.kind)
        label = tags.get(tag_key, "")
        data["freeze_tag"] = (tag_key, label)
        if label:
            data["history"] = f"Reported app · {label} (local only)\n" + data["history"]
    return data

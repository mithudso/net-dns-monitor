"""Select and replay one saved incident from unbucketed local measurements.

Storage access runs on the record and History workers. A marker is the original SQLite timestamp,
never an offset into the rolling graph or a timestamp guessed from a legacy
episode file. Reports are built from measured numbers and fixed descriptions.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from sqlite3 import Connection

from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor import observations as obs
from netdnsmonitor import replay

_OPEN = ("Stall marked", "Automatic capture")
_CLOSE = ("Capture complete", "Capture stopped")
_PROBES = {
    f"Address {address} · DNS {dns}"
    for address in ("passed", "failed", "unknown")
    for dns in ("passed", "failed", "unknown")
}
_STATUS = {
    "network": "Address interruption",
    "dns": "DNS interruption",
    "degraded": "Individual names failed",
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

    def title(self, labels: dict) -> str:
        label = labels.get(self.network, "Network") if self.network else "Unidentified"
        return f"{datetime.fromtimestamp(self.at):%b %d %H:%M:%S} · {self.kind} · {label}"


def _schema(db: Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS marked_windows (
        at REAL PRIMARY KEY, network TEXT, kind TEXT, observations TEXT
    )""")


def _window(db: Connection, incident: Incident, now: float) -> tuple[list[dict], list[dict]]:
    marked = incident.kind in _OPEN
    start = incident.at - 300 if marked else incident.at
    end = min(now, incident.at + 60) if marked else now
    checks = []
    for item in db.execute(
        """SELECT at, network, status, cadence, rtt_ms, loss_pct, dns_ms, signal, lan, peers,
               CASE WHEN event='Wake' THEN 'Wake' WHEN event LIKE 'Repair · %' THEN 'Repair · attempted'
                    ELSE '' END AS event
           FROM samples WHERE at BETWEEN ? AND ? ORDER BY at""",
        (start, end),
    ):
        row = dict(item)
        # A saved mark has a fixed window. An interruption can be much
        # longer. Stop at its first result or break in observation.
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
            "SELECT at, network, name, result, service, elapsed, sample_kind FROM timeline "
            "WHERE at BETWEEN ? AND ? ORDER BY at, rowid LIMIT 8192",
            (start, end),
        )
    ]
    return checks, events


def _heartbeats(samples: list[dict], marker: float, network: str | None) -> list[dict]:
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
        if -300 <= round(at - marker, 6) <= 60:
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
        for close in closing:
            marker = db.execute(
                """SELECT at, result FROM timeline
                WHERE name='Capture' AND network IS ? AND result IN (?,?)
                  AND at BETWEEN ? AND ? ORDER BY at DESC, rowid DESC LIMIT 1""",
                (close.network, *_OPEN, max(now - 30 * obs.DAY, close.at - 300), close.at),
            ).fetchone()
            if not marker:
                continue
            at, kind = marker
            rows, events = _window(db, Incident(at, close.network, kind), close.at)
            if close.at > at + 60:
                events.append(
                    dict(at=close.at, network=close.network, name="Capture", result=close.result)
                )
            data = json.dumps(
                (rows, events, _heartbeats(beats, at, close.network)), separators=(",", ":")
            )
            db.execute(
                "INSERT OR REPLACE INTO marked_windows VALUES(?,?,?,?)",
                (at, close.network, kind, data),
            )
        db.execute("DELETE FROM marked_windows WHERE at<? OR at>?", (now - 30 * obs.DAY, now + 60))
        db.execute("""DELETE FROM marked_windows WHERE at IN (
            SELECT at FROM marked_windows ORDER BY at DESC LIMIT -1 OFFSET 100)""")


def _choices(db: Connection, start: float, end: float, scope: str | None) -> dict[float, Incident]:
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
        ORDER BY at DESC LIMIT 100""",
        (start, end, scope, scope),
    ):
        at, network, status = row
        result[at] = Incident(at, network, _STATUS[status] if network else "Failed checks")
    for at, network, kind in db.execute(
        """SELECT * FROM (
            SELECT at, network, result FROM timeline WHERE name='Capture' AND result IN (?,?)
            UNION SELECT at, network, kind FROM marked_windows WHERE kind IN (?,?)
        ) WHERE at BETWEEN ? AND ? AND (? IS NULL OR network=?) ORDER BY at DESC LIMIT 100""",
        (*_OPEN, *_OPEN, start, end, scope, scope),
    ):
        result[at] = Incident(at, network, kind)
    return result


def _checks(rows: list[dict], incident: Incident) -> tuple[list[tuple[float, str]], str]:
    """Keep other connections in the sequence as breaks, never as evidence."""
    lines = []
    last = None
    previous = None
    recovery = "No confirmed interruption in the selected readings."
    for row in rows:
        at = row["at"]
        network = row.get("network")
        status = row["status"]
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
                recovery = "Recovery unconfirmed on this network in the selected window."
            if last and replay.recovered(last, row):
                message = "Checks passed again"
                if last["status"] in obs.INTERRUPTED:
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
    return lines, recovery


def _events(
    events: list[timeline.Event], incident: Incident, aliases: dict, rows: list[dict]
) -> list[tuple[float, str]]:
    lines = []
    services = []
    for event in events:
        if event.network != incident.network:
            continue
        if event.service and timeline.safe_service_result(event.result):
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
    aliases: dict | None = None,
) -> str:
    """Only the local view receives aliases. Exports cannot access profile labels."""
    marker = incident.at
    marked = incident.kind in _OPEN
    start = marker - 300 if marked else marker
    end = marker + 60 if marked else rows[-1]["at"]
    checks = [r for r in rows if r.get("network") == incident.network and r.get("cadence")]
    counts = Counter(r["status"] for r in checks)
    groups = obs.periods(rows, start, end, split=True, include_sleep=True)
    measured = groups[incident.network].durations
    elsewhere = sum(g.durations["covered"] for key, g in groups.items() if key != incident.network)
    asleep = groups[None].durations["sleep"]
    missing = max(0, min(end, now) - start - measured["covered"] - elsewhere - asleep)
    lines, recovery = _checks(rows, incident)
    tokens = dict.fromkeys(e.service for e in events if e.network == incident.network and e.service)
    names = {key: (aliases or {}).get(key, f"Service {i}") for i, key in enumerate(tokens, 1)}
    lines.extend(_events(events, incident, names, rows))
    path = (
        "Selected network"
        if incident.network
        else "Unidentified network · readings may span connections. Continuity unknown."
    )
    if incident.network:
        interval = "Contiguous checks from the first confirmed failure."
        coverage = (
            f"{measured['covered']:.0f} s measured · {measured['down']:.0f} s measured downtime\n"
            f"{elsewhere:.0f} s on other networks · {asleep:.0f} s asleep · {missing:.0f} s unobserved"
        )
    else:
        interval = "Neighboring failed checks grouped by time."
        coverage = "Monitoring coverage, interruption count and downtime unavailable."
        recovery = "Recovery unconfirmed because the network could not be identified."
    stamp = datetime.fromtimestamp(marker).astimezone()
    symptoms = f"Failed address checks {counts['network']} · Failed DNS checks {counts['dns']} · Ping loss only {counts['ping']}"
    local_failures = sum(r["status"] == "network" and r.get("lan") == 0 for r in checks)
    if local_failures:
        step = (
            "Check the connection between this Mac and its router before contacting the provider."
        )
    elif counts["dns"]:
        step = "Compare DNS with another resolver and check whether a VPN was active."
    elif counts["network"]:
        step = "Compare the router and another device before contacting the provider."
    else:
        step = "Compare the affected application with a second service and check for gaps."
    evidence = []
    if local_failures:
        evidence.append(f"Local and external checks failed together {local_failures} times")
    if beats:
        evidence.append(
            f"{len(beats)} heartbeats · {sum(b['down'] is True for b in beats)} with ping loss"
        )
    for label, key, unit in (
        ("Latency", "rtt_ms", " ms"),
        ("Loss", "loss_pct", "%"),
        ("DNS", "dns_ms", " ms"),
        ("Wi-Fi", "signal", " dBm"),
    ):
        if value := replay.span(checks + beats, key, unit):
            evidence.append(f"{label} {value}")
    return "\n".join(
        filter(
            None,
            [
                f"{incident.kind} · {stamp:%Y-%m-%d %H:%M:%S %z}",
                f"{path} · {_clock(start)}–{_clock(end)} local",
                "Five minutes before and one minute after the event." if marked else interval,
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
                f"{len(checks)} routine readings · {counts['unknown']} unconfirmed",
                " · ".join(evidence),
                coverage,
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


def read(
    log: obs.Log,
    now: float,
    days: int,
    scope: str | None,
    marker: float | None,
    labels: dict,
    aliases: dict,
    *,
    preview: bool,
) -> dict:
    """Bound the selector and retrieve only the selected incident or capture."""
    unavailable = dict(
        history="This incident is unavailable for the current network and period.",
        history_status="Choose another incident.",
        preview="",
    )
    if not log.path.exists():
        return dict(captures=[], **(unavailable if marker is not None else {}))
    with log._db() as db:
        timeline.ensure_timeline(db)
        _schema(db)
        db.execute("BEGIN")
        choices = _choices(db, now - days * obs.DAY, now, scope)
        data = dict(captures=[(t, choices[t].title(labels)) for t in sorted(choices, reverse=True)])
        if marker is None:
            return data
        incident = choices.get(marker)
        if not incident:
            return {**data, **unavailable}
        snapshot = db.execute(
            "SELECT observations FROM marked_windows WHERE at=? AND network IS ? AND kind=?",
            (marker, incident.network, incident.kind),
        ).fetchone()
        if snapshot:
            rows, saved, beats = json.loads(snapshot[0])
        else:
            rows, saved = _window(db, incident, now)
            beats = []
        events = [timeline.Event(**row) for row in saved]
    data.update(
        history_status=f"{incident.title(labels)} · Single incident",
        history=_report(incident, rows, events, now, beats, aliases),
        preview=_report(incident, rows, events, now, beats) if preview else "",
    )
    return data

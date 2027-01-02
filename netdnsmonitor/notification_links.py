"""Private associations between opaque macOS request IDs and saved incidents.

Access the measurement database from the recorder and History workers only.
No timestamp, network identifier, service token or file path travels with the
notification. An old click cannot fall through to the latest interruption.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from itertools import islice
from sqlite3 import Connection
from typing import TYPE_CHECKING

from .observations import DAY, Log
from .service_monitor import _LIMIT

if TYPE_CHECKING:
    from .incident_replay import Marker

_LIFETIME = 30 * DAY
Group = tuple[tuple[float, str], ...]


def identifier() -> str:
    return "incident-" + uuid.uuid4().hex


def valid(key: str) -> bool:
    return isinstance(key, str) and re.fullmatch(r"incident-[0-9a-f]{32}", key) is not None


def network_marker(log: Log, probe_at: float) -> float | None:
    """Find the first saved failure in this exact poll's uninterrupted run."""
    if not log.path.exists():
        return None
    with log._db() as db:
        rows = db.execute(
            """SELECT at, status, network, cadence FROM samples
               WHERE at<=? ORDER BY at DESC""",
            (probe_at,),
        )
        current = next(rows, None)
        if not current or current["at"] != probe_at or current["status"] not in ("network", "dns"):
            return None
        # Mirror incident_replay._choices, including its handling of
        # unidentified networks. Never skip over a boundary to find a match.
        for prior in rows:
            if (
                prior["network"] != current["network"]
                or prior["status"] not in ("network", "dns")
                or current["at"] - prior["at"] > 1.6 * (prior["cadence"] or 0)
            ):
                break
            current = prior
        return current["at"]


def _valid_member(item, now: float) -> bool:
    return bool(
        isinstance(item, tuple)
        and len(item) == 2
        and type(item[0]) in (int, float)
        and now - _LIFETIME <= item[0] <= now
        and isinstance(item[1], str)
        and re.fullmatch(r"[0-9a-f]{64}", item[1])
    )


def _group(db: Connection, key: str, at: float, now: float) -> Group:
    if not valid(key) or not _available(db, "notification_members"):
        return ()
    rows = db.execute(
        """SELECT m.at, m.service, l.service FROM notification_members m
           JOIN notification_links l ON l.id=m.id WHERE l.id=? AND l.at=?
           ORDER BY m.at, m.service LIMIT ?""",
        (key, at, _LIMIT + 1),
    ).fetchall()
    if not 2 <= len(rows) <= _LIMIT or rows[0][0] != at or rows[0][2] != f"group/{len(rows)}":
        return ()
    members = tuple((row[0], row[1]) for row in rows)
    return members if all(_valid_member(member, now) for member in members) else ()


def save(log: Log, key: str, marker: Marker | Group, now: float) -> bool:
    """Bind an ID once. An update for a later outage must get a new ID."""
    if not valid(key) or not log.path.exists():
        return False
    members = ()
    if isinstance(marker, tuple) and marker and isinstance(marker[0], tuple):
        if (
            not 2 <= len(marker) <= _LIMIT
            or not all(_valid_member(member, now) for member in marker)
            or len({token for _, token in marker}) != len(marker)
        ):
            return False
        members = tuple(sorted(marker))
        at, service = members[0][0], f"group/{len(members)}"
    elif isinstance(marker, tuple):
        if not _valid_member(marker, now):
            return False
        at, service = marker
    else:
        at, service = marker, ""
    if type(at) not in (float, int) or not now - _LIFETIME <= at <= now:
        return False
    with log._db() as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS notification_links (
            id TEXT PRIMARY KEY, at REAL NOT NULL, service TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS notification_at ON notification_links(at)")
        trim(db, now)
        inserted = db.execute(
            "INSERT OR IGNORE INTO notification_links VALUES (?, ?, ?)", (key, at, service)
        )
        if members:
            if inserted.rowcount:
                db.execute("""CREATE TABLE IF NOT EXISTS notification_members (
                    id TEXT NOT NULL, at REAL NOT NULL, service TEXT NOT NULL,
                    PRIMARY KEY(id, service))""")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS member_at ON notification_members(at, service)"
                )
                db.executemany(
                    "INSERT INTO notification_members VALUES (?, ?, ?)",
                    [(key, start, token) for start, token in members],
                )
            return members == _group(db, key, at, now)
        return bool(
            db.execute(
                "SELECT 1 FROM notification_links WHERE id=? AND at=? AND service=?",
                (key, at, service),
            ).fetchone()
        )


def _available(db: Connection, table="notification_links") -> bool:
    return bool(
        db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    )


def trim(db: Connection, now: float) -> None:
    """Expire old links even after the user disables notifications."""
    if _available(db):
        if _available(db, "notification_members"):
            db.execute(
                """DELETE FROM notification_members WHERE id IN
                   (SELECT id FROM notification_links WHERE at<? OR at>?)""",
                (now - _LIFETIME, now + 60),
            )
        db.execute("DELETE FROM notification_links WHERE at<? OR at>?", (now - _LIFETIME, now + 60))


def linked(db: Connection, marker: Marker, now: float) -> bool:
    """Only a previously linked incident may extend the bounded History list."""
    at, service = marker if isinstance(marker, tuple) else (marker, "")
    if not now - _LIFETIME <= at <= now or not _available(db):
        return False
    if db.execute(
        "SELECT 1 FROM notification_links WHERE at=? AND service=?", (at, service)
    ).fetchone():
        return True
    return bool(
        service
        and _available(db, "notification_members")
        and db.execute(
            """SELECT 1 FROM notification_members m JOIN notification_links l ON l.id=m.id
               WHERE m.at=? AND m.service=? AND l.at BETWEEN ? AND ?""",
            (at, service, now - _LIFETIME, now),
        ).fetchone()
    )


def resolve(log: Log, key: str, now: float) -> Marker | None:
    """Return only an exact, unexpired association. Replay validates the evidence."""
    if not valid(key) or not log.path.exists():
        return None
    with log._db() as db:
        if not _available(db):
            return None
        row = db.execute(
            "SELECT at, service FROM notification_links WHERE id=? AND at BETWEEN ? AND ?",
            (key, now - _LIFETIME, now),
        ).fetchone()
        if row is None:
            return None
        at, service = row
        if service == "":
            return at
        if isinstance(service, str) and re.fullmatch(r"[0-9a-f]{64}", service):
            return at, service
        if _group(db, key, at, now):
            return at, key
        return None


def review_group(
    log: Log,
    now: float,
    marker: tuple[float, str],
    labels: dict,
    aliases: dict,
    *,
    preview: bool,
    days: int,
    scope: str | None,
) -> dict:
    """Read exact members in one snapshot. Never substitute a more recent incident."""
    from . import incident_replay as replay
    from . import incident_timeline as timeline
    from .service_alerts import next_step

    unavailable = dict(
        captures=[],
        history="The complete group is unavailable for this network and period.",
        history_status="Choose another incident.",
        preview="",
    )
    at, key = marker
    history, redacted, choices, failures = [], [], [], []
    confirmations, passes = set(), set()
    names = dict(aliases)
    network = None
    with log._db() as db:
        timeline.ensure_timeline(db)
        db.execute("BEGIN")
        members = _group(db, key, at, now)
        if not members:
            return unavailable
        for i, member in enumerate(members, 1):
            incident = replay._linked_choice(db, member, now - days * DAY, now, scope)
            if not incident or (network is not None and incident.network != network):
                return unavailable
            network = incident.network
            events = list(islice(replay._service_sequence(db, incident, now), 8192))
            if len(events) < 2:
                return unavailable
            token = incident.service
            name = names.setdefault(token, f"Archived service {len(names) + 1}")
            choices.append((member, incident.title(labels, names)))
            first, second, last = events[0], events[1], events[-1]
            confirmations.add(second.at)
            passes.add(last.at if last.result == "Passed" else None)
            failures.append(second.result)
            observed = " · ".join(
                f"{datetime.fromtimestamp(event.at):%b %d %H:%M:%S} {event.result}"
                for event in (first, second)
            )
            recovery = "Recovery unconfirmed."
            if last.result == "Passed":
                recovery = (
                    f"Endpoint responded again at {datetime.fromtimestamp(last.at):%b %d %H:%M:%S}."
                )
                if any(timeline.intermediate_reply(event.result) for event in events):
                    recovery += " Recovery time uncertain."
            lines = f" · {observed}\n{recovery}"
            history.append(name + lines)
            redacted.append(f"Service {i}" + lines)
    if len(confirmations) == 1:
        shared = "Failures confirmed together"
    elif len(passes) == 1 and None not in passes:
        shared = "Endpoints passed together"
    else:
        return unavailable
    title = f"{len(members)} application incidents · {shared}"
    note = "Each endpoint failed two scheduled checks. A common cause is unconfirmed."
    action = "Next step\n" + next_step(failures)
    return dict(
        captures=[(marker, title), *choices],
        history_status=title,
        history="\n\n".join((note, *history, action, "Choose an endpoint for its full timeline.")),
        preview="\n\n".join((title, note, *redacted, action)) if preview else "",
    )

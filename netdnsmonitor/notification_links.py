"""Private associations between opaque macOS request IDs and saved incidents.

Access the measurement database from the recorder and History workers only.
No timestamp, network identifier, service token or file path travels with the
notification. An old click cannot fall through to the latest interruption.
"""

from __future__ import annotations

import re
import uuid
from sqlite3 import Connection
from typing import TYPE_CHECKING

from .observations import DAY, Log

if TYPE_CHECKING:
    from .incident_replay import Marker

_LIFETIME = 30 * DAY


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


def save(log: Log, key: str, marker: Marker, now: float) -> bool:
    """Bind an ID once. An update for a later outage must get a new ID."""
    if not valid(key) or not log.path.exists():
        return False
    if isinstance(marker, tuple):
        at, service = marker
        if not isinstance(service, str) or not re.fullmatch(r"[0-9a-f]{64}", service):
            return False
    else:
        at, service = marker, ""
    if type(at) not in (float, int) or not now - _LIFETIME <= at <= now:
        return False
    with log._db() as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS notification_links (
            id TEXT PRIMARY KEY, at REAL NOT NULL, service TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS notification_at ON notification_links(at)")
        trim(db, now)
        db.execute("INSERT OR IGNORE INTO notification_links VALUES (?, ?, ?)", (key, at, service))
        return bool(
            db.execute(
                "SELECT 1 FROM notification_links WHERE id=? AND at=? AND service=?",
                (key, at, service),
            ).fetchone()
        )


def _available(db: Connection) -> bool:
    return bool(
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='notification_links'"
        ).fetchone()
    )


def trim(db: Connection, now: float) -> None:
    """Expire old links even after the user disables notifications."""
    if _available(db):
        db.execute("DELETE FROM notification_links WHERE at<? OR at>?", (now - _LIFETIME, now + 60))


def linked(db: Connection, marker: Marker, now: float) -> bool:
    """Only a previously linked incident may extend the bounded History list."""
    at, service = marker if isinstance(marker, tuple) else (marker, "")
    return (
        now - _LIFETIME <= at <= now
        and _available(db)
        and bool(
            db.execute(
                "SELECT 1 FROM notification_links WHERE at=? AND service=?",
                (at, service),
            ).fetchone()
        )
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
        return None

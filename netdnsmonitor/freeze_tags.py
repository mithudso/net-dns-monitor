"""Voluntary local app labels for symptoms. Never inspect running applications."""

from __future__ import annotations

import unicodedata
from collections import Counter
from sqlite3 import Connection

from netdnsmonitor.observations import DAY, Log

type Marker = tuple[float, str | None, str]
SUGGESTIONS = ("Teams", "Zoom", "FaceTime", "Google Meet", "Webex", "Slack", "Safari", "Chrome")


def normalize(text: str) -> str:
    """A short display name, never a path, URL, multiline note or command."""
    name = " ".join(unicodedata.normalize("NFC", text).split())
    if len(name) > 48 or any(not (c.isalnum() or c in " ._'’+-&()") for c in name):
        raise ValueError("Use a short app name, up to 48 characters.")
    return name


def ensure(db: Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS freeze_apps(
        at REAL PRIMARY KEY, network TEXT, kind TEXT, label TEXT NOT NULL)""")


# An old label must never bind to a different record, even on a reused timestamp.
_PRESENT = """EXISTS (SELECT 1 FROM marked_windows m WHERE m.at=f.at
                 AND m.network IS f.network AND m.kind=f.kind)
              OR EXISTS (SELECT 1 FROM timeline t WHERE t.at=f.at AND t.network IS f.network
                 AND t.result=f.kind AND ((t.name='Capture' AND t.result='Stall marked')
                  OR (t.name='Symptom' AND t.result='Freeze reported')))"""


def trim(db: Connection, now: float) -> None:
    db.execute(
        f"DELETE FROM freeze_apps AS f WHERE at<? OR at>? OR NOT ({_PRESENT})",
        (now - 30 * DAY, now + 60),
    )


def labels(db: Connection, start: float, now: float) -> dict[Marker, str]:
    tagged = {}
    for at, network, kind, name in db.execute(
        f"""SELECT at,network,kind,label FROM freeze_apps AS f
        WHERE at BETWEEN ? AND ? AND ({_PRESENT}) ORDER BY at DESC""",
        (start, now),
    ):
        if isinstance(name, str) and kind in ("Stall marked", "Freeze reported"):
            try:
                tagged[at, network, kind] = normalize(name)
            except ValueError:
                continue
    return tagged


def summary(log: Log, now: float) -> str:
    """Compute at display time so renaming or clearing leaves no labels in weekly snapshots."""
    with log._db() as db:
        ensure(db)
        items = labels(db, now - 14 * DAY, now)
    counts = [Counter(), Counter()]
    names = {}
    for (at, _, _), label in items.items():
        key = label.casefold()
        names.setdefault(key, label)
        counts[int(at < now - 7 * DAY)][key] += 1
    if not names:
        return ""
    return "\n".join(
        [
            "Reported freezes by app · last 7 days and previous 7 days",
            *(
                f"{names[key]} · {counts[0][key]} reported · {counts[1][key]} previous"
                for key in sorted(names, key=lambda k: (-counts[0][k], k))
            ),
            "User labels alone cannot establish an application outage. Search History for the app and freeze.",
        ]
    )


def save(log: Log, marker: Marker, label: str, now: float) -> None:
    """Bind a deliberate edit only to the original, still-retained symptom."""
    label = normalize(label)
    at, network, kind = marker
    if kind not in ("Stall marked", "Freeze reported") or not now - 30 * DAY <= at <= now:
        raise ValueError("Expired freeze")
    with log._db() as db, db:
        ensure(db)
        db.execute("BEGIN IMMEDIATE")
        found = db.execute(
            f"WITH f(at,network,kind) AS (VALUES (?,?,?)) SELECT 1 FROM f WHERE {_PRESENT}",
            (at, network, kind),
        ).fetchone()
        if not found:
            raise ValueError("Missing freeze")
        if label:
            db.execute("INSERT OR REPLACE INTO freeze_apps VALUES(?,?,?,?)", (*marker, label))
        else:
            db.execute("DELETE FROM freeze_apps WHERE at=? AND network IS ? AND kind=?", marker)

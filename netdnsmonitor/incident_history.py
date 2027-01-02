"""Read local incident history on demand, off the main thread.

Local rows can include names, paths and diagnostic evidence. The separate
shareable rendering uses fixed terms, parsed UTC times and measured numbers.
The retained incidents cannot establish how long the monitor was running.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

_DAYS = {"day": 1, "week": 7, "month": 30}
_LAYERS = {"dns": "DNS", "network": "Network", "unclassified": "Unclassified"}
_DETECTORS = {"ping": "Ping", "flap_gate": "Probe threshold"}
_METRICS = (
    ("loss_pct", "Loss", "%", 100),
    ("rtt_ms", "Latency", " ms", 86_400_000),
    ("down_bps", "Download", " bit/s", 1e15),
    ("up_bps", "Upload", " bit/s", 1e15),
)


def _time(value) -> datetime | None:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo:
                # A corrupt boundary timestamp may not have a representable
                # local day. Skip that record without losing other results.
                parsed.astimezone()
                return parsed.astimezone(UTC)
        except (ValueError, OverflowError, OSError):
            pass
    return None


def _stamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _local_stamp(value: datetime) -> str:
    return value.astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


def _matches(terms: list[str], at: datetime, text: str) -> bool:
    # A linked report's filename can contain a UTC date. Match explicit
    # dates against the local opening day just as the replay picker does.
    local = at.astimezone()
    day = local.strftime("%Y-%m-%d")
    folded = f"{local:%b %d} {text}".casefold()
    return all(
        term == day if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", term) else term in folded
        for term in terms
    )


def _duration(elapsed: timedelta) -> str:
    seconds = int(elapsed.total_seconds())
    hours, remaining = divmod(seconds, 3600)
    minutes, seconds = divmod(remaining, 60)
    return (
        " ".join(f"{v}{unit}" for v, unit in ((hours, "h"), (minutes, "m"), (seconds, "s")) if v)
        or "0s"
    )


def _split_rows(items):
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def _prior(samples) -> str:
    changes = []
    for key, label, unit, maximum in _METRICS:
        values = []
        for sample in _split_rows(samples):
            value = sample.get(key)
            if type(value) in (int, float) and 0 <= value <= maximum and math.isfinite(value):
                values.append(f"{value:.5g}{unit}")
        if values:
            measured = values[0] if len(values) == 1 else f"{values[0]} to {values[-1]}"
            changes.append(f"{label} {measured}")
    return " · ".join(changes)


def _local(value) -> str:
    # Avoid pushing a full command transcript into the scrolling timeline.
    return " ".join(value.split())[:500] if isinstance(value, str) else ""


def _event(event, *, include_time: bool = True) -> str:
    parts = (_local(event.get(field)) for field in ("detail", "reason", "result"))
    moment = _time(event.get("at")) if include_time else None
    prefix = f"{_local_stamp(moment)} · " if moment else ""
    return prefix + " · ".join(part for part in parts if part)


def _header(path: Path):
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as stream:
            lines = stream.read(8192).decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None
    if len(lines) < 11 or lines[:2] != ["# Network/DNS Incident Report", ""]:
        return None
    if lines[6] != "## Classification" or lines[9] != "## Summary":
        return None
    started = lines[2].removeprefix("**Started:** ")
    if _time(started) and path.name == started.replace(":", "-") + ".md":
        return lines
    return None


class _Reports:
    """Use exact report references where available, isolate legacy estimates."""

    def __init__(self, directory):
        self.directory = directory
        self.legacy = None

    def _by_completion(self):
        try:
            files = list(self.directory.glob("*.md"))
        except OSError:
            return
        for path in files:
            lines = _header(path)
            if lines is None:
                continue
            started = _time(lines[2].removeprefix("**Started:** "))
            try:
                seconds = int(lines[3].removeprefix("**Duration:** ").removesuffix("s"))
                if seconds >= 0:
                    yield started + timedelta(seconds=seconds), path.name, _local(lines[10])
            except (OverflowError, ValueError):
                continue

    def lookup(self, event):
        started = event.get("report_started_at")
        if started is not None:
            if _time(started) and "/" not in started and "\x00" not in started:
                path = self.directory / (started.replace(":", "-") + ".md")
                lines = _header(path)
                if lines and lines[2] == f"**Started:** {started}":
                    return _LAYERS.get(lines[7], ""), f"Report · {path.name} · {_local(lines[10])}"
        elif event.get("detector") == "flap_gate" and (at := _time(event.get("at"))):
            # Older builds noted DOWN immediately after writing the report.
            # Duration is rounded to seconds. Never turn a proximity match
            # into a classification or share any part of it outside this Mac.
            if self.legacy is None:
                self.legacy = list(self._by_completion())
            candidates = [
                f"Possible report (matched by time) · {name} · {summary}"
                for finished, name, summary in self.legacy
                if -0.5 <= (at - finished).total_seconds() <= 2.5
            ]
            if len(candidates) == 1:
                return "", candidates[0]
        return "", ""


def _describe(record, reports, started, ended, now):
    """Keep the local narration entirely out of the export."""
    detector = _DETECTORS.get(_local(record.get("trigger_detector")), "Unknown detector")
    local = [_local(record.get("trigger_reason"))]
    measurements = _prior(record.get("prior_measurements"))
    layer = ""
    steps = peers = 0
    for event in _split_rows(record.get("events")):
        kind = event.get("kind")
        if kind == "down":
            classification, report = reports.lookup(event)
            if report:
                local.append(report)
                layer = classification or layer
        elif kind == "step":
            steps += 1
            local.append("Action · " + _event(event))
        elif kind == "observation" and event.get("detector") == "peers":
            peers += 1
            local.append("Peer evidence · " + _event(event))
        elif kind in ("up", "recheck", "escalation", "change"):
            label = {
                "up": "Recovery",
                "recheck": "Recheck",
                "escalation": "Escalation",
                "change": "Change",
            }[kind]
            local.append(label + " · " + _event(event))
    label = layer or detector

    def facts(stamp):
        if ended and record.get("recovery_unconfirmed") is True:
            recovery = f"Network changed {stamp(ended)} · Recovery unconfirmed"
        else:
            recovery = f"Recovered {stamp(ended)}" if ended else "Ongoing"
        lines = [
            f"{stamp(started)} · {label} · {_duration((ended or now) - started)}",
            f"{recovery} · {steps} actions · {peers} peer observations",
        ]
        if measurements:
            lines.append("Before detection · " + measurements)
        return "\n".join(lines)

    return label, "\n".join([facts(_local_stamp), *filter(None, local)]), facts(_stamp)


def _downtime(intervals):
    """Count overlapping intervals once, including across the period boundary."""
    total = timedelta()
    through = None
    for start, stop in sorted(intervals):
        if through is None or stop > through:
            total += stop - max(start, through or start)
            through = stop
    return total


def _standalone_actions(journal, since, now, terms, rows):
    skipped = 0
    for path in (journal, Path(f"{journal}.1")):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as source:
                for line in source:
                    try:
                        event = json.loads(line)
                    except (ValueError, RecursionError):
                        skipped += 1
                        continue
                    if not isinstance(event, dict) or event.get("episode_started_at"):
                        continue
                    if event.get("kind") != "step" or event.get("detector") not in (
                        "dashboard",
                        "manual",
                    ):
                        continue
                    at = _time(event.get("at"))
                    if at and since <= at <= now:
                        text = f"{_local_stamp(at)} · Manual action\n{_event(event, include_time=False)}"
                        if _matches(terms, at, text):
                            rows.append((at, text))
        except OSError:
            skipped += 1
    return skipped


def summarize(
    directory: Path,
    query: str = "",
    period: str = "week",
    episode: dict | None = None,
    *,
    reports_dir: Path | None = None,
    journal_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Summarize matching incidents overlapping the last 24 hours, 7 or 30 days."""
    now = (now or datetime.now(UTC)).astimezone(UTC)
    days = _DAYS[period]
    since = now - timedelta(days=days)
    directory = Path(directory)
    reports = _Reports(Path(reports_dir) if reports_dir else directory.parent / "reports")
    journal = Path(journal_path) if journal_path else directory.parent / "forensic-log.jsonl"
    terms = query.casefold().split()
    rows = []
    previews = []
    intervals = []
    counts = Counter()
    skipped = _standalone_actions(journal, since, now, terms, rows)
    standalone = len(rows)
    recovered = 0
    try:
        paths = [p for p in directory.iterdir() if p.name.endswith("-episode.json")]
    except FileNotFoundError:
        paths = []
    except OSError:
        paths = []
        skipped += 1
    for path in [*paths, None]:
        if path is None:
            if episode is None:
                break
            record = episode
        else:
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                record = json.loads(path.read_bytes())
            except (ValueError, OSError, RecursionError):
                skipped += 1
                continue
        if not isinstance(record, dict):
            skipped += 1
            continue
        started = _time(record.get("started_at"))
        ended = _time(record.get("ended_at"))
        if started is None or (
            ended is None and (path is not None or record.get("ended_at") is not None)
        ):
            skipped += 1
            continue
        if started > now or (ended and not started <= ended <= now):
            skipped += 1
            continue
        if ended and ended < since:
            continue
        label, local, safe = _describe(record, reports, started, ended, now)
        if not _matches(terms, started, local):
            continue
        counts[label] += 1
        recovered += int(ended is not None and record.get("recovery_unconfirmed") is not True)
        rows.append((started, local))
        previews.append((started, safe))
        if record.get("trigger_detector") != "ping" or any(
            e.get("kind") == "down" and e.get("detector") == "flap_gate"
            for e in _split_rows(record.get("events"))
        ):
            intervals.append((max(since, started), ended or now))
    total = len(previews)
    count = f"{total} incident" + ("" if total == 1 else "s")
    window = f"Last {days} day" + ("" if days == 1 else "s")
    summary = f"{window} · {count} · {recovered} recovered · {_duration(_downtime(intervals))} incident span excluding ping-only events"
    repeats = [f"{label} × {number}" for label, number in sorted(counts.items()) if number > 1]
    patterns = (
        "Repeated detections · " + ", ".join(repeats)
        if repeats
        else "No repeated detections in this selection."
    )
    status = f"{summary} · {standalone} standalone actions"
    if skipped:
        status += f" · {skipped} records skipped"
    report = [
        "Network incident summary for ISP or IT",
        f"{_stamp(since)} to {_stamp(now)}",
        summary,
        "Matching retained incidents only. Monitoring coverage is unknown.",
        patterns,
        *[text for _, text in sorted(previews, reverse=True)],
    ]
    return {
        "history": "\n\n".join(text for _, text in sorted(rows, reverse=True))
        or "No matching incidents or manual actions.",
        "preview": "\n\n".join(report) if previews else "",
        "history_status": status,
        "summary": summary,
        "patterns": patterns,
    }

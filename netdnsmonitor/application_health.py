"""Summaries for configured endpoints. These have no authority to repair a link."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from statistics import median

from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor.incident_evidence import dns_comparisons
from netdnsmonitor.manual_checks import dns_status
from netdnsmonitor.observations import DAY, Log, number

# The presets check one endpoint each. Do not infer app roles from a
# custom hostname or treat a successful HEAD as a successful video call.
_USES = {
    "Video calls": {"Teams", "Zoom"},
    "Remote work": {"Teams", "Zoom", "Microsoft 365", "OpenAI API", "Claude API"},
}
_MIN_HISTORY = 20


@dataclass(frozen=True, slots=True)
class Reference:
    typical: float
    margin: float
    count: int


def references(log: Log, now: float, network: str, tokens: tuple[str, ...]) -> dict:
    """Read a bounded window on the archive worker after the timeline write.

    Compare like with like. A quick redirect or access challenge must never
    become the expected time for a complete successful response. Hold out
    the latest two regular checks that will be compared to the reference.
    """
    if not tokens or not network:
        return {}
    history = defaultdict(list)
    seen = defaultdict(int)
    with log._db() as db:
        for token, outcome, elapsed in db.execute(
            """SELECT service, result, elapsed FROM timeline
               WHERE at BETWEEN ? AND ? AND network=? AND sample_kind='regular'
               AND name='Service' ORDER BY at DESC, rowid DESC LIMIT 1536""",
            (now - 7 * DAY, now, network),
        ):
            if token not in tokens:
                continue
            seen[token] += 1
            if seen[token] <= 2 or number(elapsed) is None:
                continue
            if outcome == "Passed" or (
                timeline.safe_service_result(outcome)
                and outcome.startswith("HTTP ")
                and not timeline.failed_service_result(outcome)
            ):
                history[token, outcome].append(elapsed)
    result = {}
    for key, values in history.items():
        values = values[:120]
        if len(values) >= _MIN_HISTORY:
            typical = median(values)
            spread = median(abs(v - typical) for v in values)
            result[key] = Reference(typical, max(100, typical * 0.75, spread * 3), len(values))
    return result


def compare(
    refs: dict, aliases: dict, rows: list[dict], previous: list[dict], sensitivity: float
) -> tuple[dict, dict]:
    """Return display details and sustained warnings, never change probe outcomes."""
    details, slow = {}, {}
    for i, (token, row) in enumerate(zip(aliases, rows, strict=False)):
        outcome = timeline.service_result(row)
        base = refs.get((token, outcome))
        current = number(row.get("elapsed_ms"))
        if not base or current is None:
            continue
        text = (
            f"{current:.0f} ms, usually {base.typical:.0f} ms on this network ({base.count} checks)"
        )
        details[token] = text
        if i >= len(previous) or timeline.service_result(previous[i]) != outcome:
            continue
        prior = number(previous[i].get("elapsed_ms"))
        if prior is not None and min(prior, current) >= base.typical + base.margin / sensitivity:
            slow[token] = text
    return details, slow


def describe(aliases: dict, rows: list[dict], slow: dict, streaks: dict) -> tuple[str, dict]:
    failures, warnings, affected, passed = [], [], {}, []
    for (token, label), row in zip(aliases.items(), rows, strict=False):
        if row.get("ok") is False:
            n = streaks.get(token, (0,))[0]
            count = f" · {n} checks" if n > 1 else ""
            failures.append(f"{label} · {timeline.service_result(row)}{count}")
            for use, presets in _USES.items():
                if label in presets:
                    affected.setdefault(use, []).append(label)
        elif token in slow:
            warnings.append(f"{label} slower than usual · {slow[token]}")
        elif row.get("ok") is True:
            passed.append(label)
    summary = timeline.service_summary(rows)
    if failures and passed:
        warnings.append("Endpoint checks passed · " + ", ".join(passed))
    text = "\n".join([f"Applications · {summary}", *failures, *warnings])
    return text, {use: ", ".join(names) for use, names in affected.items()}


def retest_result(
    before: dict,
    after: dict,
    aliases: dict,
    old: dict,
    rows: list[dict],
    refs: dict,
    *,
    config: dict | None = None,
    dependencies: frozenset[str] = frozenset({"internet", "dns"}),
) -> str:
    """Compare a manual test to its original readings, retaining unknowns."""

    def state(probe, key):
        if key == "dns_ok":
            return dns_status(probe, config)
        value = probe.get(key)
        return "passed" if value is True else "failed" if value is False else "unknown"

    parts = [
        f"{name} {state(before, key)} → {state(after, key)}"
        for name, key in (("Internet", "external_reachable"), ("DNS", "dns_ok"))
        if name.lower() in dependencies
    ]
    lines = [" · ".join(parts)] if parts else []
    if "dns" in dependencies:
        lines.extend(dns_comparisons(before, after, config, private=True))
    for i, (token, label) in enumerate(aliases.items()):

        def reading(row):
            if not row:
                return "No reading"
            elapsed = number(row.get("elapsed_ms"))
            suffix = f" ({elapsed:.0f} ms)" if elapsed is not None else ""
            return timeline.service_result(row) + suffix

        current = rows[i] if i < len(rows) else None
        base = refs.get((token, timeline.service_result(current))) if current else None
        usual = f" · usually {base.typical:.0f} ms" if base else ""
        lines.append(f"{label} · {reading(old.get(token))} → {reading(current)}{usual}")
    return "\n".join(lines)

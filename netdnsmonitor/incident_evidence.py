"""Local context for reviewing an incident. No new probes or diagnostic authority."""

from __future__ import annotations

import re
from sqlite3 import Connection

from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor.observations import DAY, number

_DNS = frozenset(
    {
        "resolved",
        "timeout",
        "temporary failure",
        "name unavailable",
        "lookup failed",
        "lookup unavailable",
        "not checked",
    }
)
_STATES = {"passed", "failed", "unknown"}
_CHANGES = {
    "VPN connection observed",
    "VPN connected",
    "VPN disconnected",
    "Default route entered a tunnel",
    "Default route left a tunnel",
    "Gateway changed",
    "DNS servers changed",
    "Wi-Fi access point changed",
    "Network changed",
    "Woke from sleep",
}
_FREEZE = re.compile(r"Working again · ([0-9]{1,7}) s reported")


def dns_outcome(details: dict, name: str) -> str:
    result = details.get(name)
    return result if result in _DNS else "not checked"


def dns_comparisons(
    before: dict, after: dict, config: dict | None = None, *, private: bool = False
) -> list[str]:
    """Only the live display gets hostnames. Never suggest a learned name was retested."""
    prior = before.get("dns_details") or {}
    current = after.get("dns_details") or {}
    cfg = config or {}
    controls = {cfg.get("control_domain"), *cfg.get("dns_controls", ())}
    names = list(
        dict.fromkeys(
            [*cfg.get("domains", ()), cfg.get("control_domain"), *cfg.get("dns_controls", ())]
        )
    )
    if not config:
        names = list(current)
    if not (prior or current):
        return []

    lines = []
    for name in filter(None, names):
        group = "Control" if name in controls else "Name"
        label = name if private else str(len(lines) + 1)
        lines.append(f"{group} {label} · {dns_outcome(prior, name)} → {dns_outcome(current, name)}")
    return lines


def diagnostic_lines(
    before: dict,
    after: dict,
    config: dict,
    *,
    dependencies: frozenset[str] = frozenset({"internet", "dns"}),
) -> list[str]:
    """Make structured, pseudonymous before/after observations for local replay."""

    def state(value):
        return "passed" if value is True else "failed" if value is False else "unknown"

    lines = [
        f"{label} · {state(before.get(key))} → {state(after.get(key))}"
        for label, key in (("Internet", "external_reachable"), ("DNS", "dns_ok"))
        if label.lower() in dependencies
    ]
    if "dns" in dependencies:
        lines.extend(dns_comparisons(before, after, config))
    return lines


def _safe_test(line: str) -> bool:
    if line == "Test unavailable":
        return True
    label, _, outcomes = line.partition(" · ")
    before, sep, after = outcomes.partition(" → ")
    if not sep:
        return False
    if label in {"Internet", "DNS"}:
        return before in _STATES and after in _STATES
    if re.fullmatch(r"(?:Control|Name) [1-9][0-9]{0,4}", label):
        return before in _DNS and after in _DNS
    return False


def link_state(profile, metrics: dict) -> dict:
    """Use the latest poll's digests in memory. History records only the type of change."""
    details = getattr(profile, "_details", {})
    return dict(
        network=getattr(profile, "key", None),
        gateway=details.get("gateway"),
        dns=details.get("dns"),
        tunnel=details.get("kind") == "VPN"
        if details.get("kind")
        else metrics.get("tunnel_default"),
        vpn=metrics.get("vpn_connected"),
    )


def changes(previous: dict, current: dict, roamed: bool) -> list[str]:
    results = ["Wi-Fi access point changed"] if roamed else []
    if not previous:
        return results
    if (
        previous.get("network")
        and current.get("network")
        and previous["network"] != current["network"]
    ):
        results.append("Network changed")
    for key, label in (("gateway", "Gateway changed"), ("dns", "DNS servers changed")):
        if previous[key] and current[key] and previous[key] != current[key]:
            results.append(label)
    if current["vpn"] is True and previous["vpn"] is None:
        # A positive scutil reading proves presence only. Its earlier
        # absence may have meant that macOS could not see this VPN.
        results.append("VPN connection observed")
    for key, on, off in (
        ("tunnel", "Default route entered a tunnel", "Default route left a tunnel"),
        ("vpn", "VPN connected", "VPN disconnected"),
    ):
        if (
            type(previous[key]) is bool
            and type(current[key]) is bool
            and previous[key] != current[key]
        ):
            results.append(on if current[key] else off)
    return results


def freeze_end(
    db: Connection,
    network: str | None,
    marker: float,
    now: float,
    saved: list[timeline.Event],
) -> timeline.Event | None:
    """Match one opening exactly, including when only the retained window survives."""
    prior = min(
        (
            e
            for e in saved
            if e.name == "Symptom"
            and e.network == network
            and e.incident_at == marker
            and e.at <= now
            and _valid_end(e.at, e.result, marker)
        ),
        key=lambda e: e.at,
        default=None,
    )
    for at, result in db.execute(
        """SELECT at, result FROM timeline WHERE name='Symptom' AND network IS ?
           AND incident_at=? AND at BETWEEN ? AND ? ORDER BY at, rowid""",
        (network, marker, marker, prior.at if prior else now),
    ):
        if _valid_end(at, result, marker):
            return timeline.Event(at, network, "Symptom", result, incident_at=marker)
    return prior


def context_events(
    db: Connection,
    network: str | None,
    marker: float,
    end: float,
    now: float,
    *,
    marked: bool,
    saved: list[timeline.Event],
    samples: list[dict] | None = None,
) -> list[timeline.Event]:
    """Combine retained capture details with later evidence, including the user's end time."""
    start = marker - 300
    # Never attribute an earlier visit's changes to a return to this network.
    boundary = db.execute(
        """SELECT max(at) FROM samples WHERE at BETWEEN ? AND ?
           AND (network IS NOT ? OR status='sleep' OR event='Wake')""",
        (start, marker, network),
    ).fetchone()[0]
    if boundary is not None:
        start = boundary
    for sample in samples or ():
        if sample["at"] > marker:
            break
        if (
            sample.get("network") != network
            or sample["status"] == "sleep"
            or sample.get("event") == "Wake"
        ):
            start = max(start, sample["at"])
    items = [
        timeline.Event(**row)
        for row in db.execute(
            """SELECT at, network, name, result, service, incident_at, sample_kind FROM timeline
               WHERE network IS ? AND at BETWEEN ? AND ?
               AND (name IN ('Network change','Test again','Symptom') OR
                    (name='Capture' AND result='Stall marked'))
               ORDER BY at, rowid LIMIT 2048""",
            (network, start, min(now, end)),
        )
    ]
    if marked:
        items.extend(
            e
            for e in saved
            if e.network == network
            and start <= e.at <= now
            and (
                e.name in {"Network change", "Test again", "Symptom"}
                or (e.name == "Capture" and e.result == "Stall marked")
            )
        )
    return list(dict.fromkeys(items))


def context_lines(
    events: list[timeline.Event], marker: float, service: str, names: dict
) -> list[tuple[float, str]]:
    """Only fixed-vocabulary evidence may cross the preview and PDF boundary."""
    lines = []
    for event in events:
        at, name, result = event.at, event.name, event.result
        if not isinstance(result, str):
            continue
        if name == "Network change" and result in _CHANGES:
            offset = f" · {marker - at:.0f} s before" if at < marker else ""
            lines.append((at, f"{result}{offset}"))
        elif name == "Test again" and event.service:
            if service and event.service != service:
                continue
            if value := timeline.safe_comparison(result):
                label = names.get(event.service, "Endpoint")
                lines.append((at, f"Diagnostic retest · {label} · {value}"))
        elif name == "Test again" and _safe_test(result):
            lines.append((at, f"Diagnostic retest · {result}"))
        elif (name == "Capture" and result == "Stall marked") or (
            name == "Symptom" and result == "Freeze reported"
        ):
            lines.append((at, "User reported a freeze"))
        elif name == "Symptom" and _valid_end(at, result, event.incident_at):
            lines.append((at, f"User report · {result}"))
    return lines


def _valid_end(at: float, text: str, opened: float | None) -> bool:
    if number(opened, 0, at) is None or not 0 <= at - opened <= 30 * DAY:
        return False
    match = _FREEZE.fullmatch(text) if isinstance(text, str) else None
    return bool(match and int(match[1]) == round(at - opened)) or text == "End unconfirmed"

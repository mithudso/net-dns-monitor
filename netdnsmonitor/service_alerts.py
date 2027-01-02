"""Service alert eligibility and summaries of one scheduled sample."""

from __future__ import annotations

from typing import NamedTuple

from . import incident_timeline as timeline


class Availability(NamedTuple):
    active: bool
    label: str
    detail: str


STORE = Availability(
    False,
    "Unavailable",
    "The App Store edition cannot identify the network across checks. "
    "Use Test again or review individual readings in Apps.",
)


def availability(app, *, permitted: bool | None = None) -> Availability:
    """Keep saved intent separate from the ability to track consecutive checks."""
    if getattr(getattr(app, "capabilities", None), "is_app_store", False):
        return STORE
    if not app.config.get("service_checks"):
        return Availability(False, "No services", "Choose application checks in Settings.")
    if not app.config.get("service_alerts"):
        return Availability(False, "Off", "Enable local service alerts in Settings.")
    profile = getattr(app, "profiles", None)
    if not getattr(profile, "key", None):
        return Availability(
            False, "Paused · unknown", "Waiting for a network the app can identify."
        )
    # Reuse the result of the dashboard's identity check when present.
    # Refreshing Settings must never start another probe.
    if permitted is False or not getattr(profile, "trusted", False):
        return Availability(
            False, "Paused · trust", "Review network trust in Overview before checks can resume."
        )
    return Availability(
        True,
        "On",
        "After two scheduled failures on the same network. Test again never triggers alerts.",
    )


def next_step(results: list[str]) -> str:
    stages = {result.partition(" ")[0] for result in results}
    if stages == {"DNS"}:
        return "DNS lookup failed. Check DNS and VPN settings."
    if stages == {"TCP"}:
        return "TCP connection failed. Check the connection and VPN."
    if stages == {"TLS"}:
        return "TLS handshake failed. Check the clock and VPN."
    if stages == {"HTTP"}:
        return "HTTP checks failed. Review the responses in History."
    if stages and stages <= {"DNS", "TCP", "TLS", "HTTP"}:
        return f"{', '.join(sorted(stages))} failures. Compare the checks in History."
    return "Compare endpoint and network readings in History."


def batches(markers, opened, uncertain, aliases, rows):
    """Group like transitions in this round only. Keep mixed outcomes separate."""
    failures = []
    recoveries = []
    for marker in markers:
        start, service = marker
        if opened.get(service) == start:
            failures.append(marker)
        else:
            recoveries.append(marker)
    for members in (failures, recoveries):
        if not members:
            continue
        names = [aliases[service] for _, service in members]
        label = ", ".join(names[:3])
        if len(names) > 3:
            label += f" and {len(names) - 3} more"
        if members is failures:
            observed = dict(zip(aliases, rows, strict=False))
            results = [timeline.service_result(observed[token]) for _, token in members]
            text = (
                f"{len(names)} endpoints failed two scheduled checks each ({label})."
                if len(names) > 1
                else f"{label} failed two checks."
            )
            text += " " + next_step(results)
        else:
            text = (
                f"{len(names)} endpoints responded again ({label})."
                if len(names) > 1
                else f"{label} responded again."
            )
            if any(token in uncertain for _, token in members):
                text += " Recovery time uncertain."
            text += " Review scheduled checks in History."
        yield tuple(sorted(members)), text

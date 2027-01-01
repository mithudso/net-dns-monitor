"""Local dashboard groups over existing readings. A group never selects a probe."""

from __future__ import annotations

import time

from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor.service_monitor import validate_checks

DEPENDENCIES = {"internet": "Internet", "dns": "DNS", "vpn": "VPN"}
MAX_PROFILES = 8


def parse_profiles(values: list[str]) -> list[tuple[str, list[str]]]:
    """Keep the Settings text and hand-edited YAML on the same small grammar.

    Unchecking a service must always be possible. A group may reference a
    deselected target, which appears as unselected until explicitly enabled.
    """
    if not isinstance(values, list) or len(values) > MAX_PROFILES:
        raise ValueError(f"Use a list of up to {MAX_PROFILES} profiles.")
    groups = []
    names = set()
    for value in values:
        if not isinstance(value, str) or len(value) > 3400 or value.count("=") != 1:
            raise ValueError("Use Name=check+check for each profile, for example Work=teams+dns.")
        label, members = value.split("=")
        label = label.strip()
        if not 1 <= len(label) <= 32 or not all(c.isalnum() or c in " -_&." for c in label):
            raise ValueError("Use a profile name of 1–32 letters, numbers, spaces or - _ & .")
        if label.casefold() in names:
            raise ValueError("Choose a unique name for each profile.")
        names.add(label.casefold())
        keys = [item.strip().lower() for item in members.split("+")]
        if not all(keys) or len(keys) != len(set(keys)):
            raise ValueError("Choose at least one check and list each check only once.")
        validate_checks([item for item in keys if item not in DEPENDENCIES])
        groups.append((label, keys))
    return groups


def _dependencies(app, now: float) -> dict[str, str]:
    activity = app.reliability.activity
    network = app.profiles.key
    cadence = app.config["poll_interval_seconds"]
    latest = activity.recent[-1] if activity.recent else {}
    at = app._last_poll_at
    probe = {}
    fresh = (
        activity.awake
        and at is not None
        and latest.get("at") == at
        and latest.get("network") == network
        and 0 <= now - at <= max(60, 2 * cadence)
        and not app._tick_failures
        and not getattr(app.state_machine, "monitor_error", None)
    )
    if fresh:
        probe = app.state_machine.last_probe or {}

    def state(value: bool | None) -> str:
        return "passed" if value is True else "failed" if value is False else "unknown"

    dns = state(probe.get("dns_ok"))
    if probe.get("dns_notice") and probe.get("dns_ok") is True:
        dns = "individual names need attention"
    # A default tunnel or the absence of a VPN in scutil cannot establish
    # whether a particular VPN works. Do not guess from an old network.
    controller = app.reliability
    vpn = "unconfirmed"
    if app.capabilities.is_app_store:
        vpn = "unavailable in this edition"
    elif (
        fresh
        and app.config.get("performance_enabled")
        and network
        and controller.performance_key == network
        and controller.performance_at >= activity.last_wake
        and 0 <= now - controller.performance_at <= 2 * cadence
        and controller.performance.get("metrics", {}).get("vpn_connected") is True
    ):
        vpn = "connection detected"
    elif fresh and network and getattr(app.profiles, "kind", "") == "VPN":
        vpn = "unconfirmed (default route uses a tunnel)"
    elif not app.config.get("performance_enabled"):
        vpn = "unconfirmed (performance monitoring off)"
    return {"internet": state(probe.get("external_reachable")), "dns": dns, "vpn": vpn}


def present_profiles(app, data: dict) -> None:
    """Replace implicit use mappings with the user's explicit groups."""
    data["monitoring_profiles"] = ""
    profiles = app.config.get("monitoring_profiles")
    if not profiles:
        return
    activity = app.reliability.activity
    dependencies = _dependencies(app, time.time())
    aliases = timeline.service_ids(app.config.get("service_checks", []))
    # Bind rows to the original ordered endpoint IDs, never current positions
    # after a settings edit. Manual tests have their own display and lifetime.
    current = {}
    if data.get("service_current") and tuple(activity.aliases) == tuple(aliases):
        current = dict(zip(aliases, activity.services, strict=False))

    def result(key: str) -> str:
        if key in dependencies:
            return f"{DEPENDENCIES[key]} {dependencies[key]}"
        token, label = next(iter(timeline.service_ids([key]).items()))
        if token not in aliases:
            return (
                f"{'Custom service' if label.startswith('Custom service') else label} not selected"
            )
        row = current.get(token)
        text = timeline.service_result(row) if row else "no current reading"
        if row and row.get("ok") is True and token in activity.slow:
            text += " (slower than usual)"
        return f"{aliases[token]} {text}"

    lines = ["Monitoring profiles · latest checks"]
    for name, keys in parse_profiles(profiles):
        lines.append(f"{name}  —  " + " · ".join(result(key) for key in keys))
    data["monitoring_profiles"] = "\n".join(lines)
    data["affected"] = {}

"""Local dashboard groups. Only a user click requests scoped diagnostic checks."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from netdnsmonitor import incident_timeline as timeline
from netdnsmonitor.manual_checks import DNS_FAILURES, Scope, SetupResult, dns_status
from netdnsmonitor.service_monitor import validate_checks

DEPENDENCIES = {"internet": "Internet", "dns": "DNS", "vpn": "VPN"}
MAX_PROFILES = 8
TEST_BUTTONS = tuple(f"test_profile_{i}" for i in range(MAX_PROFILES))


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


def _profile_id(name: str, dependencies: frozenset[str], services: dict[str, str]) -> str:
    """An edit under the same name must not relabel a different set of past checks."""
    key = "\0".join([name.casefold(), *sorted(dependencies), *sorted(services)])
    return "profile-" + hashlib.sha256(key.encode()).hexdigest()


def profile_ids(profiles: list[str]) -> dict[str, str]:
    """Resolve a saved digest locally, only for profiles that are still configured."""
    result = {}
    for name, keys in parse_profiles(profiles):
        dependencies = frozenset(keys).intersection(DEPENDENCIES)
        services = timeline.service_ids([key for key in keys if key not in DEPENDENCIES])
        result[_profile_id(name, dependencies, services)] = name
        result.update({k: v for k, v in services.items() if v in timeline.PRESETS})
    return result


@dataclass(frozen=True)
class ProfileTest:
    name: str
    dependencies: frozenset[str]
    services: dict[str, str]
    scope: Scope
    profiles: tuple[str, ...]
    checks: tuple[str, ...]

    def current(self, app) -> bool:
        return (
            self.scope.current(app)
            and self.profiles == tuple(app.config.get("monitoring_profiles", ()))
            and self.checks == tuple(app.config.get("service_checks", ()))
        )

    @property
    def path_checks(self) -> frozenset[str]:
        if self.scope.restart:
            return frozenset()
        return self.dependencies & {"internet", "dns"}

    @property
    def token(self) -> str:
        return _profile_id(self.name, self.dependencies, self.services)

    def describe(
        self, comparisons: str, probe: dict, targets: dict, rows: list, store: bool
    ) -> tuple[str, str, list[tuple[str, str]]]:
        """Use the same verdict for live and saved views. Only the live result uses names."""
        notes = []
        details = []
        failed = False
        incomplete = False
        if self.scope.restart and self.dependencies & {"internet", "dns"}:
            for key in ("internet", "dns"):
                if key in self.dependencies:
                    message = f"{DEPENDENCIES[key]} skipped · restart to use the saved targets"
                    notes.append(message + ".")
                    details.append(("", message))
            incomplete = True
        if "internet" in self.path_checks:
            value = probe.get("external_reachable")
            if value is False:
                failed = True
                notes.append("Internet · no configured external address responded.")
            elif value is not True:
                incomplete = True
                notes.append("Internet unmeasured · no connection result was available.")
        if "dns" in self.path_checks:
            check = SetupResult.from_probe(self.scope, time.time(), probe)
            if not check.dns_passed:
                if check.dns is False or any(v in DNS_FAILURES for _, v in check.names):
                    failed = True
                    notes.append("DNS · check the failed names, filtering and split DNS.")
                else:
                    incomplete = True
                    notes.append("DNS incomplete · some configured names could not be checked.")
        if "vpn" in self.dependencies:
            if probe.get("vpn_connected") is True:
                message = "VPN · connection detected. The route to your service is unconfirmed"
            else:
                incomplete = True
                reason = "unavailable in this edition" if store else "no confirmed VPN connection"
                message = f"VPN unmeasured · {reason}"
            notes.append(message + ".")
            details.append(("", message))
        configured = timeline.service_ids(list(self.checks))
        for token, label in self.services.items():
            if token not in targets:
                incomplete = True
                if token not in configured:
                    label = "Custom service" if label.startswith("Custom service") else label
                    reason = "not selected in Settings"
                else:
                    label = configured[token]
                    reason = "checks paused on this network"
                notes.append(f"{label} skipped · {reason}.")
                details.append((token, reason))
        if targets:
            failed |= any(row.get("ok") is False for row in rows)
            incomplete |= len(rows) < len(targets) or any(row.get("ok") is None for row in rows)
            notes.append("Each service checks one endpoint. Calls and sign-ins are untested.")
        status = (
            "Needs attention"
            if failed
            else "Incomplete"
            if incomplete
            else "Selected checks passed"
        )
        text = "\n".join(filter(None, [f"{self.name} · {status}", comparisons, *notes]))
        return text, status, details


def profile_for_action(app, action: str) -> ProfileTest | None:
    if action not in TEST_BUTTONS:
        return None
    profiles = app.config.get("monitoring_profiles", [])
    groups = parse_profiles(profiles)
    index = TEST_BUTTONS.index(action)
    shown = (app.reliability.previous or {}).get("profile_tests", ())
    if index >= len(groups) or index >= len(shown) or groups[index][0] != shown[index]:
        return None
    name, keys = groups[index]
    return ProfileTest(
        name,
        frozenset(keys).intersection(DEPENDENCIES),
        timeline.service_ids([key for key in keys if key not in DEPENDENCIES]),
        Scope.capture(app),
        tuple(profiles),
        tuple(app.config.get("service_checks", ())),
    )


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

    dns = dns_status(probe)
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
    data["profile_tests"] = []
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
        data["profile_tests"].append(name)
        lines.append(f"{name}  —  " + " · ".join(result(key) for key in keys))
    data["monitoring_profiles"] = "\n".join(lines)
    data["affected"] = {}

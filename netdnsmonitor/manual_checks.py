"""Short-lived local diagnostic evidence. Never feed these checks to recovery."""

from __future__ import annotations

import time
from dataclasses import dataclass

from netdnsmonitor.incident_evidence import dns_outcome

PROBE_SETTINGS = (
    "external_targets",
    "internal_targets",
    "domains",
    "control_domain",
    "dns_controls",
    "probe_timeout_seconds",
)


def anchor_domains(config: dict) -> list[str]:
    """Configured reference names, excluding names learned from logs."""
    anchors = list(config.get("domains") or [])
    control = config.get("control_domain")
    if control and control not in anchors:
        anchors.append(control)
    return list(dict.fromkeys([*anchors, *config.get("dns_controls", [])]))


@dataclass(frozen=True)
class Scope:
    """Capture the network and configured probes before starting a worker."""

    generation: int
    last_roam: float | None
    network: str | None
    gateway: str | None
    dns: str | None
    external: tuple[tuple[str, int], ...]
    internal: tuple[tuple[str, int], ...]
    names: tuple[str, ...]
    timeout: float | None
    restart: bool

    @classmethod
    def capture(cls, app) -> Scope:
        profile = getattr(app, "profiles", None)
        details = getattr(profile, "_details", {})
        cfg = app.config
        return cls(
            app.reliability.activity.generation,
            app.reliability.activity.last_roam,
            getattr(profile, "key", None),
            details.get("gateway"),
            details.get("dns"),
            tuple(tuple(t) for t in cfg.get("external_targets", ())),
            tuple(tuple(t) for t in cfg.get("internal_targets", ())),
            tuple(anchor_domains(cfg)),
            cfg.get("probe_timeout_seconds"),
            app.reliability.probe_restart,
        )

    def current(self, app) -> bool:
        return app.reliability.activity.awake and self == Scope.capture(app)


@dataclass(frozen=True)
class SetupResult:
    scope: Scope
    at: float
    internet: bool | None
    lan: bool | None
    dns: bool | None
    notice: bool
    names: tuple[tuple[str, str], ...]

    @classmethod
    def from_probe(cls, scope: Scope, at: float, probe: dict) -> SetupResult:
        details = probe.get("dns_details") or {}
        return cls(
            scope,
            at,
            probe.get("external_reachable"),
            probe.get("internal_reachable"),
            probe.get("dns_ok"),
            bool(probe.get("dns_notice")),
            tuple((name, dns_outcome(details, name)) for name in scope.names),
        )

    def fresh(self, app) -> bool:
        age = time.time() - self.at
        return self.scope.current(app) and 0 <= age <= max(
            60, 2 * app.config["poll_interval_seconds"]
        )

    @property
    def dns_passed(self) -> bool:
        return (
            self.dns is True
            and not self.notice
            and bool(self.names)
            and all(result == "resolved" for _, result in self.names)
        )

    @property
    def passed(self) -> bool:
        return self.internet is True and self.dns_passed

    def describe(self) -> str:
        def reading(value):
            return "Passed" if value is True else "Failed" if value is False else "No reading"

        dns = reading(self.dns)
        if self.dns is True and not self.dns_passed:
            dns = (
                "partly available" if any(v == "resolved" for _, v in self.names) else "incomplete"
            )
        stamp = time.strftime("%X", time.localtime(self.at))
        summary = (
            f"Setup check at {stamp} · Internet {reading(self.internet)} · DNS {dns}"
            f" · LAN {reading(self.lan)}"
        )
        if not self.dns_passed:
            return "\n".join([summary, *(f"{name} · {outcome}" for name, outcome in self.names)])
        return summary

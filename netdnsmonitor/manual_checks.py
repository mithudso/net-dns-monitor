"""Short-lived local diagnostic evidence. Never feed these checks to recovery."""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass

PROBE_SETTINGS = (
    "external_targets",
    "internal_targets",
    "domains",
    "control_domain",
    "dns_controls",
    "probe_timeout_seconds",
)

DNS_OUTCOMES = frozenset(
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
DNS_FAILURES = DNS_OUTCOMES - {"resolved", "lookup unavailable", "not checked"}
DNS_STATES = {"passed", "failed", "unknown", "partly available", "incomplete"}


def anchor_domains(config: dict) -> list[str]:
    """Configured reference names, excluding names learned from logs."""
    anchors = list(config.get("domains") or [])
    control = config.get("control_domain")
    if control and control not in anchors:
        anchors.append(control)
    return list(dict.fromkeys([*anchors, *config.get("dns_controls", [])]))


def dns_outcome(details: dict, name: str) -> str:
    result = details.get(name)
    return result if isinstance(result, str) and result in DNS_OUTCOMES else "not checked"


def dns_verdict(result: bool | None, outcomes: Iterable[str], *, notice: bool = False) -> str:
    """Refine the broad DNS gate for display only. A missing lookup is never a failure."""
    if result is False:
        return "failed"
    values = set(outcomes)
    if result is not True:
        return "incomplete" if notice or values - {"not checked"} else "unknown"
    if notice or values & DNS_FAILURES:
        return "partly available"
    return "passed" if values == {"resolved"} else "incomplete"


def dns_status(probe: dict, config: dict | None = None) -> str:
    details = probe.get("dns_details") or {}
    names = anchor_domains(config) if config is not None else details
    # Older ordinary polls may carry only the aggregate gate. A manual
    # check always has the configured references and can detect omissions.
    if config is None and "dns_details" not in probe and not probe.get("dns_notice"):
        value = probe.get("dns_ok")
        return "passed" if value is True else "failed" if value is False else "unknown"
    return dns_verdict(
        probe.get("dns_ok"),
        (dns_outcome(details, name) for name in names),
        notice=bool(probe.get("dns_notice")),
    )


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
    def dns_status(self) -> str:
        return dns_verdict(self.dns, (value for _, value in self.names), notice=self.notice)

    @property
    def dns_passed(self) -> bool:
        return self.dns_status == "passed"

    @property
    def passed(self) -> bool:
        return self.internet is True and self.dns_passed

    def describe(self) -> str:
        def reading(value):
            return "Passed" if value is True else "Failed" if value is False else "No reading"

        dns = self.dns_status
        if dns in {"passed", "failed"}:
            dns = dns.capitalize()
        stamp = time.strftime("%X", time.localtime(self.at))
        summary = (
            f"Setup check at {stamp} · Internet {reading(self.internet)} · DNS {dns}"
            f" · LAN {reading(self.lan)}"
        )
        if not self.dns_passed:
            return "\n".join([summary, *(f"{name} · {outcome}" for name, outcome in self.names)])
        return summary

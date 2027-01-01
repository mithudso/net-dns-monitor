"""Local associations and explicit per-network permissions. No active probes."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
from collections.abc import Callable
from functools import cache
from pathlib import Path
from threading import RLock

from netdnsmonitor.profile_state import AttemptLedger, edit_record

MODES = {"observe", "assist", "automatic", "resilient"}
METRICS = {
    "rtt_ms": "ms latency",
    "loss_pct": "% loss",
    "jitter_ms": "ms jitter",
    "dns_ms": "ms DNS",
    "down_bps": "bit/s down",
    "up_bps": "bit/s up",
}


@cache
def _system_reader() -> Callable:
    # The dynamic store contains already-observed data. Never run route, arp,
    # scutil or a network lookup on a peer callback or a healthy monitor tick.
    import objc

    namespace = {}
    bundle = objc.loadBundle(
        "SystemConfiguration",
        namespace,
        bundle_path="/System/Library/Frameworks/SystemConfiguration.framework",
    )
    objc.loadBundleFunctions(
        bundle,
        namespace,
        [
            (name, b"@@@", "", {"retval": {"already_retained": True}})
            for name in ("SCDynamicStoreCopyValue", "SCDynamicStoreCopyKeyList")
        ],
    )
    read = namespace["SCDynamicStoreCopyValue"]

    def value(key):
        if key == "PhysicalIPv4":
            paths = namespace["SCDynamicStoreCopyKeyList"](
                None, r"^State:/Network/Interface/en[0-9]+/IPv4$"
            )
            return [str(k).split("/")[-2] for k in paths or ()]
        return read(None, "State:/Network/" + key) or {}

    return value


def network_context(read: Callable | None = None) -> dict:
    """Read a stable local link identity or abstain. A common router IP is inadequate."""
    read = read or _system_reader()
    route = read("Global/IPv4") or read("Global/IPv6")
    device = route.get("PrimaryInterface")
    service = route.get("PrimaryService")
    if not device or not service:
        return {}
    detail = read(f"Service/{service}/IPv4") or read(f"Service/{service}/IPv6")
    tunnel = str(device).startswith(("utun", "ppp", "ipsec"))
    if tunnel:
        # A VPN service identifier follows a laptop from home to a cafe.
        # Trust it only with one identifiable underlying physical link.
        interfaces = read("PhysicalIPv4")
        if len(interfaces) != 1:
            return {}
        device = interfaces[0]
        detail = {}
    interface = read(f"Interface/{device}/IPv4")
    radio = read(f"Interface/{device}/AirPort")
    gateway = str(route.get("Router") or detail.get("Router") or "")
    signature = str(detail.get("NetworkSignature") or interface.get("NetworkSignature") or "")
    router = re.search(r"RouterHardwareAddress=([0-9a-f:]+)", signature, re.I)
    ssid = str(radio.get("SSID_STR") or "")
    bssid = str(radio.get("BSSID") or "")
    if (
        router
        and any(c not in "0:" for c in router[1])
        and re.fullmatch(r"(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}", router[1])
    ):
        identity = router[1].lower()
    elif ssid and bssid and "<redacted>" not in (ssid, bssid) and bssid != "00:00:00:00:00:00":
        identity = bssid
    else:
        return {}
    dns = sorted(str(x) for x in read("Global/DNS").get("ServerAddresses", []))
    addresses = detail.get("Addresses") or interface.get("Addresses") or []
    masks = detail.get("SubnetMasks") or interface.get("SubnetMasks") or []
    subnet = None
    if addresses and masks and not tunnel:
        subnet = ipaddress.IPv4Network(f"{addresses[0]}/{masks[0]}", strict=False)
    return {
        "identity": (str(device), identity, ssid, str(service) if tunnel else ""),
        "gateway": gateway,
        "dns": dns,
        "subnet": subnet,
        "kind": "VPN" if tunnel else "Wi-Fi" if radio else "Wired",
    }


def _validate_profile(row: dict) -> None:
    """A malformed profile neither authorizes changes nor breaks the dashboard."""
    if (
        not isinstance(row, dict)
        or row.get("mode", "observe") not in MODES
        or not isinstance(row.get("trusted", False), bool)
        or not isinstance(row.get("label", ""), str)
        or not isinstance(row.get("peers", []), list)
        or not all(isinstance(x, str) for x in row.get("peers", []))
        or not isinstance(row.get("checks", 0), int)
        or not isinstance(row.get("passed", 0), int)
        or not 0 <= row.get("passed", 0) <= row.get("checks", 0)
    ):
        raise ValueError("Invalid profile")
    for name in METRICS:
        values = row.get(name, [])
        if (
            not isinstance(values, list)
            or len(values) > 30
            or not all(type(value) in (int, float) and 0 <= value <= 1e15 for value in values)
        ):
            raise ValueError("Invalid measurements")


class NetworkProfiles:
    """The main thread renders snapshots. Only the polling and choice workers write."""

    def __init__(self, config: dict, capabilities, *, read: Callable | None = None):
        self.config = config
        self.enabled = not capabilities.is_app_store
        self.repairs = capabilities.network_order_write
        self.read = read or network_context
        directory = Path(os.path.expanduser(config["history_path"])).parent
        self.path = directory / "network-profiles.json"
        self.ledger = AttemptLedger(directory)
        self.lock = RLock()
        self.salt = ""
        self.key = None
        self._details = {}
        self.profile = {}
        self.labels: dict[str, str] = {}
        self.kind = ""
        self._error = False
        self.policy = None

    def _digest(self, value) -> str:
        return hashlib.sha256((self.salt + json.dumps(value)).encode()).hexdigest()

    def _current(self):
        if not self.enabled:
            return {}
        try:
            ctx = self.read()
            if not ctx.get("identity"):
                return {}
            return {
                "identity": self._digest(ctx["identity"]),
                "gateway": self._digest(ctx.get("gateway")) if ctx.get("gateway") else None,
                "dns": self._digest(ctx.get("dns")) if ctx.get("dns") else None,
                "subnet": ctx.get("subnet"),
                "kind": ctx.get("kind", "Network"),
            }
        except Exception:  # noqa: BLE001 - network information can disappear mid-read
            return {}

    @property
    def trusted(self) -> bool:
        return bool(self.key and self.profile.get("trusted") is True and not self.changes())

    def changes(self) -> list[str]:
        return [k for k in ("gateway", "dns") if self.profile.get(k) != self._details.get(k)]

    def still_here(self) -> bool:
        current = self._details
        return (
            self.trusted
            and self._current() == current
            and self._details is current
            and self.trusted
        )

    def scripts_enabled(self) -> bool:
        return bool(
            self.repairs
            and self.policy
            and self.policy.mode in ("automatic", "resilient")
            and not self.policy.maintenance()
            and self.still_here()
        )

    def can_share(self) -> bool:
        return self.config["peer_discovery_enabled"] and (
            not self.enabled or self._details.get("subnet") is not None and self.still_here()
        )

    def permits_peer(self, key: str | None, address: str) -> bool:
        if not self.can_share() or self.key != key:
            return False
        if not self.enabled:
            return True
        subnet = self._details.get("subnet")
        try:
            return subnet is not None and ipaddress.IPv4Address(address) in subnet
        except ValueError:
            return False

    def can_check_services(self) -> bool:
        return bool(self.config["service_checks"]) and (not self.enabled or self.still_here())

    def _apply(self, current: dict, profile: dict) -> None:
        changed = self._details != current or profile.get("mode") != self.profile.get("mode")
        self._details = current
        self.key = current.get("identity")
        self.kind = current.get("kind", "")
        self.profile = profile
        if self.policy is not None:
            self.policy.mode = profile.get("mode", "observe") if self.trusted else "observe"
            if changed or not self.trusted:
                self.policy.pending.clear()

    def refresh(self) -> None:
        if not self.enabled:
            return
        with self.lock:
            try:
                with edit_record(self.path) as data:
                    if not data:
                        data.update(salt=secrets.token_hex(32), profiles={})
                    self.salt = data["salt"]
                    if not re.fullmatch("[0-9a-f]{64}", self.salt):
                        raise ValueError
                    ctx = self._current()
                    self.labels = {
                        key: row["label"][:64]
                        for key, row in data["profiles"].items()
                        if isinstance(row, dict) and isinstance(row.get("label"), str)
                    }
                    item = data["profiles"].get(ctx.get("identity"), {})
                    _validate_profile(item)
                self._error = False
                self._apply(ctx, item)
            except Exception:  # noqa: BLE001 - damaged/unavailable private state fails closed
                self._error = True
                self._apply({}, {})

    def choose(self, action: str, expected_key: str | None) -> str:
        with self.lock:
            if not expected_key or expected_key != self.key or self._current() != self._details:
                return "The network changed or is unidentified. Wait for a fresh check."
            try:
                with edit_record(self.path) as data:
                    if self.salt != data["salt"]:
                        raise ValueError
                    profiles = data["profiles"]
                    item = profiles.setdefault(self.key, {})
                    _validate_profile(item)
                    if action == "profile_trust":
                        item.update(
                            trusted=True,
                            label=self.config["profile_label"].strip(),
                            gateway=self._details["gateway"],
                            dns=self._details["dns"],
                            backup=self.config["failover_backup_service"] if self.repairs else None,
                        )
                        item["mode"] = self.config["recovery_mode"] if self.repairs else "observe"
                    elif action == "profile_private":
                        item.update(trusted=False, mode="observe", peers=[])
                    elif (
                        action.startswith("choose_")
                        and action[7:] in MODES
                        and self.repairs
                        and self.trusted
                        and item.get("trusted") is True
                    ):
                        item["mode"] = action[7:]
                    else:
                        return "Trust this network before choosing an available recovery mode."
                self._apply(self._details, item)
                return self.summary()
            except Exception:  # noqa: BLE001 - never acknowledge an unwritten choice
                self._error = True
                self._apply({}, {})
                return self.summary()

    def observe(self, healthy: bool | None, metrics: dict, signed_peers: tuple = ()) -> None:
        """Count completed readings, not elapsed uptime or unknown intervals."""
        with self.lock:
            if not self.key or self._current() != self._details:
                return
            try:
                with edit_record(self.path) as data:
                    if self.salt != data["salt"]:
                        raise ValueError
                    profiles = data["profiles"]
                    if len(profiles) >= 64 and self.key not in profiles:
                        unused = next(
                            (key for key, row in profiles.items() if not row.get("trusted")), None
                        )
                        if unused is None:
                            return
                        del profiles[unused]
                    item = profiles.setdefault(self.key, {})
                    _validate_profile(item)
                    if healthy is not None:
                        item["checks"] = item.get("checks", 0) + 1
                        item["passed"] = item.get("passed", 0) + int(healthy)
                    if healthy:
                        for name in METRICS:
                            value = metrics.get(name)
                            if (
                                type(value) in (int, float)
                                and 0 <= value <= 1e15
                                and math.isfinite(value)
                            ):
                                item[name] = (item.get(name, []) + [value])[-30:]
                    if self.trusted and item.get("trusted") and signed_peers:
                        item["peers"] = list(
                            dict.fromkeys(
                                item.get("peers", []) + [self._digest(pid) for pid in signed_peers]
                            )
                        )[-64:]
                self._apply(self._details, item)
            except Exception:  # noqa: BLE001 - unknown state cannot authorize automatic actions
                self._error = True
                self._apply({}, {})

    def summary(self) -> str:
        if not self.enabled:
            return "Network profiles unavailable in the App Store edition."
        if self._error:
            return "Network profiles unavailable. Automatic repairs and sharing paused."
        if not self.key:
            return "Network unidentified. Automatic repairs and sharing paused."
        row = self.profile
        lines = [row.get("label") or self.kind, "Trusted" if self.trusted else "Private"]
        if self.trusted:
            lines.append(
                "Sharing off"
                if not self.config["peer_discovery_enabled"]
                else "Sharing enabled"
                if self._details.get("subnet")
                else "Sharing paused · no eligible LAN"
            )
            lines.append(f"{len(row.get('peers', []))} signed peers seen")
            if row.get("backup") and self.repairs:
                lines.append(f"Preferred backup {row['backup']}")
        elif row.get("trusted"):
            lines.append(
                "Changed " + " and ".join(self.changes()) + ". Review before trusting again."
            )
        else:
            lines.append("Trust to allow optional checks, sharing or recovery.")
        if row.get("checks"):
            lines.append(f"{row['passed']}/{row['checks']} checks passed")
        for name, unit in METRICS.items():
            if row.get(name):
                readings = sorted(row[name])
                lines.append(f"{readings[len(readings) // 2]:g} {unit}")
        return " · ".join(lines)


class ProfileExecutor:
    """Select the executor on every call, including after an open editor loses trust."""

    def __init__(self, profiles: NetworkProfiles, builtins: Callable, custom: Callable, store):
        self.profiles = profiles
        self.builtins = builtins
        self.custom = custom
        self.store = store

    def __call__(self, step, classification=None):
        if step.kind != "check" and (
            not self.profiles.still_here() or self.profiles.policy.mode == "observe"
        ):
            return "skipped: profile does not permit repairs"
        run = self.custom if self.profiles.scripts_enabled() else self.builtins
        return run(step, classification)

    def custom_steps(self, category):
        return self.store.custom_steps(category) if self.profiles.scripts_enabled() else []

    def run_source(self, name, source, classification=None):
        from netdnsmonitor.remediation_scripts import RunResult

        if not self.profiles.scripts_enabled():
            return RunResult(
                "skipped: scripts need Automatic or Resilient on a trusted network outside maintenance"
            )
        return self.custom.run_source(name, source, classification)

"""Optional measurements. No scans, changes to networking or authentication prompts.

Only the current association is inspected. macOS can hide the SSID, BSSID or
all CoreWLAN data. A missing field must never become a zero-valued reading.
The raw identifiers returned by local_context are private inputs to the
monitor and must never be displayed, persisted or included in a report.
"""

import contextlib
import errno
import http.client
import ipaddress
import math
import re
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any


def channel_load(elements: bytes) -> float | None:
    """802.11 BSS Load, byte 3 of the five-byte element, in 1/255 units."""
    pos = 0
    while pos + 2 <= len(elements):
        kind, size = elements[pos : pos + 2]
        pos += 2
        if pos + size > len(elements):
            break
        if kind == 11 and size == 5:
            return round(elements[pos + 2] * 100 / 255, 1)
        pos += size
    return None


def _interface(name: str) -> Any:
    import objc

    objc.loadBundle("CoreWLAN", {}, bundle_path="/System/Library/Frameworks/CoreWLAN.framework")
    client = objc.lookUpClass("CWWiFiClient").sharedWiFiClient()
    return client.interfaceWithName_(name)


def _read(fn: Callable, *args: object) -> Any:
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001 - OS frameworks can deny each field independently
        return None


def _identifier(value: object) -> str | None:
    if isinstance(value, str) and value.strip().lower() not in (
        "",
        "<redacted>",
        "(null)",
        "00:00:00:00:00:00",
    ):
        return value
    return None


def wifi_context(device: str, interface_fn: Callable = _interface) -> dict:
    adapter = _read(interface_fn, device)
    if adapter is None:
        return {}
    channel = _read(lambda: adapter.wlanChannel().channelNumber())
    ap = _identifier(_read(lambda: adapter.bssid()))
    result = {
        "ssid": _identifier(_read(lambda: adapter.ssid())),
        "bssid": ap,
        "rssi_dbm": _read(lambda: adapter.rssiValue()),
        "noise_dbm": _read(lambda: adapter.noiseMeasurement()),
        "channel": channel,
    }
    if ap and channel:
        # Cached beacons can predate a channel switch. Never attribute a
        # neighboring network's utilization to the current association.
        for network in _read(lambda: adapter.cachedScanResults()) or ():
            if (
                _read(lambda n=network: n.bssid()) == ap
                and _read(lambda n=network: n.wlanChannel().channelNumber()) == channel
            ):
                raw = _read(lambda n=network: bytes(n.informationElementData()))
                if raw:
                    result["channel_load_pct"] = channel_load(raw)
                break
    return result


def local_context(run_fn: Callable = subprocess.run, wifi_fn: Callable = wifi_context) -> dict:
    """Read only the default path, a cached gateway identity and VPN service state."""

    def read(*args: str) -> str:
        result = _read(
            lambda: run_fn(
                list(args),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=0.6,
            )
        )
        if result is None or result.returncode != 0:
            return ""
        return result.stdout or ""

    route = read("/sbin/route", "-n", "get", "default")
    if not route:
        route = read("/sbin/route", "-n", "get", "-inet6", "default")
    fields = {}
    for line in route.splitlines():
        k, _, value = line.partition(":")
        fields[k.strip()] = value.strip()
    device = fields.get("interface", "")
    vpn = read("/usr/sbin/scutil", "--nc", "list")
    # An utun can carry services other than a VPN. No connected service
    # listed does not rule out a third-party VPN or split tunneling.
    result = {
        "vpn_connected": True
        if re.search(r"(?im)^\s*\*?\s*\(Connected\)[^\n]*?\b(?:VPN|IPSec|L2TP|IKEv2)\b", vpn)
        else None,
        "tunnel_default": device.startswith(("utun", "ppp", "ipsec")) if device else None,
    }
    if not re.fullmatch(r"en[0-9]+", device):
        return result
    radio = _read(wifi_fn, device) or {}
    result.update(radio)
    gateway = fields.get("gateway", "")
    identifier = radio.get("ssid")
    if not identifier:
        # A common gateway IP or the name en0 alone cannot identify a LAN.
        # arp -n reads the existing cache and does not solicit a response.
        with contextlib.suppress(ValueError):
            address = ipaddress.IPv4Address(gateway)
            cached = read("/usr/sbin/arp", "-n", str(address))
            match = re.search(r"\bat ([0-9a-f:]+) on (\w+)", cached, re.I)
            if (
                match
                and match[2] == device
                and re.fullmatch(r"(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}", match[1])
            ):
                identifier = match[1]
    if identifier:
        result["network"] = (device, gateway, identifier)
    return result


def captive_check(
    timeout: float, connection_fn: Callable = http.client.HTTPConnection
) -> bool | None:
    """Look for a sign-in interception. Never follow a redirect or retain a body."""
    with contextlib.closing(connection_fn("captive.apple.com", timeout=timeout)) as conn:
        conn.request("GET", "/hotspot-detect.html")
        with contextlib.closing(conn.getresponse()) as response:
            if response.status in (301, 302, 303, 307, 308, 511):
                return True
            if response.status != 200:
                return None
            body = response.read(2048).lower()
            if re.search(rb"<body>\s*success\s*</body>", body):
                return False
            return True if b"<html" in body else None


def _tcp(
    host: str, port: int, timeout: float, connect_fn: Callable = socket.create_connection
) -> bool | None:
    try:
        with connect_fn((host, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        # The destination answered, which is evidence of a working path.
        return True
    except TimeoutError:
        return False
    except OSError as exc:
        # An unavailable protocol, local resource failure or denied socket
        # tells us nothing about the target.
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ETIMEDOUT):
            return False
        return None


def _targets(config: Mapping) -> dict:
    targets = {}
    for host, port in (
        *config.get("external_targets", ()),
        (config.get("ping_host"), 443),
        (config.get("ping_host_v6"), 443),
    ):
        if not isinstance(host, str):
            continue
        with contextlib.suppress(ValueError):
            address = ipaddress.ip_address(host)
            targets.setdefault(f"ipv{address.version}", (str(address), port))
    return targets


class ActiveProbes:
    """One shared wall-time budget, including potentially unbounded DNS calls.

    A daemon that outlives a batch cannot publish a late result into the next
    one. Keep at most one outstanding worker per kind across repeated polls.
    """

    def __init__(
        self,
        *,
        resolve_fn: Callable = socket.getaddrinfo,
        connect_fn: Callable = _tcp,
        captive_fn: Callable = captive_check,
    ) -> None:
        self.resolve = resolve_fn
        self.connect = connect_fn
        self.captive = captive_fn
        self.workers: dict[str, threading.Thread] = {}

    def __call__(self, config: Mapping) -> dict:
        timeout = float(config.get("probe_timeout_seconds", 2.0))
        if not math.isfinite(timeout) or timeout <= 0:
            return {}
        deadline = time.monotonic() + min(timeout, 2.0)
        results = {}
        jobs = {"captive_portal": self.captive}
        domain = (config.get("domains") or [config.get("ping_host_name")])[0]
        if domain:

            def dns(_: float) -> bool:
                return bool(self.resolve(domain, None))

            jobs["dns"] = dns
        for family, target in _targets(config).items():
            jobs[family] = lambda budget, pair=target: self.connect(*pair, budget)
        lock = threading.Lock()

        def run(key: str, task: Callable) -> None:
            start = time.monotonic()
            if start >= deadline:
                return
            value = _read(task, deadline - start)
            end = time.monotonic()
            if end <= deadline and isinstance(value, bool):
                with lock:
                    results[key] = value
                    if value and key != "captive_portal":
                        results[key + "_ms"] = round((end - start) * 1000, 2)

        batch = []
        for name, job in jobs.items():
            previous = self.workers.get(name)
            if previous and previous.is_alive():
                continue
            worker = threading.Thread(target=run, args=(name, job), daemon=True)
            worker.start()
            self.workers[name] = worker
            batch.append(worker)
        for worker in batch:
            worker.join(max(0.0, deadline - time.monotonic()))
        with lock:
            return dict(results)

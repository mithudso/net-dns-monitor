"""Opt-in connection checks for specific services, independent of outage policy.

One credential-free HEAD to the selected origin, or one TCP connection.
Do not follow redirects, send cookies, read response bodies or send the
results to reporting services. Connection statistics describe these checks
only. They cannot measure packet loss or media quality inside a video call.
"""

from __future__ import annotations

import contextlib
import errno
import http.client
import ipaddress
import math
import re
import socket
import ssl
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

_PRESETS = {
    "zoom": ("Zoom", "zoom.us"),
    "teams": ("Teams", "teams.microsoft.com"),
    "microsoft365": ("Microsoft 365", "www.office.com"),
    "chatgpt": ("OpenAI API", "api.openai.com"),
    "claude": ("Claude API", "api.anthropic.com"),
}
_LIMIT = 12
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_INVALID = (
    "Use a preset, an HTTPS origin, tcp://host:port or vpn://host:port. Omit credentials and paths."
)


@dataclass(frozen=True)
class Target:
    label: str
    kind: str
    host: str
    port: int


def _target(item: str) -> Target:
    if not isinstance(item, str) or len(item) > 275 or not re.fullmatch(r"[!-~]+", item):
        raise ValueError(_INVALID)
    key = item.lower()
    if key in _PRESETS:
        label, host = _PRESETS[key]
        return Target(label, "https", host, 443)
    if any(c in item for c in "@?#%\\"):
        raise ValueError(_INVALID)
    try:
        url = urlsplit(item)
        host = url.hostname or ""
        port = url.port
    except ValueError:
        raise ValueError(_INVALID) from None
    if (
        url.scheme not in {"https", "tcp", "vpn"}
        or url.path not in {"", "/"}
        or not host
        or len(host) > 253
        or url.netloc.endswith(":")
        or port == 0
        or (port is None and url.scheme != "https")
    ):
        raise ValueError(_INVALID)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not all(_LABEL.fullmatch(part) for part in host.split(".")):
            raise ValueError(_INVALID) from None
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError(_INVALID) from None
    else:
        if address.is_multicast or address.is_unspecified:
            raise ValueError(_INVALID)
    authority = f"[{host}]" if ":" in host else host
    if port:
        authority += f":{port}"
    if authority != url.netloc.lower():
        raise ValueError(_INVALID)
    return Target(authority, url.scheme, host, port or 443)


def validate_checks(items: list[str]) -> None:
    if not isinstance(items, list) or len(items) > _LIMIT:
        raise ValueError(f"Choose a list of up to {_LIMIT} services.")
    seen = set()
    for item in items:
        target = _target(item)
        key = (target.kind, target.host, target.port)
        if key in seen:
            raise ValueError("Choose each service once.")
        seen.add(key)


def _result(ok: bool | None, stage: str, description: str, **data) -> dict:
    return {"ok": ok, "stage": stage, "description": description, **data}


def http_reply(status: int) -> tuple[str, str]:
    """Only the numeric status is trusted. Servers control their reason text."""
    if status in {300, 301, 302, 303, 305, 307, 308}:
        meaning, kind = "Redirect", "redirected"
    elif status in {401, 407}:
        meaning, kind = "Authentication required", "auth"
    elif status == 403:
        meaning, kind = "Access denied", "denied"
    else:
        meaning, kind = "Endpoint replied", "replied"
    return f"HTTP {status} · {meaning}", kind


def check_service(
    target: Target,
    timeout: float,
    *,
    resolve: Callable = socket.getaddrinfo,
    open_socket: Callable = socket.socket,
    tls_context: Callable = ssl.create_default_context,
    connection: Callable = http.client.HTTPSConnection,
    clock: Callable = time.monotonic,
) -> dict:
    """Measure each stage against the same deadline, using the system DNS policy."""
    begin = clock()
    deadline = begin + timeout
    timing = {}
    stage = "DNS"

    def remaining() -> float:
        seconds = deadline - clock()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    def elapsed(start: float) -> float:
        return round(1000 * (clock() - start), 1)

    try:
        addresses = resolve(target.host, target.port, type=socket.SOCK_STREAM)
        timing["dns_ms"] = elapsed(begin)
        if not addresses:
            return _result(False, stage, "No addresses returned", **timing)
        stage = "TCP"
        start = clock()
        with contextlib.ExitStack() as resources:
            for index, (family, kind, proto, _, addr) in enumerate(addresses):
                # Leave time for another address family when the first route is
                # blackholed. A local unsupported-family error may be recoverable.
                budget = remaining() / (len(addresses) - index)
                try:
                    sock = resources.enter_context(open_socket(family, kind, proto))
                    sock.settimeout(budget)
                    sock.connect(addr)
                except OSError:
                    if index == len(addresses) - 1:
                        raise
                else:
                    break
            timing["tcp_ms"] = elapsed(start)
            if target.kind != "https":
                return _result(True, stage, "Connected", **timing)

            stage = "TLS"
            start = clock()
            context = tls_context()
            sock.settimeout(remaining())
            secure = resources.enter_context(context.wrap_socket(sock, server_hostname=target.host))
            timing["tls_ms"] = elapsed(start)

            stage = "HTTP"
            start = clock()
            # Reuse the checked TLS connection. A new lookup would measure a
            # different path and could outlive the original timeout.
            client = resources.enter_context(
                contextlib.closing(connection(target.host, target.port, context=context))
            )
            client.auto_open = 0
            client.sock = secure
            secure.settimeout(remaining())
            client.request("HEAD", "/", headers={"Connection": "close"})
            secure.settimeout(remaining())
            response = resources.enter_context(contextlib.closing(client.getresponse()))
            timing["http_ms"] = elapsed(start)
            timing["status"] = response.status
            if 200 <= response.status < 300:
                return _result(True, stage, f"HTTP {response.status}", **timing)
            if response.status >= 500:
                return _result(False, stage, f"HTTP {response.status} server error", **timing)
            # A redirect or authentication challenge confirms reachability,
            # without demonstrating that a meeting or signed-in API works.
            description, _ = http_reply(response.status)
            return _result(None, stage, description, **timing)
    except socket.gaierror as exc:
        reason = "Name unavailable" if exc.errno == socket.EAI_NONAME else "Lookup failed"
    except ssl.SSLCertVerificationError:
        reason = "Certificate validation failed"
    except ssl.SSLError:
        reason = "Secure connection failed"
    except TimeoutError:
        reason = "Timed out"
    except ConnectionRefusedError:
        reason = "Connection refused"
    except http.client.HTTPException:
        reason = "Invalid HTTP response"
    except OSError as exc:
        if exc.errno not in {
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
            errno.ECONNRESET,
            errno.ETIMEDOUT,
        }:
            return _result(None, stage, "Check unavailable", **timing)
        reason = "Connection failed"
    return _result(False, stage, reason, **timing)


class ServiceMonitor:
    """A shared budget and at most one outstanding worker per endpoint.

    System name lookups can outlive socket deadlines. Delayed results stay
    in the old batch and a stuck lookup cannot accumulate a queue of retries.
    """

    def __init__(self, *, check: Callable = check_service) -> None:
        self._check = check
        self._workers: dict[Target, threading.Thread] = {}
        self._history: dict[tuple[Target, bool], deque] = {}
        self._identities: dict[bool, tuple] = {}
        self._lock = threading.Lock()

    def sample(
        self,
        items: list[str],
        timeout: float = 3.0,
        *,
        vpn_connected: bool | None = None,
        tunnel_default: bool | None = None,
        network_id=None,
        diagnostic: bool = False,
        selected: tuple[str, ...] | None = None,
    ) -> list[dict]:
        validate_checks(items)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Choose a positive service timeout.")
        if not self._lock.acquire(blocking=False):
            return []
        try:
            deadline = time.monotonic() + min(timeout, 10.0)
            targets = [_target(item) for item in items]
            identity = (network_id, vpn_connected, tunnel_default, targets)
            if identity != self._identities.get(diagnostic):
                # VPN state can differ during a manual test. Reset the series
                # being measured without clearing the other series' baselines.
                self._history = {
                    key: series for key, series in self._history.items() if key[1] != diagnostic
                }
                self._identities[diagnostic] = identity
            # A targeted diagnostic shares the in-flight limit and keeps
            # independent statistics. Only configured targets are eligible.
            if diagnostic and selected is not None:
                targets = [t for item, t in zip(items, targets, strict=True) if item in selected]
            return self._batch(targets, deadline, vpn_connected, diagnostic)
        finally:
            self._lock.release()

    def _batch(
        self, targets: list[Target], deadline: float, vpn: bool | None, diagnostic: bool
    ) -> list[dict]:
        self._workers = {t: w for t, w in self._workers.items() if w.is_alive()}
        results: dict[Target, dict] = {}
        batch = []
        lock = threading.Lock()

        def run(target: Target) -> None:
            start = time.monotonic()
            if start >= deadline:
                return
            with lock:
                results[target] = _result(False, "Check", "Timed out")
            try:
                row = dict(self._check(target, deadline - start))
                end = time.monotonic()
                row["elapsed_ms"] = round(1000 * (end - start), 1)
            except Exception:  # noqa: BLE001 - never include exceptions or response text
                row = _result(None, "Check", "Check unavailable")
                end = time.monotonic()
            if end <= deadline:
                with lock:
                    results[target] = row

        for target in targets:
            if target.kind == "vpn" and vpn is not True:
                # A tunnel route alone cannot identify a connected VPN. Never
                # send a private lookup merely because an utun interface exists.
                results[target] = _result(None, "VPN", "Paused · VPN connection unconfirmed")
            elif target in self._workers or len(self._workers) >= _LIMIT:
                results[target] = _result(None, "Check", "Previous check still running")
            elif time.monotonic() < deadline:
                worker = threading.Thread(target=run, args=(target,), daemon=True)
                worker.start()
                self._workers[target] = worker
                batch.append(worker)
        for worker in batch:
            worker.join(max(0.0, deadline - time.monotonic()))
        with lock:
            rows = [
                (target, results.get(target, _result(None, "Check", "No reading")))
                for target in targets
            ]
        return [self._decorate(target, row, diagnostic) for target, row in rows]

    def _decorate(self, target: Target, row: dict, diagnostic: bool) -> dict:
        readings = self._history.setdefault((target, diagnostic), deque(maxlen=20))
        row.update(label=target.label, kind=target.kind)
        reading = row.get("tcp_ms")
        # HTTP 401 and similar responses still have a measured TCP connection.
        if row["ok"] is not None or reading is not None:
            readings.append((reading, row["ok"]))
        parts = [target.label, row["description"]]
        if row["stage"] not in {"Check", "HTTP"}:
            parts[1] = f"{row['stage']} · {parts[1]}"
        if diagnostic:
            parts.insert(0, "Diagnostic")
        for key in ("dns_ms", "tcp_ms", "tls_ms", "http_ms"):
            if key in row:
                parts.append(f"{key[:-3].upper()} {row[key]:g} ms")
        previous = list(readings)
        changes = [
            abs(a - b)
            for (a, _), (b, _) in zip(previous, previous[1:], strict=False)
            if a is not None and b is not None
        ]
        if changes and reading is not None:
            row["jitter_ms"] = round(sum(changes) / len(changes), 1)
            parts.append(f"TCP jitter {row['jitter_ms']:g} ms")
        outcomes = [ok for _, ok in readings if ok is not None]
        if outcomes and row["ok"] is not None:
            row["failed_pct"] = round(100 * outcomes.count(False) / len(outcomes), 1)
            parts.append(f"{outcomes.count(False)}/{len(outcomes)} checks failed")
        row["summary"] = " · ".join(parts)
        return row


def vpn_guidance(
    probe: Mapping,
    rows: list[dict],
    *,
    vpn_connected: bool | None = None,
    tunnel_default: bool | None = None,
) -> str:
    """Offer a differential diagnosis without assuming a tunnel identifies the fault."""
    public = probe.get("external_reachable")
    local = probe.get("internal_reachable")
    dns = probe.get("dns_ok")
    private = [r for r in rows if r.get("kind") == "vpn"]
    if vpn_connected is not True:
        if private:
            return (
                "VPN status unconfirmed. Check the VPN connection before testing private services."
            )
        if tunnel_default:
            return "Default route uses a tunnel. VPN status is unconfirmed."
        return ""
    if local is False and public is False:
        return (
            "Local and internet checks failed. Check the physical link and router before the VPN."
        )
    if public is False and local is True and tunnel_default:
        return "LAN responded but the internet check failed with a tunnel as the default route. Compare VPN routes and upstream access."
    if public is True and dns is True:
        if any(r["stage"] == "DNS" and r["ok"] is False for r in private):
            return "A DNS reference resolved. A VPN name failed. Check split DNS and the internal resolver."
        if any(r["ok"] is False for r in private):
            return "Internet checks passed. Check the private service and its VPN route."
    if public is True and dns is False:
        return (
            "Internet by address works. Compare the VPN resolver settings with your usual network."
        )
    return ""

"""Exercise OS, HTTP and TCP boundaries with fake adapters, never a live network."""

import errno
import threading
from types import SimpleNamespace

import pytest

from netdnsmonitor.performance_probe import (
    ActiveProbes,
    _tcp,
    captive_check,
    channel_load,
    local_context,
    wifi_context,
)


def test_active_batch_uses_only_first_configured_literal_per_family_and_domain():
    called = []

    def resolve(domain, port):
        assert port is None
        called.append(domain)
        return ["synthetic answer"]

    def connect(host, port, timeout):
        assert 0 < timeout <= 2
        called.append((host, port))
        return ":" in host

    probes = ActiveProbes(resolve_fn=resolve, connect_fn=connect, captive_fn=lambda timeout: False)
    result = probes(
        {
            "external_targets": [["invalid.example", 443], ["192.0.2.1", 80], ["192.0.2.2", 443]],
            "ping_host_v6": "2001:db8::1",
            "domains": ["example.test", "second.test"],
            "probe_timeout_seconds": 10,
        }
    )
    assert set(called) == {"example.test", ("192.0.2.1", 80), ("2001:db8::1", 443)}
    assert result["ipv4"] is False and result["ipv6"] is True
    assert result["ipv6_ms"] >= 0 and "ipv4_ms" not in result
    assert result["dns"] is True and result["dns_ms"] >= 0
    assert result["captive_portal"] is False
    assert "example.test" not in str(result)


def test_failed_probe_and_missing_family_are_not_failed_readings():
    def unavailable(*args, **kwargs):
        raise PermissionError("private data")

    probes = ActiveProbes(resolve_fn=unavailable, connect_fn=unavailable, captive_fn=unavailable)
    config = {"ping_host": "192.0.2.3", "ping_host_name": "example.test"}
    assert probes(config) == {}
    assert probes({"probe_timeout_seconds": 0}) == {}
    assert _tcp("192.0.2.1", 443, 1, unavailable) is None

    for failure, expected in [
        (OSError(errno.EMFILE, "resource unavailable"), None),
        (OSError(errno.ENETUNREACH, "no route"), False),
        (TimeoutError(), False),
        (ConnectionRefusedError(), True),
    ]:

        def fail_connect(*args, error=failure, **kwargs):
            raise error

        assert _tcp("192.0.2.1", 443, 1, fail_connect) is expected


def test_late_dns_call_is_bounded_and_does_not_overlap_next_batch():
    started = threading.Event()
    release = threading.Event()
    calls = []

    def slow(domain, port):
        calls.append(domain)
        started.set()
        release.wait(2)
        return ["synthetic answer"]

    probes = ActiveProbes(
        resolve_fn=slow, connect_fn=lambda *args: True, captive_fn=lambda _: False
    )
    config = {"ping_host_name": "example.test", "probe_timeout_seconds": 0.1}
    try:
        first = probes(config)
        assert started.is_set()
        assert "dns" not in first
        second = probes(config)
        assert calls == ["example.test"]
    finally:
        release.set()
        probes.workers["dns"].join(timeout=2)
    assert "dns" not in first and "dns" not in second
    assert probes(config)["dns"] is True


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, b"<HTML><BODY>Success</BODY></HTML>", False),
        (200, b"<html>Sign in</html>", True),
        (200, b"truncated", None),
        (302, b"", True),
        (511, b"", True),
        (500, b"", None),
    ],
)
def test_apple_check_never_follows_redirect_or_saves_response(status, body, expected):
    calls = []

    def connection(host, timeout):
        assert host == "captive.apple.com" and timeout == 0.2
        response = SimpleNamespace(
            status=status, read=lambda n: body[:n], close=lambda: calls.append("close response")
        )
        return SimpleNamespace(
            request=lambda *args: calls.append(args),
            getresponse=lambda: response,
            close=lambda: calls.append("close connection"),
        )

    assert captive_check(0.2, connection) is expected
    assert calls == [("GET", "/hotspot-detect.html"), "close response", "close connection"]


def test_wifi_uses_only_current_access_point_and_channel_cache():
    def beacon(name, channel, busy):
        return SimpleNamespace(
            bssid=lambda: name,
            wlanChannel=lambda: SimpleNamespace(channelNumber=lambda: channel),
            informationElementData=lambda: bytes([1, 1, 42, 11, 5, 0, 0, busy, 0, 0]),
        )

    adapter = SimpleNamespace(
        bssid=lambda: "active",
        ssid=lambda: "test-network",
        rssiValue=lambda: -55,
        noiseMeasurement=lambda: -93,
        wlanChannel=lambda: SimpleNamespace(channelNumber=lambda: 36),
        cachedScanResults=lambda: [
            beacon("other", 36, 255),
            beacon("active", 44, 255),
            beacon("active", 36, 51),
        ],
    )
    result = wifi_context("en0", lambda _: adapter)
    assert result["channel_load_pct"] == 20.0
    assert result["channel"] == 36 and result["rssi_dbm"] == -55 and result["noise_dbm"] == -93
    adapter.bssid = lambda: "<redacted>"
    adapter.ssid = lambda: None
    result = wifi_context("en0", lambda _: adapter)
    assert result["bssid"] is None and result["ssid"] is None
    assert "channel_load_pct" not in result
    assert channel_load(bytes([11, 5, 7])) is None


def test_route_and_cached_gateway_identify_distinct_ethernet_networks():
    gateway = "aa:bb:cc:dd:ee:ff"

    def run(args, **kwargs):
        assert kwargs["timeout"] <= 1
        outputs = {
            "/sbin/route": "gateway: 192.0.2.1\ninterface: en0\n",
            "/usr/sbin/scutil": "* (Disconnected) synthetic",
            "/usr/sbin/arp": f"? (192.0.2.1) at {gateway} on en0 ifscope",
        }
        return SimpleNamespace(returncode=0, stdout=outputs[args[0]])

    first = local_context(run, lambda device: {})
    assert first["vpn_connected"] is None
    gateway = "00:11:22:33:44:55"
    second = local_context(run, lambda device: {})
    assert first["network"] != second["network"]
    gateway = "(incomplete)"
    assert "network" not in local_context(run, lambda device: {})


def test_tunnel_is_independent_of_vpn_state_and_denied_commands():
    def run(args, **kwargs):
        output = "interface: utun4" if args[0] == "/sbin/route" else "* (Connected) service VPN"
        return SimpleNamespace(returncode=0, stdout=output)

    assert local_context(run) == {"tunnel_default": True, "vpn_connected": True}

    def denied(*args, **kwargs):
        raise PermissionError("private details")

    assert local_context(denied) == {"tunnel_default": None, "vpn_connected": None}
    assert wifi_context("en0", denied) == {}

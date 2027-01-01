"""Service checks only talk to injected endpoints and clocks in these tests."""

import socket
import ssl
import threading
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from netdnsmonitor.service_monitor import (
    ServiceMonitor,
    Target,
    check_service,
    validate_checks,
    vpn_guidance,
)


@pytest.mark.parametrize(
    "item",
    [
        "http://insecure.example",
        "https://test:private@example.com",
        "https://test.example/private",
        "https://test.example?private",
        "https://test.example#private",
        "https://test.example:65536",
        "https://test.example:0",
        "https://test.example:",
        "https://test.example./",
        "https://[::1]private",
        "https://[::1",
        "https://bad\n.example",
        "tcp://host",
        "vpn://org.example",
        "tcp://0.0.0.0:99",
        "tcp://[ff02::1]:22",
        "tcp://192.0.2:23",
        "unknown",
        123,
        None,
    ],
)
def test_checked_origin_has_no_credentials_path_or_unintended_scheme(item):
    calls = []
    with pytest.raises(ValueError) as exc:
        ServiceMonitor(check=lambda *_: calls.append(True)).sample(["zoom", item])
    assert not calls
    assert "private" not in str(exc.value)


@pytest.mark.parametrize(
    "items",
    [
        ["teams", "https://teams.microsoft.com/"],
        ["zoom", "Zoom"],
        ["tcp://test.example:80"] * 13,
        "zoom",
    ],
)
def test_validation_rejects_duplicate_and_unbounded_service_lists(items):
    with pytest.raises(ValueError):
        validate_checks(items)


def test_empty_opt_in_and_presets_use_only_the_configured_services():
    seen = []

    def check(target, timeout):
        assert 0 < timeout <= 3
        seen.append(target.host)
        return {"ok": True, "stage": "TCP", "description": "Connected", "tcp_ms": 10.0}

    monitor = ServiceMonitor(check=check)
    assert monitor.sample([]) == []
    assert not seen
    selected = ["zoom", "teams", "microsoft365", "ChatGPT", "claude", "tcp://[::1]:443"]
    results = monitor.sample(selected)
    assert set(seen) == {
        "zoom.us",
        "teams.microsoft.com",
        "www.office.com",
        "api.openai.com",
        "api.anthropic.com",
        "::1",
    }
    assert [r["label"] for r in results] == [
        "Zoom",
        "Teams",
        "Microsoft 365",
        "OpenAI API",
        "Claude API",
        "[::1]:443",
    ]


@pytest.mark.parametrize(
    "code,ok",
    [(200, True), (204, True), (302, None), (401, None), (403, None), (405, None), (503, False)],
)
def test_https_reuses_verified_tls_and_never_follows_or_reads_a_response(code, ok):
    clock = [0.0]
    events = []
    attempts = []
    timeouts = []

    def resolve(host, port, type):
        assert (host, port, type) == ("test.example", 443, socket.SOCK_STREAM)
        clock[0] += 0.010
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("2001:db8::1", port, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", port)),
        ]

    def connect(addr):
        attempts.append(addr[0])
        clock[0] += 0.020
        if len(attempts) == 1:
            raise TimeoutError

    def open_socket(*args):
        return nullcontext(SimpleNamespace(settimeout=timeouts.append, connect=connect))

    tls = SimpleNamespace(settimeout=timeouts.append)

    def wrap(sock, server_hostname):
        assert server_hostname == "test.example"
        clock[0] += 0.030
        return nullcontext(tls)

    def request(method, path, headers):
        assert client.sock is tls
        assert client.auto_open == 0
        events.append((method, path, headers))
        clock[0] += 0.040

    def response():
        return SimpleNamespace(status=code, close=lambda: events.append("response closed"))

    client = SimpleNamespace(
        request=request, getresponse=response, close=lambda: events.append("closed")
    )
    context = SimpleNamespace(wrap_socket=wrap)

    def connection(host, port, **kwargs):
        assert kwargs["context"] is context
        return client

    row = check_service(
        Target("Test", "https", "test.example", 443),
        1.0,
        resolve=resolve,
        open_socket=open_socket,
        tls_context=lambda: context,
        connection=connection,
        clock=lambda: clock[0],
    )
    assert row["ok"] is ok
    assert row["status"] == code
    assert row["stage"] == "HTTP"
    assert [row[field] for field in ("dns_ms", "tcp_ms", "tls_ms", "http_ms")] == [10, 40, 30, 40]
    assert attempts == ["2001:db8::1", "192.0.2.1"]
    assert timeouts == pytest.approx([0.495, 0.970, 0.950, 0.920, 0.880])
    assert events == [("HEAD", "/", {"Connection": "close"}), "response closed", "closed"]


def _addresses(*_, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.2", 443))]


@pytest.mark.parametrize("refused", [True, False])
def test_tcp_service_requires_a_listener_and_never_starts_tls(refused):
    def connect(addr):
        if refused:
            raise ConnectionRefusedError("private")

    sock = SimpleNamespace(connect=connect, settimeout=lambda _: None)
    result = check_service(
        Target("Test", "tcp", "server.example", 443),
        1,
        resolve=_addresses,
        open_socket=lambda *_: nullcontext(sock),
        tls_context=lambda: pytest.fail("TCP check attempted TLS"),
    )
    assert result["stage"] == "TCP"
    assert result["ok"] is not refused
    assert "private" not in str(result)


def test_bad_tls_certificate_is_a_service_failure_without_leaking_the_error():
    def broken(*args, **kwargs):
        raise ssl.SSLCertVerificationError("private")

    sock = SimpleNamespace(connect=lambda _: None, settimeout=lambda _: None)
    result = check_service(
        Target("Test", "https", "secure.example", 443),
        1,
        resolve=_addresses,
        open_socket=lambda *_: nullcontext(sock),
        tls_context=lambda: SimpleNamespace(wrap_socket=broken),
        connection=lambda *_: pytest.fail("sent a request before verifying TLS"),
    )
    assert result["ok"] is False
    assert result["stage"] == "TLS"
    assert "private" not in str(result)


def test_dns_failure_cannot_start_tcp_or_expose_operating_system_text():
    def resolve(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "private")

    result = check_service(
        Target("Test", "https", "dns.example", 443),
        1,
        resolve=resolve,
        open_socket=lambda *_: pytest.fail("TCP after DNS failure"),
    )
    assert result["ok"] is False and result["stage"] == "DNS"
    assert "private" not in str(result)


def test_deadline_caps_wave_and_late_worker_cannot_overwrite_or_duplicate():
    release = threading.Event()
    done = threading.Event()
    entered = []

    def check(target, timeout):
        entered.append(target.label)
        if target.label == "Zoom":
            release.wait(2)
            done.set()
        return {"ok": True, "stage": "TCP", "description": "Connected", "tcp_ms": 8}

    monitor = ServiceMonitor(check=check)
    try:
        result = monitor.sample(["zoom", "teams"], timeout=0.1)
        assert [r["ok"] for r in result] == [False, True]
        assert "Timed out" in result[0]["summary"]
        second = monitor.sample(["zoom"])
        assert second[0]["ok"] is None
        assert "Previous" in second[0]["summary"]
        assert entered.count("Zoom") == 1
    finally:
        release.set()
    assert done.wait(2)
    assert result[0]["ok"] is False


def test_service_stats_partition_by_network_and_exclude_no_readings():
    observations = iter([10, 30, False, None, 50])

    def check(target, timeout):
        ms = next(observations)
        if ms is None:
            raise RuntimeError("private")
        if ms is False:
            return {"ok": False, "stage": "TCP", "description": "Timed out"}
        return {"ok": True, "stage": "TCP", "description": "Connected", "tcp_ms": ms}

    monitor = ServiceMonitor(check=check)
    rows = [monitor.sample(["zoom"], network_id=net)[0] for net in ["A"] * 4 + ["B"]]
    assert rows[1]["jitter_ms"] == 20
    assert rows[2]["failed_pct"] == 33.3
    assert rows[3]["ok"] is None and "private" not in str(rows)
    assert rows[4]["failed_pct"] == 0
    assert "jitter_ms" not in rows[4]


@pytest.mark.parametrize("status", [None, False])
def test_tunnel_alone_does_not_authorize_private_name_lookups(status):
    monitor = ServiceMonitor(check=lambda *_: pytest.fail("private lookup without VPN"))
    rows = monitor.sample(["vpn://private.example:443"], vpn_connected=status, tunnel_default=True)
    assert rows[0]["ok"] is None
    assert "VPN status unconfirmed" in vpn_guidance({}, rows, vpn_connected=status)


@pytest.mark.parametrize(
    "external,local,dns,stage,hint",
    [
        (True, True, True, "DNS", "split DNS"),
        (True, True, True, "TCP", "private service"),
        (False, True, True, "TCP", "VPN routes"),
        (False, False, False, "TCP", "physical link"),
        (True, None, False, "DNS", "VPN resolver"),
    ],
)
def test_differential_vpn_guidance_uses_the_observed_stage(external, local, dns, stage, hint):
    monitor = ServiceMonitor(
        check=lambda *_: {"ok": False, "stage": stage, "description": "Failed"}
    )
    rows = monitor.sample(["vpn://private.example:443"], vpn_connected=True)
    assert rows[0]["stage"] == stage
    probe = {"external_reachable": external, "internal_reachable": local, "dns_ok": dns}
    message = vpn_guidance(probe, rows, vpn_connected=True, tunnel_default=True)
    assert hint in message and "private.example" not in message

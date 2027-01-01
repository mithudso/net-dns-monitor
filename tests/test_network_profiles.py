"""Network recognition, isolation, onboarding and persisted repair budgets."""

import ipaddress
import os

import pytest

from netdnsmonitor import distribution
from netdnsmonitor.app import NetDnsMonitorApp
from netdnsmonitor.config import DEFAULT_CONFIG, ConfigError, load_config, validate_config
from netdnsmonitor.ladder import NETWORK_LADDER
from netdnsmonitor.network_profiles import NetworkProfiles, network_context
from netdnsmonitor.profile_state import AttemptLedger


def _context():
    return dict(
        identity=("en0", "My radio", "00:12:34:56:78:90"),
        gateway="192.168.0.1",
        dns=["192.168.0.10"],
        subnet=ipaddress.IPv4Network("192.168.0.0/24"),
    )


def _new(context, *, edition="", **cfg):
    return NetworkProfiles(
        DEFAULT_CONFIG | cfg,
        distribution.detect({distribution.OVERRIDE_ENV: edition}),
        read=lambda: context,
    )


def test_network_context_uses_current_link_not_common_gateway_or_tunnel_alone():
    data = {
        "Global/IPv4": {
            "PrimaryInterface": "en0",
            "PrimaryService": "network-id",
            "Router": "172.16.0.1",
        },
        "Global/DNS": {"ServerAddresses": ["1.1.1.1"]},
        "Interface/en0/IPv4": {"SubnetMasks": ["255.255.255.0"], "Addresses": ["172.16.0.5"]},
    }

    def read(key):
        return data.get(key, {})

    assert network_context(read) == {}
    data["Interface/en0/IPv4"]["NetworkSignature"] = "IPv4.RouterHardwareAddress=ba:98:76:54:32:10"
    physical = network_context(read)
    assert physical["dns"] == ["1.1.1.1"]
    assert physical["subnet"].broadcast_address == ipaddress.IPv4Address("172.16.0.255")
    data["Global/IPv4"]["PrimaryInterface"] = "utun3"
    assert network_context(read) == {}
    data["PhysicalIPv4"] = ["en0"]
    tunnel = network_context(read)
    assert tunnel["kind"] == "VPN" and tunnel["identity"] != physical["identity"]
    assert not tunnel["subnet"]
    data["PhysicalIPv4"] = ["en0", "en7"]
    assert network_context(read) == {}


def test_first_run_opt_in_is_per_network_and_survives_restart(tmp_path):
    ctx = _context()
    cfg = dict(
        profile_label="Home",
        peer_discovery_enabled=True,
        service_checks=["teams"],
        recovery_mode="assist",
        failover_backup_service="Mobile",
    )
    p = _new(ctx, **cfg)
    assert not p.can_share()
    p.refresh()
    assert p.key and not p.can_share() and not p.can_check_services()
    assert "Trust" in p.choose("choose_automatic", p.key)
    assert "Trusted" in p.choose("profile_trust", p.key)
    assert p.can_share() and p.can_check_services()
    assert p.permits_peer(p.key, "192.168.0.255")
    assert not p.permits_peer(p.key, "172.16.0.2")
    assert not p.permits_peer("previous", "192.168.0.2")
    p.observe(True, dict(rtt_ms=12, jitter_ms=1, loss_pct=0, dns_ms=15), ("other-mac",))
    p.observe(False, dict(rtt_ms=200))
    p.observe(None, {})
    assert "Home" in p.summary() and "Mobile" in p.summary()
    assert "1/2 checks passed" in p.summary() and "12 ms latency" in p.summary()
    assert "1 signed peers" in p.summary()
    assert p.path.stat().st_mode & 0o077 == 0
    raw = p.path.read_text()
    for private in ("192.168", "My radio", "00:12:34", "other-mac"):
        assert private not in raw
    original = p.key
    p.choose("choose_resilient", p.key)
    p = _new(ctx, **cfg)
    p.refresh()
    assert p.key == original and p.profile["mode"] == "resilient"
    ctx["identity"] = "Cafe"
    assert not p.can_share() and not p.can_check_services()
    assert "changed" in p.choose("profile_trust", original)
    p.refresh()
    assert not p.trusted and p.key != original
    assert not p.profile.get("backup")
    ctx.update(_context())
    p.refresh()
    assert p.trusted and p.key == original
    p.choose("profile_private", p.key)
    assert not p.trusted and not p.can_share()


@pytest.mark.parametrize("field", ["gateway", "dns"])
def test_changed_network_expectations_require_review(field):
    ctx = _context()
    p = _new(ctx, peer_discovery_enabled=True)
    p.refresh()
    p.choose("profile_trust", p.key)
    ctx[field] = "different"
    assert not p.can_share()
    p.refresh()
    assert not p.trusted and field in p.summary()
    p.choose("profile_trust", p.key)
    assert p.can_share()


def test_free_cannot_enable_repairs_and_store_cannot_inspect_network():
    p = _new(_context(), edition=distribution.FREE, recovery_mode="automatic")
    p.refresh()
    p.choose("profile_trust", p.key)
    p.choose("choose_automatic", p.key)
    assert p.profile["mode"] == "observe"
    store = _new(_context(), edition=distribution.APP_STORE, service_checks=["zoom"])
    store.read = lambda: pytest.fail("Store build may not inspect connection details")
    store.refresh()
    assert store.key is None and not store.can_share() and store.can_check_services()


def test_trust_is_rechecked_before_attempts(tmp_path):
    app = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    p = app.profiles
    policy = app.state_machine.policy
    ctx = _context()
    p.read = lambda: ctx
    p.refresh()
    assert policy.mode == "observe" and not app.config["peer_discovery_enabled"]
    p.choose("profile_trust", p.key)
    p.choose("choose_resilient", p.key)
    assert policy.allow_failback()
    repair = next(
        s for s in NETWORK_LADDER if s.kind != "check" and s.name != "toggle_network_service"
    )
    assert policy.hold(repair, "network") is None
    ctx["identity"] = "different"
    assert not policy.allow_failback()
    assert "trust" in policy.hold(repair, "network")
    p.refresh()
    assert policy.mode == "observe"
    ctx.update(_context())
    p.refresh()
    assert "cooling" in policy.hold(repair, "network")
    p.path.write_text("{broken")
    p.refresh()
    assert not p.trusted and "unavailable" in p.summary()
    assert p.path.read_text() == "{broken"


def test_attempts_survive_relaunch_and_clock_regression(tmp_path):
    now = [10000]

    def ledger():
        return AttemptLedger(tmp_path, clock=lambda: now[0])

    assert ledger().reserve("x", 1, 7200) is None
    assert "budget" in ledger().reserve("y", 1, 7200)
    now[0] -= 1
    assert "backwards" in ledger().reserve("y", 1, 7200)
    now[0] = 13600
    assert "cooling" in ledger().reserve("x", 1, 7200)
    now[0] = 17200
    assert ledger().reserve("x", 1, 7200) is None
    ledger().path.write_text("[]")
    assert "cannot" in ledger().reserve("y", 1, 7200)
    ledger().path.unlink()
    target = tmp_path / "foreign"
    target.write_text("unrelated")
    os.symlink(target, ledger().path)
    assert "cannot" in ledger().reserve("y", 1, 7200)
    assert target.read_text() == "unrelated"


@pytest.mark.parametrize(
    "values",
    [
        {"service_checks": "zoom"},
        {"service_checks": ["https://test.com/secrets"]},
        {"dns_controls": ["not valid"]},
        {"dns_controls": ["foo.com"] * 9},
        {"profile_label": "two\nlines"},
        {"menu_sparkline": "true"},
    ],
)
def test_reject_invalid_settings(values):
    with pytest.raises(ConfigError):
        validate_config(values)


def test_preserve_explicit_legacy_targets_and_policy(tmp_path):
    cfg = tmp_path / "config"
    assert len(load_config(str(cfg))["dns_controls"]) == 2
    cfg.write_text(
        "domains: [work.example]\nrecovery_mode: automatic\npeer_discovery_enabled: true\n"
    )
    data = load_config(str(cfg))
    assert data["dns_controls"] == []
    assert data["recovery_mode"] == "automatic"
    assert data["peer_discovery_enabled"] is True

"""Offline comparisons. Synthetic identities, measurements and private storage only."""

import json
import math
import stat
from pathlib import Path

import pytest

from netdnsmonitor import distribution
from netdnsmonitor.performance import MAX_AGE, MAX_NETWORKS, MIN_SAMPLES, WINDOW, PerformanceMonitor


class Fixture:
    def __init__(self, path: Path | None = None, **kwargs):
        self.now = 1_000_000
        self.config = {"performance_enabled": True}
        self.probe = {"dns_ok": True, "external_reachable": True, "dns_ms": 5}
        self.ping = {"rtt_ms": 10, "loss_pct": 0, "down_bps": 30_000, "up_bps": 0}
        self.context = {"network": "Private Wi-Fi", "bssid": "private-AP"}
        self.active = {}
        self.monitor = PerformanceMonitor(
            path,
            clock=lambda: self.now,
            local_fn=lambda: self.context,
            active_fn=lambda cfg: self.active,
            **kwargs,
        )

    def sample(self, advance=30, **ping):
        self.now += advance
        return self.monitor.sample(
            {"at": self.now, **self.ping, **ping},
            self.probe,
            self.config,
            capabilities=distribution.detect({}),
        )

    def learn(self, n=MIN_SAMPLES):
        for _ in range(n):
            self.sample()


def test_explicit_opt_in_and_store_gates(tmp_path):
    path = tmp_path / "observations.json"

    def unexpected(*args):
        pytest.fail("unapproved measurement")

    monitor = PerformanceMonitor(path, active_fn=unexpected, local_fn=unexpected)
    assert monitor.sample({}, {}, {"performance_active_probes": True})["status"] == "disabled"
    config = {"performance_enabled": True}
    caps = distribution.detect({"APP_SANDBOX_CONTAINER_ID": "sandbox"})
    snap = monitor.sample(None, None, config, capabilities=caps)
    assert snap["metrics"]["vpn_connected"] is None
    assert snap["status"] == "unavailable"
    assert "App Store" in str(snap["diagnostics"])
    assert not path.exists()


def test_rolling_baselines_and_confirmed_warning_edge():
    f = Fixture()
    f.learn()
    first = f.sample(rtt_ms=125, loss_pct=25)
    assert first["baseline"]["rtt_ms"] == 10
    assert first["baseline"]["dns_ms"] == 5
    assert first["baseline"]["loss_pct"] == 0
    assert first["baseline"]["down_bps"] == 30_000
    assert first["status"] == "watch" and not first["alert"]
    confirmed = f.sample(rtt_ms=125, loss_pct=25)
    assert "RTT" in confirmed["alert"] and "Loss" in confirmed["alert"]
    assert not f.sample(rtt_ms=125, loss_pct=25)["alert"]
    for _ in range(WINDOW):
        last = f.sample(rtt_ms=14, down_bps=800_000)
    assert not last["warnings"]
    assert last["baseline"]["rtt_ms"] == 14
    assert last["baseline"]["down_bps"] == 800_000
    assert not f.sample(loss_pct=15)["alert"]
    assert f.sample(loss_pct=17)["alert"]


def test_observed_load_and_jitter_require_comparable_samples():
    f = Fixture()
    f.learn(9)
    snap = f.sample(rtt_ms=110, up_bps=4_000_000)
    assert snap["metrics"]["jitter_ms"] == pytest.approx(100 / 6, abs=0.01)
    assert snap["metrics"]["loaded_delay_ms"] == 100
    assert "possible bufferbloat" in snap["summary"]
    assert "Jitter" in snap["summary"]
    assert f.sample(rtt_ms=110, up_bps=None)["metrics"]["loaded_delay_ms"] is None
    assert f.sample(rtt_ms=None)["metrics"]["jitter_ms"] is None
    assert f.sample()["metrics"]["jitter_ms"] is None
    assert f.sample(advance=500)["metrics"]["jitter_ms"] is None
    assert f.sample(rtt_ms=110, down_bps=0, up_bps=0)["metrics"]["loaded_delay_ms"] is None


def test_dns_baseline_and_performance_switches():
    f = Fixture()
    f.config["performance_active_probes"] = True
    f.active = {
        "dns": True,
        "dns_ms": 12,
        "ipv4": False,
        "ipv6": True,
        "ipv6_ms": 32,
        "captive_portal": True,
    }
    f.learn()
    f.active["dns_ms"] = 185
    snap = f.sample()
    assert snap["baseline"]["dns_ms"] == 12
    assert "DNS" in snap["summary"]
    assert "Only one target answered" in str(snap["diagnostics"])
    assert "Possible captive portal" in str(snap["diagnostics"])
    assert snap["metrics"]["ipv4_ms"] is None
    assert snap["metrics"]["ipv6_ms"] == 32
    f.config["performance_baseline_dns"] = False
    f.config["performance_baseline_throughput"] = False
    snap = f.sample(up_bps=9e6, rtt_ms=155)
    assert "dns_ms" not in snap["baseline"]
    assert "up_bps" not in snap["baseline"]
    assert snap["metrics"]["loaded_delay_ms"] is None
    f.config.update(performance_baseline_rtt=False, performance_baseline_loss=False)
    snap = f.sample(rtt_ms=999, loss_pct=99)
    assert snap["baseline"] == {} and snap["alert"] is None


def test_stale_duplicate_missing_and_unusable_readings_are_unknown():
    f = Fixture()
    f.learn()
    f.probe["dns_ok"] = None
    first = f.sample(rtt_ms=100)
    assert first["warnings"] and not first["alert"]
    assert first["metrics"]["dns_ms"] is None
    for timestamp in (f.now, f.now - 10_000, f.now + 60, None):
        stale = f.sample(advance=0, at=timestamp, rtt_ms=100)
        assert stale["metrics"]["rtt_ms"] is None and not stale["alert"]
    invalid = f.sample(rtt_ms=math.nan, loss_pct=101, up_bps=-1, down_bps=True)
    for key in ("rtt_ms", "loss_pct", "up_bps", "down_bps", "load_bps"):
        assert invalid["metrics"][key] is None
    json.dumps(invalid, allow_nan=False)


def test_more_sensitive_and_low_sensitivity_thresholds():
    f = Fixture()
    f.learn()
    f.config["performance_sensitivity"] = 0.5
    assert not f.sample(rtt_ms=25)["warnings"]
    f.config["performance_sensitivity"] = 2
    assert any("RTT" in reason for reason in f.sample(rtt_ms=25)["warnings"])


def test_identity_separation_roaming_and_radio_units():
    f = Fixture()
    f.context.update(rssi_dbm=-78, noise_dbm=-92, channel=11, channel_load_pct=85)
    f.learn()
    f.context["bssid"] = "new-private-AP"
    snap = f.sample()
    assert snap["metrics"]["roamed"] is True
    assert snap["metrics"]["snr_db"] == 14
    assert "busy" in str(snap["diagnostics"])
    assert "weak" in str(snap["diagnostics"])
    assert "new-private-AP" not in str(snap)
    f.context.update(network="other network", bssid="third", noise_dbm=0, rssi_dbm=0)
    new = f.sample(rtt_ms=300)
    assert new["baseline"] == {} and not new["warnings"]
    for key in ("roamed", "snr_db", "rssi_dbm", "noise_dbm", "jitter_ms"):
        assert new["metrics"][key] is None
    f.context = {"network": "Private Wi-Fi"}
    assert f.sample()["baseline"]["rtt_ms"] == 10


def test_outages_do_not_generate_performance_alerts_or_train_rtt():
    f = Fixture()
    f.learn()
    for _ in range(WINDOW):
        assert not f.sample(rtt_ms=250, down=True)["alert"]
    assert f.sample()["baseline"]["rtt_ms"] == 10


def test_storage_private_bounded_anonymous_and_reusable(tmp_path):
    path = tmp_path / "private" / "performance.json"
    f = Fixture(path)
    f.learn(WINDOW + 3)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_text()
    assert "Private Wi-Fi" not in raw and "private-AP" not in raw
    (record,) = json.loads(raw)["networks"].values()
    assert len(record["rtt_ms"]) == WINDOW
    restored = Fixture(path)
    restored.now = f.now
    assert restored.sample()["baseline"]["rtt_ms"] == 10
    for i in range(MAX_NETWORKS + 2):
        restored.context = {"network": str(i)}
        restored.sample()
    assert len(json.loads(path.read_text())["networks"]) == MAX_NETWORKS
    assert not restored.sample(advance=MAX_AGE + 1)["baseline"]
    assert len(json.loads(path.read_text())["networks"]) == 1


@pytest.mark.parametrize("failure", ["malformed", "shared", "link", "oversized"])
def test_untrusted_existing_history_preserved(tmp_path, failure):
    path = tmp_path / "performance.json"
    original = tmp_path / "other"
    original.write_text("not a history")
    if failure == "link":
        path.symlink_to(original)
    elif failure == "oversized":
        path.write_bytes(b"!" * 300_000)
        path.chmod(0o600)
    else:
        path.write_text("not a history")
        path.chmod(0o644 if failure == "shared" else 0o600)
    before = path.read_bytes()
    f = Fixture(path)
    f.learn()
    result = f.sample()
    assert "memory only" in str(result["diagnostics"])
    assert result["baseline"]["rtt_ms"] == 10
    assert path.read_bytes() == before
    assert original.read_text() == "not a history"


def test_full_disk_and_unavailable_context_never_disclose_details(tmp_path):
    def fail(*args):
        raise OSError("private details")

    f = Fixture(tmp_path / "history.json", writer=fail)
    assert "memory only" in str(f.sample()["diagnostics"])
    f.monitor.local = fail
    f.monitor.active = fail
    f.config["performance_active_probes"] = True
    result = f.sample()
    assert "private details" not in str(result)
    assert result["metrics"]["ipv4"] is None and result["metrics"]["captive_portal"] is None
    assert result["status"] == "unavailable" and not result["baseline"]


def test_rising_delay_warns_before_outlier_and_requires_confirmation():
    f = Fixture()
    f.learn(8)
    for rtt in (11, 15, 19):
        assert not f.sample(rtt_ms=rtt)["warnings"]
    rising = f.sample(rtt_ms=23)
    assert "Rising RTT" in rising["summary"] and not rising["alert"]
    assert "Rising RTT" in f.sample(rtt_ms=27)["alert"]
    f.sample(rtt_ms=None)
    assert not f.sample(rtt_ms=24)["warnings"]


def test_switch_does_not_carry_loss_window_or_first_counter_delta():
    f = Fixture()
    f.sample()
    f.context["network"] = "other"
    snapshot = f.sample(loss_pct=85, down_bps=7e9)
    assert snapshot["metrics"]["loss_pct"] is None
    assert snapshot["metrics"]["load_bps"] is None
    assert f.sample(loss_pct=20)["metrics"]["loss_pct"] is None
    assert f.sample(loss_pct=0)["metrics"]["loss_pct"] == 0


def test_no_training_or_performance_alert_during_external_outage():
    f = Fixture()
    f.learn()
    f.probe["external_reachable"] = False
    for _ in range(WINDOW):
        result = f.sample(loss_pct=100)
        assert not result["warnings"] and not result["alert"]
    f.probe["external_reachable"] = True
    assert f.sample()["baseline"]["loss_pct"] == 0

"""Exercise setup and targeted profile checks without touching the network."""

from dataclasses import replace
from types import SimpleNamespace

import AppKit
import pytest

from netdnsmonitor import distribution
from netdnsmonitor.service_monitor import ServiceMonitor
from tests.test_application_health import click, conflict
from tests.test_application_health import owner as owner
from tests.test_incident_evidence import review


def configure(owner, *profiles):
    owner.config.update(
        monitoring_profiles=list(profiles),
        domains=["private.work"],
        control_domain="control.test",
        dns_controls=[],
    )
    owner._refresh_privilege_status = lambda: None
    owner.setup_probe = lambda: dict(
        external_reachable=True,
        dns_ok=True,
        dns_details={"private.work": "resolved", "control.test": "resolved"},
    )
    owner.reliability.first_run = True
    owner.reliability.refresh(owner, force=True)
    return owner._dashboard.pages


def test_partial_setup_shows_configured_names_without_claiming_success(owner):
    pages = configure(owner)
    owner.setup_probe = lambda: dict(
        external_reachable=True,
        dns_ok=True,
        dns_notice="DNS partly available",
        dns_details={
            "private.work": "timeout",
            "control.test": "resolved",
            "learned.test": "timeout",
        },
    )
    click(owner, "setup_check")
    text = pages.setup.stringValue()
    assert "Setup check complete" in text and "Both checks passed" not in text
    assert "DNS partly available" in text
    assert "private.work · timeout" in text and "control.test · resolved" in text
    assert "learned.test" not in text
    assert owner.reliability.setup_result.passed is False
    assert owner.state_machine.last_probe["dns_ok"] is True


def test_missing_lookup_never_passes_even_without_notice(owner):
    pages = configure(owner)
    owner.setup_probe = lambda: dict(
        external_reachable=True, dns_ok=True, dns_details={"control.test": "resolved"}
    )
    click(owner, "setup_check")
    assert "private.work · not checked" in pages.setup.stringValue()
    assert "Both checks passed" not in pages.setup.stringValue()


@pytest.mark.parametrize(
    "change",
    ["network", "gateway", "dns", "targets", "power", "roam", "generation", "age", "clock"],
)
def test_setup_success_expires(owner, change):
    pages = configure(owner)
    ctrl = owner.reliability
    owner.profiles._details = {"gateway": "a", "dns": "b"}
    click(owner, "setup_check")
    assert "Both checks passed" in pages.setup.stringValue()
    if change == "network":
        owner.profiles.key = "hotel"
    elif change in ("gateway", "dns"):
        owner.profiles._details[change] = "different"
    elif change == "targets":
        owner.config["domains"].append("new.test")
    elif change == "power":
        ctrl.activity.awake = False
    elif change == "roam":
        ctrl.activity.last_roam = 123
    elif change == "generation":
        ctrl.activity.invalidate_services()
    else:
        offset = 1000 if change == "clock" else -1000
        ctrl.setup_result = replace(ctrl.setup_result, at=ctrl.setup_result.at + offset)
    ctrl.refresh(owner)
    text = pages.setup.stringValue()
    assert "Both checks passed" not in text and "Setup check expired" in text
    assert "Setup check complete" not in text and "Internet Passed" not in text
    assert not ctrl.setup_result


def test_setup_saved_targets_require_restart_and_never_test_old_ones(owner):
    pages = configure(owner)
    click(owner, "setup_check")
    owner._apply_live_config(dict(owner.config, domains=["different.test"]))
    owner.reliability.refresh(owner)
    assert not pages.buttons["setup_check"].isEnabled()
    assert "Restart" in pages.setup.stringValue()
    owner.setup_probe = lambda: pytest.fail("old settings")
    owner.reliability.handle(owner, "setup_check")
    assert "Both checks passed" not in pages.setup.stringValue()


def test_setup_drops_late_result_and_disables_button_while_busy(owner):
    pages = configure(owner)
    ctrl = owner.reliability
    ctrl.handle(owner, "setup_check")
    ctrl.refresh(owner)
    assert not pages.buttons["setup_check"].isEnabled()
    ctrl.handle(owner, "setup_check")
    assert ctrl.results.qsize() == 1
    owner.profiles.key = "hotel"
    ctrl.drain(owner)
    ctrl.refresh(owner)
    assert pages.buttons["setup_check"].isEnabled()
    assert "Setup check expired" in pages.setup.stringValue()
    assert not ctrl.setup_result


def test_profile_click_only_checks_requested_dependencies_and_preserves_scheduled_state(
    owner, monkeypatch
):
    pages = configure(owner, "Work=teams+dns", "Video calls=zoom")
    conflict(owner)
    activity = owner.reliability.activity
    checks = []
    normal = list(activity.services)
    streaks = dict(activity.timeline.streaks)
    owner.setup_probe = lambda: pytest.fail("broad setup probe")
    owner.profile_probe = lambda _: pytest.fail("no path requested")
    monkeypatch.setattr("netdnsmonitor.performance_probe.local_context", lambda: {})

    def check(target, timeout):
        checks.append(target.label)
        return dict(ok=True, stage="HTTP", description="HTTP 200")

    activity.service_monitor = ServiceMonitor(check=check)
    button = pages.buttons["test_profile_1"]
    assert not button.isHidden()
    assert button.title() == button.accessibilityLabel() == "Test Video calls"
    assert button.toolTip()
    assert pages.buttons["test_profile_2"].isHidden()
    click(owner, "test_profile_1")
    assert checks == ["Zoom"]
    text = pages.retest.stringValue()
    assert "Video calls · Selected checks passed" in text and "Zoom · Passed → Passed" in text
    assert not any(word in text for word in ["DNS", "Teams", "Internet"])
    assert activity.timeline.streaks == streaks and activity.services == normal
    assert not pages.buttons["view_incident"].isHidden()
    assert activity.timeline.recent[-1].sample_kind == "diagnostic"
    assert not owner.forensic.episode
    for width in (560, 940):
        owner._dashboard.window.setContentSize_((width, 500))
        assert AppKit.NSContainsRect(pages.overview.bounds(), button.frame())


@pytest.mark.parametrize("key", ["internet", "dns"])
def test_profile_path_uses_only_requested_targets_and_redacts_history(owner, monkeypatch, key):
    pages = configure(owner, f"Secret={key}")
    owner.setup_probe = lambda: pytest.fail("broad setup probe")
    calls = []

    def mock_probe(**options):
        calls.append(options)
        if key == "dns":
            return lambda: dict(
                dns_ok=True,
                dns_notice="DNS partly available",
                dns_details={"private.work": "timeout", "control.test": "resolved"},
            )
        return lambda: dict(external_reachable=False)

    monkeypatch.setattr("netdnsmonitor.app.make_prober", mock_probe)
    click(owner, "test_profile_0")
    assert len(calls) == 1 and not calls[0]["internal_targets"]
    assert bool(calls[0]["external_targets"]) == (key == "internet")
    assert calls[0]["domains"] == (["private.work", "control.test"] if key == "dns" else [])
    assert calls[0]["resolve_fn"] is owner._setup_resolver
    text = pages.retest.stringValue()
    assert "Secret · Needs attention" in text
    if key == "dns":
        assert "private.work · not checked → timeout" in text and "Internet" not in text
    else:
        assert "Internet passed → failed" in text and "DNS" not in text
    activity = owner.reliability.activity
    _, stamp, _ = activity.retest
    preview = review(activity.log, stamp)["preview"]
    assert ("Name 1" if key == "dns" else "Internet") in preview
    for private in ("Secret", "private.work", "control.test"):
        assert private not in preview and private.encode() not in activity.log.path.read_bytes()


def test_disabled_untrusted_and_unavailable_dependencies_are_named_and_not_run(owner, monkeypatch):
    pages = configure(owner, "Work=teams+chatgpt+vpn")
    owner.capabilities = distribution.detect({"NETDNS_DISTRIBUTION": "appstore"})
    owner.profiles.can_check_services = lambda: False
    activity = owner.reliability.activity
    activity.service_monitor = SimpleNamespace(sample=lambda *_a, **_kw: pytest.fail("blocked"))
    owner.profile_probe = lambda _: pytest.fail("no path requested")
    monkeypatch.setattr(
        "netdnsmonitor.performance_probe.local_context", lambda: pytest.fail("store")
    )
    click(owner, "test_profile_0")
    text = pages.retest.stringValue()
    assert "Work · Incomplete" in text
    assert "Teams skipped · checks paused on this network" in text
    assert "skipped · not selected in Settings" in text
    assert "VPN unmeasured · unavailable in this edition" in text
    assert not any(event.name == "Test again" for event in activity.timeline.recent)


def test_profile_rechecks_request_after_probe_and_before_requesting_endpoints(owner):
    pages = configure(owner, "Work=teams+dns")
    ctrl = owner.reliability
    ctrl.activity.service_monitor = SimpleNamespace(
        sample=lambda *_a, **_kw: pytest.fail("stale profile")
    )

    def edited(_keys):
        owner.config["monitoring_profiles"] = ["Other=zoom"]
        return {"dns_ok": True}

    owner.profile_probe = edited
    ctrl.handle(owner, "test_profile_0")
    ctrl.refresh(owner)
    assert not pages.buttons["test_profile_0"].isEnabled()
    ctrl.drain(owner)
    ctrl.refresh(owner)
    assert not ctrl.activity.retest
    assert pages.buttons["test_profile_0"].title() == "Test Other"


def test_old_button_does_not_run_edited_group_and_old_result_cannot_return(owner):
    pages = configure(owner, "Work=dns")
    ctrl = owner.reliability
    owner.profile_probe = lambda _: {"dns_ok": False}
    click(owner, "test_profile_0")
    assert "Work · Needs attention" in pages.retest.stringValue()
    owner.profile_probe = lambda _: pytest.fail("stale button")
    owner._apply_live_config(dict(owner.config, monitoring_profiles=["Work=internet"]))
    ctrl.handle(owner, "test_profile_0")
    assert not ctrl.running
    ctrl.refresh(owner)
    assert not ctrl.activity.retest
    owner._apply_live_config(dict(owner.config, monitoring_profiles=["Work=dns"]))
    ctrl.refresh(owner)
    assert pages.retest.isHidden()


def test_manual_vpn_change_does_not_reset_scheduled_service_statistics():
    results = iter([False, True, True])

    def check(_target, timeout):
        return dict(ok=next(results), stage="TLS", description="TLS")

    monitor = ServiceMonitor(check=check)
    scheduled = monitor.sample(["teams"], network_id="home")[0]
    diagnostic = monitor.sample(
        ["teams"], network_id="home", diagnostic=True, selected=("teams",), vpn_connected=True
    )[0]
    after = monitor.sample(["teams"], network_id="home")[0]
    assert scheduled["failed_pct"] == 100
    assert diagnostic["failed_pct"] == 0
    assert after["failed_pct"] == 50


@pytest.mark.parametrize("vpn", [True, None])
def test_private_service_requires_confirmed_vpn_and_custom_alias_is_preserved(
    owner, monkeypatch, vpn
):
    owner.config["service_checks"] = ["teams", "vpn://internal.work:443"]
    pages = configure(owner, "Work=vpn+vpn://internal.work:443")
    activity = owner.reliability.activity
    hits = []

    def check(target, timeout):
        hits.append(target.host)
        return dict(ok=True, stage="TCP", description="Connected")

    activity.service_monitor = ServiceMonitor(check=check)
    monkeypatch.setattr(
        "netdnsmonitor.performance_probe.local_context",
        lambda: {"vpn_connected": vpn, "tunnel_default": True, "network": "secret"},
    )
    click(owner, "test_profile_0")
    text = pages.retest.stringValue()
    assert "Custom service 2" in text
    assert "internal.work" not in text and "secret" not in text
    if vpn:
        assert hits == ["internal.work"]
        assert "VPN · connection detected" in text
    else:
        assert not hits
        assert "VPN unmeasured" in text and "Incomplete" in text
    assert b"internal.work" not in activity.log.path.read_bytes()


def test_neutral_http_reply_does_not_claim_readiness(owner, monkeypatch):
    pages = configure(owner, "Call=zoom")
    monkeypatch.setattr("netdnsmonitor.performance_probe.local_context", lambda: {})
    owner.reliability.activity.service_monitor = ServiceMonitor(
        check=lambda *_: dict(ok=None, stage="HTTP", status=401, description="Authentication")
    )
    click(owner, "test_profile_0")
    text = pages.retest.stringValue()
    assert "Call · Incomplete" in text and "HTTP 401" in text
    assert "Selected checks passed" not in text

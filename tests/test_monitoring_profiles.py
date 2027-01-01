"""Monitoring profiles are local views, never an authorization for new probes."""

import time
from types import SimpleNamespace

import AppKit
import pytest

from netdnsmonitor import distribution, incident_timeline, ui_style
from netdnsmonitor.app import NetDnsMonitorApp
from netdnsmonitor.config import DEFAULT_CONFIG, ConfigError, load_config, validate_config
from netdnsmonitor.monitoring_profiles import parse_profiles, present_profiles
from netdnsmonitor.settings_window import SettingsWindow, collect


@pytest.mark.parametrize(
    "entries",
    [
        "Work=teams",
        [False],
        ["=teams"],
        ["Work"],
        ["Work="],
        ["Work=teams++dns"],
        ["Work=Teams+teams"],
        ["Work=teams", "WORK=zoom"],
        ["Work=teams+https://teams.microsoft.com"],
        ["Work=https://private@work.example"],
        ["Work=unknown"],
        ["Work\nline=teams"],
        [f"Profile {i}=internet" for i in range(9)],
    ],
)
def test_invalid_profiles_fail_at_load_and_hide_sensitive_input(entries):
    with pytest.raises(ConfigError) as problem:
        validate_config({"monitoring_profiles": entries})
    assert problem.value.key == "monitoring_profiles"
    assert "private" not in str(problem.value)


def test_editor_add_update_remove_only_changes_profiles():
    settings = SettingsWindow(lambda _: "")
    settings.load({**DEFAULT_CONFIG, "service_checks": ["Teams", "tcp://lan.example:123"]})
    menu = settings.profile_menu
    assert menu.accessibilityLabel() and menu.lastItem().identifier() == "edit_profile_0"

    def choose(alert, apply):
        view = alert.accessoryView()
        assert not ui_style.controls_without_tip(AppKit, view)
        title, *buttons = list(view.subviews())
        assert title.accessibilityLabel() and all(b.accessibilityLabel() for b in buttons)
        assert all(AppKit.NSContainsRect(view.bounds(), b.frame()) for b in buttons)
        assert all(b.title() != "Zoom" for b in buttons)
        title.setStringValue_("Work")
        for button in buttons:
            button.setState_(int(button.title() in {"DNS", "Teams", "tcp://lan.example:123"}))
        apply(AppKit.NSAlertFirstButtonReturn)

    settings._profile_sheet(0, present=choose)
    assert settings.changed_keys(settings.values()) == {"monitoring_profiles"}
    assert collect(settings.values())["monitoring_profiles"] == [
        "Work=dns+teams+tcp://lan.example:123"
    ]
    assert menu.itemAtIndex_(1).title() == "Edit Work…"

    def rename(alert, apply):
        title, *buttons = list(alert.accessoryView().subviews())
        assert title.stringValue() == "Work"
        assert [b.title() for b in buttons if b.state()] == [
            "DNS",
            "Teams",
            "tcp://lan.example:123",
        ]
        title.setStringValue_("Business")
        apply(AppKit.NSAlertFirstButtonReturn)

    settings._profile_sheet(0, present=rename)
    assert menu.itemAtIndex_(1).title() == "Edit Business…"
    settings._profile_sheet(0, present=lambda _, apply: apply(AppKit.NSAlertSecondButtonReturn))
    assert settings.has_edits()
    settings._profile_sheet(0, present=lambda _, apply: apply(AppKit.NSAlertThirdButtonReturn))
    assert not settings.has_edits()
    settings.search.setStringValue_("profiles")
    settings._filter()
    assert not menu.isHidden()
    settings.search.setStringValue_("failure threshold")
    settings._filter()
    assert menu.isHidden()


def test_profile_does_not_resurrect_unchecked_targets_or_neutral_results():
    now = time.time()
    checks = ["teams", "zoom", "https://private.example"]
    activity = SimpleNamespace(
        awake=True,
        last_wake=0,
        recent=[{"at": now, "network": "home"}],
        aliases=incident_timeline.service_ids(checks),
        services=[
            dict(ok=False, stage="TLS"),
            dict(ok=True),
            dict(ok=None, stage="HTTP", status=302),
        ],
        slow={},
    )
    app = SimpleNamespace(
        reliability=SimpleNamespace(
            activity=activity,
            performance_key="home",
            performance_at=now,
            performance={"metrics": {"vpn_connected": True}},
        ),
        config={
            **DEFAULT_CONFIG,
            "service_checks": checks,
            "monitoring_profiles": [
                "Work = Teams + Zoom + DNS + VPN",
                "Gaming=internet+https://private.example+claude",
            ],
            "performance_enabled": True,
        },
        state_machine=SimpleNamespace(last_probe={"dns_ok": True, "external_reachable": True}),
        profiles=SimpleNamespace(key="home"),
        capabilities=distribution.detect({}),
        _last_poll_at=now,
        _tick_failures=0,
    )
    data = {"service_current": True, "affected": {"Video calls": "Teams"}}
    present_profiles(app, data)
    assert data["affected"] == {}
    text = data["monitoring_profiles"]
    assert (
        "Teams TLS failed · Zoom Passed" in text and "DNS passed · VPN connection detected" in text
    )
    assert "Internet passed" in text and "Custom service 3 HTTP 302 · Redirect" in text
    assert "Claude API not selected" in text and "private" not in text
    assert app.config["service_checks"] == checks
    app.reliability.performance_key = "away"
    app._tick_failures = 1
    data["service_current"] = False
    present_profiles(app, data)
    text = data["monitoring_profiles"]
    assert "DNS unknown · VPN unconfirmed" in text and "Teams no current reading" in text
    assert "TLS failed" not in text
    data["service_current"] = True
    app.config["service_checks"] = list(reversed(checks))
    present_profiles(app, data)
    assert "TLS failed" not in data["monitoring_profiles"]


@pytest.mark.parametrize("edition", ["free", "direct", "appstore"])
def test_profile_display_round_trips_without_probes_or_restarting(tmp_path, monkeypatch, edition):
    monkeypatch.setattr(SettingsWindow, "show", lambda self: None)
    path = str(tmp_path / "config.yaml")
    app = NetDnsMonitorApp(
        config_path=path, capabilities=distribution.detect({"NETDNS_DISTRIBUTION": edition})
    )
    app.open_settings()
    settings = app._settings
    settings.fields["monitoring_profiles"].setStringValue_("Video calls=teams+zoom, Work=vpn+dns")
    settings._edited()
    app._save_settings(settings.values())
    assert not app.config["service_checks"]
    assert not app.reliability.running
    assert parse_profiles(load_config(path)["monitoring_profiles"]) == [
        ("Video calls", ["teams", "zoom"]),
        ("Work", ["vpn", "dns"]),
    ]
    app.reliability.summary_due = float("inf")
    app._ensure_dashboard()
    app.reliability.refresh(app, force=True)
    pages = app._dashboard.pages
    content = pages.monitoring_profiles.stringValue()
    assert "Video calls" in content and "Teams not selected" in content and "DNS unknown" in content
    if edition == "appstore":
        assert "VPN unavailable" in content
    assert not pages.monitoring_profiles.isHidden()
    app._save_settings({"monitoring_profiles": ""})
    app.reliability.refresh(app, force=True)
    assert pages.monitoring_profiles.isHidden()


def test_profile_preview_updates_menu_and_unknown_service_cannot_be_saved():
    settings = SettingsWindow(lambda _: "")
    settings.load({**DEFAULT_CONFIG, "monitoring_profiles": ["Calls=teams"]})
    settings._preview({"monitoring_profiles": ["Work=zoom"]}, "Backup")
    assert settings.profile_menu.itemAtIndex_(1).title() == "Edit Work…"
    settings.fields["monitoring_profiles"].setStringValue_("Work=unrecognized")
    settings._edited()
    assert not settings.profile_menu.isEnabled()
    with pytest.raises(ValueError, match="Monitoring profiles"):
        collect(settings.values())


def test_shortcut_controls_swap_and_keep_help_visible():
    from netdnsmonitor.dashboard import DashboardWindow

    actions = []
    window = DashboardWindow(on_action=actions.append)
    for active, hidden in (("mark_stall", "working_again"), ("working_again", "mark_stall")):
        window.set_overview({"actions": [active]})
        button = window.pages.buttons[active]
        assert not button.isHidden() and window.pages.buttons[hidden].isHidden()
        assert "⌃⌥⌘F" in button.toolTip()
        window._target.invoke_(button)
        assert actions[-1] == active

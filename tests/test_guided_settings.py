"""Exercise native settings controls without showing the app or starting any service."""

import plistlib
from pathlib import Path
from types import SimpleNamespace

import AppKit
import pytest
from Foundation import NSBundle

from netdnsmonitor import app as app_module
from netdnsmonitor import distribution, ui_style
from netdnsmonitor.config import DEFAULT_CONFIG, ConfigError, load_config, validate_config
from netdnsmonitor.settings_window import (
    SERVICE_RESTART_HINT,
    STORE_RESTART_HINT,
    SettingsWindow,
    collect,
)


def _button(window, key):
    return next(
        view
        for view in ui_style.iter_views(window.window.contentView())
        if getattr(view, "identifier", lambda: None)() == key
    )


def _app(tmp_path, monkeypatch, edition="direct"):
    monkeypatch.setattr(SettingsWindow, "show", lambda self: None)
    monkeypatch.delenv("XPC_SERVICE_NAME", raising=False)
    return app_module.NetDnsMonitorApp(
        config_path=str(tmp_path / "config.yaml"),
        capabilities=distribution.detect({"NETDNS_DISTRIBUTION": edition}),
        choice_prompt=lambda *_: False,
    )


def _supervise(monkeypatch):
    """Mirror only the launch metadata, under the test's private HOME."""
    label = app_module.SERVICE_AGENT_LABEL
    monkeypatch.setenv("XPC_SERVICE_NAME", label)
    flag = app_module._service_support_dir() / "supervise.enabled"
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.touch()
    plist = Path(app_module.login_agent_path(label))
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_bytes(
        plistlib.dumps(
            {
                "Label": label,
                "ProgramArguments": [str(NSBundle.mainBundle().executablePath())],
                "KeepAlive": {"PathState": {str(flag): True}},
            }
        )
    )
    return flag, plist


def test_presets_and_custom_endpoints_round_trip_without_silent_opt_in():
    window = SettingsWindow(on_save=lambda _: "")
    window.load(DEFAULT_CONFIG)
    assert set(window.service_buttons) == {"zoom", "teams", "microsoft365", "chatgpt", "claude"}
    assert all(not button.state() for button in window.service_buttons.values())
    assert window.fields["service_alerts"].state() == 0
    assert window.fields["weekly_reports"].state() == 1
    assert [button.title() for button in window.service_buttons.values()] == [
        "Zoom",
        "Teams",
        "Microsoft 365",
        "OpenAI API",
        "Claude API",
    ]
    for button in window.service_buttons.values():
        assert button.accessibilityLabel()
        assert button.toolTip()
        assert AppKit.NSContainsRect(button.superview().bounds(), button.frame())
    checks = ["https://example.org", "Zoom", "tcp://nas.local:443", "TEAMS"]
    window.load({**DEFAULT_CONFIG, "service_checks": checks})
    assert (
        window.fields["service_checks"].stringValue() == "https://example.org, tcp://nas.local:443"
    )
    assert window.service_buttons["zoom"].state() == window.service_buttons["teams"].state() == 1
    assert not window.has_edits()
    assert collect(window.values())["service_checks"] == checks
    window.service_buttons["teams"].setState_(0)
    window.service_buttons["claude"].setState_(1)
    window.fields["service_checks"].setStringValue_("vpn://internal.example:443")
    assert window.changed_keys(window.values()) == {"service_checks"}
    assert collect(window.values())["service_checks"] == [
        "vpn://internal.example:443",
        "Zoom",
        "claude",
    ]


@pytest.mark.parametrize("edition", ["direct", "free", "appstore"])
def test_network_rules_privacy_and_live_controls_match_edition(tmp_path, monkeypatch, edition):
    app = _app(tmp_path, monkeypatch, edition)
    app.open_settings()
    window = app._settings
    guidance = window.service_guidance.stringValue()
    assert ("all networks" if edition == "appstore" else "networks you trust") in guidance
    assert "No credentials" in guidance
    assert window.restart_button is None
    assert "net-dns-monitor-service" not in window.notice.stringValue()
    assert STORE_RESTART_HINT in window.notice.stringValue()
    if edition != "direct":
        assert "recovery_mode" not in window.fields
        assert "failover_enabled" not in window.fields
    window.service_buttons["zoom"].setState_(1)
    assert window.fields["service_alerts"].isEnabled() == (edition != "appstore")
    window.fields["service_alerts"].setState_(1)
    window.fields["weekly_reports"].setState_(0)
    window._target.invoke_(_button(window, "save"))
    assert "immediately" in window.status.stringValue()
    for cfg in (app.config, load_config(app.config_path)):
        assert cfg["service_checks"] == ["zoom"]
        assert cfg["service_alerts"] is (edition != "appstore")
        assert cfg["weekly_reports"] is False
    if edition == "appstore":
        assert window.active_labels["service_alerts"].stringValue() == "Unavailable"
        assert "Test again" in window.alert_guidance.stringValue()
    else:
        assert "Paused" in window.active_labels["service_alerts"].stringValue()
        assert "identify" in window.alert_guidance.stringValue()
    assert not window.has_edits()
    assert not app.config["peer_discovery_enabled"]
    assert not app.config["performance_active_probes"]


def test_saved_store_preference_is_preserved_and_inactive():
    window = SettingsWindow(on_save=lambda _: "", store_build=True)
    window.load({**DEFAULT_CONFIG, "service_checks": ["zoom"], "service_alerts": True})
    assert not window.fields["service_alerts"].isEnabled()
    assert window.service_buttons["zoom"].isEnabled()
    assert "App Store" in window.fields["service_alerts"].toolTip()
    assert window.active_labels["service_alerts"].stringValue() == "Unavailable"
    assert collect(window.values())["service_alerts"] is True
    assert not window.has_edits()


def test_network_status_refresh_does_not_touch_staged_alert_preference(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    app.config.update(service_alerts=True, service_checks=["zoom"])
    app.profiles = SimpleNamespace(key="home", trusted=False)
    app.open_settings()
    window = app._settings
    assert "Paused" in window.active_labels["service_alerts"].stringValue()
    assert "trust" in window.alert_guidance.stringValue()
    window.fields["service_alerts"].setState_(0)
    app.profiles.trusted = True
    window.set_app_state(app.settings_app_state())
    assert window.active_labels["service_alerts"].stringValue() == "On"
    assert "two scheduled failures" in window.alert_guidance.stringValue()
    assert window.fields["service_alerts"].state() == 0
    app.profiles.key = None
    window.set_app_state(app.settings_app_state())
    assert "identify" in window.alert_guidance.stringValue()


@pytest.mark.parametrize("key", ["service_alerts", "weekly_reports"])
def test_boolean_controls_refuse_untyped_manual_settings(key):
    with pytest.raises(ConfigError):
        validate_config({**DEFAULT_CONFIG, key: "false"})


@pytest.mark.parametrize("preset", ["menu", "trend", "dashboard"])
def test_display_presets_only_stage_display_choices(preset):
    saves = []
    window = SettingsWindow(on_save=saves.append)
    window.load(DEFAULT_CONFIG)
    window.fields["ping_host"].setStringValue_("192.0.2.18")
    window.service_buttons["zoom"].setState_(1)
    before = window.values()
    window._target.invoke_(window.display_buttons[preset])
    assert not saves
    after = window.values()
    assert {k for k in after if before[k] != after[k]} <= {
        "menu_sparkline",
        "open_dashboard_at_launch",
    }
    assert collect(after)["menu_sparkline"] == (preset != "menu")
    assert collect(after)["open_dashboard_at_launch"] == (preset == "dashboard")
    assert "Reload" in window.status.stringValue()


@pytest.mark.parametrize(
    "entry", ["https://user:private@example.org", "https://zoom.us", '["", "teams"]']
)
def test_rejected_service_entries_stay_editable_but_are_not_written(tmp_path, monkeypatch, entry):
    app = _app(tmp_path, monkeypatch)
    app.open_settings()
    window = app._settings
    window.service_buttons["zoom"].setState_(1)
    window.fields["service_checks"].setStringValue_(entry)
    window._target.invoke_(_button(window, "save"))
    assert "Not saved" in window.status.stringValue()
    assert "private" not in window.status.stringValue()
    assert not Path(app.config_path).exists()
    assert not app.config["service_checks"]
    app.open_settings()
    assert window.fields["service_checks"].stringValue() == entry
    assert window.service_buttons["zoom"].state()
    window._target.invoke_(_button(window, "reload"))
    assert not window.service_buttons["zoom"].state()
    assert not window.fields["service_checks"].stringValue()


def test_pending_values_are_rebuilt_on_load_and_survive_reopen(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    app.open_settings()
    window = app._settings
    initial = app.config["failure_threshold"]
    window.fields["failure_threshold"].setStringValue_("9")
    window._target.invoke_(_button(window, "save"))
    assert window.fields["failure_threshold"].stringValue() == "9"
    assert window.active_labels["failure_threshold"].stringValue() == f"Restart · {initial}"
    assert "restart" in window.summary.stringValue()
    app.open_settings()
    assert window.active_labels["failure_threshold"].stringValue() == f"Restart · {initial}"
    Path(app.config_path).write_text("failure_threshold: 9\nmenu_sparkline: true\n")
    app.open_settings()
    assert window.active_labels["menu_sparkline"].stringValue() == "Reload · no"
    window._target.invoke_(_button(window, "reload"))
    assert window.active_labels["menu_sparkline"].stringValue() == "yes"
    assert window.active_labels["failure_threshold"].stringValue() == f"Restart · {initial}"
    window.fields["failure_threshold"].setStringValue_(str(initial))
    window._target.invoke_(_button(window, "save"))
    assert "restart" not in window.summary.stringValue()
    assert window.active_labels["failure_threshold"].stringValue() == str(initial)


def test_restart_is_only_offered_for_the_running_supervised_copy(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    flag, plist = _supervise(monkeypatch)
    assert app._settings_restart_hint() == SERVICE_RESTART_HINT
    monkeypatch.delenv("XPC_SERVICE_NAME")
    assert app._settings_restart_hint() == STORE_RESTART_HINT
    monkeypatch.setenv("XPC_SERVICE_NAME", app_module.SERVICE_AGENT_LABEL)
    flag.unlink()
    assert app._settings_restart_hint() == STORE_RESTART_HINT
    flag.touch()
    agent = plistlib.loads(plist.read_bytes())
    agent["ProgramArguments"] = [str(plist)]
    plist.write_bytes(plistlib.dumps(agent))
    assert app._settings_restart_hint() == STORE_RESTART_HINT
    plist.write_bytes(b"<?xml version='1.0'?><plist>")
    assert app._settings_restart_hint() == STORE_RESTART_HINT
    store = _app(tmp_path, monkeypatch, "appstore")
    _supervise(monkeypatch)
    store.open_settings()
    assert store._settings.restart_button is None
    assert store._settings_restart_hint() == STORE_RESTART_HINT


def test_restart_requires_current_disk_supervision_and_confirmation(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    flag, _ = _supervise(monkeypatch)
    requests = []
    monkeypatch.setattr(app_module.rumps, "quit_application", lambda: requests.append("quit"))
    app.open_settings()
    window = app._settings
    assert not window.restart_button.isEnabled()
    window.fields["failure_threshold"].setStringValue_("9")
    window._target.invoke_(_button(window, "save"))
    assert window.restart_button.isEnabled()
    window._target.invoke_(window.restart_button)
    assert "cancelled" in window.status.stringValue()
    app.choice_prompt = lambda *_: True
    window.service_buttons["zoom"].setState_(1)
    window._target.invoke_(window.restart_button)
    assert "edits" in window.status.stringValue()
    window.service_buttons["zoom"].setState_(0)
    app.reliability.running.add("repair")
    window._target.invoke_(window.restart_button)
    assert "Wait" in window.status.stringValue()
    app.reliability.running.clear()
    disk = Path(app.config_path)
    saved = disk.read_bytes()
    disk.write_text("failure_threshold: 8\n")
    window._target.invoke_(window.restart_button)
    assert "Reload" in window.status.stringValue()
    disk.write_bytes(saved)
    flag.unlink()
    window._target.invoke_(window.restart_button)
    assert STORE_RESTART_HINT in window.status.stringValue()
    assert not requests
    flag.touch()
    window._target.invoke_(window.restart_button)
    assert requests == ["quit"]


def test_guidance_and_restart_labels_fit_at_minimum_width():
    window = SettingsWindow(on_save=lambda _: "", on_restart=lambda _: "")
    window.load(DEFAULT_CONFIG)
    window.window.setContentSize_(window.window.contentMinSize())
    for view in ui_style.iter_views(window.window.contentView()):
        if isinstance(view, AppKit.NSButton):
            assert view.intrinsicContentSize().width <= view.frame().size.width, view.title()
        elif (
            isinstance(view, AppKit.NSTextField)
            and not view.isEditable()
            and view not in window.active_labels.values()
        ):
            size = view.frame().size
            needed = view.cell().cellSizeForBounds_(AppKit.NSMakeRect(0, 0, size.width, 10000))
            assert needed.height <= size.height, view.stringValue()
    assert not AppKit.NSIntersectsRect(window.summary.frame(), window.restart_button.frame())
    for key, field in window.fields.items():
        assert not AppKit.NSIntersectsRect(field.frame(), window.active_labels[key].frame())


def test_saving_a_new_service_selection_invalidates_old_readings(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    app._save_settings({"service_checks": "zoom"})
    activity = app.reliability.activity
    generation = activity.generation
    activity.services = [{"ok": False}]
    activity.service_stats = {"zoom": "stale"}
    app._save_settings({"service_checks": "teams"})
    assert activity.generation > generation
    assert not activity.services
    assert not activity.service_stats
    assert "zoom" not in activity.aliases
    generation = activity.generation
    app._save_settings({"menu_sparkline": "yes"})
    assert activity.generation == generation

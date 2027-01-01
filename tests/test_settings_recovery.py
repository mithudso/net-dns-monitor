"""Exercise native filtering, launch presets and recovery against temporary configs."""

import json
import stat
from pathlib import Path

import AppKit
import pytest

from netdnsmonitor import app as app_module
from netdnsmonitor import distribution, ui_style
from netdnsmonitor.config import DEFAULT_CONFIG, load_config
from netdnsmonitor.settings_window import SettingsWindow, save_config


def editor(tmp_path, monkeypatch, edition="direct"):
    monkeypatch.setattr(SettingsWindow, "show", lambda self: None)
    monkeypatch.delenv("XPC_SERVICE_NAME", raising=False)
    app = app_module.NetDnsMonitorApp(
        config_path=str(tmp_path / "config.yaml"),
        capabilities=distribution.detect({"NETDNS_DISTRIBUTION": edition}),
        choice_prompt=lambda *_: False,
    )
    app.open_settings()
    return app


def press(window, key):
    control = next(
        v
        for v in ui_style.iter_views(window.window.contentView())
        if getattr(v, "identifier", lambda: None)() == key
    )
    assert control.isEnabled()
    assert control.sendAction_to_(control.action(), control.target())


def type_text(window, key, value):
    field = window.fields[key]
    field.setStringValue_(value)
    AppKit.NSNotificationCenter.defaultCenter().postNotificationName_object_(
        AppKit.NSControlTextDidChangeNotification, field
    )


def test_search_matches_names_keys_groups_and_presets_without_losing_edits():
    window = SettingsWindow(lambda _: "")
    window.load(DEFAULT_CONFIG)
    window.fields["ping_host"].setStringValue_("192.0.2.1")
    for query, key in (
        ("failure_threshold", "failure_threshold"),
        ("LAN peer", "peer_port"),
        ("mICRoSoft", "service_checks"),
        ("latency trend", "menu_sparkline"),
    ):
        window.search.setStringValue_(query)
        press(window, "settings_search")
        assert not window.fields[key].isHidden()
        assert window.fields["ping_host"].isHidden()
        assert window.service_buttons["zoom"].isHidden() == (key != "service_checks")
        assert window.empty.isHidden()
        assert window.document.visibleRect().origin.y == 0
    window.search.setStringValue_("nonexistent setting")
    press(window, "settings_search")
    assert not window.empty.isHidden()
    window.search.setStringValue_("")
    press(window, "settings_search")
    assert not any(field.isHidden() for field in window.fields.values())
    assert window.fields["ping_host"].stringValue() == "192.0.2.1"


def test_changed_only_includes_pending_edits_and_partial_input():
    window = SettingsWindow(lambda _: "", running_config=DEFAULT_CONFIG)
    window.load({**DEFAULT_CONFIG, "failure_threshold": 61, "menu_sparkline": True})
    type_text(window, "service_checks", '["incomplete"')
    window.changed_only.setState_(1)
    press(window, "changes")
    visible = {key for key, field in window.fields.items() if not field.isHidden()}
    assert visible == {"failure_threshold", "menu_sparkline", "service_checks"}
    assert "Reload" in window.active_labels["menu_sparkline"].stringValue()
    assert "Restart" in window.active_labels["failure_threshold"].stringValue()
    assert window.fields["service_checks"].stringValue() == '["incomplete"'
    assert window.preset_title.isHidden()
    assert not window.service_buttons["zoom"].isHidden()


@pytest.mark.parametrize("edition", ["direct", "free", "appstore"])
def test_quiet_launch_preserves_trend_and_suppresses_both_windows(tmp_path, monkeypatch, edition):
    path = tmp_path / "config.yaml"
    path.write_text("menu_sparkline: true\nauto_open_console: true\n")
    app = editor(tmp_path, monkeypatch, edition)
    window = app._settings
    before = window.values()
    press(window, "display_quiet")
    changed = window.changed_keys(window.values())
    assert changed == ({"open_dashboard_at_launch", "auto_open_console"} & before.keys())
    assert load_config(path)["open_dashboard_at_launch"]
    assert app.config["open_dashboard_at_launch"]
    press(window, "save")
    assert app.config["open_dashboard_at_launch"]
    relaunched = editor(tmp_path, monkeypatch, edition)
    assert not relaunched.config["open_dashboard_at_launch"]
    assert relaunched.config["auto_open_console"] == (edition != "direct")
    assert relaunched.config["menu_sparkline"]
    calls = []
    monkeypatch.setattr(app_module, "install_main_menu", lambda _: None)
    monkeypatch.setattr(relaunched, "_install_activation_observer", lambda: None)
    monkeypatch.setattr(relaunched.reliability.activity, "power_events", lambda _: None)
    monkeypatch.setattr(relaunched, "open_dashboard", lambda **kw: calls.append("dashboard"))
    monkeypatch.setattr(relaunched, "open_console", lambda: calls.append("console"))
    relaunched.launch_tick()
    assert not calls
    relaunched._on_app_activated(None)
    assert calls == ["dashboard"]


def test_native_change_notifications_recover_private_drafts_and_reload_discards(
    tmp_path, monkeypatch
):
    app = editor(tmp_path, monkeypatch)
    window = app._settings
    type_text(window, "failure_threshold", "9")
    draft = tmp_path / "config.yaml.draft.json"
    assert stat.S_IMODE(draft.stat().st_mode) == 0o600
    window.fields["failover_enabled"].setState_(1)
    press(window, "failover_enabled")
    type_text(window, "recovery_mode", "assist")
    window.service_buttons["teams"].setState_(1)
    press(window, "service_teams")
    assert not Path(app.config_path).exists()
    reopened = editor(tmp_path, monkeypatch)
    form = reopened._settings
    assert form.has_edits()
    assert form.changed_only.state()
    assert "Recovered" in form.status.stringValue()
    assert form.changed_keys(form.values()) == {
        "failure_threshold",
        "failover_enabled",
        "recovery_mode",
        "service_checks",
    }
    assert form.service_buttons["teams"].state()
    assert not reopened.config["failover_enabled"]
    assert not reopened.config["service_checks"]
    assert not Path(app.config_path).exists()
    press(form, "reload")
    assert not draft.exists()
    assert not form.has_edits()
    assert not form.service_buttons["teams"].state()
    assert not editor(tmp_path, monkeypatch)._settings.has_edits()


def test_private_draft_excludes_text_secrets_and_unsafe_numeric_input(tmp_path, monkeypatch):
    window = editor(tmp_path, monkeypatch)._settings
    for key in (
        "sensitive_strings",
        "smtp_username",
        "email_recipients",
        "local_ai_model",
        "ping_host",
        "probe_timeout_seconds",
        "recovery_mode",
    ):
        type_text(window, key, "do-not-save")
    type_text(window, "service_checks", "https://do-not-save@example.org")
    type_text(window, "failure_threshold", "9")
    draft = tmp_path / "config.yaml.draft.json"
    payload = draft.read_text()
    assert "do-not-save" not in payload
    assert set(json.loads(payload)["edits"]) == {"failure_threshold"}
    press(window, "save")
    assert draft.exists()
    assert "Not saved" in window.status.stringValue()
    reopened = editor(tmp_path, monkeypatch)._settings
    assert reopened.changed_keys(reopened.values()) == {"failure_threshold"}
    press(reopened, "save")
    assert not draft.exists()
    assert load_config(tmp_path / "config.yaml")["failure_threshold"] == 9


def test_recovery_skips_conflicts_and_inapplicable_controls(tmp_path, monkeypatch):
    window = editor(tmp_path, monkeypatch)._settings
    type_text(window, "failure_threshold", "9")
    type_text(window, "recovery_mode", "assist")
    type_text(window, "ping_loss_window", "17")
    (tmp_path / "config.yaml").write_text("failure_threshold: 6\n")
    reopened = editor(tmp_path, monkeypatch, edition="free")._settings
    assert reopened.changed_keys(reopened.values()) == {"ping_loss_window"}
    assert "recovery_mode" not in reopened.fields
    assert reopened.fields["failure_threshold"].stringValue() == "6"
    assert "Skipped 2" in reopened.status.stringValue()


def test_draft_refuses_symlinks_and_keeps_unrelated_data(tmp_path, monkeypatch):
    unrelated = tmp_path / "other"
    unrelated.write_text("private")
    draft = tmp_path / "config.yaml.draft.json"
    draft.symlink_to(unrelated)
    window = editor(tmp_path, monkeypatch)._settings
    assert "Could not read" in window.status.stringValue()
    type_text(window, "failure_threshold", "9")
    assert "Could not save" in window.status.stringValue()
    assert draft.is_symlink() and unrelated.read_text() == "private"


def test_previous_is_a_preview_of_latest_backup_until_explicit_valid_save(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_text("failure_threshold: 7\nsensitive_strings: [earlier]\n")
    save_config(str(path), {"failure_threshold": 8}, clock=lambda: 100)
    save_config(
        str(path), {"failure_threshold": 9, "sensitive_strings": ["current"]}, clock=lambda: 100
    )
    app = editor(tmp_path, monkeypatch)
    form = app._settings
    press(form, "previous")
    assert form.fields["failure_threshold"].stringValue() == "8"
    assert form.fields["sensitive_strings"].stringValue() == "current"
    assert form.changed_only.state()
    assert app.config["failure_threshold"] == load_config(path)["failure_threshold"] == 9
    type_text(form, "failure_threshold", "0")
    press(form, "save")
    assert "Not saved" in form.status.stringValue()
    assert load_config(path)["failure_threshold"] == 9
    press(form, "previous")
    assert form.fields["failure_threshold"].stringValue() == "0"
    press(form, "reload")
    press(form, "previous")
    press(form, "save")
    assert load_config(path)["failure_threshold"] == 8
    assert load_config(path)["sensitive_strings"] == ["current"]
    assert app.config["failure_threshold"] == 9


def test_missing_and_invalid_backups_leave_ui_untouched(tmp_path, monkeypatch):
    window = editor(tmp_path, monkeypatch)._settings
    press(window, "previous")
    assert "No previous" in window.status.stringValue()
    (tmp_path / "config.yaml.bak-1").write_text("failure_threshold: 9\n")
    (tmp_path / "config.yaml.bak-2").write_text("sensitive_strings: [private")
    press(window, "previous")
    assert "Cannot read" in window.status.stringValue()
    assert "private" not in window.status.stringValue()
    assert not window.has_edits()


def test_controls_do_not_overlap_on_small_displays():
    window = SettingsWindow(lambda _: "")
    window.load(DEFAULT_CONFIG)
    window.window.setContentSize_(window.window.contentMinSize())
    scroll = window.search.superview()
    views = (window.search, window.changed_only, window.previous)
    for view in views:
        assert AppKit.NSContainsRect(scroll.bounds(), view.frame())
        assert AppKit.NSMaxY(view.frame()) <= AppKit.NSMinY(window.summary.frame())
        assert AppKit.NSMinY(view.frame()) >= AppKit.NSMaxY(
            window.fields["ping_host"].enclosingScrollView().frame()
        )
        assert all(
            not AppKit.NSIntersectsRect(view.frame(), other.frame())
            for other in views
            if other != view
        )
    for view in window.display_buttons.values():
        assert AppKit.NSContainsRect(window.document.bounds(), view.frame())


def test_external_change_during_backup_preview_is_not_overwritten(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_text("failure_threshold: 7\n")
    save_config(str(path), {"failure_threshold": 8})
    form = editor(tmp_path, monkeypatch)._settings
    press(form, "previous")
    type_text(form, "ping_loss_window", "17")
    assert not (tmp_path / "config.yaml.draft.json").exists()
    path.write_text("failure_threshold: 12\n")
    press(form, "save")
    assert "changed on disk" in form.status.stringValue()
    assert load_config(path)["failure_threshold"] == 12
    assert form.has_edits()


def test_excluded_edits_leave_existing_draft_untouched(tmp_path, monkeypatch):
    form = editor(tmp_path, monkeypatch)._settings
    type_text(form, "failure_threshold", "9")
    draft = tmp_path / "config.yaml.draft.json"
    before = draft.stat()
    type_text(form, "smtp_username", "secret")
    assert draft.stat().st_ino == before.st_ino
    draft.write_text('{"version":1,"edits":{}}')
    type_text(form, "failure_threshold", "10")
    assert "Could not save" in form.status.stringValue()
    assert json.loads(draft.read_text())["edits"] == {}

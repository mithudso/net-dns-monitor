"""The dashboard window: its contents as pure data, and the real AppKit window.

The window is built for real rather than mocked, the same choice
test_dock_icon.py makes -- NSWindow construction works headlessly and the
properties that matter (retain policy, button wiring, layout) are exactly the
ones that fail silently in a bundle. `show()` is deliberately never called: that
would flash a window across the screen on every test run.
"""

import AppKit

from netdnsmonitor import ui_style
from netdnsmonitor.dashboard import (
    ALL_ACTIONS,
    EDIT_MENU_ITEMS,
    LEFT_WIDTH,
    LOG_ACTIONS,
    LOG_WIDTH,
    MARGIN,
    SECONDARY_ACTIONS,
    TROUBLESHOOTING_ACTIONS,
    WINDOW_HEIGHT,
    WINDOW_WIDTH,
    DashboardWindow,
    dashboard_sections,
    install_main_menu,
    render_dashboard_text,
)

HEALTHY = {"rtt_ms": 61.4, "loss_pct": 0.0, "down_bps": 1_200_000, "up_bps": 300_000, "down": False}
DOWN = {"rtt_ms": None, "loss_pct": 100.0, "down_bps": None, "up_bps": None, "down": True}
NO_DATA = {"rtt_ms": None, "loss_pct": None, "down_bps": None, "up_bps": None, "down": False}

CONFIG = {
    "ping_host": "8.8.8.8",
    "ping_interval_seconds": 5,
    "ping_failure_threshold": 1,
    "ping_alert_repeat_seconds": 0,
    "poll_interval_seconds": 30,
    "failure_threshold": 2,
    "success_threshold": 2,
    "resolution_interval_seconds": 300,
    "domains": ["cloudflare.com"],
}


def flat(sections):
    return {label: value for _, rows in sections for label, value in rows}


# --- contents --------------------------------------------------------------


def test_shows_the_current_reading(tmp_path):
    rows = flat(dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG))
    assert rows["Ping target"] == "8.8.8.8"
    assert rows["Round trip"] == "61 ms"
    assert rows["Packet loss"] == "0%"
    assert "1.2M" in rows["Download"]
    assert "300K" in rows["Upload"]


def test_sub_kilobit_throughput_is_shown_in_bits_rather_than_as_zero():
    """format_rate rounds under 1K to "0" for the menu bar's sake. Here "0bps"
    for a 500bps trickle claims nothing is moving when something is.
    """
    rows = flat(
        dashboard_sections(
            ping_stats={**HEALTHY, "down_bps": 500, "up_bps": 0},
            flap_state="healthy",
            config=CONFIG,
        )
    )
    assert rows["Download"] == "500bps"
    assert rows["Upload"] == "0bps"


def test_a_down_network_says_no_reply_rather_than_a_stale_number():
    rows = flat(
        dashboard_sections(ping_stats={**DOWN, "rtt_ms": 61.0}, flap_state="healthy", config=CONFIG)
    )
    assert rows["Round trip"] == "no reply"


def test_before_the_first_ping_nothing_is_presented_as_measured():
    rows = flat(dashboard_sections(ping_stats=NO_DATA, flap_state="healthy", config=CONFIG))
    assert rows["Round trip"] == "not measured yet"
    assert rows["Packet loss"] == "not measured yet"
    assert rows["Download"] == "not measured yet"


def test_status_reports_a_dead_ping_first():
    """Precedence matters: a down heartbeat is the most urgent and most specific
    thing the window can say, and it is known seconds before the gate agrees.
    """
    rows = flat(dashboard_sections(ping_stats=DOWN, flap_state="healthy", config=CONFIG))
    assert "DOWN" in rows["Status"]


def test_status_reports_a_declared_incident():
    rows = flat(dashboard_sections(ping_stats=HEALTHY, flap_state="incident", config=CONFIG))
    assert "incident" in rows["Status"]


def test_status_reports_flaky_below_the_incident_threshold():
    rows = flat(
        dashboard_sections(
            ping_stats=HEALTHY, flap_state="healthy", consecutive_failures=1, config=CONFIG
        )
    )
    assert "flaky" in rows["Status"]


def test_status_reports_healthy():
    rows = flat(dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG))
    assert rows["Status"] == "healthy"


def test_status_does_not_claim_healthy_before_the_first_ping():
    """`ping_stats` starts as NO_PING_YET, whose `down` is False -- so before the
    first reply, and for as long as the ping worker keeps failing to run at all,
    the fall-through reads as a clean bill of health.
    """
    rows = flat(dashboard_sections(ping_stats=NO_DATA, flap_state="healthy", config=CONFIG))
    assert rows["Round trip"] == "not measured yet"
    assert rows["Status"] != "healthy"
    assert "probed" in rows["Status"]


def test_an_absent_re_alert_setting_renders_as_unknown_not_as_off():
    """A missing key is not the same as a zero: the sibling rows say '?' for the
    former, and "one alert per outage" is a claim about configured behaviour.
    """
    rows = flat(dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config={}))
    assert rows["Re-alert while down"] == "?"


def test_resolution_batch_summarised_when_one_has_run():
    rows = flat(
        dashboard_sections(
            ping_stats=HEALTHY,
            flap_state="healthy",
            config=CONFIG,
            resolution_findings=[{"resolved": True}, {"resolved": False}],
        )
    )
    assert rows["Resolution check"] == "1 of 2 domains failing"


def test_resolution_batch_distinguishes_never_run_from_all_passing():
    """`0 of 0` would read as a clean bill of health from a batch that never ran."""
    rows = flat(dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG))
    assert rows["Resolution check"] == "no batch has run yet"


def test_an_open_forensic_episode_is_visible_with_its_start_time():
    rows = flat(
        dashboard_sections(
            ping_stats=DOWN,
            flap_state="healthy",
            config=CONFIG,
            episode_open=True,
            episode_started_at="2026-08-04T12:00:00+00:00",
        )
    )
    assert "2026-08-04T12:00:00+00:00" in rows["Forensic episode"]


def test_settings_in_force_are_shown_so_behaviour_is_explicable():
    rows = flat(dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG))
    assert rows["Ping every"] == "5s"
    assert "1 failed ping" in rows["Alert after"]
    assert "one alert per outage" in rows["Re-alert while down"]
    assert rows["Domains checked for DNS"] == "cloudflare.com"


def test_an_empty_domains_list_is_called_out_not_left_blank():
    """With no domains to show, the row says so rather than rendering
    whitespace. (The app passes the probed list, which includes the control
    domain; see the next test.)
    """
    rows = flat(
        dashboard_sections(
            ping_stats=HEALTHY, flap_state="healthy", config={**CONFIG, "domains": []}
        )
    )
    assert rows["Domains checked for DNS"] == "none configured"


def test_missing_config_keys_do_not_crash_the_window():
    """The window must render against a bare config rather than raising inside a
    click handler, where the traceback would be invisible.
    """
    rows = flat(dashboard_sections(ping_stats=NO_DATA, flap_state="healthy", config={}))
    assert rows["Ping target"] == "unknown"


def test_rendered_text_aligns_values_in_one_column_across_all_sections():
    """Padding per section instead of globally makes the values step in and out
    down the window, which is what the monospaced font is there to avoid.
    """
    import re

    text = render_dashboard_text(
        dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG)
    )
    # Label and value are separated by 3+ spaces; the value's start offset must
    # be identical on every row of every section.
    value_columns = set()
    for line in text.splitlines():
        match = re.match(r"^ {2}(\S.*?) {3,}(\S)", line)
        if match:
            value_columns.add(match.start(2))
    assert len(value_columns) == 1, value_columns


def test_rendered_text_labels_every_section():
    text = render_dashboard_text(
        dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG)
    )
    assert "NETWORK RIGHT NOW" in text
    assert "MONITOR" in text
    assert "SETTINGS IN FORCE" in text


# --- peers and the verdict -------------------------------------------------


VERDICT = {
    "verdict": "local_machine",
    "summary": "This machine",
    "confidence": "high",
    "reason": "A peer reached the internet while this machine could not.",
    "evidence": {
        "peers_known": 2,
        "peers_answered": 1,
        "peer_external_reachable": True,
        "peer_dns_ok": None,
    },
}


def titles(sections):
    return [title for title, _ in sections]


def test_the_verdict_section_comes_first_when_something_is_broken():
    sections = dashboard_sections(
        ping_stats=DOWN, flap_state="incident", config=CONFIG, fault_verdict=VERDICT
    )
    assert titles(sections)[0] == "Where the problem is"
    rows = flat(sections)
    assert rows["Cause"] == "This machine"
    assert rows["Peers consulted"] == "1 answered of 2 known"
    assert rows["Peer can reach internet"] == "yes"
    assert "Peer can resolve DNS" not in rows


def test_peers_section_sits_after_monitor_and_before_settings():
    sections = dashboard_sections(
        ping_stats=HEALTHY, flap_state="healthy", config=CONFIG, peers={"current": []}
    )
    order = titles(sections)
    assert order.index("Monitor") < order.index("Other monitors on this network")
    assert order.index("Other monitors on this network") < order.index("Settings in force")


def test_permissions_section_follows_settings_in_force():
    sections = dashboard_sections(
        ping_stats=HEALTHY,
        flap_state="healthy",
        config=CONFIG,
        permissions=[("Elevated repairs", "not granted")],
    )
    order = titles(sections)
    assert order.index("Permissions") == order.index("Settings in force") + 1


def test_a_peer_that_has_gone_quiet_is_still_listed():
    """ "Was here yesterday and isn't answering now" is the interesting fact, and
    it is invisible if only the live bucket is shown.
    """
    peers = {
        "current": [],
        "recent": [],
        "other": [
            {
                "id": "peer-x",
                "host": "old-mac",
                "address": "192.168.1.9",
                "status": "healthy",
                "missed_healthchecks": 3,
            }
        ],
    }
    rows = flat(
        dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG, peers=peers)
    )
    assert rows["[other]"] == "1 host(s)"
    assert "3 missed heartbeat(s)" in rows["  old-mac"]


def test_a_long_peer_hostname_does_not_push_every_value_off_the_window():
    """Label width is global, and the peer's hostname is network-supplied: one
    253-character name would shove every value in the window 250 columns right.
    """
    peers = {"current": [{"id": "p", "host": "h" * 253, "address": "10.0.0.2", "status": "ok"}]}
    text = render_dashboard_text(
        dashboard_sections(ping_stats=HEALTHY, flap_state="healthy", config=CONFIG, peers=peers)
    )
    ping_line = next(line for line in text.splitlines() if "Ping target" in line)
    assert len(ping_line) < 80


# --- the window ------------------------------------------------------------


def test_window_is_titled_and_sized():
    window = DashboardWindow(on_action=lambda action: None)
    assert window.window.title() == "Net-DNS-Monitor"
    visible = AppKit.NSScreen.mainScreen().visibleFrame().size
    assert window.window.frame().size.width == min(visible.width, WINDOW_WIDTH)
    assert window.window.frame().size.height <= visible.height
    assert WINDOW_WIDTH == LEFT_WIDTH + LOG_WIDTH + MARGIN


def test_the_window_still_fits_on_a_1080_high_display():
    """Why the log pane went beside the existing content instead of below it.

    The window was already 950 tall and the display it opens on is 1080 logical
    pixels high; a pane stacked underneath would have run off the bottom of the
    screen, where a window cannot be dragged back from. Growing sideways is the
    only direction with room, so this pins the height against the constraint that
    forced the two-column layout -- otherwise the next feature quietly adds 200px
    and the window becomes unusable on the machine it was built for.
    """
    assert WINDOW_HEIGHT <= 1000


def test_window_is_not_released_when_closed():
    """The trap that makes the second open crash: with the default release
    policy, closing the window deallocates it and the next `show()` touches
    freed memory. Nothing else in the suite would catch that.
    """
    window = DashboardWindow(on_action=lambda action: None)
    assert window.window.isReleasedWhenClosed() is False


def test_every_declared_action_gets_a_control():
    """A control is a button or an item in a category menu; either way the action
    is reachable, and the window needs far fewer top-level controls than actions.
    """
    window = DashboardWindow(on_action=lambda action: None)
    assert set(window.action_controls) == {action_id for _, action_id, _ in ALL_ACTIONS}
    assert len(ALL_ACTIONS) == len(TROUBLESHOOTING_ACTIONS) + len(SECONDARY_ACTIONS)
    assert len(window.buttons) < len(ALL_ACTIONS) / 2


def test_the_grid_lays_out_only_the_actions_it_is_given():
    """The store build passes ALL_ACTIONS minus what the sandbox forbids. The
    window must lay out exactly that list, not fall back to the full one.
    """
    window = DashboardWindow(on_action=lambda action: None, actions=TROUBLESHOOTING_ACTIONS)
    assert set(window.action_controls) == {action_id for _, action_id, _ in TROUBLESHOOTING_ACTIONS}


# --- the log column --------------------------------------------------------


def test_the_log_controls_are_not_counted_as_troubleshooting_buttons():
    """`self.buttons` is the troubleshooting grid and the test above counts it
    against ALL_ACTIONS. Log controls live in their own dict so adding one cannot
    break that count, and so the layout code cannot lay them out twice.
    """
    window = DashboardWindow(on_action=lambda action: None)
    assert set(window.log_control_buttons) == {action_id for _, action_id in LOG_ACTIONS}
    assert set(window.action_controls) == {action_id for _, action_id, _ in ALL_ACTIONS}


def test_every_log_control_carries_its_action_id_and_a_target():
    """Same failure mode as the troubleshooting buttons: a nil target is a button
    that looks normal and does nothing.
    """
    window = DashboardWindow(on_action=lambda action: None)
    for action_id, button in window.log_control_buttons.items():
        assert button.target() is not None
        assert str(button.identifier()) == action_id


def test_clicking_a_log_control_dispatches_its_action_id():
    seen = []
    window = DashboardWindow(on_action=seen.append)
    window._handle(window.log_control_buttons["log_refresh"])
    assert seen == ["log_refresh"]


SECRET = "https://hooks.slack.com/services/T000/B000/not-a-real-token"


def _raise_with_a_secret(action_id):
    # urllib's exception text can embed the full request URL, and the Slack
    # webhook URL is a credential -- so the message is the part that must not leak.
    raise ConnectionError(f"POST {SECRET} failed")


def test_an_action_that_raises_is_reported_in_the_pane_not_raised_into_appkit(capsys):
    """Driven through the real ObjC target: an exception escaping `invoke_`
    unwinds through PyObjC into AppKit, and the click looks like it did nothing.
    """
    window = DashboardWindow(on_action=_raise_with_a_secret)
    window._target.invoke_(window.buttons[0])
    body = str(window.output_view.string())
    assert "ping_now raised ConnectionError" in body
    assert SECRET not in body
    err = capsys.readouterr().err
    assert "ConnectionError" in err
    assert SECRET not in err


def test_a_menu_action_that_raises_does_not_escape_into_appkit(capsys):
    import AppKit

    target = install_main_menu(_raise_with_a_secret)
    item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("x", "invoke:", "")
    item.setIdentifier_("open_dashboard")
    target.invoke_(item)
    err = capsys.readouterr().err
    assert "open_dashboard raised ConnectionError" in err
    assert SECRET not in err


def test_the_edit_menu_table_carries_the_standard_editing_commands():
    """AppKit finds Cmd-V by walking the main menu for an item whose key
    equivalent matches. With no Edit menu there is no such item, so paste did
    nothing in any text field -- including the store build's masked credentials
    dialog, the only place an API key can be entered there.
    """
    entries = {entry[1]: entry[2] for entry in EDIT_MENU_ITEMS if entry is not None}
    assert entries == {
        "undo:": "z",
        "redo:": "Z",
        "cut:": "x",
        "copy:": "c",
        "paste:": "v",
        "selectAll:": "a",
    }


def test_the_edit_menu_is_installed_with_nil_targets():
    """A nil target is what sends the action up the responder chain to the
    focused field. A target set to the dispatch object would swallow paste:.
    Driving the real keystroke needs a window server, so Cmd-V in Credentials >
    Set Anthropic API key stays a manual check.
    """
    import AppKit

    install_main_menu(lambda action_id: None)
    main_menu = AppKit.NSApplication.sharedApplication().mainMenu()
    edit_menu = main_menu.itemAtIndex_(1).submenu()
    assert edit_menu.title() == "Edit"

    items = [edit_menu.itemAtIndex_(i) for i in range(edit_menu.numberOfItems())]
    by_action = {str(item.action()): item for item in items if not item.isSeparatorItem()}
    assert set(by_action) == {"undo:", "redo:", "cut:", "copy:", "paste:", "selectAll:"}
    assert by_action["paste:"].keyEquivalent() == "v"
    assert by_action["selectAll:"].keyEquivalent() == "a"
    assert all(item.target() is None for item in by_action.values())
    assert any(item.isSeparatorItem() for item in items)


def test_the_search_field_reports_what_was_typed():
    window = DashboardWindow(on_action=lambda action: None)
    window.set_search_query("dns -crowdstrike")
    assert window.search_query() == "dns -crowdstrike"


def test_the_search_field_shares_the_one_button_target():
    """Defining a second ObjC target class raises "_ButtonTarget is overriding
    existing Objective-C class" the second time a window is built, and the second
    window is the reopen path -- i.e. normal use. Return in the search field has
    to go through the same shared target the buttons use.
    """
    window = DashboardWindow(on_action=lambda action: None)
    assert window.log_search_field.target() is window._target
    assert str(window.log_search_field.identifier()) == "log_search"


def test_the_log_pane_does_not_overlap_its_controls():
    """Pure frame arithmetic again, and the same failure the left column had: a
    control added to the row above silently lands on top of the pane.
    """
    window = DashboardWindow(on_action=lambda action: None)
    pane = window.log_view.enclosingScrollView()
    pane_top = pane.frame().origin.y + pane.frame().size.height
    assert pane_top <= window.log_status_label.frame().origin.y
    lowest_control = min(b.frame().origin.y for b in window.log_control_buttons.values())
    assert lowest_control >= pane_top


def test_the_graphs_clear_the_stats_pane_above_them():
    """The other direction of the same arithmetic
    test_buttons_do_not_overlap_the_output_pane guards.

    Both the stats pane's height and the graph column's top are derived from
    STATS_HEIGHT, so shrinking it to make room for a button row -- which is what
    adding the console button required -- moves the graphs up underneath a pane
    whose bottom edge moved up too. Nothing tested that they moved by the same
    amount, and the buttons test cannot see it: it only looks downward.
    """
    window = DashboardWindow(on_action=lambda action: None)
    stats_bottom = window.stats_view.enclosingScrollView().frame().origin.y
    highest_graph = max(
        view.frame().origin.y + view.frame().size.height for view in window.graph_views.values()
    )
    assert highest_graph <= stats_bottom


def test_the_console_button_is_present_and_on_screen():
    """The console's entry point in the window, as an actual clickable button.

    Membership in ALL_ACTIONS is not the same claim: the grid lays itself out
    with plain frame arithmetic, so an action can be in the list and still be
    positioned off the bottom of the content view, where it renders as nothing.
    """
    window = DashboardWindow(on_action=lambda action: None)
    item = window.action_controls["open_console"]
    assert "console" in str(item.title()).lower()
    # A menu item has no frame; the pull-down that holds it is what is on screen.
    menu = item.menu()
    holder = next(b for b in window.buttons if b.menu() is menu)
    frame = holder.frame()
    assert frame.origin.y >= 0
    assert frame.origin.x >= 0
    assert (
        frame.origin.x + frame.size.width
        <= window.stats_view.enclosingScrollView().frame().size.width
    )


def test_the_log_column_stays_beside_the_left_column_not_on_top_of_it():
    window = DashboardWindow(on_action=lambda action: None)
    window.window.setContentSize_((WINDOW_WIDTH + 24, 720))
    left_edge = window.log_view.enclosingScrollView().frame().origin.x
    stats = window.stats_view.enclosingScrollView().frame()
    assert left_edge >= stats.origin.x + stats.size.width
    assert left_edge + LOG_WIDTH <= WINDOW_WIDTH


def test_the_log_pane_is_read_only_but_updatable():
    window = DashboardWindow(on_action=lambda action: None)
    window.set_log("12:00:00 ! configd: something\n")
    assert "configd" in str(window.log_view.string())
    assert window.log_view.isEditable() is False


def test_the_log_status_line_is_updatable():
    window = DashboardWindow(on_action=lambda action: None)
    window.set_log_status("40 entries  |  3 error/fault")
    assert "40 entries" in str(window.log_status_label.stringValue())


def test_the_level_button_title_states_the_current_filter():
    window = DashboardWindow(on_action=lambda action: None)
    window.set_log_level_title("All levels")
    assert str(window.log_control_buttons["log_toggle_level"].title()) == "All levels"


def test_every_button_is_wired_to_a_target_and_carries_its_action_id():
    """An NSButton with a nil target is silently inert -- it looks completely
    normal and does nothing when clicked.
    """
    window = DashboardWindow(on_action=lambda action: None)
    ids = {action_id for _, action_id, _ in ALL_ACTIONS}
    assert set(window.action_controls) == ids
    for action_id, control in window.action_controls.items():
        assert control.target() is not None
        assert control.action() == "invoke:"
        assert str(control.identifier()) == action_id


def test_clicking_a_button_dispatches_its_action_id():
    """Driven through the real ObjC target, so this covers the bridge rather
    than just the Python handler.
    """
    dispatched = []
    window = DashboardWindow(on_action=dispatched.append)
    by_id = window.action_controls
    window._target.invoke_(by_id["flush_dns_cache"])
    window._target.invoke_(by_id["ping_now"])
    assert dispatched == ["flush_dns_cache", "ping_now"]


def test_state_changing_buttons_say_so():
    """`flush_dns_cache` mutates system state. A button that does that should
    warn before it is clicked, not after.
    """
    repairs = {action_id for _, action_id, kind in ALL_ACTIONS if kind == "repair"}
    assert "flush_dns_cache" in repairs
    label = next(label for label, aid, _ in ALL_ACTIONS if aid == "flush_dns_cache")
    assert "changes system state" in label.lower()

    window = DashboardWindow(on_action=lambda action: None)
    for action_id, control in window.action_controls.items():
        if action_id in repairs:
            assert "state" in (control.toolTip() or "").lower()


def test_buttons_do_not_overlap_the_output_pane():
    """Pure frame arithmetic with no layout constraints, so a longer action list
    silently pushes buttons down over the results pane.
    """
    window = DashboardWindow(on_action=lambda action: None)
    output_top = (
        window.output_view.enclosingScrollView().frame().origin.y
        + window.output_view.enclosingScrollView().frame().size.height
    )
    lowest_button = min(b.frame().origin.y for b in window.buttons)
    assert lowest_button >= output_top


def test_buttons_stay_inside_the_window():
    window = DashboardWindow(on_action=lambda action: None)
    for button in window.buttons:
        frame = button.frame()
        assert frame.origin.x >= 0
        assert (
            frame.origin.x + frame.size.width
            <= window.stats_view.enclosingScrollView().frame().size.width
        )


def test_stats_pane_is_updatable_and_read_only():
    window = DashboardWindow(on_action=lambda action: None)
    window.set_stats("NETWORK RIGHT NOW\n  Round trip   61 ms\n")
    assert "61 ms" in window.stats_view.string()
    assert window.stats_view.isEditable() is False


def test_output_pane_accumulates_rather_than_replacing():
    """Each troubleshooting step's result has to join the previous ones, or the
    only visible output is whatever finished last.
    """
    window = DashboardWindow(on_action=lambda action: None)
    window.append_output("first\n")
    window.append_output("second\n")
    body = window.output_view.string()
    assert "first" in body
    assert "second" in body
    assert body.index("first") < body.index("second")


def test_the_domains_row_shows_what_the_prober_resolves_when_given():
    rows = flat(
        dashboard_sections(
            ping_stats=HEALTHY,
            flap_state="healthy",
            config={**CONFIG, "domains": []},
            dns_domains=["api.anthropic.com"],
        )
    )
    assert rows["Domains checked for DNS"] == "api.anthropic.com"


def test_the_results_pane_keeps_only_the_newest_text():
    from netdnsmonitor.dashboard import capped_output

    assert capped_output("abc", "def", limit=4) == "cdef"
    assert capped_output("", "short", limit=100) == "short"


def test_the_output_pane_keeps_only_the_tail_once_it_is_full():
    """The pane is fed automatically by the log watcher for as long as the app
    runs, so without a cap it grows -- and each append re-reads the whole thing
    across the ObjC bridge.
    """
    from netdnsmonitor.dashboard import OUTPUT_MAX_CHARS

    window = DashboardWindow(on_action=lambda action: None)
    window.append_output("x" * OUTPUT_MAX_CHARS)
    window.append_output("the end\n")
    body = str(window.output_view.string())
    assert len(body) <= OUTPUT_MAX_CHARS
    assert body.endswith("the end\n")


# --- the store build: no log column ---------------------------------------


def test_without_the_log_column_the_window_is_the_left_column_alone():
    """The store build cannot read the unified log, so it builds no log column:
    no search field, no log controls, no pane, and a window the width of the left
    column. The troubleshooting grid is unaffected.
    """
    window = DashboardWindow(
        on_action=lambda action: None, actions=TROUBLESHOOTING_ACTIONS, log_column=False
    )
    assert window.window.frame().size.width == LEFT_WIDTH
    assert window.log_view is None
    assert window.log_search_field is None
    assert window.log_status_label is None
    assert window.log_control_buttons == {}
    assert set(window.action_controls) == {action_id for _, action_id, _ in TROUBLESHOOTING_ACTIONS}


def test_without_the_log_column_nothing_is_laid_out_past_the_left_column():
    window = DashboardWindow(on_action=lambda action: None, log_column=False)
    for view in ui_style.window_content(window.window).subviews():
        frame = view.frame()
        assert frame.origin.x + frame.size.width <= LEFT_WIDTH - MARGIN


def test_log_pane_calls_are_harmless_without_the_log_column():
    """App keeps calling the log-pane methods from paths shared with the direct
    build; with no column they must do nothing rather than raise into a tick.
    """
    window = DashboardWindow(on_action=lambda action: None, log_column=False)
    window.set_log("12:00:00 ! configd: something\n")
    window.set_log_status("status")
    window.set_search_query("dns")
    window.set_log_level_title("All levels")
    assert window.search_query() == ""


def test_abandoned_lookups_are_not_counted_as_failing():
    rows = flat(
        dashboard_sections(
            ping_stats=HEALTHY,
            flap_state="healthy",
            config=CONFIG,
            resolution_findings=[
                {"resolved": True},
                {"resolved": False, "outcome": "abandoned"},
                {"resolved": False, "outcome": "timeout"},
            ],
        )
    )
    assert rows["Resolution check"] == "1 of 3 domains failing, 1 not probed"


def test_stale_ping_reading_is_not_shown_as_healthy():
    cfg = {**CONFIG, "ping_interval_seconds": 5}
    stale = {**HEALTHY, "age_seconds": 400}
    rows = flat(dashboard_sections(ping_stats=stale, flap_state="healthy", config=cfg))
    assert rows["Round trip"] == "no recent ping (last 400s ago)"
    assert rows["Status"] != "healthy"


def test_fresh_ping_reading_renders_as_today():
    cfg = {**CONFIG, "ping_interval_seconds": 5}
    fresh = {**HEALTHY, "age_seconds": 4}
    rows = flat(dashboard_sections(ping_stats=fresh, flap_state="healthy", config=cfg))
    assert rows["Status"] == "healthy"
    assert "no recent ping" not in rows["Round trip"]

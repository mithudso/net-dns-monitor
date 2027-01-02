"""Integrated evidence, incident export and user actions against a private temporary archive."""

import time

import pytest

from netdnsmonitor import incident_evidence as evidence
from netdnsmonitor import incident_replay, incident_timeline, isp_pdf, observations
from netdnsmonitor.capture import Capture
from netdnsmonitor.incident_timeline import Event
from tests.test_application_health import click, conflict, deliver
from tests.test_application_health import owner as owner


def review(log, marker, aliases=None):
    return incident_replay.read(log, time.time(), 30, None, marker, {}, aliases or {}, preview=True)


def test_partial_dns_retest_and_individual_names_are_local_only(owner):
    ctrl = owner.reliability
    owner.config.update(
        domains=["private.work", "untested.work"],
        control_domain=None,
        dns_controls=["control.test"],
        service_checks=[],
    )
    owner.state_machine.last_probe["dns_details"] = {
        "private.work": "timeout",
        "untested.work": "lookup unavailable",
        "control.test": "resolved",
        "learned.work": "timeout",
    }
    owner.setup_probe = lambda: dict(
        external_reachable=True,
        dns_ok=True,
        dns_details={"private.work": "timeout", "control.test": "resolved"},
    )
    ctrl.refresh(owner, force=True)
    click(owner, "test_again")
    _, stamp, live = ctrl.activity.retest
    assert "DNS partly available → partly available" in live
    assert "Name private.work · timeout → timeout" in live
    assert "Control control.test · resolved → resolved" in live
    assert "Name untested.work · lookup unavailable → not checked" in live
    assert "learned.work" not in live
    exported = review(ctrl.activity.log, stamp)["preview"]
    assert "DNS · partly available to partly available" in exported
    assert "Name 1 · timeout to timeout" in exported
    assert isp_pdf.render(exported).startswith(b"%PDF")
    assert "Control 3 · resolved to resolved" in exported
    for private in (".work", "control.test"):
        assert (
            private not in exported and private.encode() not in ctrl.activity.log.path.read_bytes()
        )
    assert owner.state_machine.flap_gate.state == "healthy"


def test_live_menu_tracks_failures_but_never_masks_network_incident(owner):
    owner.config.update(menu_sparkline=False)
    ctrl = owner.reliability

    def receive(rows):
        ctrl.results.put(
            (
                "services",
                (rows, ""),
                (ctrl.activity.generation, "home", ("teams", "zoom"), False),
                None,
            )
        )
        ctrl.drain(owner)

    failure = {"ok": False, "stage": "TLS"}
    good = {"ok": True}
    receive([failure, good])
    assert "Internet OK · 1 app issue" in owner.title
    receive([failure, failure])
    assert "2 app issues" in owner.title
    owner.state_machine.flap_gate.state = "incident"
    owner._refresh_title()
    assert "Internet OK" not in owner.title
    owner.state_machine.flap_gate.state = "healthy"
    receive([good, good])
    assert "app issue" not in owner.title
    receive([failure, good])
    ctrl.activity.service_at -= 999
    owner._refresh_title()
    assert "app issue" not in owner.title


def test_endpoint_retest_scoped_to_selected_incident_and_excluded_from_counts(owner):
    p = conflict(owner)
    ctrl = owner.reliability
    activity = ctrl.activity
    first, other = activity.aliases
    marker = p.current_incident[0]
    context = (activity.generation, "home", ("teams", "zoom"))
    for token, stage in [(first, "TLS"), (other, "HTTP")]:
        before = {token: dict(ok=False, stage=stage)}
        activity._finish_retest(
            owner,
            ({}, [dict(ok=True)]),
            (context, {}, {token: activity.aliases[token]}, before),
            None,
        )
        ctrl.drain(owner)
    deliver(owner, [dict(ok=True), dict(ok=True)])
    result = review(activity.log, marker, activity.aliases)
    assert "Diagnostic retest · Teams · TLS failed → Passed" in result["history"]
    assert "Diagnostic retest · Service 1 · TLS failed to Passed" in result["preview"]
    assert b"TLS failed to Passed".hex().encode() in isp_pdf.render(result["preview"])
    assert "HTTP failed" not in result["preview"]
    assert "Teams" not in result["preview"]
    assert "2 consecutive failed regular checks" in result["preview"]
    assert "responded again" in result["preview"]


def test_actual_freeze_toggle_can_outlast_capture_and_preserves_gate(owner):
    ctrl = owner.reliability
    now = [time.time() - 150]
    start = now[0]
    owner.profiles._details = {}
    owner.profiles._current = lambda: {}
    owner._capture = Capture(clock=lambda: now[0], wall=lambda: now[0])
    owner._capture._start = lambda *_: None
    ctrl.refresh(owner, force=True)
    click(owner, "mark_stall")
    assert ctrl.activity.freeze == (start, "home")
    assert not owner._dashboard.pages.buttons["working_again"].isHidden()
    now[0] += 61
    owner._capture_tick()
    ctrl.drain(owner)
    assert not owner._capture.status() and "Working again" in owner._stall_item.title
    now[0] += 23
    click(owner, "working_again")
    assert ctrl.activity.freeze is None
    assert owner.state_machine.flap_gate.state == "healthy"
    preview = review(ctrl.activity.log, start)["preview"]
    assert "Working again · 84 s reported" in preview
    assert "0 s measured downtime" in preview
    assert "User reported a freeze" in preview


def test_mark_during_capture_does_not_replace_original_window(owner):
    monitor = owner.reliability.activity
    at = time.time() - 90
    monitor.capture(owner, at, None, "Automatic capture", 5)
    monitor.mark_during_capture(owner, at + 15)
    monitor.end_freeze(owner, at + 25)
    assert monitor.capture_start == at
    monitor.capture(owner, at + 60, None, "Capture complete", 5)
    owner.reliability.drain(owner)
    preview = review(monitor.log, at + 15)["preview"]
    assert "Working again · 10 s reported" in preview
    assert "Automatic capture" in review(monitor.log, at)["history_status"]


def test_changes_immediately_before_failures_are_observations_only(owner):
    monitor = owner.reliability.activity
    at = time.time() - 90
    owner.profiles._details = dict(gateway="old", dns="old", kind="Wi-Fi")
    monitor._record_changes(owner, at - 42, {})
    owner.profiles._details = dict(gateway="secret.router", dns="secret.dns", kind="VPN")
    owner.reliability.performance_at = at - 12
    metrics = dict(vpn_connected=True, roamed=True)
    monitor._record_changes(owner, at - 12, metrics)
    monitor._record_changes(owner, at, metrics)
    monitor.log.append(
        [
            dict(at=at, status="dns", network="home", cadence=30),
            dict(at=at + 30, status="healthy", network="home", cadence=30),
        ]
    )
    monitor.flush(owner)
    owner.reliability.drain(owner)
    preview = review(monitor.log, at)["preview"]
    for label in [
        "VPN connection observed",
        "Default route entered a tunnel",
        "Gateway changed",
        "DNS servers changed",
        "Wi-Fi access point changed",
    ]:
        assert preview.count(label) == 1 and f"{label} · 12 s before" in preview
    assert "secret" not in preview and "secret" not in str(monitor.timeline.recent)
    assert "cause remains unconfirmed" in preview
    assert "Address and DNS checks passed again" in preview


def test_no_context_from_earlier_visit_or_untrusted_archive_text(tmp_path):
    at = time.time() - 100
    log = observations.Log(tmp_path / "readings")
    log.append(
        [
            dict(at=at - 10, network="other", status="healthy", cadence=30),
            dict(at=at, network="home", status="network", cadence=30),
        ]
    )
    events = [
        Event(at - 15, "home", "Network change", "Gateway changed"),
        Event(at, "home", "Network change", "private.work"),
        Event(at, "home", "Test again", "Control 1 · resolved → private.work"),
        Event(at, "home", "Test again", "Passed → private.work", service="token"),
        Event(at, "home", "Symptom", "Working again · 300 s reported", incident_at=at - 2),
    ]
    incident_timeline.Timeline(log).save(events, time.time())
    preview = review(log, at)["preview"]
    assert "Address interruption" in preview
    assert all(s not in preview for s in ("private.work", "Gateway changed", "Working again"))


def test_retained_capture_keeps_change_retest_and_user_timing_after_rollover(tmp_path):
    at = time.time() - 190
    log = observations.Log(tmp_path / "readings")
    end = Event(at + 60, "home", "Capture", "Capture complete")
    events = [
        Event(at - 10, "home", "Network change", "Gateway changed"),
        Event(at, "home", "Capture", "Stall marked"),
        Event(
            at + 10, "home", "Test again", "Name 1 · timeout → resolved", sample_kind="diagnostic"
        ),
        Event(at + 22, "home", "Symptom", "Working again · 22 s reported", incident_at=at),
        end,
    ]
    incident_timeline.Timeline(log).save(events, time.time())
    incident_replay.retain(log, [end], [], time.time())
    before = review(log, at)["preview"]
    with log._db() as db, db:
        db.execute("DELETE FROM timeline")
    preview = review(log, at)["preview"]
    assert before == preview
    assert "Working again · 22 s reported" in preview
    assert "Gateway changed" in preview and "timeout to resolved" in preview
    assert isp_pdf.render(preview).startswith(b"%PDF")


@pytest.mark.parametrize("interrupted", [True, False])
def test_freeze_interruption_never_declares_recovery(owner, interrupted):
    m = owner.reliability.activity
    start = time.time() - 25
    m.mark_during_capture(owner, start)
    if not interrupted:
        owner.profiles.key = "away"
    m.end_freeze(owner, start + 10, interrupted=interrupted)
    owner.reliability.drain(owner)
    assert "End unconfirmed" in review(m.log, start)["preview"]
    assert "Working again" not in review(m.log, start)["preview"]


def test_unknown_vpn_and_missing_router_are_not_disconnects():
    current = evidence.link_state(None, {})
    old = dict(current, vpn=True, gateway="abc", tunnel=True)
    assert evidence.changes(old, current, False) == []


def test_profile_check_and_test_allowlists_reject_arbitrary_saved_text():
    at = time.time()
    events = [
        Event(at, "home", "Profile test", "secret.test", "profile-" + "a" * 64),
        Event(at, "home", "Profile test", "Incomplete", "unknown.test"),
        Event(at, "home", "Profile check", "custom private note", "secret.test"),
        Event(at, "home", "Profile check", "VPN unmeasured · secret.test"),
    ]
    assert not evidence.context_lines(events, at, "", {})


def test_legacy_partial_dns_replay_corrects_summary_using_only_same_test(tmp_path):
    at = time.time() - 30
    log = observations.Log(tmp_path / "archive.db")
    events = [
        Event(at, "home", "Test again", "DNS · passed → passed"),
        Event(at, "home", "Test again", "Name 1 · resolved → timeout"),
        Event(at, "home", "Test again", "Control 2 · resolved → resolved"),
        Event(at + 10, "home", "Test again", "DNS · passed → passed"),
        Event(at + 10, "home", "Test again", "Name 1 · resolved → resolved"),
        Event(at, "other", "Test again", "Name 1 · timeout → resolved"),
    ]
    incident_timeline.Timeline(log).save(events, time.time())
    result = incident_replay.read(
        log, time.time(), 30, "home", at, {}, {}, preview=True, query="DNS partly"
    )
    assert [marker for marker, _ in result["captures"]] == [at]
    assert "DNS · passed → partly available" in result["history"]
    assert "DNS · passed to partly available" in result["preview"]
    assert "DNS · passed to passed" not in result["preview"]
    assert "DNS · passed to passed" in review(log, at + 10)["preview"]
    assert "DNS · passed → partly available" in incident_timeline.transitions(events, {})[0][1]
    assert events[0].result == "DNS · passed → passed"


@pytest.mark.parametrize("ping_down", [False, True])
def test_partial_dns_after_repair_requires_two_fully_passing_checks(ping_down):
    from netdnsmonitor.repair_history import describe_repairs

    def reading(at, state):
        probe = dict(
            external_reachable=True, dns_ok=True, dns_details={"test": "resolved", "second": state}
        )
        return observations.reading(
            at, 30, probe, dict(down=ping_down), {}, confirmed=True, network="home"
        )

    rows = [
        dict(reading(0, "timeout"), event="Repair · 1 attempted · DNS flush"),
        reading(30, "timeout"),
        reading(60, "timeout"),
    ]
    assert rows[-1]["status"] == "degraded"
    assert "0 followed by recovery" in describe_repairs(rows, 60, {})["home"]
    rows.append(reading(90, "resolved"))
    assert "0 followed by recovery" in describe_repairs(rows, 90, {})["home"]
    rows.append(reading(120, "resolved"))
    assert "1 followed by recovery" in describe_repairs(rows, 120, {})["home"]

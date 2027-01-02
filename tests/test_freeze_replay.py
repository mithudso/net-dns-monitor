"""Exercise the real marker, recorder and review flow without starting any probes."""

import time
from types import SimpleNamespace

import pytest

from netdnsmonitor import incident_replay, isp_pdf
from netdnsmonitor.capture import Capture
from netdnsmonitor.incident_timeline import Event
from tests.test_application_health import click
from tests.test_application_health import owner as owner
from tests.test_incident_evidence import review
from tests.test_service_replay import AT, FAIL, HOME, NOW, OK, TEAM, poll, read
from tests.test_service_replay import timeline as timeline


def test_150_second_freeze_replays_late_failures_without_extending_capture(owner):
    ctrl = owner.reliability
    activity = ctrl.activity
    opened = time.time() - 450
    clock = [opened]
    probes = []
    owner.config.update(
        poll_interval_seconds=30,
        service_checks=[],
        performance_enabled=False,
        peer_discovery_enabled=True,
    )
    owner.profiles._details = {}
    owner.profiles._current = lambda: {}
    owner._capture = Capture(clock=lambda: clock[0], wall=lambda: clock[0])
    owner._capture._start = lambda app, when, interval: probes.append(when - opened)
    owner.peer_network = object()
    owner.peer_registry = SimpleNamespace(
        localization_view=lambda fresh_seconds: [
            dict(answered=True, external_reachable=True, hostname="first.private"),
            dict(answered=True, external_reachable=True, address="192.0.2.123"),
            dict(answered=False, external_reachable=False),
            dict(answered=True, external_reachable=None),
        ]
    )
    ctrl.refresh(owner, force=True)
    click(owner, "mark_stall")
    for second in range(0, 151, 5):
        clock[0] = opened + second
        owner._capture_tick()
        if second % 30 == 0:
            passed = second not in (90, 120)
            owner._last_poll_at = clock[0]
            owner.state_machine.flap_gate.state = "healthy" if passed else "incident"
            activity.poll(owner, dict(external_reachable=passed, dns_ok=passed), {})
            ctrl.drain(owner)
    assert probes == list(range(0, 60, 5))
    assert activity.freeze == (opened, "home")
    click(owner, "working_again")
    assert activity.freeze is None
    report = review(activity.log, opened)
    assert list(dict(report["related"])) == [opened + 90]
    interruption = review(activity.log, opened + 90)
    for text in (report["history"], report["preview"], interruption["preview"]):
        assert "Failed address checks 2" in text and "60 s measured downtime" in text
        assert "Address and DNS checks passed again" in text
        assert "2 nearby Macs reported access" in text
        assert "this Mac's Wi-Fi, VPN and routes" in text
        assert "another device" not in text and "reported no access" not in text
        assert "All concurrent" not in text
    preview = report["preview"]
    assert "Working again · 150 s reported" in preview
    assert "Overlapping interruptions" in preview
    assert "150 s measured" in preview and "0 s unobserved" in preview
    assert "6 routine readings" in preview
    assert isp_pdf.render(preview).startswith(b"%PDF")
    pages = owner._dashboard.pages
    pages.select_incident(opened, "Stall marked", "home")
    ctrl.drain(owner)
    assert pages.markers[1] == opened + 90 and pages._marker() == opened
    click(owner, "history_preview")
    assert pages.preview.string() == preview and pages.buttons["export_pdf"].isEnabled()
    pages.replay.selectItemAtIndex_(1)
    owner._dashboard._target.invoke_(pages.replay)
    ctrl.drain(owner)
    assert pages.history_filters()[-1] == opened + 90
    assert "60 s measured downtime" in pages.history.string()
    assert not pages.buttons["export_pdf"].isEnabled()
    for secret in ("first.private", "192.0.2.123"):
        assert secret not in preview and secret.encode() not in activity.log.path.read_bytes()
    with activity.log._db() as db, db:
        db.execute("DELETE FROM timeline")
        db.execute("DELETE FROM samples")
    assert review(activity.log, opened)["preview"] == preview


def ending(at=AT + 150, start=AT, network=HOME):
    return Event(
        at, network, "Symptom", f"Working again · {at - start:.0f} s reported", incident_at=start
    )


def test_pre_upgrade_snapshot_merges_later_routine_checks_and_keeps_opening(timeline):
    log = timeline.log
    close = Event(AT + 60, HOME, "Capture", "Capture complete")
    timeline.save([Event(AT, HOME, "Capture", "Stall marked"), close], NOW)
    log.append([poll(AT + n) for n in (0, 30, 60)])
    incident_replay.retain(log, [close], [], NOW)
    with log._db() as db, db:
        db.execute("DELETE FROM timeline")
        db.execute("DELETE FROM samples")
    log.append([poll(AT + n, status="dns" if n < 150 else "healthy") for n in (90, 120, 150)])
    late = ending()
    timeline.save(
        [
            Event(AT + 70, HOME, "Symptom", "Working again · 999 s reported", incident_at=AT),
            ending(AT + 75, network="other"),
            ending(AT + 80, start=AT - 1),
            Event(AT + 85, HOME, "Network change", "DNS servers changed"),
            late,
            Event(AT + 180, HOME, "Network change", "Gateway changed"),
        ],
        NOW,
    )
    preview = read(timeline, AT)["preview"]
    assert "6 routine readings" in preview and "Failed DNS checks 2" in preview
    assert "60 s measured downtime" in preview and "Working again · 150 s reported" in preview
    assert "DNS servers changed" in preview and "Gateway changed" not in preview
    assert preview.count("Working again ·") == 1
    incident_replay.retain(log, [late], [], NOW)
    with log._db() as db, db:
        db.execute("DELETE FROM timeline")
        db.execute("DELETE FROM samples")
    assert read(timeline, AT)["preview"] == preview


def test_freeze_links_only_confirmed_overlapping_service_and_network_incidents(timeline):
    timeline.log.append(
        [
            poll(AT - 90, status="dns"),
            poll(AT - 60),
            poll(AT - 30, status="network"),
            poll(AT + 5),
            poll(AT + 90, network="other", status="network", peers=88),
            poll(AT + 120, status="dns"),
            poll(AT + 150),
            poll(AT + 180, status="dns"),
        ]
    )
    timeline.add(Event(AT, HOME, "Capture", "Stall marked"))
    for n, result in [(101, FAIL), (131, FAIL), (141, OK), (151, FAIL), (181, FAIL)]:
        timeline.samples(AT + n, HOME, TEAM, [result], 30)
    timeline.add(ending())
    report = read(timeline, AT)
    assert set(dict(report["related"])) == {AT - 30, AT + 120, (AT + 101, "token1")}
    assert "Teams" in report["history"]
    text = report["preview"]
    assert "Teams" not in text and "Service 1 · TLS failed" in text
    assert "35 s measured downtime" in text
    assert "88 nearby" not in text and "Gap in confirmed readings" not in text
    assert "Other network" in text and "115 s unobserved" in text


def test_no_routine_evidence_after_capture_stays_unobserved(timeline):
    timeline.log.append([poll(AT + n) for n in (0, 30, 60)])
    timeline.save([Event(AT, HOME, "Capture", "Stall marked"), ending()], NOW)
    preview = read(timeline, AT)["preview"]
    assert "90 s unobserved" in preview and "60 s measured" in preview
    assert "0 s measured downtime" in preview
    assert "All concurrent" not in preview and "checks passed again" not in preview


def test_unconfirmed_end_does_not_expand_measured_interval_or_claim_recovery(timeline):
    timeline.log.append([poll(AT + 60, status="network"), poll(AT + 90)])
    stopped = Event(AT + 100, HOME, "Symptom", "End unconfirmed", incident_at=AT)
    timeline.save([Event(AT, HOME, "Capture", "Stall marked"), stopped, ending()], NOW)
    incident_replay.retain(timeline.log, [stopped], [], NOW)
    text = read(timeline, AT)["preview"]
    assert "End unconfirmed" in text and "Working again" not in text
    assert "Recovery unconfirmed" in text and "1 routine reading ·" in text
    assert "0 s measured downtime" in text


def test_second_mark_preserves_the_original_burst_and_earlier_visit_boundary(timeline):
    opened = AT - 10
    close = Event(opened + 60, HOME, "Capture", "Capture complete")
    timeline.log.append(
        [poll(AT - 50, network="other"), poll(AT + 120, status="network"), poll(AT + 150)]
    )
    timeline.save(
        [
            Event(AT - 60, HOME, "Network change", "Gateway changed"),
            Event(opened, HOME, "Capture", "Automatic capture"),
            Event(AT, HOME, "Symptom", "Freeze reported"),
            close,
            ending(),
        ],
        NOW,
    )
    incident_replay.retain(timeline.log, [close, ending()], [], NOW)
    with timeline.log._db() as db, db:
        db.execute("DELETE FROM samples")
        db.execute("DELETE FROM timeline")
    earlier = read(timeline, opened)["preview"]
    report = read(timeline, AT)["preview"]
    assert "Working again" not in earlier and "30 s measured downtime" not in earlier
    assert "Gateway changed" not in report and "30 s measured downtime" in report
    assert "Working again · 150 s reported" in report


def test_archived_positive_peer_counts_survive_schema_upgrade(timeline):
    timeline.log.append([poll(AT, status="network", peers=2)])
    with timeline.log._db() as db, db:
        db.execute("ALTER TABLE samples DROP COLUMN peers_failed")
    text = read(timeline, AT)["preview"]
    assert "2 nearby Macs reported access" in text
    assert "reported no access" not in text
    assert timeline.log.read(NOW)[0]["peers_failed"] is None


@pytest.mark.parametrize(
    ("replies", "expected", "step"),
    [
        (dict(peers=0), "Internet access unknown", "another device"),
        ({}, "Internet access unknown", "another device"),
        (dict(peers="private.name", peers_failed=-1), "Internet access unknown", "another device"),
        (dict(peers=0, peers_failed=1), "1 nearby Mac reported no access", "shared problem"),
        (dict(peers=1, peers_failed=2), "2 nearby Macs reported no access", "reports varied"),
    ],
)
def test_peer_comparison_only_uses_anonymous_counts_during_address_failures(
    timeline, replies, expected, step
):
    timeline.log.append(
        [
            poll(AT, status="network", **replies),
            poll(AT + 30, status="network", **replies),
            poll(AT + 60, peers=87),
        ]
    )
    report = read(timeline, AT)
    for text in (report["preview"], report["history"]):
        assert expected in text and step in text
        assert "private.name" not in text and "87 nearby" not in text
    assert isp_pdf.render(report["preview"]).startswith(b"%PDF")

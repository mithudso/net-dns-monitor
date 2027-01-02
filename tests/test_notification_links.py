"""A click must open the saved interruption, never a plausible alternative."""

import time

import pytest

from netdnsmonitor import (
    distribution,
    incident_replay,
    incident_timeline,
    observations,
    user_notify,
)
from netdnsmonitor import notification_links as links
from netdnsmonitor.app import NetDnsMonitorApp
from tests.test_application_health import deliver
from tests.test_application_health import owner as owner

NOW = 100 * observations.DAY
FIRST = NOW - 12000.125


@pytest.fixture
def log(tmp_path):
    return observations.Log(tmp_path / "samples.db")


def sample(at, status="network", network="home"):
    return dict(at=at, status=status, network=network, cadence=30)


def clicked(log, key, scope=None, days=30):
    # Reopen the file as a fresh process would. No reliance on live service
    # checks, current network, app configuration or the prior alert gate.
    reopened = observations.Log(log.path)
    marker = links.resolve(reopened, key, NOW)
    assert marker is not None
    return incident_replay.read(reopened, NOW, days, scope, marker, {}, {}, preview=True)


@pytest.mark.parametrize(
    "boundary",
    [
        sample(FIRST - 30, network="work"),
        sample(FIRST - 30, "healthy"),
        sample(FIRST - 20, "unknown"),
        sample(FIRST - 30, "sleep"),
        sample(FIRST - 49),
    ],
)
def test_network_link_follows_only_the_continuous_run(log, boundary):
    log.append(
        [
            boundary,
            sample(FIRST),
            sample(FIRST + 30, "dns"),
            sample(FIRST + 60, "healthy"),
            sample(FIRST + 90),
        ]
    )
    marker = links.network_marker(log, FIRST + 30)
    assert marker == FIRST
    assert links.network_marker(log, FIRST + 31) is None
    assert links.network_marker(log, FIRST + 60) is None
    key = links.identifier()
    assert links.save(log, key, marker, NOW)
    assert links.save(log, key, marker, NOW)
    assert not links.save(log, key, FIRST + 90, NOW)
    assert links.resolve(log, key, NOW) == marker
    assert "Address interruption" in clicked(log, key)["history_status"]
    assert not clicked(log, key, scope="work")["preview"]


def test_unavailable_expired_and_malformed_links_are_not_retargeted(log):
    key = links.identifier()
    assert links.resolve(log, key, NOW) is None
    assert links.network_marker(log, FIRST) is None
    assert not log.path.exists()
    log.append([sample(FIRST)])
    assert links.resolve(log, key, NOW) is None
    assert not links.save(log, key, (FIRST, "private.example"), NOW)
    assert not links.save(log, key, NOW + 1, NOW)
    assert not links.save(log, "secret", FIRST, NOW)
    assert links.save(log, key, FIRST, NOW)
    assert links.resolve(log, "incident-' OR 1=1", NOW) is None
    assert links.resolve(log, links.identifier(), NOW) is None
    assert links.resolve(log, key, FIRST - 1) is None
    expired = NOW + 30 * observations.DAY
    assert links.resolve(log, key, expired) is None
    assert links.save(log, links.identifier(), expired, expired)
    with log._db() as db:
        assert db.execute("SELECT count(*) FROM notification_links").fetchone()[0] == 1
    assert b"private.example" not in log.path.read_bytes()


def test_simultaneous_linked_services_survive_relaunch_recovery_and_picker_limit(log):
    timeline = incident_timeline.Timeline(log)
    aliases = incident_timeline.service_ids(["teams", "https://private.example"])
    keys = [links.identifier(), links.identifier()]
    for i in range(103):
        at = FIRST + 80 * i
        fail = [dict(ok=False, stage="TLS"), dict(ok=False, stage="TCP")]
        for second, rows in [(0, fail), (30, fail), (60, [dict(ok=True)] * 2)]:
            timeline.samples(at + second, "home", aliases, rows, 30)
    timeline.save(list(timeline.waiting), NOW)
    for key, token in zip(keys, aliases, strict=True):
        assert links.save(log, key, (FIRST, token), NOW)
        assert token not in key and "private.example" not in key
    for key, stage, other in [(keys[0], "TLS", "TCP"), (keys[1], "TCP", "TLS")]:
        result = clicked(log, key)
        assert len(result["captures"]) == 101
        assert f"{stage} failed" in result["preview"] and f"{other} failed" not in result["preview"]
        assert "responded again" in result["preview"]
        assert not clicked(log, key, scope="other")["preview"]
    with log._db() as db, db:
        db.execute("DELETE FROM timeline WHERE at=?", (FIRST,))
    assert not clicked(log, keys[0])["preview"]


def test_old_network_click_respects_period_and_missing_evidence(log):
    first = NOW - 3 * observations.DAY
    log.append([sample(first)] + [sample(FIRST + i * 90, status="dns") for i in range(102)])
    key = links.identifier()
    assert links.save(log, key, first, NOW)
    assert "Address interruption" in clicked(log, key)["history_status"]
    assert not clicked(log, key, days=1)["preview"]
    with log._db() as db, db:
        db.execute("DELETE FROM samples WHERE at=?", (first,))
    assert not clicked(log, key)["preview"]


def test_delegate_registered_before_main_loop_for_cold_click(tmp_path, monkeypatch):
    handlers = []
    monkeypatch.setattr(user_notify, "install_response_handler", handlers.append)
    app = NetDnsMonitorApp(config_path=str(tmp_path / "none"))
    assert handlers == [app._open_notice]


@pytest.fixture
def notices(owner, monkeypatch):
    banners = []

    def post(title, subtitle, message, *, identifier=None):
        banners.append((identifier, subtitle, message))
        return user_notify.STATUS_QUEUED

    monkeypatch.setattr(user_notify, "post", post)
    # The shared fixture creates a real, offscreen dashboard. Keep it there.
    owner.open_dashboard = lambda: None
    owner.config.update(service_alerts=True, performance_enabled=False)
    return banners


def test_click_recovered_service_after_moving_networks_selects_exact_history(owner, notices):
    both_failed = [dict(ok=False, stage="TLS"), dict(ok=False, stage="TCP")]
    # Stagger the transitions to keep both single-incident links.
    deliver(owner, [both_failed[0], dict(ok=True)])
    assert not notices
    deliver(owner, both_failed)
    deliver(owner, both_failed)
    assert len(notices) == 2
    first, second = (notice[0] for notice in notices)
    assert first != second and all(links.valid(key) for key in (first, second))
    deliver(owner, [dict(ok=True), both_failed[1]])
    deliver(owner, [dict(ok=True)] * 2)
    assert len(notices) == 4
    assert [item[0] for item in notices[2:]] == [first, second]
    owner.profiles.key = "other"
    pages = owner._dashboard.pages
    pages.query.setStringValue_("unrelated search")
    # Two clicks can race the same worker slot. Honor the latest one.
    owner._open_notice(first)
    owner._open_notice(second)
    owner.reliability.drain(owner)
    assert pages.page == "history"
    history = pages.history.string()
    assert "TCP failed" in history and "TLS failed" not in history
    assert "responded again" in history
    owner._open_notice(notices[2][0])
    owner.reliability.drain(owner)
    assert pages.page == "history"
    history = pages.history.string()
    assert "TLS failed" in history and "TCP failed" not in history
    assert not pages.buttons["export_pdf"].isEnabled()


def test_one_notice_and_recovery_link_to_both_exact_incidents(owner, notices):
    failed = [dict(ok=False, stage="TLS"), dict(ok=False, stage="TCP")]
    deliver(owner, failed)
    deliver(owner, failed, extra=True)
    assert not notices
    deliver(owner, failed)
    [(key, _, text)] = notices
    assert "Teams" in text and "Zoom" in text and "History" in text
    deliver(owner, [dict(ok=True)] * 2, extra=True)
    assert len(notices) == 1
    deliver(owner, [dict(ok=True)] * 2)
    assert len(notices) == 2
    assert notices[-1][0] == key and "responded again" in notices[-1][2]
    owner.profiles.key = "elsewhere"
    pages = owner._dashboard.pages
    pages.query.setStringValue_("unrelated")
    owner._open_notice(key)
    owner.reliability.drain(owner)
    assert pages.page == "history"
    text = pages.history.string()
    assert "TLS failed" in text and "TCP failed" in text and "Next step" in text
    assert text.count("responded again") == 2
    assert "Teams" in text and "Zoom" in text
    assert pages.history_filters()[-1][1] == key
    assert not pages.buttons["export_pdf"].isEnabled()


def test_separate_ongoing_failure_and_recovery_edges_in_same_round(owner, notices):
    failed = dict(ok=False, stage="DNS")
    deliver(owner, [failed, dict(ok=True)])
    deliver(owner, [failed, failed])
    deliver(owner, [dict(ok=True), failed])
    assert len(notices) == 3
    teams, zoom, recovery = notices
    assert teams[0] == recovery[0] != zoom[0]
    assert "Teams responded again" in recovery[2]
    assert "Zoom failed" in zoom[2] and "DNS lookup failed" in zoom[2]


@pytest.mark.parametrize("together", ["opened", "recovered"])
def test_partial_transitions_open_the_right_number_of_incidents(owner, notices, together):
    fail, passed = dict(ok=False, stage="TCP"), dict(ok=True)
    deliver(owner, [fail, fail if together == "opened" else passed])
    deliver(owner, [fail, fail])
    deliver(owner, [fail, fail])
    if together == "opened":
        deliver(owner, [passed, fail])
    deliver(owner, [passed, passed])
    assert len(notices) == 3
    assert len({key for key, _, _ in notices}) == 3
    for i, (key, _, _) in enumerate(notices):
        owner._open_notice(key)
        owner.reliability.drain(owner)
        text = owner._dashboard.pages.history.string()
        if i == (0 if together == "opened" else 2):
            assert "Teams" in text and "Zoom" in text
            assert text.count("responded again") == 2
        else:
            assert ("Teams" in text) != ("Zoom" in text)


def test_service_change_during_record_drops_pending_alert(owner, notices):
    failed = [dict(ok=False, stage="DNS")] * 2
    deliver(owner, failed)
    activity = owner.reliability.activity
    activity.complete(
        owner,
        "services",
        (failed, ""),
        (activity.generation, owner.profiles.key, tuple(owner.config["service_checks"]), False),
        None,
    )
    assert "record" in owner.reliability.running
    owner.config["service_checks"] = ["teams"]
    activity.settings_changed(owner)
    owner.reliability.drain(owner)
    assert not notices


def test_uncertain_grouped_recovery_excludes_custom_hosts(owner, notices):
    owner.config["service_checks"] = ["teams", "https://private.example"]
    failed = dict(ok=False, stage="DNS", summary="private.example")
    deliver(owner, [failed] * 2)
    deliver(owner, [failed] * 2)
    deliver(owner, [failed, dict(ok=None, stage="HTTP", status=301)])
    deliver(owner, [dict(ok=True)] * 2)
    assert len(notices) == 2
    assert "Recovery time uncertain" in notices[1][2]
    assert "DNS lookup failed" in notices[0][2]
    assert "private.example" not in str(notices)


@pytest.mark.parametrize(
    "edition, network, trusted, state, detail",
    [
        ("appstore", None, False, "Unavailable", "Test again"),
        ("direct", None, False, "Paused", "identify"),
        ("free", "home", False, "Paused", "trust"),
        ("direct", "home", True, "On", "two scheduled failures"),
    ],
)
def test_apps_show_effective_alert_status(owner, notices, edition, network, trusted, state, detail):
    owner.capabilities = distribution.detect({"NETDNS_DISTRIBUTION": edition})
    owner.profiles.key = network
    owner.profiles.trusted = trusted
    owner.profiles.can_check_services = lambda: trusted or edition == "appstore"
    failed = [dict(ok=False, stage="DNS", summary="DNS failure")] * 2
    deliver(owner, failed)
    deliver(owner, failed)
    owner.reliability.refresh(owner, force=True)
    health = owner._dashboard.pages.health
    assert health.data["alerts"] is (state == "On")
    assert f"Service alerts now · {state}" in health._applications()
    assert detail in health._applications()
    assert bool(notices) is (state == "On")
    if edition == "appstore":
        assert len(owner.reliability.activity.services) == 2


def test_group_reopens_redacted_beyond_picker_limit_and_never_retargets(log):
    timeline = incident_timeline.Timeline(log)
    aliases = incident_timeline.service_ids(["teams", "https://private.example"])
    key = links.identifier()
    members = tuple((FIRST, token) for token in aliases)
    for i in range(54):
        at = FIRST + 90 * i
        failed = [dict(ok=False, stage="DNS")] * 2
        for offset, rows in [(0, failed), (30, failed), (60, [dict(ok=True)] * 2)]:
            timeline.samples(at + offset, "home", aliases, rows, 30)
    timeline.save(list(timeline.waiting), NOW)
    assert links.save(log, key, members, NOW)
    assert links.save(log, key, members[::-1], NOW)
    assert not links.save(log, key, (members[0], (FIRST + 90, members[1][1])), NOW)
    assert not links.save(log, key, members[0], NOW)
    assert not links.save(log, links.identifier(), (members[0], members[0]), NOW)
    assert not links.save(log, links.identifier(), (members[0], (FIRST, "private.example")), NOW)
    assert not clicked(log, key, scope="work")["preview"]
    marker = links.resolve(log, key, NOW)
    result = incident_replay.read(
        observations.Log(log.path), NOW, 30, None, marker, {"home": "Office"}, aliases, preview=True
    )
    assert [choice[0] for choice in result["captures"]] == [marker, *sorted(members)]
    assert "Teams" in result["history"]
    assert all(
        text not in result["preview"] for text in ("Teams", "private.example", "Office", key)
    )
    assert result["preview"].count("responded again") == 2
    assert "DNS lookup failed" in result["preview"]
    for member in members:
        selected = incident_replay.read(log, NOW, 30, None, member, {}, {}, preview=True)
        assert "Single incident" in selected["history_status"]
    with log._db() as db, db:
        db.execute("DELETE FROM timeline WHERE at=? AND service=?", members[0])
    assert not clicked(log, key)["preview"]
    with log._db() as db, db:
        links.trim(db, NOW + 30 * observations.DAY)
        assert not db.execute("SELECT * FROM notification_members").fetchall()
    assert links.resolve(log, key, NOW) is None


def test_click_during_ladder_waits_for_exact_saved_poll(owner, notices):
    owner.config.update(service_checks=[], recovery_notifications=True)
    owner._poll_thread = object()
    probe = dict(external_reachable=True, dns_ok=False)
    owner._open_incident("now", "dns", probe)
    [(key, _, _)] = notices
    assert links.valid(key)
    owner._open_notice(key)
    owner.reliability.drain(owner)
    assert "expired" not in owner.reliability.message
    owner._poll_thread = None
    owner.state_machine.flap_gate.state = "incident"
    owner._last_poll_at = time.time()
    owner.reliability.activity.poll(owner, probe, {})
    owner.reliability.drain(owner)
    pages = owner._dashboard.pages
    assert pages.page == "history"
    assert pages.history_filters()[-1] == owner._last_poll_at
    assert "DNS interruption" in pages.history.string()

    marker = owner._last_poll_at
    owner._close_incident("flap_gate")
    assert notices[-1][:2] == (key, "Connection recovered")
    owner.state_machine.flap_gate.state = "healthy"
    owner._last_poll_at = time.time()
    owner.reliability.activity.poll(owner, dict(external_reachable=True, dns_ok=True), {})
    owner._open_notice(key)
    owner.reliability.drain(owner)
    assert pages.history_filters()[-1] == marker
    assert "Checks passed" in pages.history.string()


def test_expired_notification_shows_explanation_instead_of_another_incident(owner, notices):
    key = links.identifier()
    old = time.time() - 31 * observations.DAY
    assert links.save(owner.reliability.activity.log, key, old, old)
    owner._open_notice(key)
    owner.reliability.drain(owner)
    assert owner._dashboard.pages.page == "overview"
    assert "expired" in owner.reliability.message
    assert not notices

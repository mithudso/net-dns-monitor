"""A click must open the saved interruption, never a plausible alternative."""

import time

import pytest

from netdnsmonitor import incident_replay, incident_timeline, observations, user_notify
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
    deliver(owner, both_failed)
    assert not notices
    deliver(owner, both_failed)
    assert len(notices) == 2
    first, second = (notice[0] for notice in notices)
    assert first != second and all(links.valid(key) for key in (first, second))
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

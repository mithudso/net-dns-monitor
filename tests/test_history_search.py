"""Exercise the real History worker, selector and reviewed export offline."""

from datetime import datetime

from netdnsmonitor import incident_replay as replay
from netdnsmonitor import incident_timeline as events
from netdnsmonitor import observations
from tests.test_application_health import click, conflict
from tests.test_application_health import owner as owner

NOW = 40 * observations.DAY
AT = NOW - 600
HOME = "private-network-id"
ALIASES = {"secret-token": "Teams", "other": "Zoom"}


def search(t, query, marker=None, scope=None):
    return replay.read(
        t.log,
        NOW,
        1,
        scope,
        marker,
        {HOME: "Private Wi-Fi"},
        ALIASES,
        preview=True,
        query=query,
    )


def test_filter_before_limit_and_never_combine_simultaneous_app_results(tmp_path):
    t = events.Timeline(observations.Log(tmp_path / "search.db"))
    for n in range(105):
        at = NOW - 19000 + 140 * n
        stage = "TLS" if not n else "TCP"
        rows = [dict(ok=False, stage=stage), dict(ok=False, stage="DNS")]
        for offset in (0, 30):
            t.samples(at + offset, HOME, ALIASES, rows, 30)
        t.samples(at + 60, HOME, ALIASES, [dict(ok=True)] * 2, 30)
    t.save(list(t.waiting), NOW)
    assert len(search(t, "")["captures"]) == 100
    marker = (NOW - 19000, "secret-token")
    query = f"wI-Fi Teams TLS {datetime.fromtimestamp(marker[0]):%Y-%m-%d}"
    assert [k for k, _ in search(t, query)["captures"]] == [marker]
    text = search(t, query, marker)["preview"]
    assert "TLS failed" in text
    assert not any(word in text for word in ("Teams", "Private", "secret-token", HOME))
    assert not search(t, "Zoom TLS", marker)["preview"]
    assert not search(t, "Teams DNS")["captures"]
    assert not search(t, query, scope="other")["captures"]


def test_search_freezes_network_interruptions_and_service_only_retests(tmp_path):
    t = events.Timeline(observations.Log(tmp_path / "search.db"))
    t.log.append([dict(at=AT, network=HOME, cadence=30, status="dns")])
    t.save(
        [
            events.Event(AT + 1, HOME, "Symptom", "Freeze reported"),
            events.Event(AT + 2, HOME, "Capture", "Stall marked"),
            events.Event(AT + 3, HOME, "Test again", "TLS failed → Passed", "secret-token"),
            events.Event(AT + 3, HOME, "Test again", "DNS failed → Passed", "other"),
        ],
        NOW,
    )
    assert [m for m, _ in search(t, "freeze")["captures"]] == [AT + 2, AT + 1]
    assert search(t, "network DNS interruption")["captures"][0][0] == AT
    assert "TLS failed" in search(t, "retest TEAMS tls", AT + 3)["preview"]
    assert not search(t, "retest zoom tls")["captures"]
    assert not search(t, "secret-token")["captures"]


def test_native_search_selection_and_export_follow_exact_filter(owner):
    p = conflict(owner)
    p.show_page("history")
    p.query.setStringValue_("teams TLS")
    dashboard = owner._dashboard
    dashboard._target.invoke_(p.query)
    owner.reliability.drain(owner)
    assert "Teams" in p.history.string()
    assert p.replay.numberOfItems() == 2
    click(owner, "history_preview")
    assert not p.buttons["export_pdf"].isEnabled()
    assert "Select one" in p.history_status.stringValue()
    p.replay.selectItemAtIndex_(1)
    dashboard._target.invoke_(p.replay)
    owner.reliability.drain(owner)
    assert p.history_filters()[0] == "teams TLS"
    assert p.history_filters()[-1] == p.current_incident[0]
    click(owner, "history_preview")
    assert p.buttons["export_pdf"].isEnabled()
    assert "Service 1" in p.preview.string() and "Teams" not in p.preview.string()
    click(owner, "history_clear")
    assert not p.query.stringValue() and p._marker() is None
    assert not p.buttons["export_pdf"].isEnabled()


def test_scoped_search_cannot_preview_unrelated_period(owner):
    conflict(owner)
    result = owner.reliability._history(
        owner, ("Zoom", "week", "home"), preview=True, include_replays=True
    )()
    assert not result["preview"] and "No matching" in result["history"]

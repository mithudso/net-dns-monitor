"""Offline reproduction of the late latency spike and anonymous cross-device guidance."""

from datetime import UTC, datetime

import pytest

from netdnsmonitor import incident_replay, inspection, isp_pdf, readiness, replay
from netdnsmonitor.incident_timeline import Event
from tests.test_application_health import owner as owner
from tests.test_freeze_replay import ending
from tests.test_service_replay import AT, HOME, NOW, TEAM, poll, read
from tests.test_service_replay import timeline as timeline


def beat(offset, latency, loss=0, network=HOME):
    return dict(
        at=datetime.fromtimestamp(AT + offset, UTC).isoformat(),
        network=network,
        rtt_ms=latency,
        loss_pct=loss,
        down=loss == 100,
        hostname="secret.example",
    )


def event(offset, latency, token="token1", mode="regular"):
    return Event(AT + offset, HOME, "Service", "Passed", token, latency, mode)


def test_late_spike_isolated_from_before_and_after_without_claiming_downtime(timeline):
    close = Event(AT + 60, HOME, "Capture", "Capture complete")
    log = timeline.log
    timeline.save(
        [
            Event(AT, HOME, "Capture", "Stall marked"),
            close,
            event(-10, 54),
            event(51, 949, mode="diagnostic"),
        ],
        AT + 60,
    )
    log.append(
        [poll(AT - 60, rtt_ms=9, dns_ms=5, signal=-51), poll(AT), poll(AT + 30), poll(AT + 60)]
    )
    incident_replay.retain(log, [close], [beat(-45, 530, 90), beat(5, 10)], AT + 60)
    stop = ending()
    timeline.save([event(120, 425), stop], AT + 150)
    log.append([poll(AT + n, dns_ms=17, signal=-81) for n in (90, 120, 150)])
    incident_replay.retain(
        log, [stop], [beat(5, 10), beat(90, 890, 100), beat(91, 8123, 100, "other")], AT + 150
    )
    initial = incident_replay.read(log, AT + 150, 1, HOME, AT, {}, TEAM, preview=False)
    assert "After · first minute (in progress)" in initial["history"]
    assert "150 s reported · 0 s measured downtime" in initial["freeze_summary"]
    assert "Weak Wi-Fi" in initial["freeze_summary"]
    log.append([poll(AT + 180, signal=-54, dns_ms=8, rtt_ms=20)])
    timeline.save([event(170, 43), event(190, 14, token="another-token")], NOW)
    incident_replay.retain(log, [stop], [beat(90, 890, 100), beat(165, 20), beat(211, 1234)], NOW)
    result = read(timeline, AT)
    for view in ("history", "preview"):
        text = result[view]
        before, rest = text.split("Before · prior 5 min")[1].split("During · reported freeze")
        during, after = rest.split("After · first minute")
        assert "Latency 9–530 ms" in before and "Loss 90%" in before and "54 ms" in before
        assert "Latency 10–890 ms" in during and "530" not in during
        assert "Loss 0–100%" in during and "2 heartbeats" in during
        assert "DNS 17 ms" in during and "Wi-Fi -81 dBm" in during
        assert "Response 425 ms" in during and "Response 949" not in during
        assert "Latency 20 ms" in after and "DNS 8 ms" in after and "Wi-Fi -54 dBm" in after
        assert "Response 43 ms" in after and "Response 14 ms" in after
        assert "8123" not in text and "1234" not in text
        assert "0 s measured downtime" in text
    preview = result["preview"]
    assert "Teams" in result["history"] and "Service 1" in preview and "Service 2" in preview
    assert not any(s in preview for s in ("Teams", "private", "token", "secret.example", HOME))
    assert "Latency 10–890".encode("cp1252").hex().encode() in isp_pdf.render(preview)
    with log._db() as db, db:
        db.execute("DELETE FROM timeline")
        db.execute("DELETE FROM samples")
    assert read(timeline, AT)["preview"] == preview


@pytest.mark.parametrize("boundary", ["sleep", "other network"])
def test_before_and_after_exclude_neighboring_visits(timeline, boundary):
    def barrier(at):
        if boundary == "sleep":
            return dict(at=at, status="sleep", network=None)
        return poll(at, "other")

    timeline.log.append(
        [
            poll(AT - 90, rtt_ms=8722),
            barrier(AT - 30),
            poll(AT, status="network"),
            poll(AT + 30, status="network"),
            barrier(AT + 155),
            poll(AT + 185, rtt_ms=8711),
        ]
    )
    timeline.save(
        [Event(AT, HOME, "Capture", "Stall marked"), ending(), event(-80, 8722), event(180, 8711)],
        NOW,
    )
    incident_replay.retain(timeline.log, [ending()], [beat(-88, 8722), beat(184, 8711)], NOW)
    report = read(timeline, AT)
    assert "Before · prior 5 min · No readings" in report["preview"]
    assert "After · first minute · No readings" in report["preview"]
    assert "8722" not in report["preview"] and "8711" not in report["preview"]
    assert "30 s measured downtime" in report["freeze_summary"]
    assert "120 s without continuous readings" in report["freeze_summary"]


def test_post_freeze_pass_cannot_backfill_measurement_or_confirm_recovery(timeline):
    timeline.log.append([poll(AT + 135, status="network"), poll(AT + 165, status="healthy")])
    timeline.save([Event(AT, HOME, "Capture", "Stall marked"), ending()], NOW)
    data = read(timeline, AT)
    assert "0 s measured downtime" in data["freeze_summary"]
    assert "150 s unobserved" in data["preview"]
    assert "Recovery unconfirmed" in data["preview"]
    assert "passed again" not in data["preview"]


@pytest.mark.parametrize(
    ("up", "down", "evidence", "step"),
    [
        (0, 3, "3 nearby Macs reported no access", "shared problem"),
        (1, 0, "1 nearby Mac reported access", "Wi-Fi, VPN and routes"),
        (1, 2, "2 nearby Macs reported no access", "reports varied"),
    ],
)
def test_live_recap_and_freeze_agree_on_current_peer_evidence(
    owner, timeline, up, down, evidence, step
):
    rows = [poll(AT, peers=77), poll(AT + 30, status="network", peers=up, peers_failed=down)]
    assessed = readiness.assess(rows, HOME, AT + 30)
    assert evidence in " ".join(assessed.lines) and step in assessed.next_step
    assert "77 nearby" not in repr(assessed)
    recap = replay.recap(rows, [], AT + 30, network=HOME)
    assert evidence in recap and step in recap and "77 nearby" not in recap
    timeline.log.append(rows)
    timeline.save([Event(AT, HOME, "Capture", "Stall marked"), ending()], NOW)
    data = read(timeline, AT)
    for item in ("freeze_summary", "history", "preview"):
        assert evidence in data[item] and step in data[item] and "77 nearby" not in data[item]
    owner.reliability.activity.recent.append(dict(rows[-1], network="home", at=owner._last_poll_at))
    guide = dict(
        next_step="Check the active link and router. Compare another device before switching networks."
    )
    inspection.add_guidance(owner, guide)
    assert evidence in guide["reasoning"] and step in guide["next_step"]


def test_unknown_or_malformed_peer_counts_are_not_evidence():
    rows = [poll(AT, status="network", peers="secret.name", peers_failed=-1)]
    result = readiness.assess(rows, HOME, AT)
    assert "another device" in result.next_step and "secret.name" not in repr(result)
    assert "nearby" not in replay.recap(rows, [], AT, network=HOME)

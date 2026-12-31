"""Offline coverage for the optional explanations and delayed escalation."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from netdnsmonitor import insights
from netdnsmonitor.ai_consent import gate_escalator
from netdnsmonitor.incident_history import summarize
from netdnsmonitor.state_machine import StateMachine

PREVIEW = """
2026-12-31 04:13:02 UTC · DNS · 2m 5s
Recovered 2026-12-31 04:15:07 UTC · 1 actions · 0 peer observations

2026-12-29 04:33:22 UTC · DNS · 2m
Recovered 2026-12-29 04:35:22 UTC · 0 actions · 0 peer observations

2026-12-28 10:15:01 UTC · Ping · 33s
Recovered 2026-12-28 10:15:34 UTC · 1 actions · 0 peer observations
"""
PATTERNS = "Repeated detections · DNS × 2"
DOWN = {"dns_ok": False, "external_reachable": False, "name": "private-example"}
UP = {"dns_ok": True, "external_reachable": True}


class Local:
    def __init__(self, info=None):
        self.info = info if info is not None else {"details": {"format": "gguf"}}
        self.calls = []
        self.closed = 0

    def __call__(self, host, port, *, timeout):
        assert (host, port) == ("127.0.0.1", 11434)
        assert 0 < timeout <= 60
        return self

    def request(self, method, path, body, headers):
        assert method == "POST"
        self.calls.append((path, json.loads(body)))

    def getresponse(self):
        return self

    status = 200

    def read(self, limit):
        assert 0 < limit <= 2_000_000
        if self.calls[-1][0] == "/api/show":
            return json.dumps(self.info).encode()
        return b'{"response":"Consider comparing resolver settings.", "done":true}'

    def close(self):
        self.closed += 1


def test_optional_local_explanation_receives_only_aggregates():
    local = Local()
    text = insights.explain(
        PREVIEW + "secret.host", PATTERNS + " secret.host", "installed:3b", connection=local
    )
    assert [call[0] for call in local.calls] == ["/api/show", "/api/generate"]
    assert local.closed == 2
    payload = local.calls[1][1]
    assert payload["model"] == "installed:3b"
    assert "DNS" in payload["prompt"]
    for secret in ("secret.host", "2026-12", "04:13:02", "peer observations"):
        assert secret not in str(local.calls)
    assert "Consider comparing" in text and "hypothesis" in text.lower()


def test_no_model_or_no_evidence_skips_local_requests(tmp_path):
    local = Local()
    text = insights.explain(PREVIEW, PATTERNS, connection=local)
    assert "2m 5s" in text and "2m" in text and "DNS × 2" in text
    assert "04:00 UTC" in text
    assert "No recorded" in insights.explain("", "", "installed", connection=local)
    now = datetime(2026, 12, 31, 6, tzinfo=UTC)
    history = summarize(
        tmp_path,
        episode={
            "trigger_detector": "ping",
            "started_at": (now - timedelta(hours=1, minutes=2, seconds=3)).isoformat(),
            "trigger_reason": "secret.host",
        },
        now=now,
    )
    active = insights.explain(history["preview"], history["patterns"], connection=local)
    assert "Ping · 1h 2m 3s observed" in active and "secret.host" not in active
    assert not local.calls


@pytest.mark.parametrize(
    "info",
    [
        {},
        {"details": {"format": "gguf"}, "remote_model": "test"},
        {"details": {"format": "gguf"}, "remote_host": "example.test"},
        {"details": {"format": "gguf", "remote_host": "example.test"}},
    ],
)
def test_uncertain_or_remote_model_never_receives_a_prompt(info):
    local = Local(info)
    text = insights.explain(PREVIEW, PATTERNS, "test", connection=local)
    assert [call[0] for call in local.calls] == ["/api/show"]
    assert "unavailable" in text and "2m 5s" in text


def test_never_follow_redirect_or_echo_exception():
    local = Local()
    local.status = 302
    assert "unavailable" in insights.explain(PREVIEW, PATTERNS, "test", connection=local)
    assert len(local.calls) == 1

    def broken(*args, **kwargs):
        raise ValueError("sensitive")

    result = insights.explain(PREVIEW, PATTERNS, "test", connection=broken)
    assert "sensitive" not in result and "unavailable" in result


def machine_with(escalator, **kwargs):
    return StateMachine(
        lambda: DOWN,
        lambda step: "private-example",
        escalator,
        log_watcher=lambda: ["private-example"],
        sensitive_strings=["private-example"],
        failure_threshold=1,
        success_threshold=2,
        **kwargs,
    )


def recover(machine):
    machine.prober = lambda: UP
    machine.tick()
    assert machine.retry_deferred() is None
    machine.tick()


def test_only_retry_after_recovery_and_current_measurements():
    calls = []

    def send(bundle):
        calls.append(bundle)
        return {"analysis": "Compare DNS."} if len(calls) > 1 else {"error": "APIConnectionError"}

    machine = machine_with(send, deferred_analysis=True)
    report = machine.tick()
    assert report["escalation"]["deferred"]
    assert "private-example" in str(report["probe_results"])
    assert "private-example" not in str(machine._deferred)
    assert machine.retry_deferred() is None
    recover(machine)
    machine.prober = dict
    machine.tick()
    assert machine.retry_deferred() is None
    machine.prober = lambda: UP
    machine.tick()
    assert "Compare DNS." in machine.retry_deferred()
    assert machine.retry_deferred() is None
    assert len(calls) == 2 and "private-example" not in str(calls)
    assert "historical" in str(calls[-1]).lower()


@pytest.mark.parametrize(
    "error",
    ["permission denied", "AuthenticationError (HTTP 401)", "model declined", "empty response"],
)
def test_rejected_requests_are_not_queued(error):
    machine = machine_with(lambda bundle: {"error": error}, deferred_analysis=True)
    machine.tick()
    assert not machine._deferred


def test_disabled_and_expired_retries_are_dropped():
    now = [0]
    machine = machine_with(lambda bundle: {"error": "APITimeoutError"}, clock=lambda: now[0])
    machine.tick()
    assert not machine._deferred
    recover(machine)
    machine.deferred_analysis = True
    machine.prober = lambda: DOWN
    machine.tick()
    assert machine._deferred
    now[0] = 86400
    recover(machine)
    assert not machine._deferred
    assert machine.retry_deferred() is None


def test_revoking_consent_blocks_the_delayed_attempt():
    allowed = [True]
    calls = []

    def send(bundle):
        calls.append(bundle)
        return {"error": "APIConnectionError"}

    machine = machine_with(gate_escalator(send, lambda: allowed[0]), deferred_analysis=True)
    machine.tick()
    allowed[0] = False
    recover(machine)
    assert "unavailable" in machine.retry_deferred()
    assert machine.retry_deferred() is None
    assert len(calls) == 1


def test_bounded_queue_retries_once_even_on_another_timeout():
    def send(bundle):
        raise TimeoutError("private-example")

    machine = machine_with(send, deferred_analysis=True)
    for _ in range(10):
        machine.prober = lambda: DOWN
        machine.tick()
        recover(machine)
    assert len(machine._deferred) == 8
    for _ in range(8):
        text = machine.retry_deferred()
        assert "unavailable" in text and "private-example" not in text
    assert machine.retry_deferred() is None

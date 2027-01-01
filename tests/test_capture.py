"""Exercise the independent sample clock with fake probes and no live timers."""

import threading
from types import SimpleNamespace

import pytest

from netdnsmonitor import app
from netdnsmonitor.capture import Capture, LimitedResolver


@pytest.fixture
def monitor(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "missing"))
    now = [0]
    events = []
    controller.profiles.read = lambda: {}
    controller._capture = Capture(clock=lambda: now[0], wall=lambda: 1000 + now[0])
    controller._notify = lambda *_: pytest.fail("A sample sent a notification")
    controller.state_machine.prober = lambda: pytest.fail("A sample entered the incident gate")
    controller.state_machine.repair_executor = lambda *_: pytest.fail("A sample ran a repair")

    def receive(owner, at, probe, event, cadence):
        assert owner is controller and threading.current_thread() is threading.main_thread()
        events.append((at, probe, event, cadence))

    def probe():
        assert threading.current_thread() is not threading.main_thread()
        return {"external_reachable": True, "dns_ok": False, "dns_details": {"private.test": 0}}

    controller.reliability.activity.capture = receive
    controller.setup_probe = probe
    return SimpleNamespace(app=controller, now=now, events=events, capture=controller._capture)


def finish(m):
    m.capture._thread.join(2)
    assert not m.capture._thread.is_alive()
    m.capture.tick(m.app)


def test_menu_marks_once_and_collects_one_minute_without_touching_gate(monitor):
    m = monitor
    menu = m.app.menu["I'm having a problem"]
    assert menu.callback == m.app.mark_stall
    menu.callback(None)
    assert "60 s" in menu.title
    assert m.events == [(1000, None, "Stall marked", 5)]
    m.app.mark_stall()
    for t in range(0, 60, 5):
        m.now[0] = t
        m.capture.tick(m.app)
        if m.capture._thread is not None:
            finish(m)
    assert "5 s" in m.capture.status()
    m.now[0] = 60
    m.app._capture_tick()
    assert menu.title == "I'm having a problem"
    assert m.events[1:-1] == [
        (t, {"external_reachable": True, "dns_ok": False}, "Stall capture", 5)
        for t in range(1000, 1060, 5)
    ]
    assert m.events[-1] == (1060, None, "Capture complete", 5)
    assert not m.capture.status() and m.capture._thread is None
    assert m.app.state_machine.flap_gate.consecutive_failures == 0


def test_blocked_diagnosis_keeps_sampling_at_poll_cadence(monitor):
    m = monitor
    release = threading.Event()
    entered = threading.Event()

    def blocked():
        with m.app.state_machine.lock:
            entered.set()
            release.wait(4)
        return (None,) * 5

    m.app._collect_poll = blocked
    m.app._complete_poll = lambda *_: None
    m.app.schedule_poll()
    poll = m.app._poll_thread
    try:
        assert entered.wait(2)
        m.app._poll_started = 0
        step = m.app.config["poll_interval_seconds"]
        m.now[0] = step - 1
        m.app._ui_tick()
        assert m.capture._thread is None
        for t in (step, 2 * step):
            m.now[0] = t
            m.app.schedule_poll()
            m.app._ui_tick()
            finish(m)
            assert m.app._poll_thread is poll and poll.is_alive()
            assert m.events[-1][0] == 1000 + t
            assert m.events[-1][2:] == ("Background check", step)
    finally:
        release.set()
        poll.join(2)
    m.now[0] += step
    m.app._ui_tick()
    assert m.app._poll_thread is None and m.capture._thread is None
    assert len(m.events) == 2


@pytest.mark.parametrize("change", ["sleep", "wake", "switch", "dns"])
def test_interrupted_burst_discards_late_results(monitor, change):
    m = monitor
    ctx = {"identity": "red", "dns": ["a"]}
    m.app.profiles.enabled = True
    m.app.profiles.read = lambda: ctx
    m.app.profiles.refresh()
    m.app.mark_stall()
    m.capture._thread.join(2)
    if change == "sleep":
        m.app.reliability.activity.awake = False
    elif change == "wake":
        m.app.reliability.activity.generation += 2
    elif change == "switch":
        m.app.profiles.key = "blue"
    else:
        ctx["dns"] = ["b"]
    m.now[0] = 1
    m.capture.tick(m.app)
    assert not m.capture.status()
    assert [e[2] for e in m.events] == ["Stall marked", "Capture stopped"]
    assert all(e[1] is None for e in m.events)


def test_no_overlap_no_catch_up_and_no_stale_sample(monitor):
    m = monitor
    release = threading.Event()
    calls = []

    def slow():
        calls.append(1)
        release.wait(3)
        return {"dns_ok": True}

    m.app.setup_probe = slow
    m.app.mark_stall()
    worker = m.capture._thread
    try:
        for t in (5, 10, 15, 60):
            m.now[0] = t
            m.capture.tick(m.app)
            assert m.capture._thread is worker
    finally:
        release.set()
        worker.join(2)
    m.capture.tick(m.app)
    assert calls == [1] and m.capture._thread is None
    assert [e[2] for e in m.events] == ["Stall marked", "Capture complete"]


def test_click_while_asleep_does_nothing(monitor):
    m = monitor
    m.app.reliability.activity.awake = False
    m.app.mark_stall()
    assert not m.events and not m.capture.status() and m.capture._thread is None


def test_probe_exception_is_private_and_another_measurement_can_run(monitor):
    m = monitor
    m.app.setup_probe = lambda: (_ for _ in ()).throw(RuntimeError("private.test"))
    m.app.mark_stall()
    finish(m)
    assert "private.test" not in repr(m.events)
    m.app.setup_probe = lambda: {"dns_ok": True}
    m.now[0] = 5
    m.capture.tick(m.app)
    finish(m)
    assert m.events[-1][1] == {"dns_ok": True}


def test_unfinished_os_resolutions_are_bounded():
    entered = threading.Event()
    release = threading.Event()

    def lookup(*_):
        entered.set()
        return release.wait(3)

    resolve = LimitedResolver(1, lookup)
    worker = threading.Thread(target=resolve, args=("a.test", 2))
    worker.start()
    try:
        assert entered.wait(2)
        with pytest.raises(OSError):
            resolve("b.test", 2)
    finally:
        release.set()
        worker.join(2)
    assert resolve("c.test", 2)


def test_worker_startup_failure_keeps_marker_and_retries_at_next_interval(monitor, monkeypatch):
    m = monitor

    def fail(*_):
        raise RuntimeError("private.test")

    with monkeypatch.context() as scoped:
        scoped.setattr(threading.Thread, "start", fail)
        m.app.mark_stall()
    assert m.capture._thread is None
    assert m.events == [(1000, None, "Stall marked", 5)]
    assert "private.test" not in m.app.reliability.message
    m.now[0] = 5
    m.app._capture_tick()
    finish(m)
    assert m.events[-1][2] == "Stall capture"


def test_timer_drift_does_not_lose_a_second_on_each_sample(monitor):
    m = monitor
    m.app.mark_stall()
    finish(m)
    for t in (5.03, 10.01, 15.02):
        m.now[0] = t
        m.app._capture_tick()
        finish(m)
    assert len(m.events) == 5


def test_overview_records_local_timeline_without_changing_ordinary_samples(tmp_path):
    controller = app.NetDnsMonitorApp(config_path=str(tmp_path / "missing"))
    controller.profiles.read = lambda: {}
    controller.reliability._start = lambda *_: False
    controller.setup_probe = lambda: {"dns_ok": True, "external_reachable": True}
    activity = controller.reliability.activity
    controller.reliability.handle(controller, "mark_stall")
    controller._capture._thread.join(2)
    controller._capture_tick()
    assert not activity.recent
    events = list(activity.timeline.recent)
    assert [event.name for event in events] == ["Capture", "Stall capture"]
    assert events[0].result == "Stall marked"
    assert events[1].result == "Address passed · DNS passed"
    assert controller._dashboard is None

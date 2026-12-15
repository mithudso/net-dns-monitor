"""Independent developer-tool tests. No machine probes or real watchers."""

from dataclasses import replace
from pathlib import Path

import pytest

from .events import _Changes
from .governor import GIB, MIB, Governor, Sample, _usage

_HEALTHY = Sample(free=200 * GIB, used=GIB, rss=100 * MIB, swap=GIB, child_cpu=0, idle=False)


class Clock:
    def __init__(self) -> None:
        self.elapsed = 0.0
        self.spent = 0.0

    def wait(self, seconds: float) -> None:
        self.elapsed += seconds


def _governor(state: Path, clock: Clock, *samples: Sample) -> Governor:
    readings = iter(samples)
    return Governor(
        state,
        clock=lambda: clock.elapsed,
        sleep=clock.wait,
        cpu=lambda: clock.spent,
        probe=lambda _: next(readings),
    )


@pytest.mark.parametrize(
    ("condition", "reason"),
    [
        ({"battery": True}, "battery"),
        ({"pressure": True}, "memory pressure"),
        ({"low_power": True}, "Low Power Mode"),
        ({"thermal": True}, "thermal"),
        ({"free": 95 * GIB}, "96 GiB"),
        ({"used": 24 * GIB}, "staging"),
        ({"used": 32 * GIB}, "storage"),
        ({"rss": 2 * GIB}, "memory ceiling"),
    ],
)
def test_pressure_recovery(tmp_path: Path, condition: dict, reason: str) -> None:
    clock = Clock()
    bad = replace(_HEALTHY, **condition)
    guard = _governor(tmp_path, clock, bad, _HEALTHY, bad, _HEALTHY, _HEALTHY, _HEALTHY)
    assert reason in guard.check()
    clock.wait(2)
    assert "waiting" in guard.check()
    clock.wait(100)
    assert reason in guard.check()
    clock.wait(2)
    assert "waiting" in guard.check()
    clock.wait(118)
    assert "waiting" in guard.check()
    clock.wait(2)
    assert guard.check() == ""


def test_swap_growth_requires_multiple_observations(tmp_path: Path) -> None:
    clock = Clock()
    guard = _governor(tmp_path, clock, *(replace(_HEALTHY, swap=i * MIB) for i in (6, 6, 7, 8, 9)))
    for _ in range(4):
        assert guard.check() == ""
        clock.wait(2)
    assert "swap" in guard.check()


def test_durable_manual_pause_bypasses_cache(tmp_path: Path) -> None:
    clock = Clock()
    guard = _governor(tmp_path, clock, _HEALTHY)
    assert not guard.check()
    (tmp_path / "paused").touch()
    assert "user" in guard.check()
    assert "user" in _governor(tmp_path, clock).check()
    (tmp_path / "paused").unlink()
    assert not guard.check()
    clock.wait(2)
    # An exhausted fake probe raises StopIteration. The worker must fail closed.
    assert "probe unavailable" in guard.check()


@pytest.mark.parametrize(
    ("idle", "rss", "rate"), [(False, GIB, 10), (True, GIB, 40), (True, 1536 * MIB, 10)]
)
def test_throttle_cpu_and_io(tmp_path: Path, idle: bool, rss: int, rate: int) -> None:
    clock = Clock()
    guard = _governor(tmp_path, clock, replace(_HEALTHY, idle=idle, rss=rss))
    assert not guard.check()
    guard.throttle(rate * MIB)
    assert clock.elapsed == pytest.approx(1)
    clock.spent += 0.5
    guard.throttle(0)
    assert clock.elapsed == pytest.approx(1 + (0.25 if rate == 40 else 1))


def test_child_cost_is_counted_once(tmp_path: Path) -> None:
    clock = Clock()
    guard = _governor(tmp_path, clock, replace(_HEALTHY, child_cpu=0.5))
    assert not guard.check()
    guard.throttle(0)
    guard.throttle(0)
    assert clock.elapsed == pytest.approx(1)


def test_disk_usage_does_not_descend_symlink(tmp_path: Path) -> None:
    store = tmp_path / "store"
    store.mkdir()
    external = tmp_path / "other"
    external.mkdir()
    (external / "huge").write_bytes(bytes(4096))
    (store / "db").write_bytes(bytes(128))
    link = store / "link"
    link.symlink_to(external)
    assert _usage(store) == 128 + link.lstat().st_size


@pytest.mark.parametrize("flag", [1, 2, 4, 8, 0x20, 0x40, 0x80])
def test_native_stream_discontinuity(flag: int) -> None:
    changes = _Changes("/root")
    changes.collect(["/root/changed"], [], [flag], [])
    assert list(changes.take()) == ["/root"]


def test_event_coalescing_and_overflow() -> None:
    changes = _Changes("/root")
    changes.collect([b"/root/a", "/root/a", "/root/b"], [], [0, 0, 0], [])
    assert list(changes.take()) == ["/root/a", "/root/b"]
    assert not changes.ready.is_set()
    changes.collect(["/root/x"] * 4097, [], [0] * 4097, [])
    assert list(changes.take()) == ["/root"]
    changes.collect(["/root/../escape"], [], [0], [])
    assert list(changes.take()) == ["/root"]


def test_watch_startup_error_reaches_owner(tmp_path: Path) -> None:
    from .events import _watch

    class Broken:
        def add_watch(self, *args: object) -> None:
            raise OSError("system detail")

    with pytest.raises(OSError, match=r"^FSEvents failed \(OSError\)$"):
        _watch(tmp_path, lambda _: None, Broken())


def test_watch_disconnect_marks_root_and_stops(tmp_path: Path) -> None:
    from queue import Queue

    from .events import _watch

    class Disconnected:
        def add_watch(self, *args: object) -> None:
            pass

        def read_events(self, _: object) -> None:
            return

        def remove_watch(self, _: object) -> None:
            raise KeyError

        def stop(self, _: object) -> None:
            raise KeyError

    paths: Queue[str] = Queue()
    stop = _watch(tmp_path, paths.put, Disconnected())
    try:
        assert paths.get(timeout=2) == str(tmp_path.resolve())
    finally:
        stop()
        stop()


def test_encoder_debt_only_defers_background_inference(tmp_path: Path) -> None:
    clock = Clock()
    guard = _governor(tmp_path, clock, replace(_HEALTHY, child_cpu=2.0))
    guard.split_budget()
    assert not guard.check()
    guard.throttle(0)
    assert clock.elapsed == 0.0
    assert not guard.can_embed()
    clock.wait(8)
    assert guard.can_embed()

import socket
import threading
import time
from types import SimpleNamespace

import pytest

from netdnsmonitor import prober as probe_module
from netdnsmonitor.prober import make_prober, resolve_all


def test_external_reachable_true_if_any_external_target_connects():
    connect_fn = lambda host, port, timeout: host == "1.1.1.1"
    resolve_fn = lambda domain, timeout: True
    prober = make_prober(
        external_targets=[("1.1.1.1", 443), ("8.8.8.8", 443)],
        internal_targets=[],
        domains=["example.com"],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    result = prober()
    assert result["external_reachable"] is True


def test_external_reachable_false_if_no_external_target_connects():
    connect_fn = lambda host, port, timeout: False
    resolve_fn = lambda domain, timeout: True
    prober = make_prober(
        external_targets=[("1.1.1.1", 443), ("8.8.8.8", 443)],
        internal_targets=[],
        domains=["example.com"],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    assert prober()["external_reachable"] is False


def test_one_failed_name_does_not_establish_a_general_dns_outage():
    connect_fn = lambda host, port, timeout: True
    resolve_fn = lambda domain, timeout: domain != "broken.example"
    prober = make_prober(
        external_targets=[("1.1.1.1", 443)],
        internal_targets=[],
        domains=["good.example", "broken.example"],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    result = prober()
    assert result["dns_ok"] is True
    assert "1 of 2" in result["dns_notice"]
    assert result["dns_details"] == {"good.example": "resolved", "broken.example": "lookup failed"}


def test_dns_ok_none_when_no_domains_configured():
    connect_fn = lambda host, port, timeout: True
    resolve_fn = lambda domain, timeout: True
    prober = make_prober(
        external_targets=[("1.1.1.1", 443)],
        internal_targets=[],
        domains=[],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    assert prober()["dns_ok"] is None


def test_internal_reachable_tracked_separately_from_external():
    connect_fn = lambda host, port, timeout: host == "10.0.0.1"
    resolve_fn = lambda domain, timeout: True
    prober = make_prober(
        external_targets=[("1.1.1.1", 443)],
        internal_targets=[("10.0.0.1", 22)],
        domains=["example.com"],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    result = prober()
    assert result["internal_reachable"] is True
    assert result["external_reachable"] is False


def test_internal_reachable_none_when_no_internal_targets_configured():
    """`[]` means "not configured", which has to stay distinguishable from
    "all down". DEFAULT_CONFIG ships `internal_targets: []`, so this is the
    default install's path -- reporting False here puts a LAN outage nobody
    measured into every incident report and every LLM escalation bundle.
    """
    connect_fn = lambda host, port, timeout: False
    resolve_fn = lambda domain, timeout: True
    prober = make_prober(
        external_targets=[("1.1.1.1", 443)],
        internal_targets=[],
        domains=["example.com"],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    assert prober()["internal_reachable"] is None


def test_external_reachable_none_when_no_external_targets_configured():
    """Same tri-state rule on the external side, where it also gates
    classification: classify() returns UNCLASSIFIED on None but NETWORK on
    False, so collapsing the two invents a network incident outright.
    """
    connect_fn = lambda host, port, timeout: True
    resolve_fn = lambda domain, timeout: True
    prober = make_prober(
        external_targets=[],
        internal_targets=[("10.0.0.1", 22)],
        domains=["example.com"],
        connect_fn=connect_fn,
        resolve_fn=resolve_fn,
    )
    assert prober()["external_reachable"] is None


def test_domain_lookups_share_one_deadline_instead_of_one_each():
    """Regression guard: sequential lookups made the UI-thread block additive
    (N x timeout). With the learned-domain list capped at 20 plus a control
    domain, a resolver outage froze the menu bar for ~42s.
    """
    import time

    def slow_resolve(domain, timeout):
        time.sleep(timeout * 3)  # never answers before the deadline
        return True

    prober = make_prober(
        external_targets=[],
        internal_targets=[],
        domains=["a.example.com", "b.example.com", "c.example.com", "d.example.com"],
        timeout=0.2,
        connect_fn=lambda *a: True,
        resolve_fn=slow_resolve,
    )
    started = time.monotonic()
    result = prober()
    elapsed = time.monotonic() - started

    assert elapsed < 0.2 * 4  # nowhere near 4 x timeout
    assert result["domain_results"] == {
        "a.example.com": False,
        "b.example.com": False,
        "c.example.com": False,
        "d.example.com": False,
    }


def test_a_slow_domain_does_not_hide_the_fast_ones():
    import time

    def resolve_fn(domain, timeout):
        if domain == "slow.example.com":
            time.sleep(timeout * 3)
        return True

    prober = make_prober(
        external_targets=[],
        internal_targets=[],
        domains=["fast.example.com", "slow.example.com"],
        timeout=0.2,
        connect_fn=lambda *a: True,
        resolve_fn=resolve_fn,
    )
    results = prober()["domain_results"]
    assert results == {"fast.example.com": True, "slow.example.com": False}


def test_non_positive_timeout_is_refused_at_construction():
    """A 0 timeout makes every connect fail instantly, so every tick would
    classify as a NETWORK incident about a link nobody measured; a negative one
    raises ValueError out of socket code that only catches OSError. Neither is a
    reading, so the prober refuses to be built rather than report one.
    """
    for timeout in (0, -1.0, float("nan")):
        with pytest.raises(ValueError):
            make_prober(
                external_targets=[("1.1.1.1", 443)],
                internal_targets=[],
                domains=["example.com"],
                timeout=timeout,
                connect_fn=lambda *a: True,
                resolve_fn=lambda d, t: True,
            )


def test_connects_and_lookups_share_one_deadline_instead_of_adding_up():
    """Regression guard: connects ran one after another at the full timeout
    each, then DNS got its own timeout on top -- 2 external targets at 2s plus
    DNS was a 6s menu-bar freeze on every failing tick. Every probe now runs
    against one deadline, so blackholing everything costs about one timeout.
    """

    def blackhole_connect(host, port, timeout):
        time.sleep(timeout * 3)
        return True  # too late to count

    def blackhole_resolve(domain, timeout):
        time.sleep(timeout * 3)
        return True

    prober = make_prober(
        external_targets=[("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)],
        internal_targets=[("10.0.0.1", 22), ("10.0.0.2", 22)],
        domains=["a.example.com", "b.example.com"],
        timeout=0.2,
        connect_fn=blackhole_connect,
        resolve_fn=blackhole_resolve,
    )
    started = time.monotonic()
    result = prober()
    elapsed = time.monotonic() - started

    assert elapsed < 0.2 * 2
    assert result["external_reachable"] is False
    assert result["internal_reachable"] is False
    assert result["dns_ok"] is False


def test_one_answering_target_ends_the_wait_without_the_blackholes():
    """The first True settles "reachable"; waiting out the targets that are
    going to time out anyway would put their whole timeout on the UI thread.
    """

    def connect_fn(host, port, timeout):
        if host == "1.1.1.1":
            return True
        time.sleep(timeout)
        return False

    prober = make_prober(
        external_targets=[("10.0.0.1", 443), ("10.0.0.2", 443), ("1.1.1.1", 443)],
        internal_targets=[],
        domains=[],
        timeout=1.0,
        connect_fn=connect_fn,
        resolve_fn=lambda d, t: True,
    )
    started = time.monotonic()
    result = prober()
    elapsed = time.monotonic() - started

    assert result["external_reachable"] is True
    assert elapsed < 0.5


def test_a_connect_fn_that_raises_is_not_reported_as_unreachable():
    """Moving connects onto worker threads must not turn a bug into a reading:
    a swallowed exception would surface as external_reachable False, which
    classify() turns into a confident NETWORK diagnosis. It still reaches the
    caller, where the tick guard records it.
    """

    def broken(host, port, timeout):
        raise RuntimeError("bug in connect_fn")

    prober = make_prober(
        external_targets=[("1.1.1.1", 443)],
        internal_targets=[],
        domains=[],
        timeout=0.5,
        connect_fn=broken,
        resolve_fn=lambda d, t: True,
    )
    with pytest.raises(RuntimeError):
        prober()


def test_resolution_worker_error_is_not_a_dns_failure():
    def bad_lookup(domain, timeout):
        raise UnicodeError("invalid DNS label")

    with pytest.raises(UnicodeError, match="invalid DNS label"):
        resolve_all(["bad.example"], 0.1, bad_lookup)


def test_a_domains_callable_is_re_read_on_every_probe():
    """The learner grows the list between ticks; a snapshot taken at build time
    would never probe a learned domain.
    """
    seen = []
    current = ["a.example"]

    def resolve_fn(domain, timeout):
        seen.append(domain)
        return True

    prober = make_prober(
        external_targets=[("1.1.1.1", 443)],
        internal_targets=[],
        domains=lambda: list(current),
        connect_fn=lambda host, port, timeout: True,
        resolve_fn=resolve_fn,
    )
    prober()
    assert seen == ["a.example"]
    seen.clear()
    current.append("b.example")
    prober()
    assert sorted(seen) == ["a.example", "b.example"]


def test_a_refused_connection_counts_as_the_target_answering(monkeypatch):
    # The same rule as interface_probe: an RST came back from the target, so the
    # path to it works even though nothing listens on that port.
    import socket

    from netdnsmonitor import prober

    def refuse(address, timeout=None):
        raise ConnectionRefusedError(61, "Connection refused")

    monkeypatch.setattr(socket, "create_connection", refuse)
    assert prober.default_connect("192.168.1.1", 53, 1.0) is True


def test_a_timed_out_connection_is_still_unreachable(monkeypatch):
    import socket

    from netdnsmonitor import prober

    def timeout(address, timeout=None):
        raise TimeoutError()

    monkeypatch.setattr(socket, "create_connection", timeout)
    assert prober.default_connect("192.168.1.1", 53, 1.0) is False


def test_resolution_deadline_includes_worker_startup(monkeypatch):
    now = 10.0
    monkeypatch.setattr(probe_module, "time", SimpleNamespace(monotonic=lambda: now))

    def late(domain, timeout):
        nonlocal now
        now += 2.0
        return True

    assert resolve_all(["late.example"], 1.0, late) == {"late.example": False}


@pytest.fixture
def inline_workers(monkeypatch):
    # Run workers inline so the TCP answer arrives before DNS starts, even
    # when the machine running the test has plenty of idle cores.
    def inline(*, target, args=(), daemon):
        return SimpleNamespace(start=lambda: target(*args), join=lambda seconds: None)

    monkeypatch.setattr(
        probe_module,
        "threading",
        SimpleNamespace(Thread=inline, Lock=threading.Lock, Condition=threading.Condition),
    )


def test_connect_and_dns_cannot_extend_the_tick_budget(monkeypatch, inline_workers):
    now = 10.0
    monkeypatch.setattr(probe_module, "time", SimpleNamespace(monotonic=lambda: now))
    attempts = []

    def connect(host, port, timeout):
        nonlocal now
        attempts.append(host)
        now += 0.75
        return True

    def resolve(domain, timeout):
        nonlocal now
        attempts.append(domain)
        now += 0.5
        return True

    probe = make_prober(
        [("192.0.2.1", 443)], [], ["late.example", "queued.example"], 1.0, connect, resolve
    )
    result = probe()
    assert result["external_reachable"] is True
    assert result["internal_reachable"] is None
    assert result["domain_results"] == {"late.example": False}
    assert result["dns_details"] == {"late.example": "timeout"}
    assert result["dns_ok"] is None
    assert result["deadline_skipped"] == ["dns_ok"]
    assert attempts == ["192.0.2.1", "late.example"]


def test_late_tcp_success_cannot_mark_the_network_reachable(monkeypatch):
    now = 10.0
    monkeypatch.setattr(probe_module, "time", SimpleNamespace(monotonic=lambda: now))

    def late(host, port, timeout):
        nonlocal now
        now += 2.0
        return True

    result = make_prober([("192.0.2.1", 443)], [], [], 1.0, late)()
    assert result["external_reachable"] is False
    assert result["dns_ok"] is None


def test_skipped_lookup_is_not_evidence_against_a_learned_name(monkeypatch, inline_workers):
    now = 10.0
    monkeypatch.setattr(probe_module, "time", SimpleNamespace(monotonic=lambda: now))

    def resolve(domain, timeout):
        nonlocal now
        now += 1.0
        return True

    result = make_prober([], [], ["anchor.example", "learned.example"], 1.0, resolve_fn=resolve)()
    assert result["domain_results"] == {"anchor.example": True}
    assert result["dns_ok"] is None
    assert result["deadline_skipped"] == ["dns_ok"]


@pytest.mark.parametrize("answer", [True, False])
def test_unstarted_targets_cannot_establish_failure(monkeypatch, inline_workers, answer):
    now = 10.0
    monkeypatch.setattr(probe_module, "time", SimpleNamespace(monotonic=lambda: now))

    def connect(host, port, timeout):
        nonlocal now
        now += 1.0
        return answer

    result = make_prober(
        [("192.0.2.1", 443), ("192.0.2.2", 443)],
        [("192.0.2.3", 443)],
        ["anchor.example"],
        1.0,
        connect,
        lambda *_: pytest.fail("DNS should not start after the deadline"),
    )()
    assert result["external_reachable"] is (True if answer else None)
    assert result["internal_reachable"] is None
    assert result["domain_results"] == {}
    assert result["dns_ok"] is None
    assert "dns_ok" in result["deadline_skipped"]


def test_duplicate_domains_share_one_lookup_and_do_not_look_incomplete():
    attempted = []

    def resolve(domain, timeout):
        attempted.append(domain)
        return True

    result = make_prober([], [], ["a.example", "a.example"], resolve_fn=resolve)()
    assert attempted == ["a.example"]
    assert result["dns_ok"] is True
    assert "deadline_skipped" not in result


@pytest.mark.parametrize(
    "names,anchors,success,health",
    [
        (["one.example"], None, [], None),
        (["one.example", "ONE.example."], None, [], None),
        (["one.example", "two.example"], None, [], False),
        (["one.example", "learned.example"], ["one.example"], [], None),
        (["one.example", "learned.example"], ["one.example"], ["learned.example"], None),
        (["one.example", "learned.example"], ["one.example"], ["one.example"], True),
        (["learned.example"], [], ["learned.example"], None),
    ],
)
def test_only_distinct_configured_references_can_corroborate_failure(
    names, anchors, success, health
):
    probe = make_prober(
        [], [], names, resolve_fn=lambda name, _: name in success, anchors=anchors
    )()
    assert probe["dns_ok"] is health
    assert "deadline_skipped" not in probe
    assert probe["dns_notice"]


@pytest.mark.parametrize(
    "exc,detail,expected",
    [
        (socket.gaierror(socket.EAI_NONAME, "private"), "name unavailable", None),
        (socket.gaierror(socket.EAI_AGAIN, "private"), "temporary failure", False),
        (TimeoutError("private"), "timeout", False),
        (PermissionError("private"), "lookup unavailable", None),
    ],
)
def test_dns_error_reason_does_not_leak_system_messages(monkeypatch, exc, detail, expected):
    def fail(*_):
        raise exc

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    names = ["one.example", "two.example"]
    result = make_prober([], [], names)()
    assert result["dns_details"] == dict.fromkeys(names, detail)
    assert result["dns_ok"] is expected
    assert "private" not in str(result)
    assert probe_module.default_resolve(names[0], 1.0) is False


def test_attempted_single_lookup_is_not_an_automatic_repair_trigger():
    from netdnsmonitor.state_machine import StateMachine

    names = ["blocked.example"]
    probe = make_prober(
        [("192.0.2.1", 443)],
        [],
        names,
        connect_fn=lambda *_: True,
        resolve_fn=lambda *_: False,
        anchors=names,
    )
    machine = StateMachine(
        prober=probe,
        repair_executor=lambda *_: pytest.fail("must not repair"),
        escalator=lambda *_: pytest.fail("must not escalate"),
        failure_threshold=1,
    )
    for _ in range(3):
        assert machine.tick() is None
        assert machine.flap_gate.state == "healthy"
        assert machine.last_probe["dns_ok"] is None
        assert machine.monitor_error


def test_correlated_lookup_failures_use_normal_threshold_and_recheck():
    from netdnsmonitor.state_machine import StateMachine

    names = ["one.example", "two.example"]
    repaired = []
    prober = make_prober(
        [("192.0.2.1", 443)],
        [],
        names,
        connect_fn=lambda *_: True,
        resolve_fn=lambda *_: bool(repaired),
        anchors=names,
    )
    machine = StateMachine(
        prober=prober,
        repair_executor=lambda step: repaired.append(step.name) or "checked",
        escalator=lambda *_: pytest.fail("recovered"),
        failure_threshold=2,
    )
    assert machine.tick() is None
    assert not repaired
    report = machine.tick()
    assert report["classification"] == "dns"
    assert report["resolved"] is True
    assert "flush_dns_cache" in repaired


def test_reference_timing_uses_the_median_success_and_excludes_learned_and_failed_names(
    monkeypatch, inline_workers
):
    now = 500.0
    monkeypatch.setattr(probe_module, "time", SimpleNamespace(monotonic=lambda: now))
    delays = {"a.example": 0.01, "b.example": 0.02, "blocked.example": 0.4, "learned.example": 0.3}

    def resolve(name, _budget):
        nonlocal now
        now += delays[name]
        return name != "blocked.example"

    result = make_prober([], [], list(delays), 1, resolve_fn=resolve, anchors=list(delays)[:3])()
    assert result["dns_ms"] == 15
    assert result["dns_ok"] is True
    assert result["dns_notice"]
    failed = make_prober([], [], ["blocked.example"], resolve_fn=resolve)()
    assert "dns_ms" not in failed


def test_local_lookup_errors_cannot_prune_learned_names():
    def resolve(name, _budget):
        if name == "private.example":
            raise PermissionError
        return True

    result = make_prober([], [], ["a.example", "private.example"], resolve_fn=resolve)()
    assert result["dns_ok"] is None
    assert "deadline_skipped" not in result
    assert result["dns_details"]["private.example"] == "lookup unavailable"
    assert result["domain_results"] == {"a.example": True}

import socket
import threading
import time
from types import SimpleNamespace

from netdnsmonitor import resolution_prober
from netdnsmonitor.resolution_log import append_resolution_findings
from netdnsmonitor.resolution_prober import default_resolve, resolve_domains_parallel
from netdnsmonitor.stall_log import select_stalled_domains


def test_returns_one_finding_per_domain_in_input_order():
    resolve_fn = lambda domain, timeout: (True, None)
    findings = resolve_domains_parallel(
        ["a.example", "b.example", "c.example"], resolve_fn=resolve_fn
    )
    assert [f["domain"] for f in findings] == ["a.example", "b.example", "c.example"]


def test_marks_resolved_true_on_success():
    resolve_fn = lambda domain, timeout: (True, None)
    findings = resolve_domains_parallel(["good.example"], resolve_fn=resolve_fn)
    assert findings[0]["resolved"] is True
    assert findings[0]["error"] is None


def test_marks_resolved_false_with_error_on_failure():
    resolve_fn = lambda domain, timeout: (False, "getaddrinfo failed")
    findings = resolve_domains_parallel(["bad.example"], resolve_fn=resolve_fn)
    assert findings[0]["resolved"] is False
    assert findings[0]["error"] == "getaddrinfo failed"


def test_records_elapsed_seconds_as_a_number():
    resolve_fn = lambda domain, timeout: (True, None)
    findings = resolve_domains_parallel(["a.example"], resolve_fn=resolve_fn)
    assert isinstance(findings[0]["elapsed_seconds"], float)
    assert findings[0]["elapsed_seconds"] >= 0


def test_runs_domains_in_parallel_not_serially():
    def slow_resolve(domain, timeout):
        time.sleep(0.2)
        return (True, None)

    domains = ["a.example", "b.example", "c.example", "d.example"]
    started = time.monotonic()
    resolve_domains_parallel(domains, resolve_fn=slow_resolve, max_workers=len(domains))
    elapsed = time.monotonic() - started
    assert elapsed < 0.2 * len(domains)


def test_returns_empty_list_for_empty_domain_list():
    assert resolve_domains_parallel([], resolve_fn=lambda d, t: (True, None)) == []


def test_one_domain_raising_does_not_break_others():
    def resolve_fn(domain, timeout):
        if domain == "boom.example":
            raise OSError("network unreachable")
        return (True, None)

    findings = resolve_domains_parallel(["boom.example", "fine.example"], resolve_fn=resolve_fn)
    by_domain = {f["domain"]: f for f in findings}
    assert by_domain["boom.example"]["resolved"] is False
    assert "network unreachable" in by_domain["boom.example"]["error"]
    assert by_domain["fine.example"]["resolved"] is True


def test_completed_findings_are_marked_completed():
    findings = resolve_domains_parallel(["a.example"], resolve_fn=lambda d, t: (True, None))
    assert findings[0]["outcome"] == "completed"


def test_batch_deadline_returns_without_waiting_for_hung_lookups():
    """getaddrinfo cannot be bounded per lookup, so the deadline is the only
    real ceiling on a cycle. It must return early, not block for the full hang.
    """

    # 5.0 and 2.5 are a pair: the hang must stay well above the assertion, or
    # a deadline that no longer bounds anything would still finish inside it
    # and this would pass on a broken prober. The hang waits on `release`
    # rather than sleeping, because a pool worker still running is joined at
    # interpreter exit and charged to every pytest run in the repo -- this file
    # was 0.85s of tests and 30.8s of wall clock when the hangs were sleeps.
    release = threading.Event()

    def hangs(domain, timeout):
        release.wait(5.0)
        return (True, None)

    try:
        started = time.monotonic()
        findings = resolve_domains_parallel(
            ["hung.example"], resolve_fn=hangs, deadline_seconds=0.3
        )
        elapsed = time.monotonic() - started

        assert elapsed < 2.5, f"deadline did not bound the batch (took {elapsed:.1f}s)"
        assert findings[0]["outcome"] == "abandoned"
        assert findings[0]["resolved"] is False
    finally:
        release.set()


def test_deadline_still_returns_one_finding_per_domain_in_order():
    # Released in `finally` so the abandoned worker is not joined at
    # interpreter exit for the rest of its hang.
    release = threading.Event()

    def slow_for_one(domain, timeout):
        # Only has to still be unfinished when the 0.3s deadline is checked.
        if domain == "hung.example":
            release.wait(3.0)
        return (True, None)

    try:
        findings = resolve_domains_parallel(
            ["fast.example", "hung.example", "other.example"],
            resolve_fn=slow_for_one,
            max_workers=3,
            deadline_seconds=0.3,
        )

        assert [f["domain"] for f in findings] == [
            "fast.example",
            "hung.example",
            "other.example",
        ]
        by_domain = {f["domain"]: f for f in findings}
        assert by_domain["fast.example"]["outcome"] == "completed"
        assert by_domain["hung.example"]["outcome"] == "abandoned"
    finally:
        release.set()


def test_default_resolve_leaves_the_process_wide_socket_timeout_alone(monkeypatch):
    """`socket.setdefaulttimeout()` does not bound getaddrinfo, and calling it
    from a pool worker changed the default timeout of every socket created
    afterwards anywhere in the process.
    """
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port: [])
    before = socket.getdefaulttimeout()
    try:
        assert default_resolve("a.example", 0.25) == (True, None)
        assert socket.getdefaulttimeout() == before
    finally:
        socket.setdefaulttimeout(before)


def test_non_positive_deadline_abandons_without_running_any_lookup():
    """`resolution_batch_deadline_seconds` is user-settable YAML with no
    validation, so `0` is a plausible typo. Deciding after submission made the
    outcome a race a fast resolver could win -- the same input returned
    "completed" on one run and "abandoned" on the next -- while every lookup
    still ran and had its result discarded.
    """
    attempted = []

    def resolve_fn(domain, timeout):
        attempted.append(domain)
        return (True, None)

    for deadline in (0, -5):
        findings = resolve_domains_parallel(
            ["a.example", "b.example"], resolve_fn=resolve_fn, deadline_seconds=deadline
        )
        assert [f["domain"] for f in findings] == ["a.example", "b.example"]
        assert all(f["outcome"] == "abandoned" for f in findings)
        assert all(f["resolved"] is False for f in findings)

    assert attempted == []


def test_abandoned_findings_carry_the_same_keys_as_completed_ones():
    """These records are persisted and read back by stall_log, so every return
    path has to emit the same schema -- an abandoned record missing a key the
    reader depends on would break stall detection silently.
    """
    completed = resolve_domains_parallel(["a.example"], resolve_fn=lambda d, t: (True, None))
    abandoned = resolve_domains_parallel(
        ["a.example"], resolve_fn=lambda d, t: (True, None), deadline_seconds=0
    )
    assert set(completed[0]) == set(abandoned[0])


def test_a_pool_failure_is_abandoned_not_a_completed_lookup(tmp_path, monkeypatch):
    """A worker that raises outside `resolve_fn` never performed the lookup, so
    recording it as "completed" with the batch's elapsed time would let
    stall_log admit the domain to a set that is closed and never shrinks.
    No seam exists for this: the pool calls `_resolve_one` directly.
    """

    def broken(domain, timeout, resolve_fn):
        raise RuntimeError("worker died before the lookup")

    monkeypatch.setattr(resolution_prober, "_resolve_one", broken)
    findings = resolve_domains_parallel(
        ["a.example"], resolve_fn=lambda d, t: (True, None), deadline_seconds=240
    )
    assert findings[0]["outcome"] == "abandoned"
    assert findings[0]["resolved"] is False
    assert findings[0]["elapsed_seconds"] == 0.0
    assert "RuntimeError" in findings[0]["error"]

    log_path = str(tmp_path / "resolution-log.jsonl")
    append_resolution_findings(findings, log_path)
    assert select_stalled_domains(log_path, stall_seconds=0.0) == []


def test_non_positive_max_workers_still_resolves_every_domain():
    """`resolution_max_workers` is user-settable YAML; a 0 would otherwise
    raise inside every cycle and be swallowed by the worker guard forever.
    """
    findings = resolve_domains_parallel(
        ["a.example", "b.example"], resolve_fn=lambda d, t: (True, None), max_workers=0
    )
    assert [f["outcome"] for f in findings] == ["completed", "completed"]
    assert all(f["resolved"] is True for f in findings)


def test_fast_batch_under_its_deadline_is_unaffected():
    findings = resolve_domains_parallel(
        ["a.example", "b.example"],
        resolve_fn=lambda d, t: (True, None),
        deadline_seconds=30,
    )
    assert all(f["outcome"] == "completed" for f in findings)
    assert all(f["resolved"] is True for f in findings)


def test_batch_keeps_early_results_and_stops_work_at_deadline(monkeypatch):
    now = 10.0
    monkeypatch.setattr(resolution_prober, "time", SimpleNamespace(monotonic=lambda: now))
    attempted = []

    def resolve(domain, timeout):
        nonlocal now
        attempted.append(domain)
        now += 0.75
        return True, None

    domains = ["early.example", "late.example", "queued.example"]
    findings = resolve_domains_parallel(
        domains, max_workers=1, resolve_fn=resolve, deadline_seconds=1
    )
    assert attempted == domains[:2]
    assert [f["domain"] for f in findings] == domains
    assert [f["outcome"] for f in findings] == ["completed", "abandoned", "abandoned"]
    assert [f["resolved"] for f in findings] == [True, False, False]


def test_large_batch_submits_only_one_job_per_worker(monkeypatch):
    submissions = []

    class CountingPool(resolution_prober.ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            submissions.append(None)
            return super().submit(*args, **kwargs)

    monkeypatch.setattr(resolution_prober, "ThreadPoolExecutor", CountingPool)
    domains = [f"{i % 10}.example" for i in range(1000)]
    findings = resolve_domains_parallel(
        domains, max_workers=3, resolve_fn=lambda d, t: (True, None)
    )
    assert [f["domain"] for f in findings] == domains
    assert all(f["resolved"] is True for f in findings)
    assert len(submissions) <= 3

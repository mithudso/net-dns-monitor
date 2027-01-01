"""Real connectivity probing: TCP-connect reachability (not ICMP ping, which
is widely filtered/rate-limited and produces false "down" readings) and DNS
resolution for a configured domain list.

One TCP response establishes reachability. General DNS failure requires
corroboration by independent configured names. Tests can inject every probe.
"""

import errno
import socket
import threading
import time
from statistics import median
from typing import Callable, Optional

from netdnsmonitor.classifier import dns_health

ConnectFn = Callable[[str, int, float], bool]
ResolveFn = Callable[[str, float], bool]


def default_connect(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        # An RST is the target answering: the path to it works, and nothing
        # listening on that port is a fact about the target, not the network.
        return True
    except OSError:
        return False


def _lookup(domain: str, timeout: float) -> bool:
    # getaddrinfo has no timeout parameter. resolve_all enforces its caller's
    # deadline by joining workers rather than mutating global socket settings.
    return bool(socket.getaddrinfo(domain, None))


def default_resolve(domain: str, timeout: float) -> bool:
    """Boolean adapter for callers that only need a single resolution result."""
    try:
        return _lookup(domain, timeout)
    except OSError:
        return False


def _reason(exc: OSError) -> str:
    if isinstance(exc, TimeoutError) or exc.errno == errno.ETIMEDOUT:
        return "timeout"
    if isinstance(exc, socket.gaierror):
        if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)):
            return "name unavailable"
        if exc.errno == socket.EAI_AGAIN:
            return "temporary failure"
        if exc.errno == socket.EAI_FAIL:
            return "lookup failed"
    # Local resource, permission and unsupported-family errors say nothing
    # about the availability of a DNS server.
    return "lookup unavailable"


def resolve_all(
    domains: list[str],
    timeout: float,
    resolve_fn: ResolveFn = _lookup,
    *,
    deadline: float | None = None,
    details: dict[str, str] | None = None,
    durations_ms: dict[str, float] | None = None,
) -> dict:
    """Resolve every domain against ONE shared deadline, not one deadline each.

    Sequential lookups would make the block additive: with the auto-learned
    list capped at 20 names plus a control domain, a resolver outage would
    freeze the rumps main thread for 21 x timeout instead of timeout. Started
    lookups that time out count as failures. Omit names we never tried, so a
    delayed worker cannot cause the learner to prune an untested domain.
    """
    if not domains:
        return {}
    # Starting the workers consumes the same budget as waiting for them.
    if deadline is None:
        deadline = time.monotonic() + timeout
    results: dict[str, str] = {}
    timings: dict[str, float] = {}
    errors: list[Exception] = []
    lock = threading.Lock()
    workers = []

    def lookup(domain: str) -> None:
        with lock:
            start = time.monotonic()
            remaining = deadline - start
            if remaining <= 0:
                return
            results[domain] = "timeout"
        try:
            result = "resolved" if resolve_fn(domain, remaining) else "lookup failed"
        except OSError as exc:
            result = _reason(exc)
        except Exception as exc:  # noqa: BLE001 - propagate on the caller thread
            with lock:
                errors.append(exc)
            return
        # A late worker can finish before the caller gets scheduled again.
        end = time.monotonic()
        if end <= deadline:
            with lock:
                results[domain] = result
                if result == "resolved":
                    timings[domain] = (end - start) * 1000

    for domain in domains:
        if time.monotonic() >= deadline:
            break
        worker = threading.Thread(target=lookup, args=(domain,), daemon=True)
        workers.append(worker)
        worker.start()

    for worker in workers:
        worker.join(max(0.0, deadline - time.monotonic()))
    with lock:
        # A programming or encoding error is not evidence of a DNS outage.
        # The app's tick guard records the failure without classifying it.
        if errors:
            raise errors[0]
        # Copy while locked: late answers cannot mutate the caller's evidence.
        snapshot = {domain: results[domain] for domain in domains if domain in results}
        if details is not None:
            details.update(snapshot)
        if durations_ms is not None:
            durations_ms.update(timings)
        return {
            domain: outcome == "resolved"
            for domain, outcome in snapshot.items()
            if outcome != "lookup unavailable"
        }


class _ConnectRace:
    """Connect to every target at once and settle on the first that answers.

    Sequential connects made the block additive, the same trap resolve_all
    exists to avoid: two blackholing external targets at a 2s timeout, then
    DNS, froze the rumps main thread for 6s on every failing tick. Each connect
    runs on its own daemon thread bounded by `timeout`, so a worker still
    running after `result()` gives up exits on its own shortly after.
    """

    def __init__(self, targets: list[tuple[str, int]], deadline: float, connect_fn: ConnectFn):
        self._deadline = deadline
        self._cond = threading.Condition()
        self._pending = len(targets)
        self._unstarted = len(targets)
        self._answered = False
        self._error: Optional[BaseException] = None
        for host, port in targets:
            if time.monotonic() >= deadline:
                break
            threading.Thread(
                target=self._attempt, args=(connect_fn, host, port), daemon=True
            ).start()

    def _attempt(self, connect_fn: ConnectFn, host: str, port: int) -> None:
        with self._cond:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                return
            self._unstarted -= 1
        answered, error = False, None
        try:
            answered = (
                bool(connect_fn(host, port, remaining)) and time.monotonic() <= self._deadline
            )
        except Exception as exc:  # noqa: BLE001 - carried to the caller's thread by result()
            error = exc
        with self._cond:
            self._pending -= 1
            self._answered = self._answered or answered
            if error is not None and self._error is None:
                self._error = error
            self._cond.notify_all()

    def result(self) -> bool | None:
        with self._cond:
            while not self._answered and self._pending:
                remaining = self._deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(remaining)
            if self._answered:
                return True
            # Swallowed on the worker thread, a broken connect_fn would surface
            # as "unreachable", which classify() turns into a confident NETWORK
            # diagnosis. Re-raised here, it reaches the tick guard instead.
            if self._error is not None:
                raise self._error
            # A single success proves reachability, but a negative conclusion
            # needs an attempt on every configured target.
            return None if self._unstarted else False


def make_prober(
    external_targets: list[tuple[str, int]],
    internal_targets: list[tuple[str, int]],
    domains,
    timeout: float = 2.0,
    connect_fn: ConnectFn = default_connect,
    resolve_fn: ResolveFn = _lookup,
    *,
    anchors: list[str] | None = None,
):
    """`domains` is either a list or a zero-arg callable returning one. The
    callable form exists so an auto-learned domain list (domain_learner) can
    grow between ticks without rebuilding the prober or the state machine.
    Pass the fixed configured anchors separately when using learned domains.
    """
    # A 0 timeout fails every connect instantly, so every tick would report a
    # NETWORK incident nobody measured; a negative one raises ValueError from
    # socket code that only catches OSError. `not >` also refuses NaN.
    if not timeout > 0:
        raise ValueError("timeout must be > 0")

    def prober() -> dict:
        domain_list = list(dict.fromkeys(domains() if callable(domains) else domains))
        # The connects run while resolve_all blocks below, and both are held
        # to the same deadline, so the probe costs about one timeout in total
        # rather than one per phase.
        deadline = time.monotonic() + timeout
        external = (
            _ConnectRace(external_targets, deadline, connect_fn) if external_targets else None
        )
        internal = (
            _ConnectRace(internal_targets, deadline, connect_fn) if internal_targets else None
        )
        # Per-domain results, not just the aggregate: whoever prunes a dead
        # learned domain needs to know *which* name failed while others
        # resolved (see domain_learner.prune_dead_domains).
        details = {}
        timings = {}
        domain_results = resolve_all(
            domain_list,
            timeout,
            resolve_fn,
            deadline=deadline,
            details=details,
            durations_ms=timings,
        )
        external_reachable: Optional[bool] = external.result() if external else None
        internal_reachable: Optional[bool] = internal.result() if internal else None
        complete = len(details) == len(domain_list)
        references = domain_list if anchors is None else anchors
        dns_ok, notice = dns_health(references, details, complete=complete)
        probe = {
            "external_reachable": external_reachable,
            "internal_reachable": internal_reachable,
            "dns_ok": dns_ok,
            "domain_results": domain_results,
            "dns_details": details,
            "dns_notice": notice,
        }
        # Measure the same configured set across polls. Late answers, failed
        # names and churn in the learned list cannot inflate the reference time.
        successful = [timings[name] for name in set(references) if name in timings]
        if successful:
            probe["dns_ms"] = round(median(successful), 2)
        # Distinguish partial coverage from an empty configuration when a
        # manual diagnosis explains why it could not classify the network.
        skipped = [
            field
            for field, configured in (
                ("external_reachable", external_targets),
                ("internal_reachable", internal_targets),
                ("dns_ok", not complete),
            )
            if configured and probe[field] is None
        ]
        if skipped:
            probe["deadline_skipped"] = skipped
        return probe

    return prober

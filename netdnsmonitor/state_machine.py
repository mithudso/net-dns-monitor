"""Orchestrates the full incident lifecycle: monitor -> detect (via the
anti-flap gate) -> classify -> run the offline troubleshooting ladder ->
recheck -> escalate to Claude if still unresolved -> build the report.

The recheck step is what closes the loop: without re-probing after a repair
attempt, "repair" can't know whether it worked, and escalation timing would
be ambiguous. Escalation fires only after the ladder has been given its chance
and the recheck still shows the incident unresolved -- never on first
detection. An unclassified probe has no ladder to run, so that path escalates
with zero steps attempted; the report records the empty ladder_results rather
than implying a repair was tried.

All external effects (probing, running repair actions, calling the LLM) are
injected callables, so this orchestration logic is testable without any real
network, subprocess, or API calls.
"""

import inspect
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Callable, Optional

from netdnsmonitor.classifier import Classification, classify
from netdnsmonitor.escalation import redact, should_escalate
from netdnsmonitor.flap_gate import FlapGate
from netdnsmonitor.ladder import DEFAULT_FAILOVER_CLASSIFICATIONS, LadderStep, ladder_for
from netdnsmonitor.report import build_report

ProbeResult = dict
Prober = Callable[[], ProbeResult]
# Takes (step) or (step, classification): the failover step needs to know what
# it is responding to, every other step ignores the second argument.
RepairExecutor = Callable[..., str]
Escalator = Callable[[dict], Optional[dict]]
LogWatcher = Callable[[], list]

# Caps for the escalation bundle only. The on-disk report keeps every raw line
# because it stays on this machine. The bundle leaves it, and a long lookback on
# a noisy machine returns thousands of lines.
MAX_OUTBOUND_LOG_LINES = 200
_DEFER_SECONDS = 24 * 60 * 60
_TRANSPORT_ERRORS = frozenset(
    {
        "APIConnectionError",
        "APITimeoutError",
        "ConnectionError",
        "TimeoutError",
        "ConnectionResetError",
        "ConnectionRefusedError",
        "gaierror",
    }
)
MAX_OUTBOUND_LOG_LINE_CHARS = 300
# Probe and ladder results are unbounded too: a ladder step's outcome is raw
# command output such as `scutil --dns`. Each is capped after redaction.
MAX_OUTBOUND_RESULT_CHARS = 20_000


def _cap_chars(value):
    """Keep a value as it is when it fits, else its text cut to the cap with a
    marker, so the model is told the evidence is incomplete."""
    text = str(value)
    if len(text) <= MAX_OUTBOUND_RESULT_CHARS:
        return value
    omitted = len(text) - MAX_OUTBOUND_RESULT_CHARS
    return f"{text[:MAX_OUTBOUND_RESULT_CHARS]}[{omitted} chars omitted]"


class StateMachine:
    def __init__(
        self,
        prober: Prober,
        repair_executor: RepairExecutor,
        escalator: Escalator,
        log_watcher: Optional[LogWatcher] = None,
        failure_threshold: int = 2,
        success_threshold: int = 2,
        sensitive_strings: Optional[list[str]] = None,
        failover_classifications: frozenset = DEFAULT_FAILOVER_CLASSIFICATIONS,
        custom_steps_fn: Optional[Callable[[str], list]] = None,
        *,
        deferred_analysis: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.prober = prober
        self.repair_executor = repair_executor
        # Decide before executing: a TypeError from inside a repair must never
        # cause the same side effect to run a second time with different args.
        self._executor_takes_classification = True
        try:
            signature = inspect.signature(repair_executor)
        except (TypeError, ValueError):
            pass  # Opaque callables retain the two-argument runtime contract.
        else:
            try:
                signature.bind(None, None)
            except TypeError:
                try:
                    signature.bind(None)
                except TypeError:
                    pass  # The normal fail-as-data path reports an invalid callable.
                else:
                    self._executor_takes_classification = False
        self.escalator = escalator
        self.deferred_analysis = deferred_analysis
        self._clock = clock
        self._deferred: deque[tuple[float, str, dict]] = deque(maxlen=8)
        self._queue_lock = threading.Lock()
        self.log_watcher = log_watcher or (lambda: [])
        self.flap_gate = FlapGate(failure_threshold, success_threshold)
        self.measurement_epoch = self._last_epoch = 0
        self._network_changed = False
        self.sensitive_strings = sensitive_strings or []
        # The most recent probe, so fault localization can say what THIS machine
        # sees without re-probing. Kept here rather than recomputed by the caller
        # because a second probe seconds later can disagree with the one the gate
        # actually acted on, and then the verdict would explain a different event.
        self.last_probe: ProbeResult = {}
        self.monitor_error = None
        self.policy = None
        self.failover_classifications = failover_classifications
        # The user's custom remediation steps for a classification value. Read on
        # every incident, so an edit in the remediation editor applies to the
        # next one without a restart.
        self.custom_steps_fn = custom_steps_fn
        # Held around the incident pipeline. A caller that runs repair steps
        # outside tick() (the app's manual diagnosis runs on a worker thread)
        # holds it too, so a manual repair or failover cannot interleave with the
        # ladder's. The cost: tick() waits until that caller releases it. An
        # RLock, so a step that takes the lock on the tick's own thread re-enters
        # instead of deadlocking.
        self.lock = threading.RLock()
        self.on_incident = None

    def tick(self) -> Optional[dict]:
        # A one-step approval must not race an automatic gate transition
        # between its fresh probe and the repair it authorizes.
        with self.lock:
            return self._poll()

    def interrupt_observations(self, *, network_changed=False):
        # The notification thread must never wait behind a running diagnosis.
        # Invalidate in-flight probes. Only the next locked poll edits the gate.
        if network_changed:
            self._network_changed = True
        self.measurement_epoch += 1

    def _poll(self) -> Optional[dict]:
        epoch = self.measurement_epoch
        if epoch != self._last_epoch:
            if self._network_changed:
                # Re-arm only for a new path. Sleep merely breaks a streak.
                self.flap_gate.reset()
                self._network_changed = False
            else:
                self.flap_gate.consecutive_failures = 0
                self.flap_gate.consecutive_successes = 0
            if self.policy:
                self.policy.pending.clear()
            self._last_epoch = epoch
        with self._queue_lock:
            self._expire_deferred()
        try:
            probe = self.prober()
        except Exception:
            self.monitor_error = "Monitor could not complete its check"
            raise
        if epoch != self.measurement_epoch:
            self.monitor_error = "Check interrupted by sleep or a network change"
            self.last_probe = {}
            return None
        self.observed_at = time.time()
        self.last_probe = probe
        readings = (probe.get("external_reachable"), probe.get("dns_ok"))
        classification = classify(*readings)
        # A blank reading diagnoses the monitor, never the network. A real
        # negative still counts when the other measurement is unavailable.
        if classification == Classification.UNCLASSIFIED and False not in readings:
            self.monitor_error = (
                "Checks incomplete" if True in readings else "No measurements returned"
            )
            return None
        self.monitor_error = None
        ok = classification == Classification.HEALTHY

        prev_state = self.flap_gate.state
        state = self.flap_gate.record(ok)
        if state == "healthy" and self.policy is not None:
            self.policy.pending.clear()
        if not (prev_state == "healthy" and state == "incident"):
            return None

        if self.policy is not None:
            self.policy.pending.clear()
        return self._run_incident_pipeline(classification, probe)

    # The gate has already moved to "incident" when the pipeline starts, and it
    # reports only on that edge. So every injected call below fails as data: an
    # exception escaping here would lose the only report, and the only alert,
    # this incident will ever get. Exception messages are dropped in favour of
    # the class name, because they can carry command output or request URLs.

    def ladder(self, classification: Classification) -> list[LadderStep]:
        """The steps this machine runs for a classification: shipped, custom, failover.

        The one place that combines them, so the incident pipeline and a manual
        diagnosis cannot disagree about what is on the ladder.
        """
        extra: list = []
        if self.custom_steps_fn is not None:
            try:
                extra = list(self.custom_steps_fn(classification.value))
            except Exception:  # noqa: BLE001 - a broken script folder must not cost the report
                # The shipped ladder still runs; an unreadable custom folder
                # removes custom steps only.
                extra = []
        return ladder_for(classification, self.failover_classifications, extra)

    def _run_step(
        self, step: LadderStep, classification: Classification, *, approved: bool = False
    ) -> str:
        try:
            if self.policy is not None and not approved:
                hold = self.policy.hold(step, classification.value)
                if hold:
                    return hold
            if not self._executor_takes_classification:
                return self.repair_executor(step)
            return self.repair_executor(step, classification.value)
        except Exception as exc:  # noqa: BLE001 - a raising step must not cost the report
            return f"failed: step raised {type(exc).__name__}"

    def _recheck(self) -> tuple:
        """(classification, probe, ran). A recheck that did not run proves nothing."""
        try:
            probe = self.prober()
            return classify(probe.get("external_reachable"), probe.get("dns_ok")), probe, True
        except Exception:  # noqa: BLE001 - a recheck that did not run proves nothing
            # UNCLASSIFIED, not HEALTHY: an unknown must never read as resolved.
            return Classification.UNCLASSIFIED, {}, False

    def _read_log_excerpts(self) -> list:
        try:
            return list(self.log_watcher() or [])
        except Exception:  # noqa: BLE001 - missing evidence must not cost the report
            return []

    def _escalate(self, bundle: dict) -> Optional[dict]:
        try:
            return self.escalator(bundle)
        except Exception as exc:  # noqa: BLE001 - a failed API call must not cost the report
            return {"error": f"escalation raised {type(exc).__name__}"}

    def _expire_deferred(self) -> None:
        if not self.deferred_analysis:
            self._deferred.clear()
        while self._deferred and self._deferred[0][0] <= self._clock():
            self._deferred.popleft()

    def retry_deferred(self) -> str | None:
        """One post-recovery attempt per request, on a separate worker.

        Claim the item before the call, without holding a lock across a
        network operation. Use the current escalator so consent withdrawal
        and removed credentials apply even to an earlier incident.
        """
        with self._queue_lock:
            self._expire_deferred()
            if (
                not self._deferred
                or self.monitor_error
                or self.flap_gate.state != "healthy"
                or self.last_probe.get("external_reachable") is not True
                or self.last_probe.get("dns_ok") is not True
            ):
                return None
            _, stamp, bundle = self._deferred.popleft()
        request = {
            key: redact(value, self.sensitive_strings)
            for key, value in bundle.items()
            if key != "classification"
        }
        request["classification"] = bundle["classification"]
        request["log_excerpts"].insert(
            0, "Historical incident. Checks subsequently recovered. No repair cause is established."
        )
        result = self._escalate(request)
        analysis = (
            result.get("analysis") if isinstance(result, dict) and not result.get("error") else None
        )
        if not isinstance(analysis, str) or not analysis.strip():
            return f"Deferred analysis unavailable for {stamp}. No further retries."
        return f"Claude hypothesis for {stamp} · {redact(analysis, self.sensitive_strings)[:4000]}"

    def _outbound_bundle(
        self,
        classification: Classification,
        probe: ProbeResult,
        log_excerpts: list,
        ladder_results: list,
    ) -> dict:
        omitted = max(0, len(log_excerpts) - MAX_OUTBOUND_LOG_LINES)
        # Redact the values, never the four top-level keys. Those keys are this
        # code's schema, not evidence: redacting them let a sensitive string such
        # as "excerpt" rename "log_excerpts", and the lookup below then raised
        # after the gate had moved to incident. The escalator also picks its
        # model from the classification value. Keys nested inside the values are
        # still redacted, because domain_results is keyed by hostname.
        # Truncate after redacting. Cutting first can split a sensitive string at
        # the boundary into a fragment that no longer matches it, and the
        # fragment then leaves the machine unredacted.
        capped = [
            str(line)[:MAX_OUTBOUND_LOG_LINE_CHARS]
            for line in redact(log_excerpts[omitted:], self.sensitive_strings)
        ]
        if omitted:
            capped.insert(0, f"[{omitted} earlier log lines omitted]")
        return {
            "classification": classification.value,
            "probe_results": _cap_chars(redact(probe, self.sensitive_strings)),
            "log_excerpts": capped,
            "ladder_results": _cap_chars(redact(ladder_results, self.sensitive_strings)),
        }

    def _run_incident_pipeline(self, classification: Classification, probe: ProbeResult) -> dict:
        started_at = datetime.now(timezone.utc)

        if self.on_incident is not None:
            self.on_incident(started_at.isoformat(), classification.value, probe)
        ladder_results = []
        repair_outcomes = []
        for step in self.ladder(classification):
            outcome = self._run_step(step, classification)
            ladder_results.append(
                {
                    "name": step.name,
                    "kind": step.kind,
                    # Carried through so the report and the forensic log can say
                    # why each step ran, not just that it did.
                    "reason": step.reason,
                    "outcome": outcome,
                }
            )
            if step.kind == "repair":
                repair_outcomes.append(f"{step.name}: {outcome}")
        repair_outcome = "; ".join(repair_outcomes) if repair_outcomes else None

        recheck_classification, recheck_probe, recheck_ran = self._recheck()
        # The same rule as tick(): a recheck that confirmed one field and did
        # not read the other is evidence of nothing. It can neither claim the
        # incident resolved (so the report carries recheck_ok=None, not True)
        # nor justify a paid escalation on a network that may be fine.
        # Missing both readings is a monitor problem as well.
        recheck_inconclusive = (
            recheck_ran
            and recheck_classification == Classification.UNCLASSIFIED
            and False not in (recheck_probe.get("external_reachable"), recheck_probe.get("dns_ok"))
        )
        # A recheck that raised did not run: recheck_ok is None ("not probed"),
        # not False, so the report does not word it as a failed probe. It still
        # escalates, as before: nothing confirmed the incident is over.
        recheck_ok: Optional[bool] = (
            None
            if recheck_inconclusive or not recheck_ran
            else recheck_classification == Classification.HEALTHY
        )

        if self.policy is not None and recheck_ok:
            self.policy.pending.clear()
        log_excerpts = self._read_log_excerpts()
        escalation = None
        if not recheck_inconclusive and should_escalate(
            ladder_completed=True,
            repair_attempted_or_na=True,
            recheck_ok=bool(recheck_ok),
        ):
            bundle = self._outbound_bundle(classification, probe, log_excerpts, ladder_results)
            escalation = self._escalate(bundle)
            # A missing key, consent refusal or unsuccessful HTTP response is
            # not an outage. Retry only the transport errors the SDK reports.
            error = escalation.get("error") if isinstance(escalation, dict) else None
            if (
                self.deferred_analysis
                and isinstance(error, str)
                and error.removeprefix("escalation raised ") in _TRANSPORT_ERRORS
            ):
                with self._queue_lock:
                    self._deferred.append(
                        (self._clock() + _DEFER_SECONDS, started_at.isoformat(), bundle)
                    )
                escalation = {
                    **escalation,
                    "deferred": "Queued for one retry after recovery in this session (24h maximum).",
                }

        ended_at = datetime.now(timezone.utc)
        return build_report(
            started_at=started_at,
            ended_at=ended_at,
            classification=classification,
            probe_results=probe,
            log_excerpts=log_excerpts,
            ladder_results=ladder_results,
            repair_outcome=repair_outcome,
            recheck_ok=recheck_ok,
            escalation=escalation,
        )

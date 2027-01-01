"""Policy for the monitor's repair ladder. Explicit manual operations stay separate."""

import time
from collections import deque
from collections.abc import Callable
from datetime import datetime

from netdnsmonitor.classifier import Classification, classify
from netdnsmonitor.config import DEFAULT_CONFIG
from netdnsmonitor.ladder import LadderStep

SWITCH = "switch_to_backup_network"


class RecoveryPolicy:
    """Decide and reserve under the state machine's single repair lock.

    The shared budget charges attempts, including partial and failed steps.
    Time of day controls maintenance. A local ledger keeps reservations across restarts.
    """

    def __init__(
        self, config: dict, *, clock: Callable = time.monotonic, local_time: Callable = datetime.now
    ):
        config = DEFAULT_CONFIG | config
        self.profiles = None
        self.mode = config["recovery_mode"]
        self.budget = config["repair_budget"]
        self.cooldown = config["repair_cooldown_seconds"]
        self.window = config["maintenance_window"]
        self.clock = clock
        self.local_time = local_time
        self.attempts: deque = deque()
        self.pending: list[tuple[LadderStep, str]] = []

    def maintenance(self) -> bool:
        if not self.window:
            return False
        start, end = self.window.split("-")
        now = self.local_time().strftime("%H:%M")
        return start <= now < end if start < end else now >= start or now < end

    def hold(self, step: LadderStep, category: str, *, approved: bool = False) -> str | None:
        if step.kind == "check":
            return None
        if self.profiles is not None and not self.profiles.still_here():
            self.pending.clear()
            return "skipped: network trust unavailable or changed"
        if self.mode == "observe":
            return "skipped: observe mode"
        if self.maintenance():
            return "skipped: maintenance window"
        if step.name == "toggle_network_service":
            return "NOT_AUTOMATED: network toggling stays manual"
        if self.mode == "assist" and not approved:
            if (step, category) not in self.pending:
                self.pending.append((step, category))
            return "pending: confirm in Overview"
        if step.name == SWITCH and self.mode == "automatic":
            return "skipped: automatic switching requires resilient mode"
        if self.profiles is not None:
            return self.profiles.ledger.reserve(step.name, self.budget, self.cooldown)
        now = self.clock()
        while self.attempts and self.attempts[0][0] <= now - max(3600, self.cooldown):
            self.attempts.popleft()
        if sum(at > now - 3600 for at, _ in self.attempts) >= self.budget:
            return "skipped: hourly repair budget exhausted"
        if any(name == step.name and now - at < self.cooldown for at, name in self.attempts):
            return "skipped: repair cooling down"
        self.attempts.append((now, step.name))
        return None

    def approve(self, machine, expected: tuple) -> str:
        """An approval covers a single incident, step and current diagnosis."""
        with machine.lock:
            if (
                not self.pending
                or self.pending[0] is not expected
                or machine.flap_gate.state != "incident"
            ):
                return "Expired approval. Nothing changed."
            step, category = expected
            probe = machine.prober()
            if classify(probe.get("external_reachable"), probe.get("dns_ok")).value != category:
                self.pending.clear()
                return "The diagnosis changed. No repair ran."
            self.pending.pop(0)
            refusal = self.hold(step, category, approved=True)
            if refusal:
                return refusal
            outcome = machine._run_step(step, Classification(category), approved=True)
            state, _, ran = machine._recheck()
            if state == Classification.HEALTHY:
                self.pending.clear()
            return f"{step.name} — {outcome}. Recheck: {state.value if ran else 'unknown'}."

    def allow_failback(self) -> bool:
        return (
            self.mode == "resilient"
            and not self.maintenance()
            and (self.profiles is None or self.profiles.still_here())
        )

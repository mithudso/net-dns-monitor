"""No subprocess, no sockets, no real network config. A FakeRunner stands in
for `networksetup` and keeps a mutable service order that the reorder command
actually rewrites, so the read-back verification is exercised for real.
"""

import json
import os
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

import netdnsmonitor.failover as failover_module
from netdnsmonitor.failover import (
    FailoverStore,
    NetworkFailover,
    apply_service_order,
    default_run,
)
from netdnsmonitor.service_order import parse_service_order

ORDER = [
    "AX88179B",
    "USB 10/100/1000 LAN",
    "USB 10/100/1G/2.5G LAN",
    "M3100",
    "Thunderbolt Bridge",
    "Wi-Fi",
    "iPhone USB",
]
DEVICES = {
    "AX88179B": "en6",
    "USB 10/100/1000 LAN": "en7",
    "USB 10/100/1G/2.5G LAN": "en9",
    "M3100": "en12",
    "Thunderbolt Bridge": "bridge0",
    "Wi-Fi": "en0",
    "iPhone USB": "en11",
}
DISABLED = {"USB 10/100/1G/2.5G LAN", "M3100"}


class FakeRunner:
    """Reproduces the two networksetup calls this module makes."""

    def __init__(
        self,
        order=None,
        apply_result=None,
        list_fails=False,
        obey=True,
        list_fails_after_apply=False,
        enable_result=None,
        obey_enable=True,
        list_fails_after_enable=False,
    ):
        self.order = list(order or ORDER)
        # The enable exits 0, then the very next listing fails: the enable may
        # have landed and nothing can confirm it either way.
        self.list_fails_after_enable = list_fails_after_enable
        self._fail_next_list = False
        self.disabled = set(DISABLED)
        self.enable_result = enable_result
        self.obey_enable = obey_enable  # False = exit 0 but stay disabled
        self.apply_result = apply_result
        self.list_fails = list_fails
        # The nastiest case: the reorder lands, then the read-back fails -- the
        # system has been mutated and we cannot see it.
        self.list_fails_after_apply = list_fails_after_apply
        # Same shape for the enable: the first listing after
        # -setnetworkserviceenabled fails, once.
        self.list_fails_after_enable = list_fails_after_enable
        self.enable_pending_readback = False
        self.applied = False
        self.obey = obey  # False = exit 0 but ignore the request
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        if args[:2] == ["networksetup", "-listnetworkserviceorder"]:
            if self._fail_next_list:
                self._fail_next_list = False
                self.enable_pending_readback = False
                return SimpleNamespace(returncode=1, stdout="", stderr="boom")
            if self.list_fails or (self.list_fails_after_apply and self.applied):
                return SimpleNamespace(returncode=1, stdout="", stderr="boom")
            if self.list_fails_after_enable and self.enable_pending_readback:
                self.enable_pending_readback = False
                return SimpleNamespace(returncode=1, stdout="", stderr="boom")
            return SimpleNamespace(returncode=0, stdout=self._listing(), stderr="")
        if args[:2] == ["networksetup", "-ordernetworkservices"]:
            if self.apply_result is not None:
                return self.apply_result
            self.applied = True
            if self.obey:
                self.order = list(args[2:])
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if args[:2] == ["networksetup", "-setnetworkserviceenabled"]:
            if self.enable_result is not None:
                return self.enable_result
            self._fail_next_list = self.list_fails_after_enable
            self.enable_pending_readback = True
            if self.obey_enable:
                name, state = args[2], args[3]
                self.disabled.discard(name) if state == "on" else self.disabled.add(name)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="unexpected")

    def _listing(self):
        lines = ["An asterisk (*) denotes that a network service is disabled."]
        position = 0
        for name in self.order:
            if name in self.disabled:
                marker = "*"
            else:
                position += 1
                marker = str(position)
            lines.append(f"({marker}) {name}")
            lines.append(f"(Hardware Port: {name}, Device: {DEVICES.get(name, 'en99')})")
            lines.append("")
        return "\n".join(lines)

    @property
    def applied_orders(self):
        return [c[2:] for c in self.calls if c[:2] == ["networksetup", "-ordernetworkservices"]]


@pytest.fixture
def store(tmp_path):
    return FailoverStore(str(tmp_path / "failover.json"))


def build(store, runner, prober=None, **kwargs):
    defaults = dict(
        preferred_service="AX88179B",
        backup_service="Wi-Fi",
        store=store,
        interface_prober=prober or (lambda dev: {"en6": False, "en0": True}.get(dev)),
        run_fn=runner,
        failback_threshold=3,
        cooldown_seconds=0.0,
        max_switches_per_hour=4,
        time_fn=lambda: 1_000_000.0,
    )
    defaults.update(kwargs)
    return NetworkFailover(**defaults)


# --- failover ---------------------------------------------------------------


def test_failover_promotes_the_backup_and_keeps_every_service(tmp_path):
    runner = FakeRunner()
    outcome = build(
        store=FailoverStore(str(tmp_path / "failover.json")), runner=runner
    ).attempt_failover("network")
    assert outcome.startswith("ok:")
    applied = runner.applied_orders[0]
    assert applied[0] == "Wi-Fi"
    assert sorted(applied) == sorted(ORDER), "no service may be dropped"
    assert len(applied) == 7


def test_failover_records_the_exact_pre_failover_order(store):
    runner = FakeRunner()
    build(store, runner).attempt_failover("network")
    assert store.original_order == ORDER


def test_no_failover_when_backup_is_also_down(store):
    runner = FakeRunner()
    failover = build(store, runner, prober=lambda dev: False)
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("no switch:")
    assert runner.applied_orders == []


def test_no_failover_on_a_dns_incident_by_default(store):
    runner = FakeRunner()
    outcome = build(store, runner).attempt_failover("dns")
    assert outcome.startswith("no switch:")
    assert runner.applied_orders == []


def test_failover_is_a_no_op_when_already_on_the_backup(store):
    runner = FakeRunner(order=["Wi-Fi"] + [n for n in ORDER if n != "Wi-Fi"])
    outcome = build(store, runner).attempt_failover("network")
    assert outcome == "no switch: already on the backup network"
    assert runner.applied_orders == []


def test_already_on_backup_costs_no_interface_probe(store):
    """The short-circuit must happen before probing, not after."""
    probes = []
    runner = FakeRunner(order=["Wi-Fi"] + [n for n in ORDER if n != "Wi-Fi"])
    build(store, runner, prober=lambda dev: probes.append(dev) or True).attempt_failover("network")
    assert probes == []


@pytest.mark.parametrize("manual", [False, True])
@pytest.mark.parametrize("enable_works", [False, True])
def test_a_disabled_backup_at_the_head_is_enabled_and_verified(store, manual, enable_works):
    runner = FakeRunner(
        order=["M3100"] + [name for name in ORDER if name != "M3100"],
        obey_enable=enable_works,
    )
    failover = build(store, runner, backup_service="M3100", prober=lambda dev: dev == "en12")
    outcome = (
        failover.switch_now("backup", service="M3100")
        if manual
        else failover.attempt_failover("network")
    )
    assert ["networksetup", "-setnetworkserviceenabled", "M3100", "on"] in runner.calls
    if enable_works:
        assert outcome.startswith("ok:")
        assert "also enabled" in outcome
        assert "M3100" not in runner.disabled
        assert runner.applied_orders == [runner.order]
        assert sorted(runner.order) == sorted(ORDER)
    else:
        assert outcome.startswith("failed:")
        assert "still disabled" in outcome
        assert runner.applied_orders == []


def test_an_enabled_backup_below_a_disabled_service_still_prevents_duplicate_failover(store):
    runner = FakeRunner(
        order=["M3100", "Wi-Fi"] + [n for n in ORDER if n not in {"M3100", "Wi-Fi"}]
    )
    probes = []
    failover = build(store, runner, prober=lambda dev: probes.append(dev) or True)
    assert failover.attempt_failover("network") == "no switch: already on the backup network"
    assert probes == []
    assert runner.applied_orders == []


@pytest.mark.parametrize("all_disabled", [False, True])
def test_snapshot_does_not_name_a_disabled_service_as_active(store, all_disabled):
    runner = FakeRunner(order=["M3100"] + [n for n in ORDER if n != "M3100"])
    if all_disabled:
        runner.disabled = set(ORDER)
    snapshot = build(store, runner, backup_service="M3100").snapshot()
    assert snapshot["active_service"] == (None if all_disabled else "AX88179B")
    assert snapshot["active_side"] == "preferred"


def test_an_unparseable_service_entry_refuses_before_any_order_write():
    calls = []
    listing = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2)\tEthernet\n"

    def run(argv):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=listing, stderr="")

    before = parse_service_order("(1) Wi-Fi\n")
    outcome = apply_service_order(run, before, ["Wi-Fi"])
    assert outcome.startswith("failed:")
    assert calls == [["networksetup", "-listnetworkserviceorder"]]


# --- honesty about what actually happened -----------------------------------


def test_exit_zero_without_a_change_is_reported_as_failure(store):
    """networksetup can succeed and do nothing; the order is read back."""
    runner = FakeRunner(obey=False)
    outcome = build(store, runner).attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "unchanged" in outcome


def test_privilege_refusal_is_labelled_needs_privilege(store):
    runner = FakeRunner(
        apply_result=SimpleNamespace(
            returncode=1, stdout="", stderr="You must be running as root to use this command."
        )
    )
    outcome = build(store, runner).attempt_failover("network")
    assert outcome.startswith("NEEDS_PRIVILEGE:")


def test_other_failures_are_not_labelled_needs_privilege(store):
    runner = FakeRunner(
        apply_result=SimpleNamespace(returncode=2, stdout="", stderr="bogus service name")
    )
    outcome = build(store, runner).attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "NEEDS_PRIVILEGE" not in outcome


def test_a_failed_switch_spends_no_budget_but_still_arms_the_cooldown(store):
    """Failures should slow switching down without using up the user's ability
    to switch once it would finally work.
    """
    runner = FakeRunner(obey=False)
    build(store, runner).attempt_failover("network")
    assert store.switch_times == [], "budget is for switches that happened"
    assert store.last_switch_at == 1_000_000.0, "cooldown must space out the retry"


def test_a_persistently_failing_failback_does_not_retry_every_tick(store):
    """The mirror of the stuck-gate bug: while genuinely on the backup, the
    self-heal cannot fire, so nothing but the cooldown stops a failing failback
    from re-running the full reorder on every single poll.
    """
    now = [1_000_000.0]
    runner = failed_over(store)
    runner.obey = False  # every subsequent reorder silently does nothing
    failover = build(
        store,
        runner,
        prober=lambda dev: True,
        cooldown_seconds=900.0,
        time_fn=lambda: now[0],
    )
    # Clear the successful failover's own cooldown, then earn the streak and
    # let the first (doomed) failback attempt happen.
    now[0] += 901
    for _ in range(3):
        failover.attempt_failback()
    assert len(runner.applied_orders) == 2, "one failover + one failed failback"

    # Twenty more ticks, 30s apart: 600s total, well inside the fresh 900s
    # cooldown armed by the failed attempt.
    for _ in range(20):
        now[0] += 30
        failover.attempt_failback()
    assert len(runner.applied_orders) == 2, "cooldown must hold off the retry"

    # Past it, exactly one more attempt -- not one per tick.
    now[0] += 301
    failover.attempt_failback()
    assert len(runner.applied_orders) == 3


# --- hostile state file -----------------------------------------------------


def test_nan_timestamps_cannot_disable_the_rate_brakes(tmp_path):
    """json.load accepts bare NaN, and every comparison against NaN is False --
    which would read as "cooldown expired" and "budget window empty" at once.
    """
    path = tmp_path / "failover.json"
    path.write_text('{"last_switch_at": NaN, "switch_times": [NaN, Infinity]}')
    store = FailoverStore(str(path))
    assert store.last_switch_at is None
    assert store.switch_times == []


def test_boolean_timestamps_are_rejected(tmp_path):
    path = tmp_path / "failover.json"
    path.write_text('{"last_switch_at": true, "switch_times": [true]}')
    store = FailoverStore(str(path))
    assert store.last_switch_at is None
    assert store.switch_times == []


def test_a_switch_that_cannot_be_confirmed_is_not_claimed(store):
    """The worst case: the reorder landed but the read-back failed, so the
    system has been changed and we cannot see it. Reporting `ok:` here would be
    a claim we cannot support; reporting `failed:` is a false negative in the
    safe direction.
    """
    runner = FakeRunner(list_fails_after_apply=True)
    outcome = build(store, runner).attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "confirm" in outcome
    assert store.switch_times == [], "an unconfirmed switch spends no budget"


def test_an_unconfirmable_switch_keeps_its_record_so_it_can_be_undone(store):
    """This is exactly why the pre-failover order is written before the write
    rather than after a success: without the record, a switch that landed but
    could not be read back could never be reversed.
    """
    runner = FakeRunner(list_fails_after_apply=True)
    build(store, runner).attempt_failover("network")
    assert store.original_order == ORDER


def test_unreadable_service_list_fails_loudly(store):
    runner = FakeRunner(list_fails=True)
    outcome = build(store, runner).attempt_failover("network")
    assert outcome.startswith("failed:")
    assert runner.applied_orders == []


def test_unknown_service_name_lists_what_is_available(store):
    runner = FakeRunner()
    outcome = build(store, runner, preferred_service="Ethernet").attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "not found" in outcome
    assert "AX88179B" in outcome  # the available list
    assert runner.applied_orders == []


def test_unknown_backup_never_reorders(store):
    runner = FakeRunner()
    outcome = build(store, runner, backup_service="AirPort").attempt_failover("network")
    assert outcome.startswith("failed:")
    assert runner.applied_orders == []


# --- failback ---------------------------------------------------------------


def failed_over(store, **kwargs):
    """Put the system in the post-failover state the way the app would."""
    runner = FakeRunner()
    build(store, runner, **kwargs).attempt_failover("network")
    return runner


def test_failback_restores_the_original_order_exactly(store):
    runner = failed_over(store)
    failover = build(store, runner, prober=lambda dev: True)
    for _ in range(3):  # earn the streak
        outcome = failover.attempt_failback()
    assert outcome.startswith("ok:")
    assert runner.order == ORDER, "Wi-Fi must go back to position 6, not stay second"


def test_failback_waits_for_the_full_streak(store):
    runner = failed_over(store)
    failover = build(store, runner, prober=lambda dev: True)
    assert failover.attempt_failback() is None
    assert failover.attempt_failback() is None
    assert failover.attempt_failback().startswith("ok:")


def test_streak_resets_when_preferred_flaps(store):
    runner = failed_over(store)
    flap = iter([True, True, False, True, True, True])
    failover = build(store, runner, prober=lambda dev: next(flap))
    outcomes = [failover.attempt_failback() for _ in range(6)]
    assert outcomes[:5] == [None, None, None, None, None]
    assert outcomes[5].startswith("ok:")


def test_no_failback_while_preferred_adapter_is_absent(store):
    runner = failed_over(store)
    failover = build(store, runner, prober=lambda dev: None)
    for _ in range(5):
        assert failover.attempt_failback() is None
    assert runner.order[0] == "Wi-Fi"


def test_failback_clears_the_recorded_order(store):
    runner = failed_over(store)
    failover = build(store, runner, prober=lambda dev: True)
    for _ in range(3):
        failover.attempt_failback()
    assert store.original_order is None


def test_failback_is_skipped_entirely_when_never_failed_over(store):
    """The cheap gate: no subprocess and no probe on an ordinary healthy tick."""
    runner = FakeRunner()
    probes = []
    failover = build(store, runner, prober=lambda dev: probes.append(dev) or True)
    assert failover.attempt_failback() is None
    assert runner.calls == []
    assert probes == []


def test_a_refused_switch_does_not_leave_the_failback_gate_stuck_open(store):
    """The pre-failover order is recorded *before* the write, so that a switch
    whose read-back fails can still be undone. The cost of that is a record
    left behind when the write is refused outright -- which on a locked-down
    machine is every time. If it is never cleared, the cheap failback gate is
    permanently open and every healthy tick spends a networksetup subprocess on
    the UI thread, forever, across restarts.
    """
    runner = FakeRunner(
        apply_result=SimpleNamespace(
            returncode=1, stdout="", stderr="You must be running as root to use this command."
        )
    )
    # Default prober: preferred down, backup up -- the state that warrants a switch.
    failover = build(store, runner)
    assert failover.attempt_failover("network").startswith("NEEDS_PRIVILEGE:")
    assert store.original_order is not None, "record is written before the attempt"

    # One tick is enough to notice we are still on preferred and self-heal.
    runner.calls.clear()
    assert failover.attempt_failback() is None
    assert store.original_order is None

    # And from then on the gate is shut: no subprocess at all.
    runner.calls.clear()
    assert failover.attempt_failback() is None
    assert runner.calls == []


def test_self_heal_does_not_discard_a_real_failover(store):
    """Clearing must key off the live order, not the outcome string: a switch
    that landed but could not be read back still needs its record kept.
    """
    runner = failed_over(store)
    assert runner.order[0] == "Wi-Fi"
    failover = build(store, runner, prober=lambda dev: False)
    assert failover.attempt_failback() is None
    assert store.original_order == ORDER, "still on backup -- the record must survive"


def test_manual_reorder_back_to_preferred_clears_the_record(store):
    """The user fixed it by hand while we were failed over."""
    runner = failed_over(store)
    runner.order = list(ORDER)
    failover = build(store, runner, prober=lambda dev: True)
    assert failover.attempt_failback() is None
    assert store.original_order is None


def test_stale_recorded_order_falls_back_to_promote_and_says_so(store):
    """A service was removed while failed over: the record can no longer be
    applied without inventing a name, so the preferred link is promoted and the
    substitution is stated.
    """
    runner = failed_over(store)
    runner.order = [n for n in runner.order if n != "M3100"]
    failover = build(store, runner, prober=lambda dev: True)
    for _ in range(3):
        outcome = failover.attempt_failback()
    assert outcome.startswith("ok:")
    assert "no longer matches" in outcome
    assert runner.order[0] == "AX88179B"
    assert "M3100" not in runner.order


# --- rate brakes ------------------------------------------------------------


def test_cooldown_blocks_a_second_switch(store):
    runner = FakeRunner()
    failover = build(store, runner, cooldown_seconds=300.0)
    assert failover.attempt_failover("network").startswith("ok:")
    runner.order = list(ORDER)  # pretend the link came back and order reverted
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("no switch:")
    assert "cooldown" in outcome


def test_budget_exhaustion_stops_switching(store):
    now = [1_000_000.0]
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        cooldown_seconds=0.0,
        max_switches_per_hour=2,
        time_fn=lambda: now[0],
    )
    for _ in range(2):
        assert failover.attempt_failover("network").startswith("ok:")
        runner.order = list(ORDER)
        now[0] += 1
    outcome = failover.attempt_failover("network")
    assert "budget exhausted" in outcome


# --- manual switching from the menu bar -------------------------------------


def test_switch_now_moves_to_the_backup(store):
    runner = FakeRunner()
    outcome = build(store, runner).switch_now("backup")
    assert outcome.startswith("ok:")
    assert runner.order[0] == "Wi-Fi"


def test_switch_now_ignores_the_policy_that_blocks_automatic_switching(store):
    """A person clicking a button has already supplied the judgement the
    brakes exist to substitute for: no incident, backup unverified, cooldown
    running, budget spent -- none of it applies.
    """
    runner = FakeRunner()
    store.last_switch_at = 1_000_000.0
    store.switch_times = [1_000_000.0] * 10
    failover = build(
        store,
        runner,
        prober=lambda dev: None,  # nothing verified at all
        cooldown_seconds=99_999.0,
        max_switches_per_hour=1,
    )
    assert failover.attempt_failover("network").startswith("no switch:")
    outcome = failover.switch_now("backup")
    assert outcome.startswith("ok:")
    # The warning is the only thing keeping that `ok:` honest -- nothing was
    # verified, and the outcome has to say so.
    assert "not verified" in outcome


def test_switch_now_still_refuses_to_corrupt_the_service_order(store):
    """What a manual switch does NOT skip: the permutation guard."""
    runner = FakeRunner(order=["AX88179B", "-v", "Wi-Fi"])
    outcome = build(store, runner).switch_now("backup")
    assert outcome.startswith("failed:")
    assert runner.order == ["AX88179B", "-v", "Wi-Fi"], "nothing applied"


def test_switch_now_still_verifies_the_result(store):
    runner = FakeRunner(obey=False)
    outcome = build(store, runner).switch_now("backup")
    assert outcome.startswith("failed:")
    assert "unchanged" in outcome


def test_switch_now_back_to_preferred_restores_the_original_order(store):
    runner = failed_over(store)
    outcome = build(store, runner).switch_now("preferred")
    assert outcome.startswith("ok:")
    assert runner.order == ORDER


def test_switch_now_is_a_no_op_in_the_direction_already_taken(store):
    runner = FakeRunner()
    failover = build(store, runner)
    assert failover.switch_now("preferred") == "no switch: already on the preferred network"
    assert runner.applied_orders == []


def test_switch_now_reports_an_unknown_service_rather_than_guessing(store):
    runner = FakeRunner()
    outcome = build(store, runner, backup_service="AirPort").switch_now("backup")
    assert outcome.startswith("failed:")
    assert "not found" in outcome and "Wi-Fi" in outcome


def test_a_manual_switch_arms_the_brakes_for_automatic_ones(store):
    """Otherwise an automatic switch could fire the instant after a manual one."""
    runner = FakeRunner()
    failover = build(store, runner)
    failover.switch_now("backup")
    assert store.switch_times == [1_000_000.0]


def test_manual_switching_works_with_automatic_switching_off(store):
    runner = FakeRunner()
    failover = build(store, runner, auto_enabled=False)
    assert failover.attempt_failover("network").startswith("disabled:")
    assert failover.switch_now("backup").startswith("ok:")
    assert runner.order[0] == "Wi-Fi"


# --- several backups, ranked by measured speed ------------------------------


def multi(store, runner, speeds=None, reach=None, **kwargs):
    speeds = speeds or {}
    reach = reach if reach is not None else {"en12": True, "en11": True, "en0": True}
    return build(
        store,
        runner,
        preferred_service="USB 10/100/1G/2.5G LAN",
        backup_services=["M3100", "iPhone USB", "Wi-Fi"],
        backup_service=None,
        prober=lambda dev: reach.get(dev, False),
        throughput_meter=lambda dev: speeds.get(dev),
        **kwargs,
    )


def test_the_fastest_reachable_backup_is_chosen(tmp_path):
    runner = FakeRunner()
    failover = multi(
        FailoverStore(str(tmp_path / "failover.json")),
        runner,
        speeds={"en12": 12.0, "en11": 48.5, "en0": 3.8},
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("ok:")
    assert "iPhone USB" in outcome and "48.5 Mbps" in outcome
    assert runner.order[0] == "iPhone USB"
    assert failover.chosen_backup == "iPhone USB"


def test_an_unreachable_backup_never_wins_however_fast(store):
    runner = FakeRunner()
    failover = multi(
        store,
        runner,
        reach={"en12": False, "en11": False, "en0": True},
        speeds={"en12": 999.0, "en11": 999.0, "en0": 3.8},
    )
    outcome = failover.attempt_failover("network")
    assert runner.order[0] == "Wi-Fi"
    assert "Wi-Fi" in outcome


def test_no_reachable_backup_means_no_switch(store):
    runner = FakeRunner()
    failover = multi(store, runner, reach={})
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("no switch:")
    assert runner.applied_orders == []


def test_only_reachable_candidates_are_benchmarked(store):
    """Benchmarking costs seconds; there is nothing to measure on a dead path."""
    measured = []
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="USB 10/100/1G/2.5G LAN",
        backup_services=["M3100", "iPhone USB", "Wi-Fi"],
        backup_service=None,
        prober=lambda dev: dev == "en0",
        throughput_meter=lambda dev: measured.append(dev) or 5.0,
    )
    failover.attempt_failover("network")
    assert measured == ["en0"]


def test_a_missing_backup_is_skipped_not_fatal(store):
    """One dead name among several must not disable the whole feature."""
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["NoSuchService", "Wi-Fi"],
        backup_service=None,
        prober=lambda dev: dev == "en0",
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("ok:")
    assert runner.order[0] == "Wi-Fi"


def test_all_backups_missing_reports_them_with_the_available_list(store):
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["Nope", "AlsoNope"],
        backup_service=None,
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "'Nope'" in outcome and "Wi-Fi" in outcome


def test_being_on_any_configured_backup_counts_as_failed_over(store):
    """Otherwise a switch to a second candidate would read as being on the
    preferred link and invite a switch on top of a switch.
    """
    runner = FakeRunner(order=["iPhone USB"] + [n for n in ORDER if n != "iPhone USB"])
    failover = multi(store, runner)
    assert failover.attempt_failover("network") == "no switch: already on the backup network"


def test_the_singular_backup_key_still_works(store):
    runner = FakeRunner()
    failover = build(store, runner)  # backup_service="Wi-Fi"
    assert failover.backup_services == ["Wi-Fi"]
    assert failover.attempt_failover("network").startswith("ok:")


# --- enabling a disabled service --------------------------------------------


def test_a_disabled_backup_is_enabled_before_being_promoted(store):
    """A disabled service is skipped by macOS wherever it sits in the order, so
    promoting one on its own is a change that looks like a success and routes
    nothing. Both of the real machine's hotspot paths ship disabled.
    """
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: dev == "en12",
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("ok:")
    assert "enabled the service" in outcome
    enables = [c for c in runner.calls if c[1] == "-setnetworkserviceenabled"]
    assert enables == [["networksetup", "-setnetworkserviceenabled", "M3100", "on"]]
    assert runner.order[0] == "M3100"


def test_an_already_enabled_backup_is_not_re_enabled(store):
    runner = FakeRunner()
    build(store, runner).attempt_failover("network")  # Wi-Fi, already enabled
    assert [c for c in runner.calls if c[1] == "-setnetworkserviceenabled"] == []


def test_a_refused_enable_is_reported_and_nothing_is_reordered(store):
    runner = FakeRunner(
        enable_result=SimpleNamespace(
            returncode=1, stdout="", stderr="You must be running as root to use this command."
        )
    )
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: dev == "en12",
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("NEEDS_PRIVILEGE:")
    assert runner.applied_orders == []


def test_an_enable_that_silently_does_nothing_is_not_claimed(store):
    runner = FakeRunner(obey_enable=False)
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: dev == "en12",
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "still disabled" in outcome
    assert runner.applied_orders == []


# --- probe deadline ----------------------------------------------------------
#
# Every probe here runs on the rumps timer thread during the outage being
# diagnosed. One after another, each backup adds a full probe timeout -- the
# additive stall non-negotiable 7 forbids.

THREE_BACKUPS = dict(backup_service=None, backup_services=["Wi-Fi", "iPhone USB", "M3100"])
PROBE_DELAY = 0.25


def sleeping_prober(dev):
    time.sleep(PROBE_DELAY)
    return True


def test_candidate_probes_share_one_deadline(store):
    failover = build(
        store, FakeRunner(), prober=sleeping_prober, probe_timeout=2.0, **THREE_BACKUPS
    )
    services = failover._list_services()

    started = time.monotonic()
    candidates = failover.evaluate_candidates(services, measure=False)
    elapsed = time.monotonic() - started

    assert [c.reachable for c in candidates] == [True, True, True]
    # Serially this is 3 probes; together it is about one.
    assert elapsed < 2 * PROBE_DELAY


def test_the_failover_step_does_not_add_a_probe_per_backup(store):
    """The preferred link is probed first, then every backup at once: two probe
    rounds whatever the number of backups, where serially it was four.

    A longer delay than the shared one: the bound sits one round above the
    parallel time, and a loaded CI runner spent 0.27 s on overhead against a
    0.25 s round. Scaling the round keeps serial and parallel far apart.
    """
    delay = 2 * PROBE_DELAY

    def slow_prober(dev):
        time.sleep(delay)
        return True

    failover = build(store, FakeRunner(), prober=slow_prober, probe_timeout=2.0, **THREE_BACKUPS)

    started = time.monotonic()
    failover.attempt_failover("network")
    elapsed = time.monotonic() - started

    assert elapsed < 3 * delay


def test_snapshot_probes_every_side_under_one_deadline(store):
    failover = build(
        store, FakeRunner(), prober=sleeping_prober, probe_timeout=2.0, **THREE_BACKUPS
    )

    started = time.monotonic()
    snap = failover.snapshot()
    elapsed = time.monotonic() - started

    assert snap["preferred"]["reachable"] is True
    assert [b["reachable"] for b in snap["backups"]] == [True, True, True]
    assert elapsed < 2 * PROBE_DELAY


def test_a_probe_that_misses_the_deadline_reads_as_not_probed(store):
    """No answer by the deadline is no reading. False would tell the policy and
    the menu bar the link is dead when nothing was learned about it.
    """
    release = threading.Event()

    def prober(dev):
        if dev == "en0":  # Wi-Fi hangs past the deadline
            release.wait(5)
            return True
        return False

    failover = build(store, FakeRunner(), prober=prober, probe_timeout=0.05, **THREE_BACKUPS)
    try:
        started = time.monotonic()
        candidates = failover.evaluate_candidates(failover._list_services(), measure=False)
        snap = failover.snapshot()
        elapsed = time.monotonic() - started
    finally:
        release.set()

    reach = {c.name: c.reachable for c in candidates}
    assert reach == {"Wi-Fi": None, "iPhone USB": False, "M3100": False}
    assert {b["name"]: b["reachable"] for b in snap["backups"]} == reach
    assert snap["preferred"]["reachable"] is False
    # Two rounds, each cut off at the deadline rather than waiting out the hang.
    assert elapsed < 3.0


def test_the_probe_deadline_defaults_to_five_seconds(store):
    assert build(store, FakeRunner()).probe_timeout == 5.0


# --- snapshot (what the menu bar shows) -------------------------------------


def test_snapshot_reports_which_side_is_live(store):
    runner = FakeRunner()
    snap = build(store, runner).snapshot()
    assert snap["error"] is None
    assert snap["active_side"] == "preferred"
    assert snap["active_service"] == "AX88179B"
    assert snap["preferred"] == {
        "name": "AX88179B",
        "device": "en6",
        "found": True,
        "reachable": False,
        "enabled": True,
        "throughput_mbps": None,
    }
    assert snap["backup"] == {
        "name": "Wi-Fi",
        "device": "en0",
        "found": True,
        "reachable": True,
        "enabled": True,
        "throughput_mbps": None,
    }


def test_snapshot_follows_a_switch(store):
    runner = failed_over(store)
    snap = build(store, runner).snapshot()
    assert snap["active_side"] == "backup"
    assert snap["active_service"] == "Wi-Fi"


def test_snapshot_marks_a_service_that_is_not_there(store):
    runner = FakeRunner()
    snap = build(store, runner, preferred_service="Ethernet").snapshot()
    assert snap["preferred"]["found"] is False
    assert snap["preferred"]["reachable"] is None


def test_snapshot_reports_an_unreadable_order_instead_of_inventing_one(store):
    runner = FakeRunner(list_fails=True)
    snap = build(store, runner).snapshot()
    assert snap["error"]
    assert "active_side" not in snap


# --- persistence ------------------------------------------------------------


def test_state_survives_a_restart(tmp_path):
    path = str(tmp_path / "failover.json")
    runner = FakeRunner()
    build(FailoverStore(path), runner).attempt_failover("network")

    reloaded = FailoverStore(path)
    assert reloaded.original_order == ORDER
    assert reloaded.last_switch_at == 1_000_000.0

    # A restart mid-outage must still be able to fail back.
    failover = build(reloaded, runner, prober=lambda dev: True)
    for _ in range(3):
        outcome = failover.attempt_failback()
    assert outcome.startswith("ok:")
    assert runner.order == ORDER


def test_corrupt_state_file_does_not_crash(tmp_path):
    path = tmp_path / "failover.json"
    path.write_text("{not json")
    store = FailoverStore(str(path))
    assert store.original_order is None
    assert store.switch_times == []


def test_state_file_with_wrong_types_is_ignored(tmp_path):
    path = tmp_path / "failover.json"
    path.write_text(json.dumps({"original_order": "nope", "switch_times": 5}))
    store = FailoverStore(str(path))
    assert store.original_order is None
    assert store.switch_times == []


def test_unwritable_state_path_does_not_raise():
    """Losing the record must degrade the feature, never kill the tick."""
    store = FailoverStore("/dev/null/cannot/exist/failover.json")
    store.original_order = ORDER
    store.save()  # must not raise
    runner = FakeRunner()
    assert build(store, runner).attempt_failover("network").startswith("failed: could not acquire")
    assert runner.calls == []


# --- the enable is undone, and a third service is not clobbered -------------


def test_failback_re_disables_a_service_this_app_enabled(store):
    """Leaving it on is a configuration change the user never asked for."""
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: dev == "en12",
    )
    assert failover.attempt_failover("network").startswith("ok:")
    assert store.enabled_by_us == "M3100"
    assert "M3100" not in runner.disabled

    back = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: True,
    )
    for _ in range(3):
        outcome = back.attempt_failback()
    assert outcome.startswith("ok:")
    assert "disabled 'M3100' again" in outcome
    assert "M3100" in runner.disabled
    assert store.enabled_by_us is None


def test_a_service_we_did_not_enable_is_left_alone(store):
    runner = failed_over(store)  # Wi-Fi, already enabled
    assert store.enabled_by_us is None
    failover = build(store, runner, prober=lambda dev: True)
    for _ in range(3):
        outcome = failover.attempt_failback()
    assert outcome.startswith("ok:")
    assert "disabled" not in outcome


def test_a_third_service_at_the_head_does_not_destroy_the_restore_point(store):
    """The user promoted something by hand while failed over. Clearing the
    record there would strand the machine on neither side with no way back.
    """
    runner = failed_over(store)
    runner.order = ["Thunderbolt Bridge"] + [n for n in ORDER if n != "Thunderbolt Bridge"]
    failover = build(store, runner, prober=lambda dev: True)
    outcome = failover.attempt_failback()
    assert store.original_order == ORDER, "the restore point must survive"
    assert outcome is None or "neither" in outcome


def test_a_named_backup_absent_from_the_order_is_reported_as_such(store):
    """'not in the service order' is a different fact from 'disappeared
    mid-check', and only one of them is true.
    """
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        backup_services=["Wi-Fi", "Ghost"],
        backup_service=None,
    )
    outcome = failover.switch_now("backup", service="Ghost")
    assert outcome.startswith("failed:")
    assert "not in the service order" in outcome
    assert runner.applied_orders == []


# --- a backup-to-backup switch keeps the true restore point ------------------


def test_a_backup_to_backup_switch_keeps_the_true_restore_point(store):
    """Recording the order on the second switch would make the first backup the
    "original", and a later failback would restore it and call that preferred.
    """
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        backup_services=["Wi-Fi", "iPhone USB"],
        backup_service=None,
        prober=lambda dev: dev in {"en0", "en11"},
    )
    assert failover.switch_now("backup", service="Wi-Fi").startswith("ok:")
    assert failover.switch_now("backup", service="iPhone USB").startswith("ok:")
    assert store.original_order == ORDER

    outcome = failover.switch_now("preferred")
    assert outcome.startswith("ok:")
    assert runner.order[0] == "AX88179B"
    assert runner.order == ORDER


def test_a_restore_point_that_starts_on_a_backup_is_not_restored_verbatim(store):
    """Restoring it exactly would leave the machine on a backup while the
    outcome says it failed back to the preferred link.
    """
    order = ["Wi-Fi"] + [n for n in ORDER if n != "Wi-Fi"]
    runner = FakeRunner(order=order)
    store.original_order = list(order)
    outcome = build(store, runner).switch_now("preferred")
    assert outcome.startswith("ok:")
    assert runner.order[0] == "AX88179B"
    assert "promoted" in outcome


# --- concurrent entry points ------------------------------------------------


def test_a_failback_tick_cannot_interleave_with_a_switch_in_progress(store):
    """The dashboard worker runs the ladder while the timer tick runs failback.
    Before the write lands the order still shows the preferred link, so an
    interleaved failback would self-heal the record away mid-switch.
    """
    runner = FakeRunner()
    during = []

    def run_fn(args):
        if args[:2] == ["networksetup", "-ordernetworkservices"]:
            during.append((failover.attempt_failback(), failover.switch_now("preferred")))
        return runner(args)

    failover = build(store, run_fn)
    assert failover.attempt_failover("network").startswith("ok:")
    assert during == [(None, "no switch: another switch attempt is in progress")]
    assert store.original_order == ORDER
    assert runner.order[0] == "Wi-Fi"


def test_the_switch_lock_is_released_after_each_attempt(store):
    runner = FakeRunner()
    failover = build(store, runner)
    assert failover.attempt_failover("network").startswith("ok:")
    assert failover.switch_now("preferred").startswith("ok:")
    assert failover.switch_now("backup").startswith("ok:")


# --- the failback gate closes on a refused switch from any order ------------


def test_a_refused_switch_from_a_third_service_order_does_not_hold_the_gate_open(store):
    """A third adapter at the head also reads as "not on a backup". If the write
    was refused, the live order still equals the record, and the record has to
    clear or every tick spends a networksetup subprocess forever.
    """
    order = ["Thunderbolt Bridge"] + [n for n in ORDER if n != "Thunderbolt Bridge"]
    runner = FakeRunner(
        order=order,
        apply_result=SimpleNamespace(
            returncode=1, stdout="", stderr="You must be running as root to use this command."
        ),
    )
    failover = build(store, runner)
    assert failover.attempt_failover("network").startswith("NEEDS_PRIVILEGE:")
    assert store.original_order == order

    assert failover.attempt_failback() is None
    assert store.original_order is None

    runner.calls.clear()
    assert failover.attempt_failback() is None
    assert runner.calls == []


# --- the order is re-read right before the write ----------------------------


def test_a_service_added_during_the_probes_stops_the_write(store):
    """The order was listed seconds before the write. A service added in that
    window is missing from the argv, and -ordernetworkservices would drop it.
    """
    runner = FakeRunner()

    def prober(dev):
        if "Bluetooth PAN" not in runner.order:
            runner.order.append("Bluetooth PAN")
        return {"en6": False, "en0": True}.get(dev)

    outcome = build(store, runner, prober=prober).attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "changed" in outcome
    assert runner.applied_orders == []
    assert "Bluetooth PAN" in runner.order


def test_an_unreadable_order_right_before_the_write_stops_it():
    runner = FakeRunner()
    services = parse_service_order(runner._listing())
    runner.list_fails = True
    new_order = ["Wi-Fi"] + [n for n in ORDER if n != "Wi-Fi"]
    outcome = apply_service_order(runner, services, new_order)
    assert outcome.startswith("failed:")
    assert "nothing was applied" in outcome
    assert runner.applied_orders == []


# --- enabling is only claimed, and only undone, on evidence -----------------


M3100_ONLY = dict(preferred_service="AX88179B", backup_services=["M3100"], backup_service=None)


def test_an_enable_that_cannot_be_read_back_is_not_claimed(store):
    runner = FakeRunner(obey_enable=False, list_fails_after_enable=True)
    failover = build(store, runner, prober=lambda dev: dev == "en12", **M3100_ONLY)
    outcome = failover.attempt_failover("network")
    assert not outcome.startswith("ok:")
    assert "confirm" in outcome
    assert runner.applied_orders == []
    assert store.enabled_by_us == "M3100", "the enable may have landed, so it stays undoable"


def test_an_enable_left_behind_by_a_failed_reorder_is_disclosed_and_undone(store):
    runner = FakeRunner(obey=False)
    failover = build(store, runner, prober=lambda dev: dev == "en12", **M3100_ONLY)
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "'M3100' was enabled first and is still on" in outcome
    assert "M3100" not in runner.disabled

    # Still on the preferred link, so the next failback tick self-heals -- and
    # has to take the enable with it rather than leave it for a later failback.
    failover.interface_prober = lambda dev: True
    failover.attempt_failback()
    assert "M3100" in runner.disabled
    assert store.enabled_by_us is None
    assert store.original_order is None


def test_a_re_disable_that_did_not_land_is_not_claimed(store):
    runner = FakeRunner()
    failover = build(store, runner, prober=lambda dev: dev == "en12", **M3100_ONLY)
    assert failover.attempt_failover("network").startswith("ok:")
    runner.obey_enable = False
    outcome = failover.switch_now("preferred")
    assert outcome.startswith("ok:")
    assert "disabled 'M3100' again" not in outcome
    assert "could not confirm" in outcome


def test_a_second_enabled_backup_does_not_erase_the_first_from_the_record(store):
    """One slot records the service this app turned on. Overwriting it on a
    switch between two disabled backups would leave the first on forever.
    """
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100", "USB 10/100/1G/2.5G LAN"],
        backup_service=None,
        prober=lambda dev: dev in {"en12", "en9"},
    )
    assert failover.switch_now("backup", service="M3100").startswith("ok:")
    outcome = failover.switch_now("backup", service="USB 10/100/1G/2.5G LAN")
    assert outcome.startswith("ok:")
    assert store.enabled_by_us == "M3100"
    assert "stay on" in outcome


# --- manual switch wording --------------------------------------------------


def test_a_named_manual_target_that_did_not_answer_carries_the_warning(store):
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        backup_services=["Wi-Fi", "iPhone USB"],
        backup_service=None,
        prober=lambda dev: {"en0": True, "en11": False}.get(dev),
    )
    outcome = failover.switch_now("backup", service="iPhone USB")
    assert outcome.startswith("ok:")
    assert "WARNING" in outcome
    assert runner.order[0] == "iPhone USB"


def test_a_named_manual_target_that_answered_carries_no_warning(store):
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        backup_services=["Wi-Fi", "iPhone USB"],
        backup_service=None,
        prober=lambda dev: True,
    )
    assert "WARNING" not in failover.switch_now("backup", service="iPhone USB")


def test_switch_now_to_preferred_names_a_third_service_at_the_head(store):
    order = ["Thunderbolt Bridge"] + [n for n in ORDER if n != "Thunderbolt Bridge"]
    runner = FakeRunner(order=order)
    outcome = build(store, runner).switch_now("preferred")
    assert outcome.startswith("no switch:")
    assert "neither" in outcome and "Thunderbolt Bridge" in outcome
    assert runner.applied_orders == []


@pytest.mark.parametrize("all_disabled", [False, True])
def test_switch_now_does_not_claim_a_disabled_preferred_service_is_active(store, all_disabled):
    runner = FakeRunner(order=["AX88179B", "Thunderbolt Bridge", "Wi-Fi"])
    runner.disabled.add("AX88179B")
    if all_disabled:
        runner.disabled.update(runner.order)
    failover = build(store, runner)
    outcome = failover.switch_now("preferred")
    assert outcome.startswith("no switch:")
    assert "already on" not in outcome
    assert ("no enabled" if all_disabled else "Thunderbolt Bridge") in outcome
    assert runner.applied_orders == []


def test_a_named_backup_with_no_device_is_not_called_absent(store, monkeypatch):
    """A VPN-style service sits in the order with no device. Calling it absent
    sends someone looking for a service that is right there.
    """
    monkeypatch.setitem(DEVICES, "iPhone USB", "")
    runner = FakeRunner()
    failover = build(store, runner, backup_services=["Wi-Fi", "iPhone USB"], backup_service=None)
    outcome = failover.switch_now("backup", service="iPhone USB")
    assert outcome.startswith("failed:")
    assert "not in the service order" not in outcome
    assert "no device" in outcome
    assert runner.applied_orders == []


# --- only a real write surfaces from the tick -------------------------------


def test_a_failback_that_never_reached_a_write_stays_silent(store):
    """A pre-write failure (here a misspelt preferred service) returned on
    every tick would make the app re-list and re-probe for its menu each time.
    """
    runner = FakeRunner()
    store.original_order = list(ORDER)
    failover = build(store, runner, preferred_service="typo", prober=lambda dev: True)
    assert failover.attempt_failback() is None
    assert failover.attempt_failback() is None


# --- the state file is shared with the CLI ----------------------------------


def test_a_failover_made_by_another_process_is_failed_back(tmp_path):
    """Every process holds its own store on the same file. A record another
    process wrote has to reach the running app, or the app never fails back.
    The other process fails over automatically here: a manual switch pauses
    failback, which the pause tests below cover.
    """
    path = str(tmp_path / "failover.json")
    runner = FakeRunner()
    app = build(FailoverStore(path), runner, prober=lambda dev: True)
    other = build(FailoverStore(path), runner)

    assert other.attempt_failover("network").startswith("ok:")
    outcomes = [app.attempt_failback() for _ in range(3)]
    assert outcomes[-1] is not None and outcomes[-1].startswith("ok:")
    assert runner.order[0] == "AX88179B"
    assert FailoverStore(path).original_order is None


def test_a_failed_save_leaves_the_previous_record_loadable(tmp_path, monkeypatch):
    """A save that fails must not truncate the record it replaces. `os.replace`
    is the last step of the write, so this fails with every new byte already
    written -- and the old record must still load.
    """
    path = str(tmp_path / "failover.json")
    first = FailoverStore(path)
    first.original_order = list(ORDER)
    first.save()

    def refuse(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", refuse)
    first.original_order = ["Wi-Fi"]
    first.save()  # must not raise
    monkeypatch.undo()

    assert FailoverStore(path).original_order == ORDER
    assert list(tmp_path.glob("*.tmp")) == [], "no temp file left behind"


def test_default_run_takes_a_timeout_and_fails_as_data():
    result = default_run(["/nonexistent/networksetup-does-not-exist"], timeout=1)
    assert result.returncode == 1


def test_default_run_decodes_utf8_whatever_the_process_locale(monkeypatch):
    """An app launched from Finder has no LANG, so text=True alone decoded with
    US-ASCII and a service named "Thunderbolt-Brücke" raised on every tick.
    surrogateescape, not replace, so a name that is not valid UTF-8 still
    round-trips byte for byte into the -ordernetworkservices argv.
    """
    import netdnsmonitor.failover as failover_module

    seen = {}

    def fake_run(args, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(returncode=0, stdout="(1) Thunderbolt-Brücke\n", stderr="")

    monkeypatch.setattr(failover_module.subprocess, "run", fake_run)

    result = default_run(["networksetup", "-listnetworkserviceorder"])

    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "surrogateescape"
    assert result.stdout == "(1) Thunderbolt-Brücke\n"


def test_default_run_turns_a_decode_error_into_a_failed_result(monkeypatch):
    import netdnsmonitor.failover as failover_module

    def fake_run(args, **kwargs):
        raise UnicodeDecodeError("ascii", b"\xc3\xbc", 0, 1, "ordinal not in range(128)")

    monkeypatch.setattr(failover_module.subprocess, "run", fake_run)

    result = default_run(["networksetup", "-listnetworkserviceorder"])

    assert result.returncode == 1
    assert result.stdout == ""


# --- a manual switch to a backup pauses automatic failback ------------------
#
# With `failover_probe_targets` aimed at each link's gateway, a preferred probe
# that answers proves only that the LAN is up. Failing back on that evidence
# after a person chose the backup moved the machine onto a dead ISP link.


def on_backup_by_hand(store, now, probes, **kwargs):
    """A manual switch to the backup, then a clock past its cooldown and every
    probe answering: the evidence that used to trigger the failback.
    """
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        prober=lambda dev: probes.append(dev) or True,
        cooldown_seconds=300.0,
        time_fn=lambda: now[0],
        **kwargs,
    )
    assert failover.switch_now("backup").startswith("ok:")
    now[0] += 301
    return runner, failover


def test_a_manual_switch_to_a_backup_pauses_automatic_failback(store):
    now, probes = [1_000_000.0], []
    runner, failover = on_backup_by_hand(store, now, probes)
    assert store.failback_paused is True
    runner.calls.clear()
    probes.clear()

    for _ in range(5):
        assert failover.attempt_failback() is None
        now[0] += 30
    assert runner.calls == [], "a paused tick spends no subprocess"
    assert probes == [], "a paused tick spends no probe"
    assert runner.order[0] == "Wi-Fi"
    assert store.original_order == ORDER, "the restore point is kept for the switch back"


def test_switching_back_to_preferred_by_hand_ends_the_pause(tmp_path):
    path = str(tmp_path / "failover.json")
    now, probes = [1_000_000.0], []
    runner, failover = on_backup_by_hand(FailoverStore(path), now, probes)

    assert failover.switch_now("preferred").startswith("ok:")
    assert runner.order == ORDER
    assert failover.store.failback_paused is False
    assert FailoverStore(path).failback_paused is False, "the end of the pause is saved"


def test_a_refused_switch_back_keeps_the_pause(store):
    """The machine is still on the backup the user chose, so a failed attempt
    to leave it must not hand it to automatic failback.
    """
    now, probes = [1_000_000.0], []
    runner, failover = on_backup_by_hand(store, now, probes)
    runner.apply_result = SimpleNamespace(
        returncode=1, stdout="", stderr="You must be running as root to use this command."
    )
    assert failover.switch_now("preferred").startswith("NEEDS_PRIVILEGE:")
    assert store.failback_paused is True
    now[0] += 301
    runner.calls.clear()
    assert failover.attempt_failback() is None
    assert runner.calls == []


def test_an_automatic_failover_still_fails_back(store):
    now = [1_000_000.0]
    runner = FakeRunner()
    failover = build(store, runner, cooldown_seconds=300.0, time_fn=lambda: now[0])
    assert failover.attempt_failover("network").startswith("ok:")
    assert store.failback_paused is False

    failover.interface_prober = lambda dev: True
    now[0] += 301
    outcomes = [failover.attempt_failback() for _ in range(3)]
    assert outcomes[:2] == [None, None]
    assert outcomes[2].startswith("ok:")
    assert runner.order == ORDER


def test_an_automatic_failover_replaces_a_pause_left_behind(store):
    """The pause belongs to the switch that set it. An automatic failover is a
    new switch made on the app's own evidence, so its failback is not held.
    A third service heads the order here, so the preferred-at-head self-heal
    cannot be what clears the pause.
    """
    store.failback_paused = True
    order = ["Thunderbolt Bridge"] + [n for n in ORDER if n != "Thunderbolt Bridge"]
    runner = FakeRunner(order=order)
    failover = build(store, runner)
    assert failover.attempt_failover("network").startswith("ok:")
    assert store.failback_paused is False

    failover.interface_prober = lambda dev: True
    outcomes = [failover.attempt_failback() for _ in range(3)]
    assert outcomes[2].startswith("ok:")
    assert runner.order == order


def test_a_request_that_finds_the_machine_already_on_a_backup_sets_no_pause(store):
    """Nothing was switched, so an automatic failover stays automatic."""
    runner = failed_over(store)
    failover = build(store, runner)
    assert failover.switch_now("backup") == "no switch: already on the backup network"
    assert store.failback_paused is False


def test_the_pause_survives_a_restart(tmp_path):
    path = str(tmp_path / "failover.json")
    now, probes = [1_000_000.0], []
    runner, _ = on_backup_by_hand(FailoverStore(path), now, probes)

    reloaded = FailoverStore(path)
    assert reloaded.failback_paused is True
    restarted = build(reloaded, runner, prober=lambda dev: probes.append(dev) or True)
    runner.calls.clear()
    probes.clear()
    for _ in range(3):
        assert restarted.attempt_failback() is None
    assert runner.calls == [] and probes == []
    assert runner.order[0] == "Wi-Fi"


def test_a_pause_set_from_the_cli_reaches_the_running_app(tmp_path):
    """`netdns failover backup` runs in its own process. The app sees the pause
    through the store refresh its tick already does, and sees the switch back
    end it the same way.
    """
    path = str(tmp_path / "failover.json")
    runner = FakeRunner()
    app = build(FailoverStore(path), runner, prober=lambda dev: True)
    cli = build(FailoverStore(path), runner)

    assert cli.switch_now("backup").startswith("ok:")
    runner.calls.clear()
    for _ in range(3):
        assert app.attempt_failback() is None
    assert runner.calls == []
    assert app.store.failback_paused is True

    assert cli.switch_now("preferred").startswith("ok:")
    assert app.attempt_failback() is None
    assert app.store.failback_paused is False


def test_a_state_file_without_the_pause_field_loads_unpaused(tmp_path):
    """Files written before the pause existed have no such key, and must keep
    failing back as they did.
    """
    path = tmp_path / "failover.json"
    path.write_text(
        json.dumps(
            {
                "original_order": ORDER,
                "enabled_by_us": None,
                "last_switch_at": 1.0,
                "switch_times": [1.0],
            }
        )
    )
    store = FailoverStore(str(path))
    assert store.failback_paused is False

    runner = FakeRunner(order=["Wi-Fi"] + [n for n in ORDER if n != "Wi-Fi"])
    failover = build(store, runner, prober=lambda dev: True)
    outcomes = [failover.attempt_failback() for _ in range(3)]
    assert outcomes[2].startswith("ok:")
    assert runner.order == ORDER


def test_only_a_literal_true_pauses(tmp_path):
    """A hand-edited "yes" or 1 is not the flag this app writes."""
    path = tmp_path / "failover.json"
    for value in ("yes", 1, None, [True]):
        path.write_text(json.dumps({"failback_paused": value}))
        assert FailoverStore(str(path)).failback_paused is False


def test_a_reload_without_the_field_does_not_keep_an_old_pause(tmp_path):
    """refresh() reloads a file another process wrote. A copy of the app that
    predates the pause writes no such key, and must not leave this process
    holding a pause the file no longer records.
    """
    path = tmp_path / "failover.json"
    path.write_text(json.dumps({"failback_paused": True}))
    store = FailoverStore(str(path))
    assert store.failback_paused is True
    path.write_text(json.dumps({"original_order": ORDER, "switch_times": []}))
    store.load()
    assert store.failback_paused is False


def test_the_pause_ends_when_the_order_is_back_on_preferred(store):
    """The user reordered by hand. Asking for the preferred link then finds the
    machine already there, and the pause has nothing left to hold.
    """
    now, probes = [1_000_000.0], []
    runner, failover = on_backup_by_hand(store, now, probes)
    runner.order = list(ORDER)
    assert failover.switch_now("preferred") == "no switch: already on the preferred network"
    assert store.failback_paused is False


def test_the_incident_path_ends_a_pause_left_on_the_preferred_side(store):
    """Even when the failover step then refuses: the pause must not outlive the
    backup the user chose.
    """
    now, probes = [1_000_000.0], []
    runner, failover = on_backup_by_hand(store, now, probes)
    runner.order = list(ORDER)
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("no switch:"), "every probe answers, so the step refuses"
    assert store.failback_paused is False


def test_temporarily_disabled_backup_keeps_the_manual_failback_pause(store):
    runner, failover = on_backup_by_hand(store, [1_000_000.0], [])
    runner.disabled.add("Wi-Fi")

    assert failover.attempt_failover("dns").startswith("no switch:")
    assert store.failback_paused is True

    runner.disabled.remove("Wi-Fi")
    assert [failover.attempt_failback() for _ in range(3)] == [None, None, None]
    assert runner.order[0] == "Wi-Fi"


def test_snapshot_reports_the_pause_only_while_on_a_backup(store):
    now, probes = [1_000_000.0], []
    runner, failover = on_backup_by_hand(store, now, probes)
    assert failover.snapshot()["failback_paused"] is True

    runner.order = list(ORDER)
    assert failover.snapshot()["failback_paused"] is False
    assert store.failback_paused is True, "snapshot is a read; it clears nothing"


def test_an_automatic_failover_snapshot_is_not_paused(store):
    runner = failed_over(store)
    assert build(store, runner).snapshot()["failback_paused"] is False


def test_an_enable_whose_read_back_fails_is_not_claimed(store):
    """The enable exited 0 but the listing could not be re-read, so whether the
    service is on is unknown. An unknown must not become "also enabled the
    service" in an ok: outcome, and nothing may be reordered on top of it.
    """
    runner = FakeRunner(list_fails_after_enable=True, obey_enable=False)
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: dev == "en12",
    )
    outcome = failover.attempt_failover("network")
    assert outcome.startswith("failed:")
    assert "confirm" in outcome
    assert runner.applied_orders == []


def test_a_failover_written_by_another_process_is_seen_and_undone(tmp_path):
    """`netdns failover backup` writes the same state file from its own
    process. The app's store was loaded at startup, so without re-reading the
    file that failover is invisible: the app never fails back, and its next
    save() overwrites the record with nothing.
    """
    path = str(tmp_path / "failover.json")
    runner = FakeRunner()
    app_store = FailoverStore(path)  # constructed before the CLI acts
    build(FailoverStore(path), runner).attempt_failover("network")

    failover = build(app_store, runner, prober=lambda dev: True)
    for _ in range(3):
        outcome = failover.attempt_failback()
    assert outcome.startswith("ok:")
    assert runner.order == ORDER
    assert FailoverStore(path).original_order is None


def test_self_heal_forgets_the_enable_along_with_the_order(store):
    """Once the user has put the order back by hand, the restore point is
    gone. A remembered enable would then be undone by some later, unrelated
    failback -- turning off a service the user may have kept on deliberately.
    Leaving it on is the safer error.
    """
    runner = FakeRunner()
    failover = build(
        store,
        runner,
        preferred_service="AX88179B",
        backup_services=["M3100"],
        backup_service=None,
        prober=lambda dev: dev == "en12",
    )
    assert failover.attempt_failover("network").startswith("ok:")
    assert store.enabled_by_us == "M3100"

    runner.order = list(ORDER)  # user restored the order by hand
    assert failover.attempt_failback() is None
    assert store.original_order is None
    assert store.enabled_by_us is None


def test_a_pre_policy_failure_arms_the_cooldown(store):
    """A listing that cannot be read, or a preferred service that is not in it,
    fails the same way on every tick. Without the cooldown, that is a
    networksetup subprocess on the timer thread every 30 seconds until fixed.
    """
    runner = FakeRunner(list_fails=True)
    build(store, runner, cooldown_seconds=300.0).attempt_failover("network")
    assert store.last_switch_at == 1_000_000.0
    assert store.switch_times == []


def test_failover_refuses_to_be_built_without_a_store_or_a_prober(tmp_path):
    with pytest.raises(ValueError):
        NetworkFailover(preferred_service="AX88179B", interface_prober=lambda dev: True)
    with pytest.raises(ValueError):
        NetworkFailover(
            preferred_service="AX88179B", store=FailoverStore(str(tmp_path / "failover.json"))
        )


def test_failed_persistence_is_logged_without_error_contents(tmp_path, monkeypatch, caplog):
    import logging

    from netdnsmonitor import failover as module

    def fail(*args):
        raise OSError("private state secret")

    store = FailoverStore(str(tmp_path / "failover.json"))
    monkeypatch.setattr(module, "_atomic_write", fail)
    with caplog.at_level(logging.WARNING):
        store.save()
    assert "failover state was not saved" in caplog.text
    assert "OSError" in caplog.text
    assert "private state secret" not in caplog.text


def test_failback_refuses_disabled_preferred_and_preserves_restore(store):
    runner = failed_over(store)
    runner.disabled.add("AX88179B")
    before = list(store.original_order)
    applied_before = list(runner.applied_orders)
    outcome = build(store, runner).switch_now("preferred")
    assert outcome.startswith("failed:")
    assert "disabled" in outcome
    assert runner.applied_orders == applied_before
    assert store.original_order == before


def test_exact_failback_restore_reports_third_head_honestly(store):
    runner = failed_over(store)
    recorded = ["Thunderbolt Bridge"] + [name for name in ORDER if name != "Thunderbolt Bridge"]
    store.original_order = recorded
    outcome = build(store, runner).switch_now("preferred")
    assert outcome.startswith("ok:")
    assert runner.order == recorded
    assert "restored the original service order" in outcome
    assert "failed back to preferred 'AX88179B'" not in outcome
    assert "Thunderbolt Bridge" in outcome


def test_restore_promotes_preferred_if_a_backup_would_lead_enabled_services(store):
    runner = FakeRunner(order=["M3100", "Wi-Fi", "AX88179B", "iPhone USB"])
    failover = build(store, runner, prober=lambda _: True, backup_services=["Wi-Fi", "iPhone USB"])
    original = list(runner.order)
    assert failover.switch_now("backup", service="iPhone USB").startswith("ok:")
    assert store.original_order == original

    outcome = failover.switch_now("preferred")

    assert runner.order[0] == "AX88179B"
    assert "preferred link was promoted instead of an exact restore" in outcome
    assert store.original_order is None


# --- audit regressions -------------------------------------------------------


def test_oversized_integer_in_state_file_must_not_raise(tmp_path):
    path = tmp_path / "failover.json"
    path.write_text('{"last_switch_at": 1' + "0" * 400 + "}")
    state = FailoverStore(str(path))
    assert state.last_switch_at is None


def test_oversized_integer_in_switch_times_is_dropped(tmp_path):
    path = tmp_path / "failover.json"
    path.write_text('{"switch_times": [1' + "0" * 400 + ", 5.0]}")
    assert FailoverStore(str(path)).switch_times == [5.0]


def test_deeply_nested_state_file_must_not_raise(tmp_path):
    path = tmp_path / "failover.json"
    path.write_text("[" * 200000)
    FailoverStore(str(path))


def test_a_timeout_is_not_called_a_privilege_refusal_when_a_service_name_says_administrator(
    monkeypatch,
):
    name = "Administrator iPhone"
    runner = FakeRunner(order=["Wi-Fi", name])

    def fake_run(args, **kwargs):
        if args[:2] == ["networksetup", "-ordernetworkservices"]:
            raise subprocess.TimeoutExpired(args, 5)
        return runner(args)

    monkeypatch.setattr(failover_module.subprocess, "run", fake_run)
    services = parse_service_order(runner(["networksetup", "-listnetworkserviceorder"]).stdout)
    out = apply_service_order(default_run, services, [name, "Wi-Fi"])
    assert not out.startswith("NEEDS_PRIVILEGE"), out
    assert "Administrator" not in out
    assert "TimeoutExpired" in out


def test_default_run_failure_carries_the_class_name_only(monkeypatch):
    def boom(args, **kwargs):
        raise OSError("secret-token-in-argv " + " ".join(args))

    monkeypatch.setattr(failover_module.subprocess, "run", boom)
    result = default_run(["networksetup", "-x", "hunter2"])
    assert result.stderr == "OSError"


def test_a_cli_switch_made_mid_attempt_is_refused_without_mutation(tmp_path):
    path = str(tmp_path / "failover.json")
    runner = FakeRunner()
    cli = build(FailoverStore(path), runner, prober=lambda d: True)
    fired = []

    def prober(dev):
        # The app's ladder is mid-probe when `netdns failover backup` runs.
        if not fired:
            fired.append(1)
            assert cli.switch_now("backup") == "no switch: another switch attempt is in progress"
        return {"en6": False, "en0": True}.get(dev)

    app = build(FailoverStore(path), runner, prober=prober)
    app.attempt_failover("network")
    with open(path) as f:
        assert json.load(f)["failback_paused"] is False


def test_manual_switch_prefers_an_unprobed_backup_over_one_whose_probe_failed(store):
    prober = lambda dev: {"en6": False, "en0": False, "en11": None}.get(dev)  # noqa: E731
    failover = build(
        store,
        FakeRunner(),
        prober=prober,
        backup_services=["Wi-Fi", "iPhone USB"],
        backup_service=None,
    )
    runner = failover.run_fn
    out = failover.switch_now("backup")
    assert runner.order[0] == "iPhone USB", out
    assert "not verified reachable" in out


def test_manual_switch_to_a_backup_whose_probe_failed_says_so(store):
    runner = FakeRunner()
    failover = build(store, runner, prober=lambda dev: False)
    out = failover.switch_now("backup")
    assert out.startswith("ok:")
    assert "its probe failed" in out


def test_apply_service_order_sends_the_argv_that_order_argv_built(monkeypatch):
    runner = FakeRunner(order=["Wi-Fi", "Other"])
    services = parse_service_order(runner(["networksetup", "-listnetworkserviceorder"]).stdout)
    marker = ["networksetup", "-ordernetworkservices", "Other", "Wi-Fi", "--marker"]
    monkeypatch.setattr(failover_module, "order_argv", lambda s, o: marker)
    apply_service_order(runner, services, ["Other", "Wi-Fi"])
    assert marker in runner.calls


def test_snapshot_records_when_it_was_taken(store):
    failover = build(store, FakeRunner(), time_fn=lambda: 1_234_567.0)
    assert failover.snapshot()["taken_at"] == 1_234_567.0


def test_fake_enable_readback_failure_is_once():
    runner = FakeRunner(list_fails_after_enable=True)
    runner(["networksetup", "-setnetworkserviceenabled", "M3100", "on"])
    assert [runner(["networksetup", "-listnetworkserviceorder"]).returncode for _ in range(3)] == [
        1,
        0,
        0,
    ]


def test_separate_failover_instances_serialize_state_transaction(tmp_path):
    path = str(tmp_path / "transaction.json")
    runner = FakeRunner()
    other = build(FailoverStore(path), runner, prober=lambda d: True)
    results = []

    def probe(dev):
        if not results:
            results.append(other.switch_now("backup"))
        return {"en6": False, "en0": True}.get(dev)

    first = build(FailoverStore(path), runner, prober=probe)
    first.attempt_failover("network")
    assert results == ["no switch: another switch attempt is in progress"]
    assert other.switch_now("preferred").startswith("ok:")
    assert other.switch_now("backup").startswith("ok:")
    assert FailoverStore(path).failback_paused is True


def test_reviewed_rollback_restores_exact_order_and_expires(store):
    runner = failed_over(store)
    failover = build(store, runner)
    reviewed = tuple(store.original_order)
    assert "changed" in failover.rollback(tuple(reversed(reviewed)))
    assert runner.order != ORDER
    assert failover.rollback(reviewed).startswith("ok:")
    assert runner.order == ORDER
    assert "changed" in failover.rollback(reviewed)


def test_reviewed_rollback_refuses_service_set_drift(store):
    runner = failed_over(store)
    failover = build(store, runner)
    reviewed = tuple(store.original_order)
    runner.order = runner.order[:-1]
    previous = list(runner.applied_orders)
    assert "changed" in failover.rollback(reviewed)
    assert runner.applied_orders == previous
    assert store.original_order is not None

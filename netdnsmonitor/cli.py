"""The single command-line entry point.

    python3 -m netdnsmonitor.cli <command>

Every subcommand is a thin shell over a module that is already tested; the
value here is that there is now one place to look instead of a page of
`python3 -c` invocations. `docs/SCRIPTS.md` documented those one-shots because
there was no CLI -- this replaces them.

Output goes through `render_*` functions that take data and return text, so the
formatting is testable without capturing stdout and the menu bar window can
reuse it verbatim.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
from typing import Callable, Optional

import yaml

from netdnsmonitor import distribution, privileges
from netdnsmonitor.classifier import classify
from netdnsmonitor.commands import BY_KEY, CATALOG, missing_placeholder, resolve
from netdnsmonitor.config import load_config
from netdnsmonitor.failover import (
    BACKUP,
    PREFERRED,
    apply_service_order,
    build_failover,
    default_run,
    failover_probe_targets,
    failover_probe_timeout,
)
from netdnsmonitor.interface_probe import make_interface_prober
from netdnsmonitor.ladder import ladder_for
from netdnsmonitor.prober import make_prober
from netdnsmonitor.repair_executor import make_repair_executor
from netdnsmonitor.service_order import parse_service_order, promote
from netdnsmonitor.status import REACHABILITY
from netdnsmonitor.throughput import make_throughput_meter

DEFAULT_CONFIG_PATH = "~/.config/net-dns-monitor/config.yaml"

# `enabled` is None for a service that is missing from the order. Rendering
# that as OFF names a different fault -- a disabled service -- and sends the
# reader to enable something that does not exist.
ENABLED_LABELS = {True: "on", False: "OFF"}

# Outcomes that mean a ladder step did not do what it is for. `cannot renew:`
# is a lease request that never happened, which is a failure however politely
# it is worded.
LADDER_FAILURE_PREFIXES = ("failed:", "NEEDS_PRIVILEGE:", "cannot renew:")
# Outcomes where a step did part of its job, or cannot say whether it did:
# a flush whose HUP failed, a lease request that timed out after it may have
# been sent, a step that is never automated. Not a success, but not the same
# fault as a refused repair either, so the ladder exits EXIT_PARTIAL for these
# when nothing failed outright.
LADDER_PARTIAL_PREFIXES = ("partial:", "unknown:", "NOT_AUTOMATED:")
EXIT_PARTIAL = 3


# --- rendering (pure) -------------------------------------------------------


def render_interfaces(rows: list[dict]) -> str:
    """One line per network service. Columns are fixed-width so the output
    lines up in a terminal and in the console window.
    """
    if not rows:
        return "No network services found."
    header = f"{'#':>2}  {'SERVICE':<26} {'DEVICE':<9} {'SVC':<4} {'REACHABLE':<11} {'Mbps':>6}"
    lines = [header, "-" * len(header)]
    for index, row in enumerate(rows, 1):
        speed = row.get("throughput_mbps")
        device = "NOT FOUND" if row.get("found") is False else (row.get("device") or "-")
        lines.append(
            f"{index:>2}  {row['name'][:26]:<26} {device:<9} "
            f"{ENABLED_LABELS.get(row.get('enabled'), '?'):<4} "
            f"{REACHABILITY.get(row.get('reachable'), 'unknown'):<11} "
            f"{('-' if speed is None else format(speed, '.1f')):>6}"
        )
    return "\n".join(lines)


def render_catalog() -> str:
    lines = [f"{'#':>2}  {'KEY':<12} {'COMMAND':<44} ANSWERS", "-" * 100]
    for index, command in enumerate(CATALOG, 1):
        mark = "!" if command.mutates else " "
        admin = " (needs admin)" if command.needs_admin else ""
        lines.append(
            f"{index:>2}{mark} {command.key:<12} {' '.join(command.argv)[:44]:<44} "
            f"{command.answers}{admin}"
        )
        if command.notes:
            lines.append(f"{'':17}note: {command.notes}")
    lines.append("")
    lines.append("!  changes system state -- the console asks before running these.")
    return "\n".join(lines)


def render_usage_guide() -> str:
    return """\
NET/DNS CONSOLE -- what to do when the network breaks

  1. Is anything reachable at all?        run `nwi`, then `ping`
     No reply                     -> inspect routes and filtering. Go to 3.
     TCP works but names fail     -> compare resolver paths. Go to 2.

  2. DNS faults
     `dns`         what resolvers the system is using
     `resolvers`   split-DNS overrides that quietly beat that list
     `resolve-native`      lookup through native macOS cache/resolution calls
     `dig` / `dig-direct`   direct DNS-server queries, not native scoped routing
                   Differences can reflect split DNS, VPNs or filtering.
                   Compare the same name and expected DNS view before attributing a fault.
     `flush-dns`   drops the cache (only half a flush -- the rest needs sudo)

  3. Network-layer faults
     `order`       the service priority list. A service marked (*) is
                   DISABLED and is skipped no matter where it sits.
     `routes` / `routes6`   compare IPv4 and IPv6 routing tables
     `iface`       is the link up on the interface you expect
     `ping-gw`     tests ICMP to the gateway; a reply does not clear local
                   routes, firewall rules, VPNs or Local Network permissions

  4. Moving to another network
     `i`           every service with live reachability
     `b`           measure throughput per interface before choosing
     `f`           move to the fastest reachable backup   (asks first)
     `p`           move back to the preferred link        (asks first)
     `priority`    show the service order
     `promote <service name>`  move one to the top        (asks first)

  Typing a number or a key from the command list RUNS that command. Anything
  that changes system state asks for confirmation first and shows you the
  exact command before it runs.

  `?` this guide · `c` the command list · `s` failover status · `q` quit."""


def render_failover_status(snapshot: Optional[dict]) -> str:
    if snapshot is None:
        return "Failover: not configured (set failover_preferred_service and at least one backup)."
    if snapshot.get("error"):
        return f"Failover: {snapshot['error']}"
    first_enabled = snapshot.get("active_service")
    if first_enabled is None:
        service = "none"
    elif snapshot.get("active_side") == BACKUP:
        service = f"{first_enabled} (configured backup)"
    elif first_enabled == snapshot["preferred"].get("name"):
        service = f"{first_enabled} (configured preferred)"
    else:
        service = f"{first_enabled} (unconfigured side)"
    automatic = "yes" if snapshot["auto_enabled"] else "no (manual only)"
    if snapshot["auto_enabled"] and snapshot.get("failback_paused"):
        # Names the way out as well as the state: while the machine stays on
        # the backup, only a switch back to preferred ends the pause.
        automatic = (
            "yes (failback paused after a manual switch; `netdns failover preferred` ends it)"
        )
    lines = [
        f"First enabled in service order: {service}",
        f"Automatic      : {automatic}",
        "",
        render_interfaces([snapshot["preferred"]] + list(snapshot.get("backups") or [])),
    ]
    if snapshot.get("last_event"):
        lines += ["", f"Last switch attempt: {snapshot['last_event']}"]
    return "\n".join(lines)


# --- shared plumbing --------------------------------------------------------


def interface_probe_settings(config: dict) -> tuple[list[tuple], float]:
    """The interface prober's targets and deadline, from the helpers the app's
    own failover prober uses.

    The CLI used to aim this prober at `external_targets`. IP_BOUND_IF bypasses
    a VPN tunnel, so on a tunnelled machine every physical interface read
    unreachable against an internet target: `netdns interfaces` called every
    link dead while `netdns status` showed the preferred one reachable.
    """
    return failover_probe_targets(config), failover_probe_timeout(config)


def build_context(config: dict, run_fn: Callable = default_run):
    targets, timeout = interface_probe_settings(config)
    prober = make_interface_prober(targets=targets, timeout=timeout)
    meter = make_throughput_meter(
        host=config.get("failover_speedtest_host", ""),
        path=config["failover_speedtest_path"],
        port=int(config["failover_speedtest_port"]),
        timeout=float(config["failover_speedtest_timeout_seconds"]),
        max_bytes=int(config["failover_speedtest_max_bytes"]),
    )
    return prober, meter, build_failover(config), run_fn


def list_services(run_fn: Callable) -> list:
    services, _ = _discover_services(run_fn)
    return services


def _discover_services(run_fn: Callable) -> tuple[list, bool]:
    result = run_fn(["networksetup", "-listnetworkserviceorder"])
    if getattr(result, "returncode", 1) != 0:
        return [], False
    return parse_service_order(getattr(result, "stdout", "") or ""), True


def run_catalog_command(key: str, values: dict, run_fn: Callable = subprocess.run) -> str:
    """Run one catalogue command and return its output as text.

    Every failure arrives as text rather than an exception: a missing binary, a
    permission error or a timeout are all ordinary results of a diagnostic, and
    a traceback out of the CLI (or out of the console REPL, which would end the
    session) is not a useful way to report one. Each command carries its own
    timeout because `traceroute` legitimately outlives the ladder's 5s ceiling.

    A failure is always the last line and starts `failed:`, which is what
    `cmd_run` turns into its exit code.
    """
    command = BY_KEY.get(key)
    argv = resolve(key, **values)
    if command is None or argv is None:
        return f"failed: cannot build a command for '{key}'"
    header = f"$ {' '.join(argv)}"
    try:
        # A strict decode raises UnicodeDecodeError on one non-UTF-8 byte and
        # loses the whole output. An SSID is arbitrary bytes, so `wdutil info`
        # can legitimately print one.
        result = run_fn(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=command.timeout,
        )
    except subprocess.TimeoutExpired:
        return f"{header}\nfailed: timed out after {command.timeout:.0f}s"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return f"{header}\nfailed: {type(exc).__name__}: {exc}"
    body = (result.stdout or "").rstrip() or (result.stderr or "").rstrip()
    if result.returncode != 0:
        # Output is not success. A mutating command that prints its error and
        # exits nonzero used to leave `netdns run` exiting 0, which reads as a
        # change that happened.
        return f"{header}\n{body or '(no output)'}\nfailed: exit {result.returncode}"
    return f"{header}\n{body or '(no output, exit 0)'}"


def promote_service(run_fn, services, name: str) -> str:
    """Move a service to the top of the order, refusing to claim a no-op.

    A disabled service is skipped by macOS wherever it sits, so promoting one
    changes the stored order and routes nothing. Reporting `ok:` for that is
    exactly the confident-wrong-answer this project forbids, so it is refused
    with the fix named.
    """
    target = next((s for s in services if s.name == name), None)
    if target is None:
        return f"failed: '{name}' not found; available: " + ", ".join(s.name for s in services)
    if not target.enabled:
        return (
            f"failed: '{name}' is DISABLED, so promoting it would change the order "
            "and route nothing. Enable it first: "
            f"python3 -m netdnsmonitor.cli run enable --value service='{name}' --yes"
        )
    new_order = promote(services, name)
    if new_order is None:
        return f"failed: '{name}' disappeared mid-check"
    return apply_service_order(run_fn, services, new_order)


def interface_rows(run_fn, prober, meter=None, measure: bool = False, services=None) -> list[dict]:
    rows = []
    for service in list_services(run_fn) if services is None else services:
        reachable = prober(service.device)
        rows.append(
            {
                "name": service.name,
                "device": service.device,
                "enabled": service.enabled,
                "reachable": reachable,
                # Benchmarking a path that carries nothing is seconds spent for no
                # information, so it is skipped unless the probe succeeded.
                "throughput_mbps": (
                    meter(service.device) if measure and meter and reachable is True else None
                ),
            }
        )
    return rows


# --- subcommands ------------------------------------------------------------


def cmd_interfaces(args, config, out) -> int:
    prober, meter, _, run_fn = build_context(config)
    services, discovered = _discover_services(run_fn)
    if not discovered:
        out(
            json.dumps({"error": "service discovery failed"})
            if args.json
            else "failed: could not read the network service order"
        )
        return 1
    rows = interface_rows(run_fn, prober, meter, measure=args.bench, services=services)
    out(json.dumps(rows, indent=2) if args.json else render_interfaces(rows))
    return 0


def cmd_bench(args, config, out) -> int:
    prober, meter, _, run_fn = build_context(config)
    services, discovered = _discover_services(run_fn)
    if not discovered:
        out(
            json.dumps({"error": "service discovery failed"})
            if args.json
            else "failed: could not read the network service order"
        )
        return 1
    rows = interface_rows(run_fn, prober, meter, measure=True, services=services)
    out(json.dumps(rows, indent=2) if args.json else render_interfaces(rows))
    return 0


def cmd_status(
    args,
    config,
    out,
    context: Optional[tuple] = None,
    probe_fn: Optional[Callable[[], dict]] = None,
    prober_factory: Callable = make_prober,
) -> int:
    _, _, failover, _ = context or build_context(config)
    if probe_fn is None:
        probe_fn = prober_factory(
            external_targets=[tuple(t) for t in config["external_targets"]],
            internal_targets=[tuple(t) for t in config["internal_targets"]],
            domains=list(config.get("domains") or [])
            + ([config["control_domain"]] if config.get("control_domain") else []),
            timeout=float(config.get("probe_timeout_seconds", 2.0)),
        )
    probe = probe_fn()
    classification = classify(probe.get("external_reachable"), probe.get("dns_ok"))
    # Decided before the output mode: `status --json` used to exit 0 through an
    # incident, so a script checking `$?` saw a healthy network.
    code = 0 if classification.value == "healthy" else 1
    if args.json:
        out(
            json.dumps(
                {
                    "classification": classification.value,
                    "probe": probe,
                    "failover": failover.snapshot() if failover else None,
                },
                indent=2,
            )
        )
        return code
    out(f"Classification : {classification.value}")
    for label, field in (("External", "external_reachable"), ("DNS", "dns_ok")):
        value = probe.get(field)
        if value is None:
            value = (
                "incomplete at the probe deadline"
                if field in probe.get("deadline_skipped", ())
                else "not probed"
            )
        out(f"{label:<15}: {value}")
    for domain, ok in (probe.get("domain_results") or {}).items():
        out(f"  {domain:<28} {'ok' if ok else 'FAILED'}")
    out("")
    out(render_failover_status(failover.snapshot() if failover else None))
    return code


def cmd_failover(args, config, out, context: Optional[tuple] = None) -> int:
    caps = distribution.detect()
    if caps.is_free and args.action != "status":
        out(caps.unavailable("network_order_write", "switching networks"))
        return 2
    _, _, failover, _ = context or build_context(config)
    if failover is None:
        out(render_failover_status(None))
        return 2
    if args.action == "status":
        out(render_failover_status(failover.snapshot()))
        return 0
    target = BACKUP if args.action == "backup" else PREFERRED
    outcome = failover.switch_now(target, service=args.service)
    out(outcome)
    # Only `no switch: already on` means the machine is where it was asked to
    # be, and that is not an error. Every other `no switch:` is a refusal (a
    # third service at the head of the order, a switch already in progress),
    # so `netdns failover preferred && ...` must not carry on as if it worked.
    return 0 if outcome.startswith(("ok:", "no switch: already on")) else 1


def cmd_priority(args, config, out) -> int:
    caps = distribution.detect()
    if caps.is_free and args.promote:
        out(caps.unavailable("network_order_write", "changing network service priority"))
        return 2
    _, _, _, run_fn = build_context(config)
    services = list_services(run_fn)
    if not services:
        out("failed: could not read the network service order")
        return 1
    if not args.promote:
        out(
            render_interfaces(
                [
                    {
                        "name": s.name,
                        "device": s.device,
                        "enabled": s.enabled,
                        "reachable": None,
                        "throughput_mbps": None,
                    }
                    for s in services
                ]
            )
        )
        return 0
    outcome = promote_service(run_fn, services, args.promote)
    out(outcome)
    return 0 if outcome.startswith("ok:") else 1


def _dhcp_granted(interface: str) -> bool:
    return privileges.covers(
        privileges.granted_commands_now(), (privileges.IPCONFIG, "set", interface, "DHCP")
    )


def _ladder_does_not_switch(_classification: str) -> str:
    return "skipped: the CLI ladder does not switch networks; use `netdns failover backup`"


def cmd_ladder(
    args,
    config,
    out,
    executor_factory: Callable = make_repair_executor,
    failover_configured: Optional[bool] = None,
    executor: Optional[Callable] = None,
) -> int:
    caps = distribution.detect()
    if caps.is_free and args.repair:
        out(caps.unavailable("network repairs"))
        return 2
    injected = executor is not None
    if executor is None:
        if failover_configured is None:
            failover_configured = build_failover(config) is not None
        executor = executor_factory(
            # The same privilege probes app.py passes. The executor's defaults
            # describe an ungranted machine, so without these a user who had
            # installed the grant was told it "has not been granted".
            is_granted_fn=privileges.is_granted,
            primary_interface_fn=privileges.primary_interface,
            # Per interface, as app.py passes it: a grant made before a dock or
            # USB adapter appeared does not cover the interface that now holds
            # the route.
            dhcp_granted_fn=_dhcp_granted,
            # A hand-run diagnostic does not move the machine to another
            # network; `netdns failover backup` is the command that does.
            failover_fn=_ladder_does_not_switch if failover_configured else None,
        )
    classification = classify(False, False) if args.layer == "network" else classify(True, False)
    failed = False
    partial = False
    for step in ladder_for(classification):
        # An injected executor has no failover wired in, so letting the step
        # reach it would report "not configured" on a machine where it is. This
        # command never switches networks; say so and name the command that does.
        if injected and step.name == "switch_to_backup_network":
            out(
                f"{step.name}: SKIPPED (this command never switches networks; "
                "use `netdns failover backup`)"
            )
            continue
        if step.kind != "check" and not args.repair:
            out(f"{step.name}: SKIPPED (repair; pass --repair to run it)")
            continue
        outcome = executor(step, classification.value) or ""
        first = outcome.splitlines()
        out(f"{step.name}: {first[0] if first else outcome}")
        failed = failed or outcome.startswith(LADDER_FAILURE_PREFIXES)
        partial = partial or outcome.startswith(LADDER_PARTIAL_PREFIXES)
    if failed:
        return 1
    return EXIT_PARTIAL if partial else 0


def cmd_run(args, config, out, run_fn: Callable = subprocess.run) -> int:
    """Run one catalogue command by key."""
    command = BY_KEY.get(args.key)
    if command is None:
        out(f"unknown command '{args.key}'. Known: " + ", ".join(BY_KEY))
        return 2
    caps = distribution.detect()
    if caps.is_free and command.mutates:
        out(caps.unavailable("network repairs", f"running {command.key}"))
        return 2
    missing = missing_placeholder(args.key, **dict(args.value or []))
    if missing:
        out(f"'{args.key}' needs a {missing}: pass --value {missing}=<x>")
        return 2
    if command.mutates and not args.yes:
        out(
            f"'{args.key}' changes system state ({' '.join(command.argv)}). "
            "Re-run with --yes to confirm."
        )
        return 2
    text = run_catalog_command(args.key, dict(args.value or []), run_fn=run_fn)
    out(text)
    if command.notes:
        # The caveat belongs with the result: `flush-dns` exits 0 having done
        # half a flush, and the bare success reads as the whole repair.
        out(f"note: {command.notes}")
    return 1 if text.splitlines()[-1].startswith("failed:") else 0


def cmd_commands(args, config, out) -> int:
    out(render_catalog())
    return 0


def cmd_guide(args, config, out) -> int:
    out(render_usage_guide())
    return 0


def cmd_console(args, config, out) -> int:
    caps = distribution.detect()
    if caps.is_free:
        out(caps.unavailable("shell_console", "the interactive console"))
        return 2
    from netdnsmonitor.cli_console import run_console

    return run_console(config, out=out)


# --- parser -----------------------------------------------------------------


def cmd_headless(args, _config, out) -> int:
    """Run the monitor with no windows, or install it to run at login."""
    from netdnsmonitor import headless

    if (args.install and args.uninstall) or (args.no_start and not args.install):
        out("usage: headless [--install [--no-start] | --uninstall]")
        return 2
    if args.uninstall:
        result = headless.uninstall_agent()
        out(result)
        return 0 if result.startswith(("removed:", "nothing to remove:")) else 1
    if args.install:
        source_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        config_path = os.path.expanduser(args.config)
        if not os.path.exists(config_path):
            out(f"config file not found: {config_path} (copy config.yaml there first)")
            return 2
        saved = headless.store_key_from_environment()
        if saved:
            out(saved)
            if saved.startswith("failed:"):
                return 1
        result = headless.install_agent(
            config_path, sys.executable, source_root, start=not args.no_start
        )
        out(result)
        return (
            0
            if (
                result.startswith("installed and running:")
                or (args.no_start and result.startswith("written:"))
            )
            else 1
        )
    return headless.run_headless(args.config)


def cmd_server(args, config, out) -> int:
    """Run the central fleet server in the foreground."""
    from netdnsmonitor import headless

    server = headless.start_server(config)
    if server is None:
        return 1
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    stop.wait()
    server.stop()
    return 0


def cmd_fleet(args, config, out) -> int:
    """Which machines have problems, what they are, and what was done; and the
    keys that let a machine report (`enroll`, `revoke`, `keys`).
    """
    import time

    from netdnsmonitor.fleet_keys import EnrollmentError, KeyRegistry
    from netdnsmonitor.fleet_store import read_events, read_state, render_events, render_fleet

    registry = KeyRegistry(config["fleet_keys_path"])
    action = args.action
    if action in ("enroll", "revoke") and not args.name:
        out(f"usage: fleet {action} <machine name>")
        return 2
    if action == "enroll":
        try:
            key = registry.enroll(args.name)
        except EnrollmentError as exc:
            out(f"not enrolled: {exc}")
            return 1
        out(f"Enrolled {args.name!r}. This key is shown once; it is not printed again:")
        out("")
        out(f"    {key}")
        out("")
        out(
            "On that Mac, set it up and install the agent (the config needs "
            "fleet_reporting_enabled: true and, if the server is not on the same "
            "subnet, fleet_server_address):"
        )
        out(f"    export FLEET_MACHINE_KEY={key}")
        out("    python3 -m netdnsmonitor.cli headless --install")
        out(
            f"and set fleet_machine_name: {args.name!r} in its config.yaml, since that name "
            "is what the key is enrolled under."
        )
        return 0
    if action == "revoke":
        if registry.revoke(args.name):
            out(f"Revoked {args.name!r}: its reports are refused from now on.")
            return 0
        out(f"{args.name!r} is not enrolled.")
        return 1
    if action == "keys":
        names = registry.names()
        out("\n".join(names) if names else "No machines are enrolled.")
        return 0

    state = read_state(config["fleet_server_state_path"])
    events = read_events(config["fleet_server_log_path"], limit=args.events)
    enrolled = registry.names()
    if args.json:
        out(
            json.dumps(
                {"state": state, "events": events, "enrolled": enrolled},
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    stale = float(config["fleet_stale_seconds"])
    out(render_fleet(state, time.time(), stale, enrolled))
    if args.events:
        out("")
        out(f"Last {len(events)} event(s):")
        out(render_events(events))
    return 0


def _key_value(text: str):
    key, _, value = text.partition("=")
    return (key, value)


def build_parser() -> argparse.ArgumentParser:
    # Shared options work before and after the subcommand. Declared only on the
    # top-level parser, `netdns status --json` is an error, which is the
    # opposite of what anyone types. They are declared twice because argparse
    # copies every attribute a subparser sets onto the shared namespace: a real
    # default on the subparser overwrote the value typed before the subcommand,
    # so `netdns --config X status` loaded the default config. SUPPRESS on the
    # subparser copy sets nothing unless the option is given there.
    top_level = argparse.ArgumentParser(add_help=False)
    top_level.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    top_level.add_argument("--json", action="store_true", help="machine-readable output")

    after_subcommand = argparse.ArgumentParser(add_help=False)
    after_subcommand.add_argument("--config", default=argparse.SUPPRESS)
    after_subcommand.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable output"
    )

    parser = argparse.ArgumentParser(
        prog="python3 -m netdnsmonitor.cli",
        description="Network and DNS monitor: diagnose, benchmark, fail over.",
        parents=[top_level],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, **kwargs):
        return sub.add_parser(name, parents=[after_subcommand], **kwargs)

    p = add("status", help="classification, probe results and failover state")
    p.set_defaults(func=cmd_status)

    p = add("interfaces", help="every network service, live")
    p.add_argument("--bench", action="store_true", help="also measure throughput")
    p.set_defaults(func=cmd_interfaces)

    p = add("bench", help="measure throughput per interface")
    p.set_defaults(func=cmd_bench)

    p = add("failover", help="show or change which network is in use")
    p.add_argument("action", choices=["status", "backup", "preferred"])
    p.add_argument("--service", help="switch to this specific backup")
    p.set_defaults(func=cmd_failover)

    p = add("priority", help="show or change the service order")
    p.add_argument("--promote", help="move this service to the top")
    p.set_defaults(func=cmd_priority)

    p = add("ladder", help="run the troubleshooting ladder")
    p.add_argument("layer", choices=["network", "dns"])
    p.add_argument("--repair", action="store_true", help="also run repair steps")
    p.set_defaults(func=cmd_ladder)

    p = add("commands", help="list the diagnostic command catalogue")
    p.set_defaults(func=cmd_commands)

    p = add("run", help="run one catalogue command")
    p.add_argument("key")
    p.add_argument("--value", action="append", type=_key_value, metavar="NAME=VALUE")
    p.add_argument("--yes", action="store_true", help="confirm a state-changing command")
    p.set_defaults(func=cmd_run)

    p = add("guide", help="what to do when the network breaks")
    p.set_defaults(func=cmd_guide)

    p = add("console", help="interactive console")
    p.set_defaults(func=cmd_console)

    p = add("headless", help="run the monitor with no windows, reporting to the fleet server")
    p.add_argument("--install", action="store_true", help="install a LaunchAgent that runs it")
    p.add_argument("--no-start", action="store_true", help="with --install: write, do not load")
    p.add_argument("--uninstall", action="store_true", help="remove the LaunchAgent")
    p.set_defaults(func=cmd_headless)

    p = add("server", help="run the central fleet server (listens for reports)")
    p.set_defaults(func=cmd_server)

    p = add("fleet", help="which machines have problems, what they are, what was done")
    p.add_argument(
        "action",
        nargs="?",
        default="status",
        choices=["status", "enroll", "revoke", "keys"],
        help="status (default); enroll/revoke a machine's key; list enrolled names",
    )
    p.add_argument("name", nargs="?", help="machine name for enroll and revoke")
    p.add_argument("--events", type=int, default=20, help="also show the last N logged events")
    p.set_defaults(func=cmd_fleet)
    return parser


def main(
    argv: Optional[list[str]] = None,
    out: Callable[[str], None] = print,
    load_config_fn: Callable[[str], dict] = load_config,
) -> int:
    args = build_parser().parse_args(argv)
    # A config the loader refuses is the user's to fix, so it gets one line and
    # exit 2, not a traceback. ConfigError and a non-UTF-8 file are ValueErrors;
    # a YAML syntax error is not.
    config = {}
    # Uninstall uses the fixed job label. A broken config must not trap the
    # owner with a loaded KeepAlive agent attempting to start that config.
    if args.command != "headless" or not args.uninstall:
        try:
            config = load_config_fn(os.path.expanduser(args.config))
        except (ValueError, OSError, yaml.YAMLError) as exc:
            print(f"config error: {args.config}: {exc}", file=sys.stderr)
            return 2
    try:
        return args.func(args, config, out)
    except KeyboardInterrupt:
        out("")
        return 130


if __name__ == "__main__":
    sys.exit(main())

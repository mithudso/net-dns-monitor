"""Menu bar shell. Every decision (classification, ladder, anti-flap,
escalation gate, redaction, report contents, alerting policy, domain
learning/pruning, notification formatting) lives in already-tested modules;
this file only wires them to rumps timers and a status-item title.

The regular timers have independent cadences:

  poll_interval_seconds (30)       incident detection. TCP reachability + DNS
                                   through the anti-flap gate; the only path
                                   that automatically runs repairs, escalates,
                                   or writes a report. (The dashboard buttons
                                   run single steps on request.)
  ping_interval_seconds (5)        liveness heartbeat. One ICMP ping plus a
                                   throughput reading; drives the menu bar
                                   stats, the Dock tile, and the alert.
  resolution_interval_seconds(300) the stalled-domain resolution batch.
  ui_refresh_seconds (1)           repaint the window, drain worker queues.
                                   Check the observation clock here or on a
                                   separate 1s timer for slower displays.
  peer_announce_seconds (300)      announce to and heartbeat LAN peers.
  log_view_poll_seconds (30)       read the network parts of the unified log.

The heartbeat is the fast one because an outage should be visible in seconds,
and it is cheap enough to run at that rate. Incident detection stays slow and
debounced because acting on it costs something -- flushed caches and API calls.
The log poll is slow for the opposite reason to the heartbeat: nothing displayed
depends on it, and `log show` measured 1.4s per read.

Incident, heartbeat, privilege, log and overview workers post their results to
queues. The UI timer drains them and owns AppKit updates. Incident workers
preserve ladder order and report the opening edge before running repairs.
"""

import os
import pathlib
import plistlib
import pwd
import queue
import socket as socket_module
import subprocess
import sys
import threading
import time
import traceback
import uuid
from collections.abc import Mapping
from contextlib import nullcontext
from itertools import islice
from types import SimpleNamespace
from typing import TYPE_CHECKING, Callable, Optional

import rumps
import yaml

from netdnsmonitor import (
    ai_consent,
    alert,
    credentials,
    credentials_prompt,
    distribution,
    forensic_log,
    peer_net,
    privileges,
    service_alerts,
    system_log,
)
from netdnsmonitor.anthropic_escalator import default_client, make_escalator
from netdnsmonitor.capture import Capture, LimitedResolver
from netdnsmonitor.classifier import Classification, classify
from netdnsmonitor.config import ConfigError, load_config
from netdnsmonitor.dashboard import (
    ALL_ACTIONS,
    DashboardWindow,
    dashboard_sections,
    install_main_menu,
    render_dashboard_text,
)
from netdnsmonitor.distribution import Capabilities
from netdnsmonitor.dock_icon import set_dock_icon
from netdnsmonitor.domain_learner import (
    LearnedDomainStore,
    make_domain_learner,
    prune_dead_domains,
)
from netdnsmonitor.escalation import redact
from netdnsmonitor.failover import (
    BACKUP,
    PREFERRED,
    build_failover,
    failover_backup_names,  # noqa: F401 - re-exported; moved to failover.py
    failover_probe_targets,  # noqa: F401 - re-exported; moved to failover.py
    failover_probe_timeout,  # noqa: F401 - re-exported; moved to failover.py
    failover_trigger_classifications,
)
from netdnsmonitor.forensic_log import ForensicRecorder
from netdnsmonitor.history import SampleHistory
from netdnsmonitor.ladder import LadderStep, ladder_for, step_by_name
from netdnsmonitor.localize import localize
from netdnsmonitor.log_watcher import NO_EVIDENCE_PREFIX, make_log_watcher
from netdnsmonitor.manual_checks import PROBE_SETTINGS, anchor_domains
from netdnsmonitor.mini_window import MiniWindow, mini_text
from netdnsmonitor.net_stats import ThroughputMeter, read_interface_counters
from netdnsmonitor.network_profiles import NetworkProfiles, ProfileExecutor
from netdnsmonitor.notifications import (
    format_notification,
    make_email_notifier,
    make_notifier,
    make_slack_notifier,
)
from netdnsmonitor.peer_net import PeerNetwork
from netdnsmonitor.peers import PeerRegistry, load_record, save_record
from netdnsmonitor.ping import ping_once
from netdnsmonitor.ping_monitor import PingMonitor
from netdnsmonitor.prober import make_prober
from netdnsmonitor.query_log import extract_top_domains, make_query_log_reader
from netdnsmonitor.recovery import RecoveryPolicy
from netdnsmonitor.reliability import ReliabilityController
from netdnsmonitor.remediation_scripts import DEFAULT_USER_DIR, ScriptStore
from netdnsmonitor.repair_executor import make_repair_executor
from netdnsmonitor.report_storage import save_report
from netdnsmonitor.resolution_log import append_resolution_findings
from netdnsmonitor.resolution_prober import resolve_domains_parallel
from netdnsmonitor.settings_window import (
    FIELDS as SETTINGS_FIELDS,
)
from netdnsmonitor.settings_window import (
    NEEDS_RESTART,
    SERVICE_RESTART_HINT,
    STORE_RESTART_HINT,
    SettingsWindow,
    collect,
    restart_note,
    save_config,
)
from netdnsmonitor.stall_log import select_stalled_domains
from netdnsmonitor.state_machine import StateMachine
from netdnsmonitor.status import (
    STATS_UNKNOWN,
    build_failover_lines,
    build_status_report,
    build_title,
    format_stats,
    resolution_counts,
    status_state,
)
from netdnsmonitor.ui_catalog import app_options

if TYPE_CHECKING:
    from netdnsmonitor.console_window import ConsoleWindowController

# The router's settings that are not named router_*.
ROUTER_SETTING_KEYS = frozenset(
    {"wan_interface", "lan_interface", "lan_ip", "lan_netmask", "dhcp_start", "dhcp_end"}
)

OPEN_BIN = "/usr/bin/open"
PFCTL_BIN = "/sbin/pfctl"

# Router menu reads (interface list, diagnostics) are bounded by this. The admin
# dialog behind Start and Stop is bounded by router.DEFAULT_TIMEOUT_SECONDS.
ROUTER_COMMAND_TIMEOUT_SECONDS = 5.0

# peers.json is rewritten at most this often from the UI tick. A busy LAN marks
# the registry dirty on every peer message, and the tick runs every second.
PEER_SAVE_MIN_INTERVAL_SECONDS = 30.0

# The LaunchAgent the "Start at Login" item writes, and the one
# scripts/net-dns-monitor-service installs. Either one can start the app at login.
LOGIN_AGENT_LABEL = "com.netdnsmonitor"
SERVICE_AGENT_LABEL = "com.mitchhudson.net-dns-monitor"

# How many of the most-queried names the prewarm button resolves.
PREWARM_LIMIT = 50

DEFAULT_CONFIG_PATH = os.path.expanduser("~/.config/net-dns-monitor/config.yaml")
DISPLAY_NAME = "Net-DNS-Monitor"

NO_PING_YET = {
    "rtt_ms": None,
    "loss_pct": None,
    "down_bps": None,
    "up_bps": None,
    "down": False,
}

# Dashboard buttons that act only where the feature exists. dashboard_actions()
# leaves them out of the grid in a build without the feature; any other path to
# one prints the unavailable text instead of acting. (action id -> (capability, what))
GATED_DASHBOARD_ACTIONS = {
    "open_console": ("shell_console", "the console"),
    "open_router_window": ("router", "the router console"),
    "open_remediation_editor": ("remediation_editor", "the remediation script editor"),
    "grant_privileges": ("privileged_repairs", "granting elevated permissions"),
    "revoke_privileges": ("privileged_repairs", "revoking elevated permissions"),
    # The executor already answers with the same text in the store build
    # (repair_executor's unavailable_fn); gating it here keeps the button off
    # the store grid as well.
    "flush_dns_cache": ("privileged_repairs", "flushing the DNS cache"),
    # Prewarming reads its names out of `log show`, so it goes with the log.
    "prewarm_dns": ("unified_log", "prewarming DNS from the system log's query history"),
    "log_refresh": ("unified_log", "reading the system log"),
    "log_toggle_level": ("unified_log", "reading the system log"),
    "log_clear_buffer": ("unified_log", "reading the system log"),
}

# The Info.plist key setup.py writes for the store build (Guideline 5.1.1(i)
# wants the privacy policy reachable from inside the app, not only in App Store
# Connect).
PRIVACY_POLICY_URL_KEY = "NDMPrivacyPolicyURL"

CREDENTIALS_MENU = "Credentials"
REMOVE_CREDENTIALS_ITEM = "Remove saved credentials"
CONSENT_ITEM = "Allow Claude diagnosis…"
WITHDRAW_CONSENT_ITEM = "Withdraw Claude permission"
PRIVACY_POLICY_ITEM = "Privacy Policy"

# (menu title, credential name, what the dialog says). The dialog also says the
# environment wins, before anything is typed: a key saved here while the same
# variable is exported is saved but not used.
CREDENTIAL_ITEMS = (
    (
        "Set Anthropic API key…",
        "ANTHROPIC_API_KEY",
        "Used for Claude diagnosis when the troubleshooting ladder cannot resolve an incident.",
    ),
    (
        "Set Slack webhook URL…",
        "SLACK_WEBHOOK_URL",
        "The incoming-webhook URL Slack alerts are posted to. The URL is itself a credential.",
    ),
    (
        "Set SMTP password…",
        "SMTP_PASSWORD",
        "The password for smtp_username on smtp_host, used for email alerts.",
    ),
    (
        "Set fleet machine key…",
        "FLEET_MACHINE_KEY",
        "This Mac's own key for fleet reports. The administrator creates it on the server with: netdns fleet enroll <name>.",
    ),
    (
        "Set shared peer key…",
        "NETDNS_PEER_KEY",
        "Enter the same private key on every trusted Mac (at least 32 characters). Changes apply at the next sweep.",
    ),
)
ORDER_KEY_ITEM = (
    "Set Premium order key…",
    "NETDNS_PREMIUM_ORDER_KEY",
    "Private order key for Premium updates. It is stored separately from this Mac's network reports.",
)
CREDENTIAL_STORAGE_NOTE = (
    "It is saved in your macOS Keychain. If the same name is set as an environment "
    "variable, that value is used instead."
)


def default_credential_store() -> credentials.CredentialStore:
    """Environment first, then this app's Keychain items.

    The factory is looked up on the module at call time. CredentialStore's own
    default argument was bound when credentials.py was imported, so it cannot be
    replaced from outside, and tests/conftest.py relies on this lookup to keep the
    suite away from the real Keychain.
    """
    return credentials.CredentialStore(backend_factory=credentials.make_keychain_backend)


def bundled_privacy_policy_url() -> Optional[str]:
    """The policy URL from this bundle's Info.plist, or None.

    None from a source run, which has no such key. None as well for anything that
    is not an http(s) URL: NSWorkspace opens files and launches apps just as
    readily as it opens web pages.
    """
    try:
        from Foundation import NSBundle

        value = NSBundle.mainBundle().objectForInfoDictionaryKey_(PRIVACY_POLICY_URL_KEY)
    except Exception:  # noqa: BLE001 - no bundle means no URL, never a crash
        return None
    text = str(value or "").strip()
    return text if text.lower().startswith(("https://", "http://")) else None


def open_url_with_workspace(url: str) -> bool:
    """NSWorkspace rather than `webbrowser`. On macOS `webbrowser` pipes an
    AppleScript into /usr/bin/osascript, and sending Apple Events to another app
    needs an entitlement the store build does not carry.
    """
    from AppKit import NSWorkspace
    from Foundation import NSURL

    ns_url = NSURL.URLWithString_(url)
    if ns_url is None:
        return False
    return bool(NSWorkspace.sharedWorkspace().openURL_(ns_url))


def missing_key_text(capabilities: Capabilities, keychain_status: Optional[int] = None) -> str:
    """Why escalation was skipped. `keychain_status` is the OSStatus of a Keychain
    read that failed for a reason other than "no such item": without it a locked
    or denied Keychain reads as a key that was never saved, and someone re-enters
    a key that is already there.
    """
    if capabilities.is_app_store:
        # A sandboxed app launched from Finder never sees a shell's exports, so the
        # Keychain is the only place a key can come from in this build.
        text = (
            "ANTHROPIC_API_KEY not set; skipped LLM escalation (save a key in the Keychain "
            f"from the menu: {CREDENTIALS_MENU} > {CREDENTIAL_ITEMS[0][0]})"
        )
    else:
        text = "ANTHROPIC_API_KEY not set; skipped LLM escalation"
    if keychain_status is not None:
        text += f" (Keychain unreadable, OSStatus {keychain_status})"
    return text


def build_escalator(
    capabilities: Capabilities,
    credential_store: credentials.CredentialStore,
    consent: Optional[ai_consent.ConsentStore] = None,
) -> Callable[[dict], dict]:
    """The state machine's escalator, from the key the credential store finds now.

    Separate from build_state_machine so the Credentials menu can rebuild it in
    place: a key saved from the menu then applies to the next incident, without a
    restart.
    """
    key = credential_store.get("ANTHROPIC_API_KEY")
    if key:
        escalator = make_escalator(client=default_client(api_key=key))
    else:
        read_problem = getattr(credential_store, "read_problem", None)
        message = missing_key_text(
            capabilities, read_problem("ANTHROPIC_API_KEY") if callable(read_problem) else None
        )

        def escalator(bundle: dict) -> dict:
            return {"error": message}

    if capabilities.requires_ai_consent:
        # Wrapped outside the key check. Whether a key exists says nothing about
        # whether this person agreed to send incident data to Anthropic.
        consent = ai_consent.ConsentStore() if consent is None else consent
        escalator = ai_consent.gate_escalator(escalator, consent.granted)
    return escalator


def set_app_display_name(name: str) -> None:
    """Without a real .app bundle, macOS shows the bare interpreter's
    default name ("Python") in several places, each sourced differently:
    CFBundleName drives the bold app-menu title, while NSProcessInfo's
    processName is what the Dock tooltip, Force Quit, and Activity Monitor
    actually read -- overriding only one leaves "Python" showing in the
    other (confirmed empirically: the Dock tooltip still said "Python"
    after the CFBundleName-only fix). Cosmetic only, so a failure here
    must never take the monitor down with it.
    """
    try:
        from Foundation import NSBundle, NSProcessInfo

        NSBundle.mainBundle().infoDictionary()["CFBundleName"] = name
        NSProcessInfo.processInfo().setProcessName_(name)
    except Exception:  # noqa: BLE001 - cosmetic, never fatal
        pass


def build_notifier(config: dict, env: Optional[Mapping[str, str]] = None):
    """Slack and email are opt-in by presence of their credential in the
    environment, mirroring the ANTHROPIC_API_KEY branch: no webhook URL and no
    SMTP recipients means no channels and a notifier that is a cheap no-op,
    never a crash and never a silent half-configured send.

    The app passes `CredentialStore.as_env()`, so "the environment" here also
    covers a value saved in the Keychain. Only `.get` is called on it.
    """
    env = os.environ if env is None else env
    channels = []

    webhook_url = env.get("SLACK_WEBHOOK_URL")
    if config.get("slack_enabled") and webhook_url:
        channels.append(
            make_slack_notifier(
                webhook_url=webhook_url,
                timeout=float(config["notify_timeout_seconds"]),
            )
        )

    recipients = config.get("email_recipients") or []
    if config.get("email_enabled") and recipients:
        channels.append(
            make_email_notifier(
                host=config["smtp_host"],
                port=int(config["smtp_port"]),
                recipients=list(recipients),
                sender=config["email_from"],
                username=config.get("smtp_username"),
                password=env.get("SMTP_PASSWORD"),
                use_starttls=bool(config.get("smtp_starttls", True)),
                timeout=float(config["notify_timeout_seconds"]),
            )
        )

    return make_notifier(channels)


def build_domains_source(
    config: dict,
    log_watcher,
    spawn=None,
    capabilities: Optional[Capabilities] = None,
):
    """Returns (domains_source, store). domains_source is what the prober asks
    each tick; store is None when log learning is turned off.

    `spawn` runs the learner's log scan. None keeps the learner's own daemon
    thread; a test passes a synchronous one to observe the scan's result.

    A build that cannot read the unified log gets no learner whatever the config
    says: its watcher only ever returns the "unavailable" line, so there is nothing
    to learn from, and nothing should parse that sentence as log evidence.
    """
    capabilities = distribution.detect() if capabilities is None else capabilities
    anchors = anchor_domains(config)
    if not config.get("learn_domains_from_logs") or not capabilities.unified_log:
        return anchors, None
    store = LearnedDomainStore(
        path=config["learned_domains_path"],
        max_domains=int(config["max_learned_domains"]),
    )
    options = {} if spawn is None else {"spawn": spawn}
    learner = make_domain_learner(
        log_watcher=log_watcher,
        store=store,
        configured_domains=anchors,
        interval_seconds=float(config["domain_learn_interval_seconds"]),
        **options,
    )
    return learner, store


def failover_status_text(failover) -> str:
    """What the menu item reports. States "no switch has been attempted"
    distinctly from "a switch happened": an operator reading this needs to be
    able to tell the feature being idle apart from it having acted.
    """
    if failover is None:
        return "Disabled (set failover_enabled and both service names in config.yaml)."
    if failover.last_event is None:
        return (
            f"Enabled: preferred '{failover.preferred_service}', backup "
            f"'{failover.backup_service}'. No switch attempted this session."
        )
    return f"Last attempt: {failover.last_event}"


def dhcp_lease_granted(interface: str) -> bool:
    """Does the installed grant cover a DHCP renewal on this interface?

    Asked per step, not captured at launch, so a grant or revoke takes effect
    without a restart. The grant lists the interfaces that existed when it was
    made, so a dock or USB adapter that appeared since is not covered.
    """
    return privileges.covers(
        privileges.granted_commands_now(), (privileges.IPCONFIG, "set", interface, "DHCP")
    )


def unified_log_unavailable_watcher() -> Callable[[], list[str]]:
    """The log watcher for a build that may not read the unified log.

    One line, not `[]`. An empty excerpt list reads as "nothing was logged", which
    is a statement about the network; this line says the log was never read. The
    prefix is log_watcher's own "no evidence" marker, the one domain_learner
    already skips.
    """
    line = f"{NO_EVIDENCE_PREFIX} " + distribution.unavailable(
        "unified_log", "reading the system log"
    )

    def watcher() -> list[str]:
        return [line]

    return watcher


REMEDIATION_DIR_ENV = "NETDNS_REMEDIATION_DIR"
# The settings that only mean something where scripts can be edited.
REMEDIATION_SETTING_KEYS = frozenset(
    {
        "remediation_scripts_dir",
        "custom_remediation_scripts_enabled",
        "remediation_script_timeout_seconds",
    }
)


def build_remediation_store(
    capabilities: Capabilities,
    env: Optional[Mapping[str, str]] = None,
    config: Optional[dict] = None,
) -> ScriptStore:
    """The script store for this build.

    The store edition gets the shipped scripts only: a user's override or custom
    script is code the user wrote, and running it is a Guideline 2.5.2 question
    (distribution.REASONS["remediation_editor"]). The directory can be moved with
    NETDNS_REMEDIATION_DIR, which is how the suite keeps its apps off the real one.
    """
    config = config or {}
    if not capabilities.remediation_editor or not config.get(
        "custom_remediation_scripts_enabled", True
    ):
        return ScriptStore()
    env = os.environ if env is None else env
    directory = env.get(REMEDIATION_DIR_ENV) or config.get("remediation_scripts_dir")
    return ScriptStore(user_dir=os.path.expanduser(directory or DEFAULT_USER_DIR))


def build_state_machine(
    config: dict,
    failover=None,
    capabilities: Optional[Capabilities] = None,
    credential_store: Optional[credentials.CredentialStore] = None,
    consent: Optional[ai_consent.ConsentStore] = None,
    spawn=None,
    remediation_store: Optional[ScriptStore] = None,
    profiles: Optional[NetworkProfiles] = None,
) -> StateMachine:
    """`failover` is passed in by the app so the ladder step and the tick-path
    failback share one instance and therefore one set of counters. It is
    derived from the config when omitted, so that a caller who forgets gets a
    state machine that matches the config rather than one that silently drops
    the switch step.

    `capabilities` is detected from the environment when omitted, for the same
    reason: a caller who forgets must not get a sandboxed state machine that
    tries to rewrite the service order or read the unified log.

    `spawn` goes straight to the domain learner; see build_domains_source.
    """
    capabilities = distribution.detect() if capabilities is None else capabilities
    if failover is None:
        failover = build_failover(config)

    external_targets = [tuple(t) for t in config["external_targets"]]
    internal_targets = [tuple(t) for t in config["internal_targets"]]

    if capabilities.unified_log:
        log_watcher = make_log_watcher(lookback=config["log_lookback"])
    else:
        log_watcher = unified_log_unavailable_watcher()
    domains_source, store = build_domains_source(
        config, log_watcher, spawn=spawn, capabilities=capabilities
    )

    base_prober = make_prober(
        external_targets=external_targets,
        internal_targets=internal_targets,
        domains=domains_source,
        anchors=anchor_domains(config),
        timeout=float(config.get("probe_timeout_seconds", 2.0)),
    )

    if store is None:
        prober = base_prober
    else:
        anchors = anchor_domains(config)

        def prober() -> dict:
            # Prune on the probe path, not on the incident path: a dead learned
            # name has to be evicted on ordinary healthy ticks, which is
            # exactly when the state machine returns no report at all.
            probe = base_prober()
            prune_dead_domains(
                store,
                probe.get("domain_results", {}),
                configured_domains=anchors,
                anchor_domains=anchors,
            )
            return probe

    # The real privilege probes are passed in here rather than defaulted inside
    # make_repair_executor, so that every test constructing an executor with a fake
    # run_fn keeps describing an ungranted machine and runs no extra subprocesses.
    # `log_watcher` is already built above -- build_domains_source needs it to
    # feed the learner, so this no longer makes a second one.
    if capabilities.privileged_repairs:
        privilege_options = {
            "is_granted_fn": privileges.is_granted,
            "primary_interface_fn": privileges.primary_interface,
            "dhcp_granted_fn": dhcp_lease_granted,
        }
    else:
        # A constant "no" instead of the real probes, which run `sudo -n -l` and
        # `route`: a build that may never use root has no question to ask them.
        # unavailable_fn makes the two root steps say why they did nothing.
        privilege_options = {
            "is_granted_fn": lambda: False,
            "unavailable_fn": lambda what: capabilities.unavailable("privileged_repairs", what),
        }

    if capabilities.network_order_write:
        failover_fn = failover.attempt_failover if failover else None
    else:
        # Set whether or not failover is configured. The write is impossible in
        # this build either way, and "not configured" would send someone to
        # config.yaml to fix something that no setting can fix.
        def failover_fn(_classification: str) -> str:
            return capabilities.unavailable(
                "network_order_write", "switching to the backup network"
            )

    policy = RecoveryPolicy(config)
    if profiles is not None and capabilities.network_order_write:
        profiles.policy = policy
        policy.profiles = profiles
        policy.mode = "observe"
        if failover is not None:
            failover.profile = profiles
    # A local script can redefine a diagnostic. Resolve eligibility again on
    # every call, even for a ladder or editor opened on the previous network.
    if not capabilities.remediation_editor or (
        profiles is None and policy.mode in ("observe", "assist")
    ):
        remediation_store = None
    options = dict(
        failover_fn=failover_fn,
        script_timeout=config.get("remediation_script_timeout_seconds", 60),
        repairs_unavailable=capabilities.unavailable("network repairs")
        if capabilities.is_free
        else None,
        **privilege_options,
    )
    repair_executor = make_repair_executor(store=remediation_store, **options)
    custom_steps = None
    if remediation_store is not None and remediation_store.editable:
        custom_steps = remediation_store.custom_steps
        if profiles is not None:
            repair_executor = ProfileExecutor(
                profiles, make_repair_executor(**options), repair_executor, remediation_store
            )
            custom_steps = repair_executor.custom_steps

    escalator = build_escalator(
        capabilities,
        default_credential_store() if credential_store is None else credential_store,
        consent,
    )

    machine = StateMachine(
        prober=prober,
        repair_executor=repair_executor,
        escalator=escalator,
        log_watcher=log_watcher,
        failure_threshold=config["failure_threshold"],
        success_threshold=config["success_threshold"],
        sensitive_strings=config["sensitive_strings"],
        failover_classifications=(
            failover_trigger_classifications(config) if failover else frozenset()
        ),
        # Only a store that can hold the user's files adds steps; the built-ins-only
        # store has nothing to add, so the ladder stays exactly ladder.py's.
        custom_steps_fn=custom_steps,
    )

    if not capabilities.is_free and not capabilities.is_app_store:
        machine.policy = policy
    machine.deferred_analysis = config.get("deferred_analysis", False)
    return machine


def build_resolution_job(config: dict) -> Callable[[], list[dict]]:
    """Returns a callable that reads back every domain that has ever stalled
    (per this machine's own resolution log), re-resolves them in parallel, and
    appends the outcome to that same log -- the 5-minute cadence job, separate
    from the incident-detection poll loop above.

    This replaces the previous "top-N busiest domains from the query log"
    selection. See `stall_log.py` for what counts as a stall and why the
    query-log mining path was retired.
    """

    def job() -> list[dict]:
        domains = select_stalled_domains(
            config["resolution_log_path"],
            stall_seconds=config["resolution_stall_seconds"],
        )
        # Feed the closed retry loop even on a fresh install. Limit seeds to
        # names the user has already authorized for ordinary monitoring.
        domains = list(dict.fromkeys([*domains, *anchor_domains(config)]))
        findings = resolve_domains_parallel(
            domains,
            timeout=config["resolution_timeout_seconds"],
            max_workers=config["resolution_max_workers"],
            deadline_seconds=config["resolution_batch_deadline_seconds"],
        )
        append_resolution_findings(findings, config["resolution_log_path"])
        return findings

    return job


def build_ping_job(
    config: dict,
    ping_fn: Optional[Callable[..., dict]] = None,
    counters_fn: Optional[Callable[[], Optional[tuple[int, int]]]] = None,
) -> Callable[[], tuple[dict, Optional[tuple[int, int]]]]:
    """One heartbeat's worth of work: ping, then read the interface counters.

    Both are subprocesses, which is why this runs on a worker thread rather
    than inline on the run loop -- see NetDnsMonitorApp.ping_tick.
    """

    def job() -> tuple[dict, Optional[tuple[int, int]]]:
        cfn = read_interface_counters if counters_fn is None else counters_fn
        return ping_heartbeat(config, ping_fn=ping_fn), cfn()

    return job


def heartbeat_hosts(config: dict) -> list[str]:
    """IPv6, primary IPv4, then an optional independent fallback target."""
    return list(
        dict.fromkeys(
            host
            for host in (
                config.get("ping_host_v6"),
                config["ping_host"],
                config.get("ping_fallback_host"),
                config.get("ping_host_name"),
            )
            if host
        )
    )


def heartbeat_label(config: dict) -> str:
    """What an alert or forensic line names as the pinged target."""
    return " / ".join(heartbeat_hosts(config))


def ping_heartbeat(
    config: dict,
    ping_fn: Optional[Callable[..., dict]] = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    """One heartbeat reading: the first host in heartbeat_hosts that answers.

    IPv6 first, then IPv4. An IPv4-only network still reads as up from the
    primary IPv4 host. A native IPv6 reply can keep an IPv6-only link green,
    but a NAT64-only test network may not route native IPv6 literals. Down
    when no target replies within the budget; the error then names each
    host with its own reason. An optional fallback target reduces alerts caused
    by a single target dropping ICMP; a reply does not prove every path works.
    Looks `ping_once` up at call time, which is the seam the suite patches.
    """
    hosts = heartbeat_hosts(config)
    name = config.get("ping_host_name")
    # The host name goes last and is not part of the split: it asks ping6 for an
    # IPv6 (NAT64-synthesized) path, and is worth only what the addresses leave.
    # Slicing across it too would shrink every address's share on a healthy
    # dual-stack network, where it is never reached.
    failures = []
    measured = False
    fn = ping_once if ping_fn is None else ping_fn
    deadline = clock() + config["ping_timeout_seconds"]
    for i, host in enumerate(hosts):
        remaining = deadline - clock()
        if remaining <= 0:
            failures.append(f"{host}: not attempted; heartbeat deadline exceeded")
            continue
        # A blackholing first target must leave time to ask the others. Fast
        # failures return their unused slice to the remaining targets.
        try:
            if host == name:
                result = fn(host, timeout_seconds=remaining, prefer_ipv6=True)
            else:
                address_count = sum(candidate != name for candidate in hosts[i:])
                result = fn(host, timeout_seconds=remaining / address_count)
        except ValueError as exc:
            # ping_once refuses a host that could be read as a ping option.
            # load_config refuses the same hosts, but a caller can pass a config
            # it never validated; without this the raise skipped every later host
            # and, in _run_ping, the whole reading. The refusal text names the
            # problem, not a credential.
            failures.append(f"{host}: {exc}")
            continue
        if result["ok"]:
            return {**result, "host": host}
        # Exit 68 sends no echo request; only a host that was actually pinged
        # makes this reading evidence about the network path.
        measured = measured or result.get("probed") is not False
        failures.append(f"{host}: {result['error'] or 'no reply'}")
    reading = {"ok": False, "rtt_ms": None, "error": "; ".join(failures), "host": None}
    if not measured:
        reading["probed"] = False
    return reading


def recheck_text(recheck_ok: Optional[bool]) -> str:
    """None is a re-probe that could not tell (a load-bearing field was not
    probed), which is not evidence the network is still failing.
    """
    if recheck_ok is None:
        return "inconclusive (the re-probe could not confirm either way)"
    return "healthy again" if recheck_ok else "still failing"


def config_error_text(exc: BaseException) -> str:
    """How a config read failure is shown. A ConfigError's message names the
    key and the refused value, which is the part someone needs to fix it. Any
    other exception is shown by class name only: a YAML parser's message quotes
    file content.
    """
    if isinstance(exc, ConfigError):
        return f"{type(exc).__name__}: {exc}"
    return type(exc).__name__


def login_agent_path(label: str) -> str:
    return os.path.join(os.path.expanduser("~/Library/LaunchAgents"), f"{label}.plist")


def _service_support_dir() -> pathlib.Path:
    return pathlib.Path.home() / "Library" / "Application Support" / "net-dns-monitor"


def _service_supervision_enabled() -> bool:
    return (_service_support_dir() / "supervise.enabled").exists()


def login_item_enabled() -> bool:
    """The installed supervisor can remain on disk even after the user stops it."""
    return os.path.exists(login_agent_path(LOGIN_AGENT_LABEL)) or (
        os.path.exists(login_agent_path(SERVICE_AGENT_LABEL)) and _service_supervision_enabled()
    )


def login_agent_plist(frozen: bool, executable: str, source_root: str) -> dict:
    """The LaunchAgent that starts this copy of the app at login.

    Frozen, `executable` is the bundle's own executable, which is what
    net-dns-monitor-service points its agent at. From source it is the running
    interpreter, run with `-m` from the checkout the package was imported from.
    Neither is a fixed path: the agent this replaced named one user's home
    directory, so on any other account it started nothing.
    """
    plist = {
        "Label": LOGIN_AGENT_LABEL,
        "RunAtLoad": True,
        "KeepAlive": False,
        # launchd starts jobs with no locale; see write_plist in
        # scripts/net-dns-monitor-service for what that broke.
        "EnvironmentVariables": {"LANG": "en_US.UTF-8"},
    }
    if frozen:
        plist["ProgramArguments"] = [executable]
    else:
        plist["ProgramArguments"] = [executable, "-m", "netdnsmonitor.app"]
        plist["WorkingDirectory"] = source_root
    return plist


def _install_login_agent(path: str) -> None:
    # Share the service installer's reservation so it cannot pass its legacy
    # agent check while the menu writes another login item.
    reservation = _service_support_dir() / "service-install.lock"
    reservation.parent.mkdir(parents=True, exist_ok=True)
    reservation.mkdir()
    try:
        if os.path.exists(path) or os.path.exists(login_agent_path(SERVICE_AGENT_LABEL)):
            return
        frozen = bool(getattr(sys, "frozen", False))
        executable = _bundle_executable() if frozen else sys.executable
        source_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        plist = login_agent_plist(frozen, executable, source_root)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        staged = path + ".tmp"
        try:
            with open(staged, "wb") as f:
                plistlib.dump(plist, f)
            os.replace(staged, path)
        finally:
            if os.path.exists(staged):
                os.remove(staged)
    finally:
        reservation.rmdir()


def _bundle_executable() -> str:
    try:
        from Foundation import NSBundle

        path = NSBundle.mainBundle().executablePath()
        if path:
            return str(path)
    except Exception:  # noqa: BLE001 - fall back to the interpreter path
        pass
    return sys.executable


def router_nat_text(run_fn: Callable[..., object]) -> str:
    """The NAT rules the app's router loaded, or why they were not read.

    `sudo -n`: reading pf needs root, and a sudo that may prompt waits on a
    terminal this app does not have.
    """
    from netdnsmonitor.router import PF_ANCHOR

    argv = [privileges.SUDO, "-n", PFCTL_BIN, "-a", PF_ANCHOR, "-s", "nat"]
    try:
        result = run_fn(
            argv, capture_output=True, text=True, timeout=ROUTER_COMMAND_TIMEOUT_SECONDS
        )
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        return f"NAT rules in {PF_ANCHOR}: not checked ({type(exc).__name__})"
    code = getattr(result, "returncode", 1)
    if code != 0:
        return f"NAT rules in {PF_ANCHOR}: not checked (sudo -n exit {code}; needs root)"
    rules = (getattr(result, "stdout", "") or "").strip()
    return f"NAT rules in {PF_ANCHOR}:\n{rules or '(none loaded)'}"


class NetDnsMonitorApp(rumps.App):
    def __init__(
        self,
        config_path: str = DEFAULT_CONFIG_PATH,
        router_factory: Optional[Callable[..., object]] = None,
        capabilities: Optional[Capabilities] = None,
        credential_store: Optional[credentials.CredentialStore] = None,
        consent_store: Optional[ai_consent.ConsentStore] = None,
        secret_prompt: Callable[[str, str], Optional[str]] = credentials_prompt.prompt_for_secret,
        choice_prompt: Callable[[str, str, str, str], bool] = credentials_prompt.confirm,
        url_opener: Callable[[str], bool] = open_url_with_workspace,
        privacy_policy_url_fn: Callable[[], Optional[str]] = bundled_privacy_policy_url,
    ):
        set_app_display_name(DISPLAY_NAME)
        super().__init__(name=DISPLAY_NAME, title=f"{STATS_UNKNOWN} Net/DNS: starting...")
        # Decided once, here, and never re-read: what this build may do does not
        # change while it runs, and every gate below reads this one object.
        self.capabilities = distribution.detect() if capabilities is None else capabilities
        self.credentials = (
            default_credential_store() if credential_store is None else credential_store
        )
        # Only the store build asks. The direct build's opt-in is setting a key.
        self.consent: Optional[ai_consent.ConsentStore] = None
        if self.capabilities.requires_ai_consent:
            self.consent = ai_consent.ConsentStore() if consent_store is None else consent_store
        # Both dialogs are modal and wait for a person, so they come in as
        # parameters: the suite passes fakes and never opens one.
        self.secret_prompt = secret_prompt
        self.choice_prompt = choice_prompt
        self.url_opener = url_opener
        self.privacy_policy_url_fn = privacy_policy_url_fn
        self.config = self._load_config(config_path)
        self.profiles = NetworkProfiles(self.config, self.capabilities)
        self._peer_profile = None
        self._notice_id = None
        # Setup and extra observations use only configured targets. Bypass
        # learning, pruning, notifications, incident gates and repairs.
        anchors = anchor_domains(self.config)
        self._setup_resolver = LimitedResolver(max(1, 2 * len(anchors)))
        self.setup_probe = make_prober(
            external_targets=[tuple(t) for t in self.config["external_targets"]],
            internal_targets=[tuple(t) for t in self.config["internal_targets"]],
            domains=anchors,
            timeout=float(self.config["probe_timeout_seconds"]),
            resolve_fn=self._setup_resolver,
        )
        self._capture = Capture()
        self.failover = build_failover(self.config)
        self.remediation_store = build_remediation_store(self.capabilities, config=self.config)
        self.state_machine = build_state_machine(
            self.config,
            self.failover,
            capabilities=self.capabilities,
            credential_store=self.credentials,
            consent=self.consent,
            remediation_store=self.remediation_store,
            profiles=self.profiles,
        )
        self.notifier = build_notifier(self.config, env=self.credentials.as_env())
        self.last_notification_results = None
        self._notification_thread: Optional[threading.Thread] = None
        # Set by the tick guard below. Initialised here because `tick` only
        # assigns it on a failure, and `:status` reads it on every call.
        self.last_tick_error = None
        # Consecutive ticks that raised, reset by a clean one. See `tick`.
        self._tick_failures = 0
        self.resolution_job = build_resolution_job(self.config)
        self.ping_job = build_ping_job(self.config)
        self.last_classification = None
        self.last_report_path = None
        self.last_resolution_findings: list[dict] = []
        self._resolution_thread: Optional[threading.Thread] = None

        self.reset_heartbeat()
        self._ping_thread: Optional[threading.Thread] = None
        # A queue, not a shared attribute: the drain below folds in every result
        # in order, so a cycle the main thread happens to miss cannot swallow a
        # failure edge and with it the alert.
        self._ping_results: queue.Queue = queue.Queue()
        self._ping_failures_this_episode = 0

        self.forensic = ForensicRecorder(
            journal_path=self.config["forensic_log_path"],
            episodes_dir=self.config["forensic_episodes_dir"],
        )
        # Created on first open, never here: eleven tests construct this class
        # directly and would each pop a window.
        self._dashboard: Optional[DashboardWindow] = None
        self._dashboard_text = ""
        # Retained: an unretained notification observer token is deallocated and
        # the block then silently never fires.
        self._activation_observer = None
        self._main_menu_target = None
        self._opening_dashboard = False
        self._action_thread: Optional[threading.Thread] = None
        self._action_results: queue.Queue = queue.Queue()
        self._last_flap_state = "healthy"

        # A fresh id per process. Two instances on one machine are genuinely two
        # instances, and a hostname is not unique enough to key on.
        self.instance_id = uuid.uuid4().hex[:16]
        self.peer_registry = PeerRegistry(
            self_id=self.instance_id,
            current_seconds=self.config["peer_current_seconds"],
            recent_seconds=self.config["peer_recent_seconds"],
        )
        # Loading the previous run's record here is what makes "try to connect to
        # them on startup" possible -- otherwise a fresh process knows nobody
        # until somebody else happens to announce.
        self._peer_key = None
        self.peer_error = None
        self._read_peer_key()
        if not self._peer_key and not self.peer_error:
            self.peer_registry.load(load_record(self.config["peer_record_path"]))
        self.peer_network: Optional[PeerNetwork] = None
        self._peers_dirty = True
        # None until the first save, so the first dirty UI tick writes at once.
        self._peers_saved_at: Optional[float] = None

        self.history = SampleHistory(
            path=self.config["history_path"],
            max_samples=self.config["history_max_samples"],
        )
        self.history.load()
        # The most recent peer-assisted fault verdict, and the deadline for
        # computing the next one. See _begin_localization.
        self.fault_verdict: Optional[dict] = None
        self._localize_due_at: Optional[float] = None
        # Same lazy rule as the dashboard: built on first use, never in __init__.
        self._mini: Optional[MiniWindow] = None
        # See _refresh_dock_icon: the Dock call is expensive, so it is rate-limited
        # except when the status itself changes.
        self._dock_state = "healthy"
        self._dock_updated_at = 0.0
        self._settings: Optional[SettingsWindow] = None
        self.config_path = config_path

        # --- system log viewer ---------------------------------------------
        # Held in memory only. The buffer de-duplicates, because the poll window
        # is longer than the poll interval on purpose (nothing falls in the gap
        # between two reads, so everything arrives about twice).
        self.log_buffer = system_log.LogBuffer(max_entries=self.config["log_view_max_entries"])
        self.log_reader = system_log.make_log_reader(
            timeout=self.config["log_view_timeout_seconds"]
        )
        # Runtime state, seeded from config: the button above the pane flips this,
        # and it decides both the predicate and what the pane shows.
        self.log_errors_only = self.config["log_view_errors_only"]
        # Seeded with the reason in a build that may not read the log, so the pane,
        # its status line and the Monitor row all say why they are empty instead of
        # "nothing captured yet", which reads as a quiet network.
        self.log_error: Optional[str] = (
            None if self.capabilities.unified_log else self._log_unavailable_text()
        )
        self.new_log_errors = 0
        # Last text pushed to each view, so the 1s refresh only calls setString_
        # when something changed -- it resets the scroll position, which at 1s
        # would fight anyone reading the pane.
        self._log_pane_text = ""
        self._log_status_text = ""
        self._log_thread: Optional[threading.Thread] = None
        self._log_results: queue.Queue = queue.Queue()

        # --- elevated permissions ------------------------------------------
        # Cached rather than probed on every repaint: the check shells out to
        # `sudo -n -l`, and the window refreshes every second. Re-probed after a
        # grant or revoke, and once at launch.
        self.privileges_granted = False
        # Whether this app's own sudoers rule is listed. None until probed, which
        # status_rows reads as "follow privileges_granted".
        self.privileges_file_rule_listed: Optional[bool] = None
        # None: the last `ifconfig -l` failed, which is not the same as no interface.
        self.dhcp_interfaces: Optional[list[str]] = []
        # What the installed grant covers, which is not the same set as the
        # interfaces the machine has -- see privileges.granted_interfaces.
        self.granted_interfaces: list[str] = []
        self.primary_dhcp_interface: Optional[str] = None
        # False until the launch probe has answered. Clicking Grant before then
        # would show a consent list built from an empty interface set.
        self.privileges_probed = False
        # Two handles, not one. They used to share `_privilege_thread`, so a Grant
        # click during the launch probe was refused with "Still working on the
        # previous permission change" -- and no permission change was in progress.
        self._privilege_status_thread: Optional[threading.Thread] = None
        self._privilege_thread: Optional[threading.Thread] = None
        self._privilege_results: queue.Queue = queue.Queue()

        # Built on first open, then kept. The controller owns the NSWindow, so a
        # controller that went out of scope would take the window with it -- and
        # keeping the one instance is also what makes the menu bar item and the
        # dashboard button the *same* console, sharing one cwd and one history
        # rather than opening two that silently disagree.
        self.console: Optional[ConsoleWindowController] = None
        # The remediation-script editor window, built on first use like the console.
        self.remediation_window = None
        if self.capabilities.shell_console:
            # A console command still running at quit would outlive the app.
            # `callbacks` is a set, so the many apps a test run builds register once.
            # Imported here, not at module level: the store bundle deletes the
            # console modules (build_appstore.prune_store_bundle), so this line
            # must be unreachable there.
            from netdnsmonitor import console

            rumps.events.before_quit.register(console.kill_running)
        self.router_window = None
        # Router menu work runs on workers and reports through this queue: Start
        # and Stop wait on the macOS admin dialog, and the reads shell out.
        self.router_run_fn: Callable[..., object] = subprocess.run
        self._router_thread: Optional[threading.Thread] = None
        self._router_info_thread: Optional[threading.Thread] = None
        self._router_results: queue.Queue = queue.Queue()

        # Indicator rows carry no callback, which is what greys them out: they
        # are readouts, not actions. Titles are set by _refresh_failover_menu.
        self.failover_rows = [rumps.MenuItem(f"failover-row-{i}") for i in range(3)]
        self.menu = self._menu_layout()
        self._refresh_consent_menu()
        self._refresh_failover_menu()
        self.reliability = ReliabilityController(self)
        from netdnsmonitor import user_notify

        user_notify.install_response_handler(self._open_notice)
        self._poll_results = queue.Queue()
        self._poll_thread = None
        self._last_poll_at = None
        self._poll_started = None
        self.timer = rumps.Timer(self.schedule_poll, self.config["poll_interval_seconds"])
        self.timer.start()
        self.resolution_timer = rumps.Timer(
            self.resolution_tick, self.config["resolution_interval_seconds"]
        )
        self.resolution_timer.start()
        self.ping_timer = rumps.Timer(self.ping_tick, self.config["ping_interval_seconds"])
        self.ping_timer.start()
        self.ui_timer = rumps.Timer(self.ui_tick, self.config["ui_refresh_seconds"])
        self.ui_timer.start()
        if self.config["ui_refresh_seconds"] > 1:
            # A slow display preference must not slow the capture clock.
            self.capture_timer = rumps.Timer(self._capture_tick, 1)
            self.capture_timer.start()
        self.peer_timer = rumps.Timer(self.peer_tick, self.config["peer_announce_seconds"])
        self.peer_timer.start()
        # Its own cadence again, and a slow one: this shells out to `log show`,
        # which measured 1.4s for a 1-minute window. Nothing about the network
        # display depends on it, so it is the one timer that can afford to be late.
        self.log_timer: Optional[rumps.Timer] = None
        if self._log_view_enabled():
            self.log_timer = rumps.Timer(self.log_tick, self.config["log_view_poll_seconds"])
            self.log_timer.start()
        # Runs once, then stops itself. Everything in it needs a live
        # NSApplication and a turning run loop, and none of it may happen in
        # __init__ where the tests would each get a window.
        self.launch_timer = rumps.Timer(self.launch_tick, 1)
        self.launch_timer.start()
        set_dock_icon("healthy")

        if self.capabilities.launch_agent_login_item:
            self.menu["Start at Login"].state = login_item_enabled()

        # Built but never started here. Starting runs a root script behind the
        # macOS admin dialog, and __init__ runs on every launch and login: the
        # dialog appeared unasked, and the app waited on it before any timer ran.
        # The menu's Start item and the router window are the only ways to start it.
        self.router = None
        if self.config["router_enabled"] and self.capabilities.router:
            if router_factory is None:
                # Imported here for the same reason as the console: the store
                # bundle has no router module.
                from netdnsmonitor.router import Router as router_factory
            self.router = router_factory(
                wan_if=self.config["wan_interface"],
                lan_if=self.config["lan_interface"],
                lan_ip=self.config["lan_ip"],
                lan_netmask=self.config["lan_netmask"],
                dhcp_start=self.config["dhcp_start"],
                dhcp_end=self.config["dhcp_end"],
                primary_interface_fn=privileges.primary_interface,
            )

    # --- launch-time UI setup ----------------------------------------------

    def launch_tick(self, _sender=None):
        """One-shot: give the app a real application menu, start watching for
        activation, and open the window if configured to.
        """
        self.launch_timer.stop()
        try:
            self._main_menu_target = install_main_menu(self.handle_dashboard_action)
        except Exception:  # noqa: BLE001 - a missing menu must not stop the monitor
            traceback.print_exc()
        self._install_activation_observer()
        try:
            self.reliability.activity.power_events(self)
        except Exception:  # noqa: BLE001 - gaps still remain unobserved without notifications
            self.reliability.message = "Sleep events unavailable. Long gaps count as unknown."
        # Backfill the log pane here rather than waiting for the first poll: at a
        # 30-second cadence the pane would otherwise sit empty for half a minute
        # after launch, which is exactly when someone is looking at it.
        self._start_log_read(self.config["log_view_backfill_window"], announce=False)
        self._refresh_privilege_status()
        if self.config["open_dashboard_at_launch"]:
            # activate=False: ordered front without stealing focus at login.
            self.open_dashboard(activate=False)
        # Checked against the capability as well as the setting: in a build without
        # the console, open_console would post its unavailable banner on every
        # launch, advertising the one feature that build exists to leave out.
        if self.config.get("auto_open_console", True) and self.capabilities.shell_console:
            # open_console is guarded: a failure to build the window costs the
            # console, never the launch tick.
            self.open_console()

    def _install_activation_observer(self):
        """Open the dashboard when the app is brought to the front.

        This is what makes clicking the Dock icon do something. macOS asks the
        application delegate (`applicationShouldHandleReopen:`), which rumps does
        not implement, so a Dock click on an app owning no windows activated it
        and nothing else happened -- exactly the reported symptom.

        Observing NSApplicationDidBecomeActiveNotification instead of subclassing
        rumps' delegate keeps this out of rumps' internals. Note the notification
        does NOT fire when the app is already frontmost; the application menu item
        covers that case.
        """
        try:
            import AppKit
            from Foundation import NSNotificationCenter

            self._activation_observer = (
                NSNotificationCenter.defaultCenter().addObserverForName_object_queue_usingBlock_(
                    AppKit.NSApplicationDidBecomeActiveNotification,
                    None,
                    None,  # posting thread, i.e. the main thread
                    self._on_app_activated,
                )
            )
        except Exception:  # noqa: BLE001 - the menu item still works without it
            traceback.print_exc()

    def _on_app_activated(self, _notification):
        # show() activates the app, which can re-post this notification. The
        # guard is released in a finally so an exception in between cannot leave
        # it stuck on -- that would silently disable the Dock click for the rest
        # of the process's life.
        if self._opening_dashboard:
            return
        self._opening_dashboard = True
        try:
            self.open_dashboard()
        except Exception:  # noqa: BLE001 - never raise into an AppKit callback
            traceback.print_exc()
        finally:
            self._opening_dashboard = False

    # --- LAN peer discovery ------------------------------------------------

    def peer_tick(self, _sender=None):
        # Same guard as `tick`, for the same reason: rumps prints and swallows a
        # raise from a timer callback, so an unguarded failure here would leave
        # `:status` saying nothing about why peers stopped hearing from us.
        try:
            self._peer_tick()
        except Exception as exc:  # noqa: BLE001 - record it; a lost sweep is not fatal
            self.last_tick_error = type(exc).__name__
            traceback.print_exc()

    def _peer_tick(self):
        """Announce, heartbeat every known peer, and persist the record.

        Starts discovery on the first tick rather than in `__init__`: binding a
        socket and spawning a reader thread there would do both in every test that
        constructs this class, and doing it from a timer keeps launch itself free
        of any network work at all -- the requirement was that startup not block.
        """
        if not self.profiles.can_share():
            if self.peer_network is not None:
                self.peer_network.stop()
                self.peer_network = None
            return
        if self.peer_network is not None and not self.peer_network.alive():
            # The reader thread ended (its socket closed under it). Announcing
            # from a dead network would look like discovery still worked.
            self.peer_network.stop()
            self.peer_network = None
        if self.peer_network is None and not self._start_peer_network():
            return

        # Announce first, so a peer that has just come up learns about us in the
        # same sweep it would otherwise be probed in.
        self.peer_network.announce()
        # Every bucket, not just the live ones: a machine last seen yesterday is
        # exactly the one worth probing.
        self.peer_network.probe(self.peer_registry.addresses_to_probe())
        self._save_peer_record()

    def _read_peer_key(self):
        self.peer_error = None
        try:
            name = "NETDNS_PEER_KEY"
            key = self.credentials.get(name)
            if not key and getattr(self.credentials, "read_problem", lambda _: None)(name):
                self.peer_error = "Peer key unavailable"
            if key and len(key.strip()) < 32:
                self.peer_error = "Peer key must have at least 32 characters"
            if not key and self.config["peer_require_auth"]:
                self.peer_error = "Set a shared peer key in Credentials"
        except Exception:  # noqa: BLE001 - Keychain failure must disable discovery
            self.peer_error = "Peer key unavailable"
            key = None
        if key != self._peer_key or self.peer_error:
            self._peer_key = key
            if getattr(self, "peer_network", None):
                self.peer_network.stop()
                self.peer_network = None
            # A listener that was bound to the previous key can only update
            # its old registry. Persisted sightings cannot establish trust.
            self.peer_registry = PeerRegistry(
                self_id=self.instance_id,
                current_seconds=self.config["peer_current_seconds"],
                recent_seconds=self.config["peer_recent_seconds"],
            )
            self.fault_verdict = self._localize_due_at = None
            self._peers_dirty = True

    def _start_peer_network(self) -> bool:
        if self.peer_error:
            return False
        key = self.profiles.key
        network = PeerNetwork(
            registry=self.peer_registry,
            permitted=lambda address: self.profiles.permits_peer(key, address),
            host=socket_module.gethostname(),
            bind_port=self.config["peer_port"],
            status_fn=self._peer_status,
            # Looked up on the module rather than taken as a default argument, so
            # the tests can substitute loopback and never broadcast onto a real
            # network from a test run.
            broadcast_fn=peer_net.broadcast_addresses,
            on_change=self._mark_peers_dirty,
            state_fn=self._peer_state,
            shared_key=self._peer_key,
        )
        if not network.start():
            # Deliberately not fatal and not retried on a tighter loop: a monitor
            # that will not run because a discovery socket was busy has its
            # priorities backwards. The next tick tries again.
            print(
                f"[peers] discovery unavailable: {network.start_error}",
                file=sys.stderr,
                flush=True,
            )
            return False
        self.peer_network = network
        return True

    def _peer_status(self) -> str:
        """What we advertise about ourselves: the same three-state decision the
        menu bar shows, and nothing else.
        """
        flap_gate = self.state_machine.flap_gate
        return status_state(
            flap_gate.state, flap_gate.consecutive_failures, self.ping_stats["down"]
        )

    def _peer_state(self) -> dict:
        """What we tell peers about our own connectivity.

        Taken from the anti-flap gate's last probe rather than re-probed: a fresh
        probe seconds later can disagree with the one the gate acted on, and a peer
        would then be localizing a different event from the one we reported.
        """
        checked = getattr(self.state_machine, "observed_at", None)
        if getattr(self.state_machine, "monitor_error", None) or (
            checked is not None
            and time.time() - checked > max(60, 2 * self.config["poll_interval_seconds"])
        ):
            return {"external_reachable": None, "dns_ok": None}
        probe = getattr(self.state_machine, "last_probe", None) or {}
        return {
            "external_reachable": probe.get("external_reachable"),
            "dns_ok": probe.get("dns_ok"),
        }

    def _mark_peers_dirty(self):
        """Called from the listener thread -- so it only sets a flag. The record
        file is written and the window repainted from the main thread.
        """
        self._peers_dirty = True

    def _save_peer_record(self):
        save_record(self.peer_registry, self.config["peer_record_path"])
        self._peers_dirty = False
        self._peers_saved_at = time.monotonic()

    def _capture_tick(self, _sender=None, *, mark=False):
        try:
            # Process queued power events before accepting or starting work.
            previous_review = self.reliability.activity.freeze_review
            self.reliability.drain(self)
            activity = self.reliability.activity
            if mark:
                self._capture.mark(self)
            else:
                self._capture.tick(self)
            title = self._capture.status() or "I'm having a problem"
            if activity.freeze:
                title = "Working again" + (
                    f" · {self._capture.status()}" if self._capture.status() else ""
                )
            if getattr(self, "_freeze_shortcut", None):
                title += "   ⌃⌥⌘F"
            if self._stall_item.title != title:
                self._stall_item.title = title
            self._freeze_review_item._menuitem.setHidden_(not activity.current_freeze())
            if activity.freeze_review is not previous_review and self._dashboard:
                self.reliability.refresh(self, force=True)
        except Exception as exc:  # noqa: BLE001 - keep both timers and the menu usable
            self.last_tick_error = type(exc).__name__
            self.reliability.message = "Connectivity capture unavailable."

    def schedule_poll(self, _sender=None):
        """One outstanding poll, including any result awaiting UI delivery."""
        if self._poll_thread is not None:
            return

        def run():
            try:
                data = self._collect_poll()
            except Exception as exc:  # noqa: BLE001 - pass worker failures to the main-thread guard
                data = exc
            self._poll_results.put(("done", data))

        self._poll_started = time.monotonic()
        self._poll_thread = threading.Thread(target=run, name="incident-poll", daemon=True)
        try:
            self._poll_thread.start()
        except Exception as exc:  # noqa: BLE001 - thread startup must release the single-poll guard
            self._poll_thread = None
            self._poll_started = None
            self._complete_poll(exc)

    def _drain_polls(self):
        while True:
            try:
                kind, data = self._poll_results.get_nowait()
            except queue.Empty:
                return
            if kind == "profile":
                self._sync_poll_profile(data)
            elif kind == "incident":
                self._open_incident(*data)
                self._begin_localization()
            else:
                self._poll_thread = None
                self._poll_started = None
                self._complete_poll(data)

    def tick(self, _sender=None):
        """Synchronous entry point for a single check outside the timer."""
        try:
            data = self._collect_poll()
        except Exception as exc:  # noqa: BLE001 - share the timer's error handling with one-shot polls
            data = exc
        self._complete_poll(data)

    def _complete_poll(self, data):
        try:
            if isinstance(data, Exception):
                raise data
            self._last_poll_at = getattr(self.state_machine, "observed_at", None) or time.time()
            self._apply_poll(*data)
            had_failures = self._tick_failures > 0
            self._tick_failures = 0
            if had_failures:
                self._refresh_title()
        except Exception as exc:  # noqa: BLE001 - the rest of the tick must still run
            # Class name only: CLAUDE.md #4. The traceback still goes to stderr.
            self.last_tick_error = type(exc).__name__
            print(f"[monitor] poll failed ({self.last_tick_error})", file=sys.stderr)
            self._tick_failures += 1
            try:
                from netdnsmonitor.observations import marker

                self.reliability.activity.finish_notice_poll(self)

                self.reliability.activity.add(
                    self, marker(time.time(), "unknown", "Check unavailable")
                )
                # The recovery path must not raise either, or the guard has
                # merely moved the crash one frame out.
                if self._tick_failures >= self.config["failure_threshold"]:
                    # A probe that raises every run never reaches the flap gate,
                    # so the gate stays "healthy" and the title would say so for
                    # as long as the failure lasts. After the same number of
                    # consecutive failures that declares an incident, say that
                    # detection itself is not working.
                    self.title = "⚪ Net/DNS: check failing"
                else:
                    self.title = build_title(
                        self.state_machine.flap_gate.state, self.last_classification
                    )
            except Exception:  # noqa: BLE001
                self.title = "⚪ Net/DNS: check failed"

    def _collect_poll(self):
        machine = self.state_machine
        self.profiles.refresh()
        network = self.profiles.key
        if network != self._peer_profile:
            if isinstance(machine, StateMachine):
                machine.interrupt_observations(network_changed=True)
            # The gate can declare a new incident before the ladder returns.
            # Deliver the boundary first, even if that first probe raises.
            if self._poll_thread is None:
                self._sync_poll_profile(network)
            else:
                self._poll_results.put(("profile", network))
        if self._poll_thread is not None and isinstance(machine, StateMachine):
            machine.on_incident = lambda *data: self._poll_results.put(("incident", data))
        try:
            report = machine.tick()
        finally:
            if isinstance(machine, StateMachine):
                machine.on_incident = None
        probe = getattr(machine, "last_probe", {}) or {}
        same_network = self._peer_profile == self.profiles.key
        ping_age = time.time() - (self.ping_stats.get("at") or 0)
        metrics = (
            dict(self.ping_stats)
            if same_network and 0 <= ping_age <= 3 * self.config["ping_interval_seconds"]
            else {}
        )
        if (
            same_network
            and self.reliability.performance_key == self.profiles.key
            and self.reliability.performance_at
            and 0
            <= time.time() - self.reliability.performance_at
            <= max(60, 2 * self.config["poll_interval_seconds"])
        ):
            metrics.update(self.reliability.performance.get("metrics", {}))
        readings = (probe.get("external_reachable"), probe.get("dns_ok"))
        healthy = all(readings) if None not in readings else None
        listener = self.peer_network
        signed_peers = ()
        if (
            listener
            and getattr(listener, "authenticated", False)
            and self.profiles.key == self._peer_profile
        ):
            signed_peers = tuple(peer["id"] for peer in self.peer_registry.buckets()["current"])
        self.profiles.observe(healthy, metrics, signed_peers)
        report_path = error = failback = None
        if report is not None:
            try:
                report_path = save_report(report, self.config["reports_dir"])["markdown_path"]
            except Exception as exc:  # noqa: BLE001 - a failed save must not cost the alert
                error = f"report not saved: {type(exc).__name__}"
        elif self.failover is not None and self.capabilities.network_order_write:
            policy = getattr(machine, "policy", None)
            if (policy is None or policy.allow_failback()) and not getattr(
                machine, "monitor_error", None
            ):
                with getattr(machine, "lock", nullcontext()):
                    failback = self.failover.attempt_failback()
        snapshot = None
        if self.failover and (report is not None or failback is not None):
            try:
                snapshot = self.failover.snapshot()
            except Exception as exc:  # noqa: BLE001 - a status read cannot suppress the report
                snapshot = type(exc).__name__
        return report, report_path, error, failback, snapshot

    def _sync_poll_profile(self, network):
        """End the old observation on the main thread without declaring recovery."""
        if self._peer_profile == network:
            return
        if self.forensic.is_open:
            self.forensic.note(
                forensic_log.INTERRUPTED,
                "profile",
                reason="Network changed",
                result="Recovery unconfirmed on the previous network",
            )
            self.reliability.invalidate_summary()
        self._notice_id = self.last_classification = None
        self._last_poll_at = None
        self._last_flap_state = "healthy"
        self._confirm_ping = False
        self._ping_failures_this_episode = 0
        # Discard the old path's rolling loss and any outstanding heartbeat.
        self.reset_heartbeat()
        if self.peer_network is not None:
            self.peer_network.stop()
            self.peer_network = None
        self._peer_profile = network
        self.peer_registry = PeerRegistry(
            self_id=self.instance_id,
            current_seconds=self.config["peer_current_seconds"],
            recent_seconds=self.config["peer_recent_seconds"],
        )
        self.fault_verdict = self._localize_due_at = None

    def _apply_poll(self, report, report_path, error, failback, snapshot):
        self._sync_poll_profile(self.profiles.key)
        if error:
            self.last_tick_error = error
        if report is not None:
            self.last_classification = report["classification"]
            # None rather than the previous path: that file describes an earlier
            # incident, and the window shows this path beside this classification.
            self.last_report_path = report_path
            # Redact on the way out for the same reason escalation does: Slack
            # and email are off-machine, and the on-disk report is not.
            #
            # Redaction happens here, on the run loop, and only the finished
            # string crosses to the worker. The alternative -- handing the
            # report over and redacting there -- would put the one step that
            # must not be skipped on the far side of a thread boundary.
            text = redact(
                format_notification(report, report_path),
                self.config["sensitive_strings"],
            )
            self._send_notification(text)
            self._record_incident_forensics(report)
            self.reliability.activity.note_repair(self.profiles.key, report)
        if failback is not None:
            self.forensic.note(
                forensic_log.STEP, "manual", detail="Automatic failback", result=str(failback)
            )
        if snapshot is not None:
            self._paint_failover(snapshot)
        self._note_gate_recovery()
        self._refresh_title()
        self.reliability.poll(self)

    # --- forensic record ---------------------------------------------------

    def _record_incident_forensics(self, report: dict):
        """Fold a declared incident into the open episode.

        The state machine stays ignorant of forensics -- it returns a report and
        this translates it -- which keeps its orchestration logic testable
        without a recorder.
        """
        if not any(
            e.get("report_started_at") and e["report_started_at"] == report.get("started_at")
            for e in (self.forensic.episode or {}).get("events", [])
        ):
            self._begin_localization()
            self._open_incident(
                report.get("started_at"),
                report.get("classification", "unknown"),
                report.get("probe_results"),
            )
        for step in report.get("ladder_results") or []:
            self.forensic.note(
                forensic_log.STEP,
                "flap_gate",
                detail=step.get("name", "?"),
                reason=step.get("reason", ""),
                result=step.get("outcome", ""),
            )
        self.forensic.note(
            forensic_log.RECHECK,
            "flap_gate",
            reason="Re-probe after the ladder, so 'repaired' means something was measured",
            result=recheck_text(report.get("recheck_ok")),
        )
        escalation = report.get("escalation")
        if escalation:
            self.forensic.note(
                forensic_log.ESCALATION,
                "flap_gate",
                reason="The ladder ran and the recheck still failed",
                result=str(escalation.get("error") or "analysis received from Claude"),
            )

    def _episode_notice(self):
        if self._notice_id is None:
            from netdnsmonitor import notification_links

            self._notice_id = notification_links.identifier()
        return self._notice_id

    def _open_incident(self, started_at, classification, probe):
        self.last_classification = classification
        self.reliability.invalidate_summary()
        self.forensic.note(
            forensic_log.DOWN,
            "flap_gate",
            reason=(
                f"{self.config['failure_threshold']} consecutive failed probes; "
                f"classified as {classification}"
            ),
            detail=f"probe results: {probe}",
            result=f"{classification} incident declared",
            report_started_at=started_at,
        )
        self._capture_prior()
        # Only the confirmed edge can upgrade a ping warning to an outage.
        # Keep arbitrary hosts, diagnostic output and network names off the lock screen.
        dns = classification == "dns"
        self.reliability.activity.awaiting_poll = self._episode_notice()
        alert.notify(
            "Check DNS and VPN settings in Overview."
            if dns
            else "Check the active link and compare another device. See Overview for evidence.",
            title=alert.APP_NAME,
            subtitle="DNS checks failed" if dns else "Connection checks failed",
            identifier=self._episode_notice(),
        )

    def _capture_prior(self):
        episode = self.forensic.episode
        if episode is not None and "prior_measurements" not in episode:
            prior = []
            for sample in islice(reversed(self.history.samples), 12):
                # A legacy row has no binding. It must not match an explicitly
                # unidentified current session, even if both yield None.
                if "network" not in sample or sample["network"] != self.profiles.key:
                    break
                prior.append({key: value for key, value in sample.items() if key != "network"})
            episode["prior_measurements"] = prior[::-1]

    def _close_incident(self, *args, **kwargs):
        episode = self.forensic.episode
        self.forensic.note(forensic_log.UP, *args, **kwargs)
        if not episode or self.forensic.is_open:
            return
        self._localize_due_at = self.fault_verdict = None
        self.reliability.invalidate_summary()
        if self.config["recovery_notifications"]:
            duration = episode.get("duration_seconds")
            observed = f" after {max(0, round(duration))} seconds" if duration is not None else ""
            self._notify(
                "Connection recovered",
                f"Checks passed{observed}. See History for the observed timeline.",
            )
        self._notice_id = None

    def _network_is_up(self) -> bool:
        """Both detectors have to agree before an episode closes.

        A DNS incident can be declared while ICMP to the ping host still answers
        perfectly, so closing on ping recovery alone would leave a gate-opened
        episode open forever.
        """
        # The worker can already be checking another path while the previous
        # ping result is queued. A first failed poll also precludes recovery.
        gate = self.state_machine.flap_gate
        ping_episode = (self.forensic.episode or {}).get("trigger_detector") == "ping"
        return (
            self.profiles.key == self._peer_profile
            and not self.ping_stats["down"]
            and gate.state != "incident"
            and not (ping_episode and gate.consecutive_failures)
            and not getattr(self.state_machine, "monitor_error", None)
        )

    def _note_gate_recovery(self):
        """The gate clears an incident silently -- that transition produces no
        report at all (see status.py) -- so it has to be watched for here.
        """
        state = self.state_machine.flap_gate.state
        was = self._last_flap_state
        self._last_flap_state = state
        if (
            self.forensic.is_open
            and self._network_is_up()
            and (was == "incident" or self.forensic.episode.get("trigger_detector") == "ping")
        ):
            if was != "incident":
                # After wake, the empty heartbeat has down=False but no reply.
                if self.ping_stats.get("reply") is not True:
                    return
                self._close_incident(
                    "ping",
                    reason="Pings answered again and monitor readings resumed",
                    result="incident cleared",
                )
                return
            self._close_incident(
                "flap_gate",
                reason=f"{self.config['success_threshold']} consecutive healthy probes",
                result="incident cleared",
            )

    def resolution_tick(self, _sender=None):
        """Runs the resolution batch on a worker thread, not the run loop.

        `getaddrinfo` is not interruptible and the stall list only grows, so a
        batch can outlast its own 5-minute cadence. Running it inline here (as
        this did previously) would block the run loop -- and with it the 30s
        incident tick, which is the app's primary job. If the previous batch is
        still going, skip this cycle rather than piling threads up.

        The worker deliberately does not touch the title: AppKit status-item
        updates are not thread-safe. The next incident tick picks the findings
        up and repaints on the main thread.
        """
        if self._resolution_thread is not None and self._resolution_thread.is_alive():
            return
        self._resolution_thread = threading.Thread(
            target=self._run_resolution, name="resolution-batch", daemon=True
        )
        self._resolution_thread.start()

    def _run_resolution(self):
        try:
            # Single attribute rebind, so the main thread only ever observes
            # the old list or the new one -- never a partially built one.
            self.last_resolution_findings = self.resolution_job()
        except Exception as exc:  # noqa: BLE001 - a batch failure must surface, not die silently
            # A job that raises every cycle (an unwritable resolution_log_path,
            # say) leaves last_resolution_findings at its initial [] forever, and
            # _refresh_title then renders no resolution suffix -- the same as
            # "every domain resolved fine". The title still looks that way; this
            # is what puts the failure in `:status` instead. Class name only: an
            # exception message can carry a path or a URL.
            self.last_tick_error = f"resolution batch failed: {type(exc).__name__}"
            traceback.print_exc()

    def ping_tick(self, _sender=None):
        """Fold in whatever the last heartbeat produced, then start the next one.

        Draining first and pinging second means the display trails the ping by
        one cadence (~5s). That is the same trade resolution_tick already makes
        and it buys the thing that matters: the ping itself never runs on the run
        loop. A failed ping takes about 3 seconds to give up (measured against an
        unroutable address), so doing it inline here would wedge the UI and the
        other timers for most of every cycle for the entire length of an outage.

        Alerting and repainting therefore both happen here, on the main thread,
        because AppKit status-item and Dock updates are not thread-safe.
        """
        self._drain_ping_results()

        if self._ping_thread is not None and self._ping_thread.is_alive():
            # A ping that outran its cadence. Skip rather than stack threads.
            return
        self._ping_thread = threading.Thread(
            target=self._run_ping, name="ping-heartbeat", daemon=True
        )
        self._ping_thread.start()

    def reset_heartbeat(self):
        self.ping_monitor = PingMonitor(
            failure_threshold=self.config["ping_failure_threshold"],
            loss_window=self.config["ping_loss_window"],
            alert_repeat_seconds=self.config["ping_alert_repeat_seconds"],
        )
        self.throughput = ThroughputMeter()
        self.ping_stats = dict(NO_PING_YET)
        self._ping_results = queue.Queue()

    def _run_ping(self):
        # A pre-sleep attempt belongs to the old queue.
        results = self._ping_results
        try:
            result, counters = self.ping_job()
            results.put((result, counters, time.monotonic()))
        except Exception as exc:  # noqa: BLE001 - must surface, not kill the thread
            # ping_once and read_interface_counters both swallow their own
            # failures, so reaching here means something unforeseen. The next
            # ping_tick starts a fresh thread, so the heartbeat itself survives;
            # what this prevents is a silent gap -- no reading is queued, so the
            # menu bar keeps showing the last good one. No reading is invented:
            # a failed heartbeat job is not a measured outage.
            self.last_tick_error = f"ping heartbeat failed: {type(exc).__name__}"
            traceback.print_exc()

    def _drain_ping_results(self):
        """Main thread only. Every queued result is recorded in order, so the
        alert can't be missed; the last one drives what gets drawn.
        """
        drained = False
        while True:
            try:
                result, counters, at = self._ping_results.get_nowait()
            except queue.Empty:
                break
            drained = True
            was_down = self.ping_stats["down"]
            snapshot = self.ping_monitor.record(result, now=at)
            down_bps, up_bps = self.throughput.sample(counters, now=at)
            # Capture one identity snapshot. Missing context and an explicitly
            # unidentified session (such as the Store build) are distinct.
            profiles = getattr(self, "profiles", None)
            network = profiles.key if profiles is not None else None
            bound = profiles is not None and getattr(self, "_peer_profile", object()) == network
            self.ping_stats = {
                "network": network if bound else None,
                "reply": result.get("ok") if result.get("probed") is not False else None,
                "rtt_ms": snapshot["rtt_ms"],
                "loss_pct": snapshot["loss_pct"],
                "down_bps": down_bps,
                "up_bps": up_bps,
                "down": snapshot["down"],
                # Convert completion time, not queue drain time, to wall time
                # so delayed GUI consumption does not hide a stale reading.
                "at": time.time() - max(0.0, time.monotonic() - at),
            }
            host = heartbeat_label(self.config)
            if snapshot["down"]:
                self._ping_failures_this_episode = snapshot["consecutive_failures"]
            sample = self.history.record(
                completed_at=self.ping_stats["at"],
                rtt_ms=snapshot["rtt_ms"],
                loss_pct=snapshot["loss_pct"],
                down_bps=down_bps,
                up_bps=up_bps,
                down=snapshot["down"],
            )
            # This is in-memory context only. Never infer a scope for legacy samples.
            if bound:
                sample["network"] = network
            if snapshot["alert"]:
                # Confirm independently at the next UI drain. One busy poll
                # already supplies that confirmation and must not be duplicated.
                self._confirm_ping = self._poll_thread is None
                if self.state_machine.flap_gate.state != "incident":
                    alert.network_failed(
                        host, error=snapshot["error"], identifier=self._episode_notice()
                    )
                # Ask the peers while it is actually happening.
                self._begin_localization()
                self.forensic.note(
                    forensic_log.DOWN,
                    "ping",
                    reason=(
                        f"{snapshot['consecutive_failures']} consecutive failed ping(s) to "
                        f"{host}, threshold is {self.config['ping_failure_threshold']}"
                    ),
                    detail=f"ping {host}",
                    result=snapshot["error"] or "no reply",
                )
                self._capture_prior()
                self.reliability.invalidate_summary()
            elif was_down and not snapshot["down"]:
                alert.network_recovered(host)
                if self._network_is_up():
                    self._close_incident(
                        "ping",
                        reason="Pings answered again",
                        detail=f"ping {host}",
                        result=(
                            f"reply in {snapshot['rtt_ms']:.0f}ms after "
                            f"{self._ping_failures_this_episode} failed ping(s)"
                            if snapshot["rtt_ms"] is not None
                            else "reply received"
                        ),
                    )
                self._ping_failures_this_episode = 0

        if drained:
            self._refresh_title()

    def _refresh_dock_icon(self, state: str, rtt_ms, ping_down: bool):
        """Repaint the Dock tile, but not on every heartbeat.

        `setApplicationIconImage_` is synchronous and costs ~2 seconds per call
        (measured), on the main thread. Called every 5-second heartbeat -- which is
        what the round-trip number changing means -- that would block the run loop
        for a large fraction of every cycle and starve the other timers.

        So: a status change goes through immediately, because that is the urgent
        and rare case, and a change to the number alone waits for
        `dock_refresh_seconds`. dock_icon.set_dock_icon additionally skips
        identical content, so a quiet network costs nothing at all.
        """
        now = time.monotonic()
        status_changed = state != self._dock_state
        if not status_changed and now - self._dock_updated_at < self.config["dock_refresh_seconds"]:
            return
        set_dock_icon(state, rtt_ms=rtt_ms, ping_down=ping_down)
        self._dock_state = state
        self._dock_updated_at = now

    def _display_snapshot(self) -> tuple:
        """One read of everything the title, the Dock tile and `:status` show.

        Snapshot once. The resolution worker rebinds `last_resolution_findings`
        concurrently, and reading it three separate times (confirmed via `dis`)
        lets one batch's total splice with a newer batch's failure count --
        rendering e.g. "7/2 resolution fails". The rebind itself is atomic; a
        reader that reads three times is not. `ping_stats` is only rebound on
        this thread, but one read keeps the title and the Dock tile describing
        the same moment.

        `.get("resolved")`, not `["resolved"]`: a finding without the key is a
        failure to count, not a KeyError to raise into the ping drain.
        """
        findings = self.last_resolution_findings
        resolution_failed = resolution_total = None
        if findings:
            resolution_total = len(findings)
            # An abandoned lookup (the batch deadline ran out) is not a failure.
            resolution_failed, _not_probed = resolution_counts(findings)

        ping = self.ping_stats
        ping_down = ping["down"]
        stats = format_stats(
            rtt_ms=ping["rtt_ms"],
            loss_pct=ping["loss_pct"],
            down_bps=ping["down_bps"],
            up_bps=ping["up_bps"],
            ping_down=ping_down,
        )
        return (
            resolution_failed,
            resolution_total,
            ping,
            ping_down,
            stats,
            self.state_machine.flap_gate,
        )

    def _refresh_title(self):
        if getattr(self, "_tick_failures", 0) >= self.config["failure_threshold"]:
            self.title = "⚪ Net/DNS: check failing"
            return
        if getattr(self.state_machine, "monitor_error", None):
            self.title = "⚪ Net/DNS: " + self.state_machine.monitor_error
            return
        resolution_failed, resolution_total, ping, ping_down, stats, flap_gate = (
            self._display_snapshot()
        )
        self.title = build_title(
            flap_gate.state,
            self.last_classification,
            flap_gate.consecutive_failures,
            resolution_failed,
            resolution_total,
            stats=stats,
            ping_down=ping_down,
        )
        issues = self.reliability.activity.menu_issues(self)
        if issues:
            probe = self.state_machine.last_probe or {}
            if (
                flap_gate.state == "healthy"
                and not flap_gate.consecutive_failures
                and not ping_down
                and not resolution_failed
                and not probe.get("dns_notice")
                and probe.get("external_reachable") is True
                and probe.get("dns_ok") is True
                and self._last_poll_at
                and 0
                <= time.time() - self._last_poll_at
                <= max(60, 2 * self.config["poll_interval_seconds"])
            ):
                self.title = f"{stats} 🟡 Internet OK"
            self.title += f" · {issues} app issue" + ("s" if issues > 1 else "")
        if self.config.get("menu_sparkline"):
            from netdnsmonitor.replay import sparkline

            self.title += sparkline(list(self.history.samples))
        self._refresh_dock_icon(
            status_state(flap_gate.state, flap_gate.consecutive_failures, ping_down),
            ping["rtt_ms"],
            ping_down,
        )

    # --- peer-assisted fault localization ----------------------------------

    def _begin_localization(self):
        """An outage just started: ask every known peer, right now.

        Deliberately not waiting for the 5-minute sweep. The whole value of a peer
        here is what it sees *during* the outage; a reading from four minutes ago
        answers a different question.

        The verdict is computed a few seconds later rather than immediately,
        because pongs arrive asynchronously on the listener thread -- see
        _finish_localization_if_due.
        """
        if not self.profiles.can_share() or self.peer_network is None:
            return
        if not self.peer_network.alive():
            # No listener to hear the pongs, so a verdict computed later would
            # read every peer as silent. peer_tick rebuilds the network.
            return
        try:
            self.peer_network.probe(self.peer_registry.addresses_to_probe())
        except Exception as exc:  # noqa: BLE001 - peer failures must not lose an incident
            self.peer_error = f"Comparison unavailable ({type(exc).__name__})"
            return
        self._localize_due_at = time.monotonic() + self.config["peer_probe_wait_seconds"]

    def _finish_localization_if_due(self):
        """Main thread. Compute and record the verdict once pongs have had time to
        arrive.
        """
        if self._localize_due_at is None or time.monotonic() < self._localize_due_at:
            return
        self._localize_due_at = None

        probe = self._peer_state()
        # A fresh window rather than the `current` bucket: mid-outage the question
        # is whether a peer answered in the last few seconds, and a peer last heard
        # from nine minutes ago is still `current` while telling you nothing.
        fresh = max(self.config["peer_probe_wait_seconds"] * 3, 15)
        verdict = localize(
            our_external_reachable=probe.get("external_reachable"),
            our_dns_ok=probe.get("dns_ok"),
            peers=self.peer_registry.localization_view(fresh_seconds=fresh),
        )
        if not getattr(self.peer_network, "authenticated", False):
            verdict["confidence"] = "low"
            verdict["reason"] += " Peer messages were unsigned."
        self.fault_verdict = verdict
        self._verdict_at = time.monotonic()
        self.forensic.note(
            forensic_log.OBSERVATION,
            "peers",
            detail=f"fault localization: {verdict['summary']}",
            reason=verdict["reason"],
            result=f"{verdict['verdict']} (confidence {verdict['confidence']}); "
            f"evidence {verdict['evidence']}",
        )

    # --- dashboard window --------------------------------------------------

    # --- system log viewer -------------------------------------------------

    def log_tick(self, _sender=None):
        """Fold in the last read, then start the next. Same shape as ping_tick.

        `log show` is a subprocess that measured 1.4s for a 1-minute window, so it
        cannot run on the run loop -- that would stall the 5-second heartbeat and
        the window for the duration of every poll.

        `ui_tick` drains the same queue every second, which is what actually gets a
        finished read on screen promptly; draining here as well keeps this method
        correct on its own terms if the UI timer is ever not the faster of the two.
        """
        self._drain_log_results()
        self._start_log_read(self.config["log_view_poll_window"])

    def _start_log_read(self, window: str, announce: bool = True) -> bool:
        """Kick a read on a worker thread, unless one is already running.

        Returns whether a read was actually started. Callers that announce a re-read
        have to check: this returns early when the viewer is switched off, and while
        a previous read is still running, and the buttons used to print "re-reading
        the last 1m" regardless -- so with `log_view_enabled: false` the controls
        claimed work that would never happen.

        Skipping rather than queueing, the same choice the ping and resolution
        workers make: a read that outran its cadence means the machine is busy,
        and stacking threads is the wrong response to that.

        `announce=False` for the launch backfill. Everything it returns is up to
        `log_view_backfill_window` old, so reporting it as new would be a lie in
        three places at once: the results pane would open with a burst of "new"
        errors from a quarter of an hour ago, the Monitor row would credit them to
        "reported since launch" when nothing was reported, and with
        `open_dashboard_at_launch: false` the count would climb while
        `_append_output` no-ops into a window that does not exist. History, not
        news.
        """
        if not self._log_view_enabled():
            return False
        if self._log_thread is not None and self._log_thread.is_alive():
            return False
        self._log_thread = threading.Thread(
            target=self._run_log_read,
            args=(window, announce),
            name="system-log-read",
            daemon=True,
        )
        self._log_thread.start()
        return True

    def _run_log_read(self, window: str, announce: bool = True):
        """Worker thread. Reads, parses, and hands the result over -- it touches
        neither the buffer nor any view, because both belong to the main thread.
        """
        try:
            result = dict(self.log_reader(window, self.log_errors_only))
            result["announce"] = announce
            self._log_results.put(result)
        except Exception:  # noqa: BLE001 - a failed read must not kill the poller
            # make_log_reader already turns every expected failure into an error
            # string, so reaching here is something unforeseen. Without this the
            # thread dies silently and the pane freezes at its last contents while
            # looking perfectly normal.
            traceback.print_exc()

    def _drain_log_results(self):
        """Main thread: store what is new, and report the new errors."""
        while True:
            try:
                result = self._log_results.get_nowait()
            except queue.Empty:
                return
            self.log_error = result["error"]
            added = self.log_buffer.add(result["entries"])
            # Stored either way -- the pane shows the backfill. Only the reporting
            # is suppressed; see _start_log_read.
            if result.get("announce", True):
                self._announce_new_log_errors(added)

    def _announce_new_log_errors(self, added: list):
        """Report new network errors from the system log without being asked.

        This is the automatic half of the feature, and the reason it exists: a log
        pane only helps someone already looking at it, and the point of a monitor
        is that nobody is. So new error and fault lines are also echoed into the
        results pane on the left, counted for the Monitor section, and -- while an
        outage episode is open -- written into that episode, so the forensic record
        includes what the OS itself said at the time rather than only what this app
        measured.

        Capped by `log_view_announce_limit`. The cap is on the announcement only;
        everything still lands in the log pane. Without it, one repeating message
        would push every manual troubleshooting result out of the results pane.
        """
        noise = tuple(self.config["log_view_noise_patterns"] or ())
        errors = [
            entry
            for entry in added
            if system_log.is_error(entry) and not system_log.is_noise(entry, noise)
        ]
        if not errors:
            return
        self.new_log_errors += len(errors)

        rows = system_log.coalesce(errors)
        limit = max(0, int(self.config["log_view_announce_limit"]))
        shown = rows[:limit]
        lines = [f"\n>>> system log: {len(errors)} new network error line(s)"]
        lines.extend("    " + system_log.format_entry(row) for row in shown)
        if len(rows) > len(shown):
            lines.append(f"    ...and {len(rows) - len(shown)} more -- see the log pane")
        self._append_output("\n".join(lines) + "\n")

        if self.forensic.is_open:
            # `rows`, not `shown`: log_view_announce_limit caps how much is printed
            # into the results pane, and an episode write-up that silently kept 3 of
            # 12 error lines would be evidence with a hole in it -- the "...and N
            # more" note goes to the pane, not to the episode.
            for row in rows:
                self.forensic.note(
                    forensic_log.OBSERVATION,
                    "system_log",
                    reason="macOS logged a network error while this episode was open",
                    # Truncated: a folded multi-line framework message can run to
                    # thousands of characters, and this lands in a markdown table.
                    detail=f"{row.get('process') or '?'}: {row.get('message', '')[:200]}",
                    result=f"{row.get('count', 1)}x, most recently {row.get('time', '')}",
                )

    def _refresh_log_pane(self, force: bool = False):
        """Re-filter and repaint the pane, from the search box's current contents.

        The box is read every refresh rather than mirrored onto this object, so the
        pane cannot disagree with what is typed in it. Both views are only pushed
        when their text changed -- `setString_` resets scroll position.
        """
        if self._dashboard is None:
            return
        # No pane to paint in a build that cannot read the log (the window leaves
        # the column out), so skip the filter pass that would feed it.
        if not self.capabilities.unified_log:
            return
        # Same guard as _refresh_dashboard: LogBuffer.view() is a full filter-and-coalesce
        # pass over up to log_view_max_entries, and it was running once a second for a
        # hidden window.
        if not force and not self._dashboard.is_visible():
            return
        if (
            not force
            and self.config.get("low_power_mode")
            and getattr(self._dashboard, "current_page", None) in ("overview", "history")
        ):
            return
        query = self._dashboard.search_query()
        state = (
            self.log_buffer.revision,
            self.config["log_view_enabled"],
            query,
            self.log_errors_only,
            self.log_error,
            tuple(self.config["log_view_noise_patterns"] or ()),
            self.config["log_view_row_limit"],
        )
        if not force and state == getattr(self, "_log_pane_state", None):
            return
        view = self.log_buffer.view(
            query=query,
            errors_only=self.log_errors_only,
            noise_patterns=self.config["log_view_noise_patterns"] or (),
            limit=self.config["log_view_row_limit"],
        )
        text = view["text"] or self._empty_log_pane_text(query)
        if text != self._log_pane_text:
            self._log_pane_text = text
            self._dashboard.set_log(text)
        status = system_log.summarize(
            total=view["total"],
            shown=view["shown"],
            errors=view["errors"],
            query=query,
            error=self.log_error,
            captured=view["captured"],
        )
        if status != self._log_status_text:
            self._log_status_text = status
            self._dashboard.set_log_status(status)
        self._log_pane_state = state

    def _empty_log_pane_text(self, query: str) -> str:
        """Say which kind of empty this is.

        A blank pane otherwise means all of "the log is quiet", "your search
        matched nothing", "the viewer is switched off", and "the read failed" --
        and only some of those say anything about the network.
        """
        if not self.capabilities.unified_log:
            return self._log_unavailable_text() + "\n"
        if not self.config["log_view_enabled"]:
            return "The system log viewer is switched off (log_view_enabled).\n"
        if self.log_error:
            return self.log_error + "\n"
        if query.strip():
            return f"Nothing in the captured log matches {query.strip()!r}.\n"
        captured = len(self.log_buffer.entries())
        if captured:
            # Captured, then filtered away. Distinguished from a silent log because
            # this is the state that most resembles a healthy network and least is:
            # entries exist, and every one of them was suppressed.
            return (
                f"{captured} entries captured, all of them filtered out.\n"
                "Every one matched log_view_noise_patterns"
                + (" or is below error level.\n" if self.log_errors_only else ".\n")
            )
        if self.log_errors_only:
            return (
                "No network errors or faults in the system log yet.\n"
                'Use "Errors only" to switch to every network log entry.\n'
            )
        return "No network entries captured from the system log yet.\n"

    def _log_view_enabled(self) -> bool:
        """The config switch, and whether this build may read the log at all.

        Both, every time: the config value can say True in a build whose sandbox
        refuses `log show`, and that refusal is not a network fault to report.
        """
        return bool(self.config["log_view_enabled"]) and self.capabilities.unified_log

    def _log_unavailable_text(self) -> str:
        return distribution.unavailable("unified_log", "reading the system log")

    def _log_level_title(self) -> str:
        return "Errors only" if self.log_errors_only else "All levels"

    def _log_read_refused_reason(self) -> str:
        """Why `_start_log_read` declined, in words, so a control never claims work
        it did not do.
        """
        if not self.capabilities.unified_log:
            return self._log_unavailable_text() + "\n"
        if not self.config["log_view_enabled"]:
            return "The system log viewer is switched off (log_view_enabled).\n"
        return "A read is already in flight; this one was skipped.\n"

    def _toggle_log_level(self):
        """Switch between errors-and-faults and every network entry.

        Re-reads rather than just re-filtering: the level is part of the predicate,
        so entries at other levels were never fetched and are not in the buffer to
        filter. The re-read covers the poll window only, so the pane fills forward
        from now rather than retroactively.
        """
        self.log_errors_only = not self.log_errors_only
        if self._dashboard is not None:
            self._dashboard.set_log_level_title(self._log_level_title())
        window = self.config["log_view_poll_window"]
        if not self._start_log_read(window):
            # The filter flipped, but nothing was re-read -- say so rather than
            # describing a read that did not happen.
            self._append_output(
                f"System log filter is now {self._log_level_title().lower()}. "
                + self._log_read_refused_reason()
            )
            return
        if self.log_errors_only:
            self._append_output(
                f"System log: errors and faults only, re-reading the last {window}.\n"
            )
        else:
            self._append_output(
                f"System log: all network levels, re-reading the last {window}. This is "
                "noisy -- measured at roughly 6,000 entries a minute on this machine, so "
                "older entries will be dropped as the buffer fills.\n"
            )

    # --- elevated permissions ----------------------------------------------

    def _refresh_privilege_status(self):
        """Re-probe what is granted, on a worker thread.

        Three subprocesses (`sudo -n -k -l`, `ifconfig -l`, `route get default`), so
        not on the run loop, and cached rather than repeated -- the window repaints
        every second.

        Called at launch and again whenever the window is opened. Not only after a
        Grant or Revoke click: the sudoers file this app writes tells its reader
        "Delete this file to withdraw the grant", so the privilege can disappear
        without this app being involved at all, and a status cached from launch would
        keep claiming it for the rest of the session.
        """
        if not self.capabilities.privileged_repairs:
            # A build that may never use root has nothing to find out, and the
            # probe itself runs `sudo -n -l`.
            return
        if self._privilege_status_thread is not None and self._privilege_status_thread.is_alive():
            return
        if self._privilege_thread is not None and self._privilege_thread.is_alive():
            # A grant or revoke is in flight. Both re-probe when they finish, so nothing is
            # lost by skipping -- and racing them is worse than skipping: authenticating at
            # the macOS dialog makes this app frontmost, which fires the activation observer,
            # which opens the dashboard, which starts a probe. That probe reads sudo before
            # the privileged script's `mv` has landed the file, and whichever of the two
            # finishes last wins the queue. The result was a results pane reading "Granted."
            # above a Permissions section reading "not granted".
            return
        self._privilege_status_thread = threading.Thread(
            target=self._run_privilege_status,
            # Capture the injected providers before scheduling. A delayed worker
            # must not switch to different providers after its caller returns.
            args=(
                privileges.granted_commands_now,
                privileges.dhcp_interfaces,
                privileges.primary_interface,
                getattr(self, "_privilege_generation", 0),
            ),
            name="privilege-status",
            daemon=True,
        )
        self._privilege_status_thread.start()

    def _privilege_failure(self, verb: str) -> dict:
        """A grant or revoke that raised: keep the status as it was and say so."""
        return {
            "granted": self.privileges_granted,
            "interfaces": self.dhcp_interfaces,
            "message": f"{verb} raised; see the app log for the traceback.",
        }

    def _run_privilege_status(
        self,
        granted_commands_fn: Optional[Callable] = None,
        interfaces_fn: Optional[Callable] = None,
        primary_interface_fn: Optional[Callable] = None,
        generation: Optional[int] = None,
    ):
        if generation is None:
            generation = getattr(self, "_privilege_generation", 0)
        try:
            granted_commands = (granted_commands_fn or privileges.granted_commands_now)()
            self._privilege_results.put(
                {
                    # covers, not exact-line membership: a blanket NOPASSWD: ALL
                    # permits the restart, and the window said "not granted".
                    "granted": privileges.covers(granted_commands, privileges.MDNS_HUP),
                    "file_rule_listed": privileges.own_rule_listed(granted_commands),
                    "interfaces": (interfaces_fn or privileges.dhcp_interfaces)(),
                    "granted_interfaces": privileges.granted_interfaces_from(granted_commands),
                    "primary": (primary_interface_fn or privileges.primary_interface)(),
                    "probed": True,
                    "generation": generation,
                }
            )
        except Exception:  # noqa: BLE001 - a status probe must not kill anything
            traceback.print_exc()

    def _drain_privilege_results(self):
        """Main thread: adopt the new status and print whatever it had to say.

        The message is only present for a grant or revoke -- the launch-time probe
        has nothing to report, and announcing "not granted" unprompted at every
        login would be nagging.
        """
        while True:
            try:
                result = self._privilege_results.get_nowait()
            except queue.Empty:
                return
            if result.get("generation", getattr(self, "_privilege_generation", 0)) != getattr(
                self, "_privilege_generation", 0
            ):
                continue
            self.privileges_granted = result["granted"]
            self.dhcp_interfaces = result["interfaces"]
            # Absent from a grant/revoke result, which has no reason to re-probe the
            # routing table; keep the last known answer rather than blanking it.
            self.primary_dhcp_interface = result.get("primary", self.primary_dhcp_interface)
            self.granted_interfaces = result.get("granted_interfaces", self.granted_interfaces)
            self.privileges_file_rule_listed = result.get(
                "file_rule_listed", self.privileges_file_rule_listed
            )
            self.privileges_probed = self.privileges_probed or result.get("probed", False)
            if result.get("message"):
                self._append_output(result["message"] + "\n")

    def _grant_privileges(self):
        """Explain first, then ask macOS for authorisation, on a worker thread.

        The explanation is printed before the prompt appears rather than after,
        because afterwards is too late to decline. The prompt itself waits for a
        human, which is precisely why this cannot run on the run loop -- it would
        freeze the window and every timer until someone typed a password.
        """
        if self._privilege_thread is not None and self._privilege_thread.is_alive():
            self._append_output("Still working on the previous permission change.\n")
            return

        # Refused, not approximated, until the launch probe has answered.
        #
        # `self.dhcp_interfaces` is empty until then, and an earlier version went
        # ahead and printed `explanation([])` -- which lists only the mDNSResponder
        # command -- while the worker re-enumerated and installed the ipconfig rules
        # as well. That has someone authenticating at the macOS dialog for a grant
        # strictly larger than the one they were shown, in the one place where
        # "disclosure precedes the point of no return" is the whole safety property.
        # A short wait is a much smaller cost than an incomplete consent list.
        #
        # It cannot deadlock: the probe is kicked off in launch_tick and takes at
        # most three 5s subprocesses.
        if not self.privileges_probed:
            self._refresh_privilege_status()
            self._append_output(
                "Still working out which interfaces to authorise -- try again in a "
                "moment, so the list you approve is the list that gets installed.\n"
            )
            return

        if self.dhcp_interfaces is None:
            # The interface probe failed. Granting [] would be refused as "no
            # Ethernet or Wi-Fi interface found", which blames the hardware for a
            # failed `ifconfig -l`.
            self._refresh_privilege_status()
            self._append_output(
                "Could not list this Mac's network interfaces, so there is nothing "
                "safe to authorise yet -- try again in a moment.\n"
            )
            return
        interfaces = list(self.dhcp_interfaces)
        self._append_output("\n" + privileges.explanation(interfaces) + "\n")
        self._privilege_generation = getattr(self, "_privilege_generation", 0) + 1
        self._privilege_thread = threading.Thread(
            target=self._run_grant,
            args=(interfaces,),
            name="privilege-grant",
            daemon=True,
        )
        self._privilege_thread.start()

    def _run_grant(self, interfaces: list):
        try:
            # Exactly the list that was shown and consented to -- no re-enumeration
            # here. Re-enumerating was how the installed grant could end up larger
            # than the one printed; _grant_privileges now refuses to prompt until it
            # has a real list instead.
            # The account this process runs as. getpass.getuser() reads LOGNAME
            # and USER first, so an inherited environment could name someone else
            # in a rule that grants root commands.
            outcome = privileges.grant(pwd.getpwuid(os.getuid()).pw_name, interfaces)
            granted_commands = privileges.granted_commands_now()
            message = outcome["message"]
            if outcome.get("ok") and not (
                privileges.covers(granted_commands, privileges.MDNS_HUP)
                or privileges.own_rule_listed(granted_commands)
            ):
                # privileges.grant reports that the file was installed. Whether
                # sudo honours it is a separate fact, read back from the listing.
                message = (
                    "The file was written, but sudo does not list this app's rule, "
                    "so nothing is granted."
                )
            self._privilege_results.put(
                {
                    "granted": privileges.covers(granted_commands, privileges.MDNS_HUP),
                    "file_rule_listed": privileges.own_rule_listed(granted_commands),
                    "interfaces": privileges.dhcp_interfaces(),
                    "granted_interfaces": privileges.granted_interfaces_from(granted_commands),
                    "message": message,
                }
            )
        except Exception:  # noqa: BLE001 - never raise out of a worker
            traceback.print_exc()
            self._privilege_results.put(self._privilege_failure("Granting"))

    def _revoke_privileges(self):
        if self._privilege_thread is not None and self._privilege_thread.is_alive():
            self._append_output("Still working on the previous permission change.\n")
            return
        self._privilege_generation = getattr(self, "_privilege_generation", 0) + 1
        self._privilege_thread = threading.Thread(
            target=self._run_revoke, name="privilege-revoke", daemon=True
        )
        self._privilege_thread.start()

    def _run_revoke(self):
        try:
            outcome = privileges.revoke()
            granted_commands = privileges.granted_commands_now()
            self._privilege_results.put(
                {
                    "granted": privileges.covers(granted_commands, privileges.MDNS_HUP),
                    "file_rule_listed": privileges.own_rule_listed(granted_commands),
                    "interfaces": self.dhcp_interfaces,
                    "granted_interfaces": privileges.granted_interfaces_from(granted_commands),
                    "message": outcome["message"],
                }
            )
        except Exception:  # noqa: BLE001 - never raise out of a worker
            traceback.print_exc()
            self._privilege_results.put(self._privilege_failure("Revoking"))

    def ui_tick(self, _sender=None):
        # Same guard as `tick`: rumps prints and swallows a raise from a timer
        # callback and the timer keeps firing, so a repaint that failed every
        # second would fail silently every second. Recording it is what lets
        # `:status` say why the window stopped updating.
        try:
            self._ui_tick()
        except Exception as exc:  # noqa: BLE001 - record it; a lost repaint is not fatal
            self.last_tick_error = type(exc).__name__
            traceback.print_exc()

    def _ui_tick(self):
        """Repaint the window and collect any finished troubleshooting step.

        Its own timer, at 1s, rather than riding the 5s heartbeat: a button whose
        result appears up to five seconds later feels broken. While the window is
        closed this costs a queue poll and a string comparison.
        """
        self._drain_polls()
        self._capture_tick()
        if getattr(self, "_confirm_ping", False):
            self._confirm_ping = False
            if self.ping_stats["down"] and self.reliability.activity.awake:
                self.schedule_poll()
        self._drain_action_results()
        self._drain_log_results()
        self._drain_privilege_results()
        self._drain_router_results()
        self._finish_localization_if_due()
        if self.fault_verdict and time.monotonic() - getattr(self, "_verdict_at", 0) > max(
            15, self.config["peer_probe_wait_seconds"] * 3
        ):
            self.fault_verdict = None
        self._refresh_mini()
        if self._peers_dirty and (
            self._peers_saved_at is None
            or time.monotonic() - self._peers_saved_at >= PEER_SAVE_MIN_INTERVAL_SECONDS
        ):
            # A peer was heard from on the listener thread. Persisting from here
            # keeps all file writing on the main thread. Throttled: every peer message
            # marks the registry dirty, and this runs every second.
            self._save_peer_record()
        self._refresh_dashboard()
        self._refresh_log_pane()
        if self._settings is not None and self._settings.window.isVisible():
            self._settings.set_service_status(service_alerts.availability(self))

    def dashboard_actions(self) -> list:
        """The troubleshooting grid for this build: ALL_ACTIONS minus what it lacks.

        A button the sandbox forbids could only ever print
        `distribution.unavailable(...)`, and App Review reads an "arbitrary
        shell" button as the feature itself. handle_dashboard_action keeps its
        gate regardless, so any other path to a gated action still gets the text.
        """
        hidden = {
            action_id
            for action_id, (feature, _what) in GATED_DASHBOARD_ACTIONS.items()
            if not getattr(self.capabilities, feature)
        }
        actions = [action for action in ALL_ACTIONS if action[1] not in hidden]
        known = {action[1] for action in actions}
        # Repair scripts from the editor's store (shipped and the user's own)
        # appear under Repairs without being listed here by hand.
        for info in self._repair_scripts():
            if info.name not in known:
                actions.append((f"{info.name} (changes system state)", info.name, "repair"))
        return actions

    def _repair_scripts(self) -> list:
        """Valid, enabled repair-kind scripts. Never raises; the grid must still draw."""
        store = getattr(self, "remediation_store", None)
        if store is None or not store.editable or not self.capabilities.privileged_repairs:
            return []
        try:
            return [i for i in store.list_scripts() if i.kind == "repair" and i.valid and i.enabled]
        except Exception:  # noqa: BLE001 - an unreadable scripts folder costs the extras only
            return []

    def _ensure_dashboard(self) -> DashboardWindow:
        if self._dashboard is None:
            # Retained on the instance. An NSWindow with no strong Python
            # reference is collected out from under AppKit, which looks exactly
            # like the window never opening.
            self._dashboard = DashboardWindow(
                on_action=self.handle_dashboard_action,
                actions=self.dashboard_actions(),
                log_column=self.capabilities.unified_log,
            )
        return self._dashboard

    def open_dashboard(self, _sender=None, activate: bool = True):
        dashboard = self._ensure_dashboard()
        self._refresh_dashboard(force=True)
        # The level button ships with a title from the LOG_ACTIONS table; this is
        # what makes it agree with the filter actually in force, which may have come
        # from config rather than from a click.
        dashboard.set_log_level_title(self._log_level_title())
        self._refresh_log_pane(force=True)
        # Cheap (it self-skips while a probe is running) and necessary: the grant can
        # be withdrawn with `sudo rm`, which is what the file itself suggests, and a
        # status cached at launch would keep claiming it all session.
        self._refresh_privilege_status()
        dashboard.show(activate=activate)

    def _settings_supervised(self) -> bool:
        """A login item or a stale service plist does not guarantee a relaunch."""
        if (
            self.capabilities.is_app_store
            or os.environ.get("XPC_SERVICE_NAME") != SERVICE_AGENT_LABEL
            or not _service_supervision_enabled()
        ):
            return False
        try:
            from Foundation import NSBundle

            with open(login_agent_path(SERVICE_AGENT_LABEL), "rb") as stream:
                agent = plistlib.load(stream)
            flag = str(_service_support_dir() / "supervise.enabled")
            return (
                agent["Label"] == SERVICE_AGENT_LABEL
                and agent["KeepAlive"]["PathState"][flag] is True
                and os.path.samefile(
                    agent["ProgramArguments"][0], NSBundle.mainBundle().executablePath()
                )
            )
        except Exception:  # noqa: BLE001 - do not offer a restart for unreadable service metadata
            return False

    def _settings_restart_hint(self) -> str:
        return SERVICE_RESTART_HINT if self._settings_supervised() else STORE_RESTART_HINT

    def _restart_for_settings(self, expected: dict) -> str:
        """Quit gracefully only when this instance is supervised and can safely stop."""
        if not self._settings_supervised():
            return STORE_RESTART_HINT
        if not self.choice_prompt(
            "Restart and apply saved settings?",
            "Monitoring pauses briefly. The existing login service should reopen the app. "
            "Save other work first. A staged update may install when the app quits.",
            "Restart",
            "Cancel",
        ):
            return "Restart cancelled. Saved changes are still pending."
        if not self._settings_supervised():
            return STORE_RESTART_HINT
        if (
            self.state_machine.flap_gate.state == "incident"
            or self._poll_thread is not None
            or self.reliability.running
            or self._capture.status()
            or any(t and t.is_alive() for t in (self._action_thread, self._privilege_thread))
            or any(control and control._busy for control in (self.console, self.remediation_window))
        ):
            return "Wait for the incident or running task to finish before restarting."
        editor = self.remediation_window
        if editor and editor.session.has_unsaved_changes(
            editor.current, editor._editor_text(), editor._loaded_text
        ):
            return "Save the edited remediation script before restarting."
        if self._load_config(self.config_path) != expected:
            return "The saved settings changed. Reload and review them before restarting."
        rumps.quit_application()
        return "Restart requested."

    def settings_app_state(self) -> dict:
        """What the Settings window's checkboxes should show, read from the system."""
        consent = self.consent.granted() if self.consent is not None else False
        return {
            "app_toggle_login": login_item_enabled()
            if self.capabilities.launch_agent_login_item
            else False,
            "app_toggle_claude": consent,
            "service_alert_status": service_alerts.availability(self),
        }

    def handle_settings_action(self, action_id: str) -> None:
        """A control in the Settings window's app-options row was used.

        The same methods the menu bar calls, so there is one behaviour for each
        option whichever surface it is changed from.
        """
        if action_id == "app_toggle_login":
            self.toggle_login(SimpleNamespace(state=None))
        elif action_id == "app_toggle_claude":
            if self.consent is not None and self.consent.granted():
                self.withdraw_claude_permission()
            else:
                self.allow_claude_diagnosis()
        elif action_id == "cred_remove":
            self.remove_credentials()
        elif action_id.startswith("cred_"):
            self.set_credential(action_id[len("cred_") :])
        else:
            self.handle_dashboard_action(action_id)
        if self._settings is not None:
            self._settings.set_app_state(self.settings_app_state())

    def hidden_setting_keys(self) -> frozenset:
        """Settings whose feature this build cannot run, so the window omits them.

        A switch that cannot take effect (the router needs `capabilities.router`
        at launch, so a restart does not enable it either) is a promise the app
        cannot keep. Derived from the field list, so a field added later under one
        of these prefixes is hidden without touching this.
        """
        caps = self.capabilities
        hidden: set = set()
        for key, _label, _kind in SETTINGS_FIELDS:
            router = key.startswith("router_") or key in ROUTER_SETTING_KEYS
            if (
                (router and not caps.router)
                or (
                    key in {"automatic_updates", "local_ai_model", "profile_label"}
                    and caps.is_app_store
                )
                or (
                    key
                    in {
                        "maintenance_window",
                        "repair_budget",
                        "repair_cooldown_seconds",
                        "recovery_mode",
                    }
                    and not caps.network_order_write
                )
                or (key.startswith("failover_") and not caps.network_order_write)
                or (key.startswith("log_view_") and not caps.unified_log)
                or (key == "auto_open_console" and not caps.shell_console)
                or (key in REMEDIATION_SETTING_KEYS and not caps.remediation_editor)
                or (key.startswith("fleet_") and not caps.fleet_reporting)
            ):
                hidden.add(key)
        return frozenset(hidden)

    def open_settings(self):
        if self._settings is not None and self._settings.has_edits():
            self._settings.set_app_state(self.settings_app_state())
            self._settings.show()
            self._settings.set_status("Unsaved edits kept. Save to apply or Reload to discard.")
            return
        if self._settings is None:
            supervised = self._settings_supervised()
            options = {
                "config_path_display": self.config_path,
                "restart_hint": SERVICE_RESTART_HINT if supervised else STORE_RESTART_HINT,
                "running_config": self.config,
                "store_build": self.capabilities.is_app_store,
                "app_options": app_options(self.capabilities),
                "on_app_action": self.handle_settings_action,
            }
            if supervised:
                options["on_restart"] = self._restart_for_settings
            hidden = self.hidden_setting_keys()
            if hidden:
                options["hidden_keys"] = hidden
            self._settings = SettingsWindow(on_save=self._save_settings, **options)
        # The file, not the running config: restart-only keys keep their launch
        # values in self.config, and the window edits what is on disk.
        problem = None
        try:
            shown = self._load_config(self.config_path)
        except Exception as exc:  # noqa: BLE001 - an unreadable file must not block the window
            shown = self.config
            problem = config_error_text(exc)
        self._settings.load(shown)
        self._settings.set_app_state(self.settings_app_state())
        self._settings.show()
        if problem:
            self._settings.set_status(
                f"Showing the running config; the file was not read -- {problem}"
            )

    def _load_config(self, path: str) -> dict:
        return load_config(path, distribution.default_overrides(self.capabilities))

    def _save_settings(self, values: Optional[dict]) -> str:
        """Parse, write, and report. Called from the window's Save button.

        `None` means Reload: re-read the file from disk and repopulate, which is
        how someone backs out of edits they have not saved.

        Deliberately does NOT reconfigure the running app beyond `self.config`.
        Most of these are read once in __init__ -- timer intervals, thresholds,
        the peer windows -- and half-applying them would leave the app in a state
        that matches neither the file nor a fresh start. The message says which
        need a restart.
        """
        if values is None:
            fresh = self._load_config(self.config_path)
            self._apply_live_config(fresh)
            if self._settings is not None:
                self._settings.load(fresh)
                self._settings.set_service_status(service_alerts.availability(self))
            return "Reloaded from disk."

        hidden = self.hidden_setting_keys()
        # Whatever the window sent, a hidden key is never written: the file would
        # then carry a switch this build ignores, and the note would promise it.
        updates = {
            key: value
            for key, value in collect(
                values, current_config=self.config
            ).items()  # raises ValueError, which the window reports
            if key not in hidden
        }
        previous = dict(self.config)
        result = save_config(self.config_path, updates)
        fresh = self._load_config(self.config_path)
        self._apply_live_config(fresh)
        if self._settings is not None:
            self._settings.load(fresh)
            self._settings.set_service_status(service_alerts.availability(self))
        note = restart_note(updates, previous=previous, restart_hint=self._settings_restart_hint())
        if result["backup"]:
            note += f"\nPrevious config saved as {os.path.basename(result['backup'])}"
        return note

    def _apply_live_config(self, fresh: dict):
        """Fold a freshly loaded config into the running one, in place.

        In place because the ping, resolution and router-window closures hold
        this dict: rebinding self.config left them reading the launch values, so
        a saved ping_host changed nothing. Restart-only keys keep their launch
        values, so the running config matches what the running objects were
        built from.
        """
        observed = (
            "service_checks",
            "service_alerts",
            "weekly_reports",
            "performance_enabled",
            "performance_baseline_apps",
            "performance_sensitivity",
        )
        changed = any(key in fresh and fresh[key] != self.config.get(key) for key in observed)
        self.reliability.probe_restart = any(
            key in fresh and fresh[key] != self.config.get(key) for key in PROBE_SETTINGS
        )
        if fresh.get("monitoring_profiles", []) != self.config.get("monitoring_profiles", []):
            # A pending click belongs to the group displayed, even when an
            # edit kept its name and changed which checks it would run.
            self.reliability.previous = None
        self.config.update({k: v for k, v in fresh.items() if k not in NEEDS_RESTART})
        if changed:
            self.reliability.activity.settings_changed(self)
        self.state_machine.deferred_analysis = self.config["deferred_analysis"]
        if not self.config["performance_enabled"]:
            self.reliability.performance = {}

    def toggle_mini_window(self):
        """Collapse to the glanceable panel, or put it away."""
        if self._mini is not None and self._mini.is_visible():
            self._mini.hide()
            return
        if self._mini is None:
            self._mini = MiniWindow()
        self._refresh_mini()
        self._mini.show()

    def _refresh_mini(self):
        # Runs every second for the life of the process, so it returns
        # immediately until the panel has been built at least once. It does keep
        # refreshing a hidden panel: formatting one short string is cheaper than
        # tracking visibility, and it means the text is already correct the
        # instant it is shown rather than a second stale.
        if self._mini is None:
            return
        flap_gate = self.state_machine.flap_gate
        ping = self.ping_stats
        self._mini.set_text(
            mini_text(
                status_state(flap_gate.state, flap_gate.consecutive_failures, ping["down"]),
                rtt_ms=ping["rtt_ms"],
                loss_pct=ping["loss_pct"],
                reason="ping" if ping["down"] else self.last_classification,
            )
        )

    def _ping_stats_with_age(self) -> dict:
        stats = dict(self.ping_stats)
        if stats.get("at") is not None:
            stats["age_seconds"] = max(0.0, time.time() - stats["at"])
        return stats

    def _refresh_dashboard(self, force: bool = False):
        if self._dashboard is None:
            return
        # `_dashboard` is assigned once and never cleared, and the window has no close
        # delegate, so the red button hides it while the handle stays live. Without this the
        # "costs a queue poll and a string comparison" claim above was false from the first
        # open onward: every tick rendered the full stats block for a window nobody could see.
        if not force and not self._dashboard.is_visible():
            return
        page = getattr(self._dashboard, "current_page", None)
        if hasattr(self._dashboard, "set_overview"):
            self.reliability.refresh(self, force)
        if page in ("overview", "history") and not force and self.config.get("low_power_mode"):
            return
        # Stats age every second, while the log changes only on new entries
        # or a clear. Avoid copying and scanning the entire buffer per tick.
        log_key = (self.log_buffer, self.log_buffer.revision)
        if log_key != getattr(self, "_log_totals_key", None):
            self._log_totals = len(self.log_buffer.entries()), self.log_buffer.error_count()
            self._log_totals_key = log_key
        flap_gate = self.state_machine.flap_gate
        episode = self.forensic.episode
        text = render_dashboard_text(
            dashboard_sections(
                ping_stats=self._ping_stats_with_age(),
                flap_state=flap_gate.state,
                consecutive_failures=flap_gate.consecutive_failures,
                config=self.config,
                last_classification=self.last_classification,
                last_report_path=self.last_report_path,
                resolution_findings=self.last_resolution_findings,
                episode_open=self.forensic.is_open,
                episode_started_at=episode.get("started_at") if episode else None,
                peers=self.peer_registry.buckets() if self.profiles.can_share() else None,
                fault_verdict=self.fault_verdict,
                dns_domains=anchor_domains(self.config),
                log_entries=self._log_totals[0],
                log_errors=self._log_totals[1],
                new_log_errors=self.new_log_errors,
                log_error=self.log_error,
                permissions=self._permission_rows(),
            )
        )
        # Only push when something changed: setString_ resets the pane's scroll
        # position, and at 1s that would fight anyone reading it.
        if force or text != self._dashboard_text:
            self._dashboard_text = text
            self._dashboard.set_stats(text)
            # Re-rendered alongside the text, so the numbers and the lines always
            # describe the same moment.
            self._dashboard.set_graphs(
                {field: self.history.series(field) for field in ("rtt_ms", "down_bps", "up_bps")}
            )

    def _permission_rows(self) -> list:
        if not self.capabilities.privileged_repairs:
            # One row saying why, rather than the usual rows reading "not granted"
            # beside a hint to press Grant, which this build cannot honour.
            return [
                (
                    "Elevated permissions",
                    self.capabilities.unavailable("privileged_repairs", "elevated permissions"),
                )
            ]
        return privileges.status_rows(
            granted=self.privileges_granted,
            # What the grant covers, not what the machine has.
            interfaces=self.granted_interfaces,
            primary=self.primary_dhcp_interface,
            file_rule_listed=self.privileges_file_rule_listed,
        )

    def _unavailable_text(self, feature: str, what: str) -> Optional[str]:
        """None when this build has `feature`; otherwise the text saying it does not."""
        if getattr(self.capabilities, feature):
            return None
        return self.capabilities.unavailable(feature, what)

    def profile_probe(self, dependencies: frozenset[str]) -> dict:
        """Use only the requested path checks, with the same bounded resolver as setup."""
        cfg = self.config
        return make_prober(
            external_targets=[tuple(t) for t in cfg["external_targets"]]
            if "internet" in dependencies
            else [],
            internal_targets=[],
            domains=anchor_domains(cfg) if "dns" in dependencies else [],
            timeout=float(cfg["probe_timeout_seconds"]),
            resolve_fn=self._setup_resolver,
        )()

    def handle_dashboard_action(self, action_id: str):
        """A button was clicked. Main thread.

        Anything that shells out goes to a worker: repair_executor allows 5s per
        step and a full ladder is four of them, so running inline would freeze the
        window and the other timers for up to half a minute -- the same reason the
        ping does not run here.
        """
        if action_id == "installation_check":
            from netdnsmonitor.inspection import check_installation

            labels = (LOGIN_AGENT_LABEL, SERVICE_AGENT_LABEL)
            jobs = [(label, pathlib.Path(login_agent_path(label))) for label in labels]
            flag = _service_support_dir() / "supervise.enabled"
            if self.reliability._start(
                "installation", lambda: check_installation(self.capabilities, jobs, flag)
            ):
                self.reliability.installation = "Checking the running copy…"
            return
        if self.reliability.handle(self, action_id):
            return
        gate = GATED_DASHBOARD_ACTIONS.get(action_id)
        if gate is not None:
            text = self._unavailable_text(*gate)
            if text is not None:
                # Before any branch below, so no worker starts and no window or
                # subprocess is attempted for a feature this build lacks.
                self._append_output(f"\n>>> {action_id}\n{text}\n")
                return
        if action_id == "open_router_window":
            try:
                self._open_router_window()
            except Exception as exc:  # noqa: BLE001 - a window failure must not cost the click
                self._append_output(f"Router console failed: {type(exc).__name__}\n")
            return
        if action_id == "open_remediation_editor":
            self.open_remediation_editor()
            return
        if action_id == "open_console":
            # Straight to the menu bar handler, not a fresh controller: two
            # controllers would be two consoles with two working directories and
            # two histories, so `cd /tmp` from the menu bar would be invisible to
            # the button and vice versa.
            self.open_console()
            return
        if action_id == "open_settings":
            self.open_settings()
            return
        if action_id == "toggle_mini":
            self.toggle_mini_window()
            return
        if action_id == "open_dashboard":
            # The application menu dispatches through here too. Without this the
            # id falls through to the ladder-step branch and reports "Unknown
            # step" into a window that isn't open yet -- a menu item that looks
            # wired and does nothing, which is the whole bug class this fixes.
            self.open_dashboard()
            return
        if action_id == "open_last_report":
            self.open_last_report(None)
            return
        if action_id == "open_forensic_dir":
            self._open_path(self.config["forensic_episodes_dir"], make_dir=True)
            return
        if action_id == "test_alert":
            status = self.test_network_alert(None)
            self._append_output(f"Test alert · UserNotifications status {status}\n")
            return

        # The log column's own controls. Handled here, before the ladder-step
        # branch below, for the reason recorded against "open_dashboard": an id
        # this method does not recognise falls through to step_by_name and reports
        # "Unknown step", i.e. a button that looks wired and does nothing useful.
        if action_id == "log_refresh":
            if self._start_log_read(self.config["log_view_poll_window"]):
                self._append_output("Re-reading the system log...\n")
            else:
                self._append_output(self._log_read_refused_reason())
            return
        if action_id == "log_toggle_level":
            self._toggle_log_level()
            return
        if action_id == "log_clear_search":
            if self._dashboard is not None:
                self._dashboard.set_search_query("")
            return
        if action_id == "log_clear_buffer":
            self.log_buffer.clear()
            self.new_log_errors = 0
            self.log_error = None
            self._append_output("Emptied the captured system log.\n")
            return
        if action_id == "log_search":
            # Return pressed in the search box. The pane already re-filters on the
            # 1s refresh, so there is nothing to do -- but it has to be swallowed
            # here rather than reaching the ladder.
            return

        if action_id == "grant_privileges":
            self._grant_privileges()
            return
        if action_id == "revoke_privileges":
            self._revoke_privileges()
            return

        if self._action_thread is not None and self._action_thread.is_alive():
            self._append_output("Still running the previous step -- ignored.\n")
            return

        self._append_output(f"\n>>> {action_id}\n")
        self._action_thread = threading.Thread(
            target=self._run_action, args=(action_id,), name="dashboard-action", daemon=True
        )
        self._action_thread.start()

    def _run_action(self, action_id: str):
        """Worker thread. Produces text and forensic events; records neither.

        Deliberately does not touch the recorder or the window: the recorder's
        episode state is mutated by the main-thread ping drain, and AppKit views
        are not thread-safe. Everything comes back through the queue.
        """
        lines: list[str] = []
        events: list[dict] = []
        network = self.profiles.key
        try:
            if action_id == "ping_now":
                result = ping_heartbeat(self.config)
                rtt = result["rtt_ms"]
                lines.append(
                    f"ping {result['host'] or heartbeat_label(self.config)}: "
                    + (f"reply in {rtt:.1f}ms" if result["ok"] and rtt is not None else "")
                    + ("" if result["ok"] else f"FAILED -- {result['error']}")
                )
            elif action_id == "prewarm_dns":
                lines.extend(self._prewarm_dns(events))
            elif action_id == "full_diagnosis":
                lines.extend(self._full_diagnosis(events))
            else:
                lines.extend(self._single_step(action_id, events))
        except Exception:  # noqa: BLE001 - a click must not kill the app
            traceback.print_exc()
            lines.append("This step raised; see the app log for the traceback.")

        self._action_results.put((action_id, "\n".join(lines) + "\n", events, network))

    def _single_step(self, action_id: str, events: list) -> list:
        step = step_by_name(action_id)
        if step is None:
            # Not on a ladder: a failover or custom repair script from the menu.
            step = next(
                (
                    LadderStep(i.name, i.kind, i.needs_privilege, i.reason)
                    for i in self._repair_scripts()
                    if i.name == action_id
                ),
                None,
            )
        if step is None:
            return [f"Unknown step {action_id!r}."]
        # Acquire per step so a manually requested ladder cannot delay the
        # entire automatic incident pipeline while it waits for this lock.
        outcome = self._run_step(step)
        events.append(
            {"detail": step.name, "reason": step.reason, "result": outcome, "kind": step.kind}
        )
        return [f"why: {step.reason}", f"result: {outcome}"]

    def _run_step(self, step, classification: Optional[str] = None) -> str:
        """One manual ladder step under the lock, failing as data.

        The executor is not guaranteed to swallow everything. Without this a raise
        in step N discarded the output and forensic events of steps 1..N-1, which
        had really run. Class name only: CLAUDE.md #4.
        """
        try:
            with self.state_machine.lock:
                policy = getattr(self.state_machine, "policy", None)
                if policy is not None and step.kind != "check":
                    if policy.mode in ("observe", "assist"):
                        return (
                            "skipped: confirm an incident repair in Overview"
                            if policy.mode == "assist"
                            else "skipped: observe mode"
                        )
                    refusal = policy.hold(step, classification or "manual")
                    if refusal:
                        return refusal
                if classification is None:
                    return self.state_machine.repair_executor(step)
                return self.state_machine.repair_executor(step, classification)
        except Exception as exc:  # noqa: BLE001 - keep the steps that already ran
            traceback.print_exc()
            return f"failed: step raised {type(exc).__name__}"

    def _prewarm_dns(self, events: list) -> list:
        """Resolve the 50 most-queried names so their answers are already cached.

        Reuses the query-log miner that the resolution monitor retired: reading
        the top-N busiest domains was the wrong basis for deciding *which domains
        to watch* (see stall_log.py), but it is exactly the right basis for
        deciding which answers are worth having warm.

        Worker thread only. `log show --last 1h` can take several seconds and
        return a lot of text, and 50 getaddrinfo calls follow it.
        """
        reader = make_query_log_reader(lookback=self.config["log_lookback"])
        lines = reader()
        if lines is None:
            # None is "could not read", which is not the same as "read and found
            # nothing" -- the message below would blame an empty log.
            return [
                "Could not read the unified log (log show failed, timed out, or is "
                "unavailable); nothing prewarmed."
            ]
        domains = extract_top_domains(lines, limit=PREWARM_LIMIT)
        if not domains:
            return [
                "No queried domains found in the log. Either nothing has resolved "
                "recently, or reading the unified log needs permission -- the same "
                "permission the incident log watcher uses."
            ]

        findings = resolve_domains_parallel(
            domains,
            timeout=self.config["resolution_timeout_seconds"],
            max_workers=self.config["resolution_max_workers"],
            deadline_seconds=self.config["resolution_batch_deadline_seconds"],
        )
        resolved = sum(1 for f in findings if f.get("resolved"))
        slowest = sorted(
            (f for f in findings if f.get("elapsed_seconds") is not None),
            key=lambda f: f["elapsed_seconds"],
            reverse=True,
        )[:5]

        lines = [f"prewarmed {resolved}/{len(findings)} of the top {len(domains)} queried names"]
        failing, not_probed = resolution_counts(findings)
        failed = [
            f["domain"]
            for f in findings
            if not f.get("resolved") and f.get("outcome") != "abandoned"
        ]
        if failed or not_probed:
            lines.append(f"{failing} failing, {not_probed} not probed (the deadline ran out)")
        if failed:
            lines.append(f"did not resolve: {', '.join(failed[:10])}")
        if slowest:
            lines.append("slowest:")
            lines.extend(f"    {f['domain']} {f['elapsed_seconds']:.2f}s" for f in slowest)
        events.append(
            {
                "detail": f"prewarm_dns ({len(domains)} names)",
                "reason": "Resolve the most-queried names so their answers are "
                "already cached when something asks for them.",
                "result": f"{resolved}/{len(findings)} resolved, "
                f"{failing} failing, {not_probed} not probed",
            }
        )
        return lines

    def _custom_remediation_steps(self, classification_value: str) -> list:
        """The user's custom ladder steps for a classification, or none.

        Never raises: a diagnosis must not die because the scripts folder is
        unreadable, and the shipped ladder still runs without them.
        """
        store = getattr(self, "remediation_store", None)
        if store is None or not store.editable or not self.profiles.scripts_enabled():
            return []
        try:
            return store.custom_steps(classification_value)
        except Exception:  # noqa: BLE001 - custom steps are optional
            return []

    def _full_diagnosis(self, events: list) -> list:
        probe = self.state_machine.prober()
        classification = classify(probe.get("external_reachable"), probe.get("dns_ok"))
        lines = [
            f"probe: {probe}",
            f"classified as: {classification.value}",
        ]
        # The configured classifications, not ladder_for's default: that default
        # adds the failover step to every network ladder, so a manual diagnosis
        # attempted a failover the configuration had not put on the ladder.
        steps = ladder_for(
            classification,
            self.state_machine.failover_classifications,
            self._custom_remediation_steps(classification.value),
        )
        if not steps:
            if classification is Classification.HEALTHY:
                lines.append("No ladder to run: nothing is broken.")
                return lines
            # UNCLASSIFIED: a load-bearing field is None, meaning not probed. Name
            # each one. "Nothing is broken" would claim a check that never ran.
            lines.append("No ladder to run: the probe could not be classified.")
            for field, reason in (
                ("external_reachable", "external_targets is empty"),
                ("dns_ok", "no domain to resolve"),
            ):
                if field in probe.get("deadline_skipped", ()):
                    lines.append(f"    {field} was incomplete at the probe deadline")
                elif probe.get(field) is None:
                    lines.append(f"    {field} was not probed ({reason})")
            return lines
        for step in steps:
            # Per step, for the reason given in _single_step. The classification
            # goes with it: without one the failover step assumes "network",
            # and a DNS fault on a DNS-only trigger list read as "not a trigger".
            outcome = self._run_step(step, classification.value)
            lines.append(f"[{step.kind}] {step.name}")
            lines.append(f"    why: {step.reason}")
            lines.append(f"    result: {outcome}")
            events.append(
                {"detail": step.name, "reason": step.reason, "result": outcome, "kind": step.kind}
            )
        return lines

    # --- notifications -----------------------------------------------------

    def _send_notification(self, text: str):
        """Hand the notification to a worker and return immediately.

        Slack and email are network I/O, and this is called from the poll
        timer's callback -- the run loop that also draws the window and drives
        the 5s heartbeat. Two channels at `notify_timeout_seconds` each is a
        10-second freeze at the exact moment the network is known to be broken,
        which is when the heartbeat and the Dock tile matter most.

        Not a queue-and-drain like the troubleshooting steps: nothing on the
        main thread needs the outcome in order to draw anything, so the result
        is published straight onto `last_notification_results`. Nothing in the
        app reads that attribute -- `:status` does not report delivery -- so it
        exists for the tests and for anyone attaching a debugger; failures are
        also printed to stderr. `notifier`
        returns a list of per-channel results and does not raise -- a delivery
        failure is recorded and swallowed inside it, because a Slack outage must
        not stop the report being saved.
        """

        def deliver():
            try:
                self.last_notification_results = self.notifier(text)
            except Exception as exc:  # noqa: BLE001 - belt and braces; notifier swallows
                self.last_notification_results = [
                    {"channel": "unknown", "ok": False, "error": type(exc).__name__}
                ]
            # Nothing else reads the results, so without these lines a Slack or
            # SMTP failure at the moment of an outage left no trace anywhere. The
            # error strings are credential-free by contract (notifications.py).
            results = self.last_notification_results
            if not results:
                print(
                    "[notify] no channel delivered: none is configured or enabled",
                    file=sys.stderr,
                    flush=True,
                )
            for result in results or []:
                if isinstance(result, dict) and result.get("error"):
                    print(
                        f"[notify] {result.get('channel', 'unknown')}: {result['error']}",
                        file=sys.stderr,
                        flush=True,
                    )

        try:
            # Kept on the instance like `_ping_thread` and `_resolution_thread`,
            # so a caller that needs the send to have finished -- the suite --
            # can join it instead of sleeping and hoping.
            self._notification_thread = threading.Thread(
                target=deliver, name="notification", daemon=True
            )
            self._notification_thread.start()
        except RuntimeError:
            # Thread creation can fail under resource pressure. Sending inline is
            # worse than a lost notification only if it hangs, and the notifier
            # is timeout-bounded, so this degrades rather than drops.
            deliver()

    def _drain_action_results(self):
        """Main thread: append output and record the forensic events."""
        while True:
            try:
                action_id, text, events, network = self._action_results.get_nowait()
            except queue.Empty:
                return
            attempts = [
                dict(kind="repair", name=event["detail"], outcome=event["result"])
                for event in events
                if event.get("kind") == "repair"
            ]
            if attempts:
                self.reliability.activity.note_repair(network, {"ladder_results": attempts})
            for event in events:
                self.forensic.note(
                    forensic_log.STEP,
                    "manual",
                    detail=event["detail"],
                    reason=event["reason"],
                    result=event["result"],
                )
            self._append_output(text)

    def _append_output(self, text: str):
        if self._dashboard is not None:
            self._dashboard.append_output(text)

    def _open_path(self, path: str, make_dir: bool = False):
        """Hand a path to Finder. Absolute /usr/bin/open for explicitness; see ping.py."""
        try:
            if make_dir:
                os.makedirs(path, exist_ok=True)
            subprocess.run([OPEN_BIN, path], check=False, timeout=10)
        except (subprocess.SubprocessError, OSError):
            traceback.print_exc()

    # --- menu --------------------------------------------------------------

    def _menu_layout(self) -> list:
        """The status-item menu for this build.

        An item for a feature this build lacks is left out rather than greyed
        out. Each such item is built here with an explicit callback, not with
        `@rumps.clicked`: that decorator registers on the class, and `App.run`
        adds every path it names that the menu lacks. A decorated "Open console"
        would come back the moment the store build ran, whatever this list says.
        """
        caps = self.capabilities
        self._stall_item = rumps.MenuItem("I'm having a problem", callback=self.mark_stall)
        self._freeze_review_item = rumps.MenuItem("View this freeze", callback=self.show_freeze)
        self._freeze_review_item._menuitem.setHidden_(True)
        items: list = [
            # Readouts first: they carry no callback, so they read as a status
            # header rather than as choices.
            *self.failover_rows,
            None,
            # The dashboard stays the first thing that can be clicked -- the status
            # item is easy to miss on a notched menu bar, which is why it leads.
            "Open dashboard",
            self._stall_item,
            self._freeze_review_item,
            rumps.MenuItem("What just happened?", callback=self.show_recap),
        ]
        if caps.remediation_editor:
            items.append(
                rumps.MenuItem("Edit remediation scripts", callback=self.open_remediation_editor)
            )
        if caps.shell_console:
            # The failover line's own "Open console…" item is gone: this line's
            # console is the arbitrary-shell one, reachable from here and from the
            # dashboard button, and both go through the single controller.
            items.append(rumps.MenuItem("Open console", callback=self.open_console))
        # With an explicit callback: a bare title that no `@rumps.clicked` names
        # is drawn greyed out, and this one was, in both builds.
        items += [
            "Toggle mini window",
            rumps.MenuItem("Open last report", callback=self.open_last_report),
            None,
        ]
        if caps.router:
            items.append(self._router_menu())
        if caps.launch_agent_login_item:
            items.append(rumps.MenuItem("Start at Login", callback=self.toggle_login))
        items += ["Test network alert", self._credentials_menu()]
        if caps.requires_ai_consent:
            items += [
                rumps.MenuItem(CONSENT_ITEM, callback=self.allow_claude_diagnosis),
                rumps.MenuItem(WITHDRAW_CONSENT_ITEM, callback=self.withdraw_claude_permission),
            ]
        if caps.is_app_store:
            items.append(rumps.MenuItem(PRIVACY_POLICY_ITEM, callback=self.open_privacy_policy))
        items.append(None)
        if caps.network_order_write:
            # Below the everyday items, and behind a separator, because these two
            # rewrite the system's network service order.
            items += [
                rumps.MenuItem("Switch to backup now", callback=self.switch_to_backup),
                rumps.MenuItem("Switch back to preferred now", callback=self.switch_to_preferred),
            ]
        # Kept in every build: listing the service order is a read, and the
        # sandbox allows it.
        items.append(rumps.MenuItem("Refresh network status", callback=self.refresh_failover))
        return items

    def _router_menu(self) -> rumps.MenuItem:
        router_menu = rumps.MenuItem("Router")
        router_menu.update(
            [
                rumps.MenuItem("Management Console", callback=self.open_router_window),
                rumps.MenuItem("Configure...", callback=self.configure_router),
                rumps.MenuItem("Start", callback=self.start_router),
                rumps.MenuItem("Stop", callback=self.stop_router),
                rumps.MenuItem("List Interfaces", callback=self.list_interfaces),
                rumps.MenuItem("Troubleshoot", callback=self.troubleshoot_router),
            ]
        )
        return router_menu

    def _credential_items(self):
        if self.capabilities.is_app_store or self.capabilities.is_free:
            return CREDENTIAL_ITEMS
        return (*CREDENTIAL_ITEMS, ORDER_KEY_ITEM)

    def _credentials_menu(self) -> rumps.MenuItem:
        credentials_menu = rumps.MenuItem(CREDENTIALS_MENU)
        items: list = [
            rumps.MenuItem(title, callback=lambda _sender, name=name: self.set_credential(name))
            for title, name, _message in self._credential_items()
        ]
        items += [None, rumps.MenuItem(REMOVE_CREDENTIALS_ITEM, callback=self.remove_credentials)]
        credentials_menu.update(items)
        return credentials_menu

    # --- credentials ---------------------------------------------------------

    def set_credential(self, name: str) -> str:
        """Ask for one credential, save it to the Keychain, and apply it now.

        The value goes from the dialog to CredentialStore.set and nowhere else.
        What is shown afterwards is the store's outcome text, which names the
        credential and never contains the value.
        """
        title, message = next(
            (title, message)
            for title, item_name, message in self._credential_items()
            if item_name == name
        )
        try:
            value = self.secret_prompt(title.rstrip("…"), f"{message}\n\n{CREDENTIAL_STORAGE_NOTE}")
        except Exception as exc:  # noqa: BLE001 - a dialog failure must not cost the menu
            outcome = f"failed: the dialog could not be shown ({type(exc).__name__})"
            self._notify(CREDENTIALS_MENU, outcome)
            return outcome
        if value is None:
            # Cancelled: nothing to save and nothing to announce.
            return "cancelled: nothing was changed"
        try:
            if name == "NETDNS_PEER_KEY" and len(value.strip()) < 32:
                outcome = "failed: a peer key requires at least 32 characters"
            else:
                outcome = self.credentials.set(name, value)
        except Exception as exc:  # noqa: BLE001 - class name only, never the message
            outcome = f"failed: the Keychain write raised {type(exc).__name__}"
        if outcome.startswith("ok:"):
            problem = self._apply_credentials()
            if problem is not None:
                outcome += f"; not applied to the running app ({problem}), restart to use it"
            elif self._credential_source(name) == "environment":
                # Saved, but not what the app reads: the environment wins.
                outcome += (
                    f"; not in use, because {name} is also set in the environment, "
                    "which takes precedence"
                )
            elif (waiting_on := self._credential_unused_reason(name)) is not None:
                outcome += f"; not in use until {waiting_on}"
            else:
                outcome += "; in use now"
        self._notify(CREDENTIALS_MENU, outcome)
        return outcome

    def _credential_unused_reason(self, name: str) -> Optional[str]:
        """What must change before anything reads `name`, or None if something does.

        Mirrors the conditions in build_notifier, make_email_notifier and
        build_escalator. Without it the menu said "in use now" for a password no
        email channel would ever send, and someone waits for an alert that
        cannot come. self.config is what _apply_credentials just built from.
        """
        config = self.config
        if name == "ANTHROPIC_API_KEY":
            if self.consent is not None and not self.consent.granted():
                return f"Claude diagnosis is allowed ({CONSENT_ITEM})"
        elif name == "SLACK_WEBHOOK_URL":
            if not config.get("slack_enabled"):
                return "slack_enabled is turned on"
            webhook = self.credentials.get(name) or ""
            if not str(webhook).startswith("https://"):
                # make_slack_notifier refuses every send for another scheme, so
                # "in use now" would promise an alert that cannot come.
                return "the URL must start with https:// (Slack alerts refuse any other scheme)"
        elif name == "SMTP_PASSWORD":
            if not config.get("email_enabled"):
                return "email_enabled is turned on"
            if not config.get("email_recipients"):
                return "email_recipients lists at least one address"
            if not config.get("smtp_username"):
                return "smtp_username is set, since the password is only sent with it"
            if not config.get("smtp_starttls", True):
                return "smtp_starttls is turned on, since a login without TLS is refused"
        return None

    def remove_credentials(self, _sender=None) -> str:
        """Delete this app's saved Keychain credentials, after asking."""
        try:
            confirmed = self.choice_prompt(
                "Remove saved credentials?",
                "This deletes the Anthropic API key, Slack webhook URL, SMTP password and "
                "fleet machine key, peer key and update key that this app saved in your Keychain. Values set as "
                "environment variables are not affected.",
                "Remove",
                "Cancel",
            )
        except Exception as exc:  # noqa: BLE001 - a dialog failure must not cost the menu
            outcome = f"failed: the dialog could not be shown ({type(exc).__name__})"
            self._notify(CREDENTIALS_MENU, outcome)
            return outcome
        if not confirmed:
            return "cancelled: nothing was changed"
        outcomes = []
        for name in credentials.NAMES:
            try:
                outcomes.append(self.credentials.delete(name))
            except Exception as exc:  # noqa: BLE001 - one failure must not skip the others
                outcomes.append(f"failed: removing {name} raised {type(exc).__name__}")
        problem = self._apply_credentials()
        if problem is not None:
            outcomes.append(f"not applied to the running app ({problem}), restart to use it")
        still_set = [n for n in credentials.NAMES if self._credential_source(n) == "environment"]
        if still_set:
            outcomes.append(
                f"still set in the environment, and still in use: {', '.join(still_set)}"
            )
        outcome = "\n".join(outcomes)
        self._notify(CREDENTIALS_MENU, outcome)
        return outcome

    def _credential_source(self, name: str) -> Optional[str]:
        try:
            return self.credentials.source(name)
        except Exception:  # noqa: BLE001 - only decides whether to add a note
            return None

    def _apply_credentials(self) -> Optional[str]:
        """Rebuild what reads credentials, in place. None, or the failure's class name.

        Both are attribute rebinds. A notification already being delivered, or an
        escalation already under way, finishes with what it started with; the
        next one uses the new value.
        """
        try:
            self._read_peer_key()
            self.notifier = build_notifier(self.config, env=self.credentials.as_env())
            self.state_machine.escalator = build_escalator(
                self.capabilities, self.credentials, self.consent
            )
        except Exception as exc:  # noqa: BLE001 - the Keychain change already happened
            return type(exc).__name__
        return None

    # --- Claude permission (store build) -------------------------------------

    def _refresh_consent_menu(self):
        if self.consent is None:
            return
        self.menu[CONSENT_ITEM].state = self.consent.granted()

    def allow_claude_diagnosis(self, _sender=None) -> str:
        """Show what would be sent, and record the answer.

        "Don't Allow" withdraws an earlier grant. Someone who opens this dialog,
        reads the list and declines has answered the question, and a grant left in
        place would keep sending incident data they just refused.
        """
        if self.consent is None:
            return "disabled: this build does not ask; setting ANTHROPIC_API_KEY is the opt-in"
        try:
            allowed = self.choice_prompt(
                "Allow Claude diagnosis?", ai_consent.DISCLOSURE, "Allow", "Don't Allow"
            )
        except Exception as exc:  # noqa: BLE001 - no dialog means no answer, so no change
            outcome = f"failed: the dialog could not be shown ({type(exc).__name__})"
            self._notify("Claude diagnosis", outcome)
            return outcome
        if allowed:
            outcome = self.consent.grant()
        elif self.consent.granted():
            outcome = self.consent.revoke()
        else:
            return "cancelled: nothing was changed"
        self._refresh_consent_menu()
        self._notify("Claude diagnosis", outcome)
        return outcome

    def withdraw_claude_permission(self, _sender=None) -> str:
        if self.consent is None:
            return "disabled: this build does not ask; unset ANTHROPIC_API_KEY to opt out"
        outcome = self.consent.revoke()
        self._refresh_consent_menu()
        self._notify("Claude diagnosis", outcome)
        return outcome

    def open_privacy_policy(self, _sender=None) -> str:
        url = self.privacy_policy_url_fn()
        if not url:
            outcome = (
                "No privacy policy URL is bundled with this copy of the app "
                f"({PRIVACY_POLICY_URL_KEY} is not set in its Info.plist)."
            )
            self._notify(PRIVACY_POLICY_ITEM, outcome)
            return outcome
        try:
            opened = bool(self.url_opener(url))
        except Exception:  # noqa: BLE001 - report it, never crash the menu
            opened = False
        if not opened:
            outcome = f"failed: could not open {url}"
            self._notify(PRIVACY_POLICY_ITEM, outcome)
            return outcome
        return f"ok: opened {url}"

    def _open_notice(self, identifier: str) -> None:
        self.reliability.activity.open_notice(self, identifier)

    def show_notice_incident(self, marker) -> None:
        self.open_dashboard()
        if marker is None:
            self._dashboard.select_overview()
            self.reliability.message = "No saved incident for this alert. The warning may be unconfirmed or the history expired."
            self.reliability.refresh(self, force=True)
        else:
            self._dashboard.pages.select_incident(marker, "Notification incident", None)

    def mark_stall(self, _sender=None):
        self._capture_tick(mark=True)
        if self._dashboard:
            self.reliability.refresh(self, force=True)

    def show_freeze(self, _sender=None):
        saved = self.reliability.activity.current_freeze()
        if saved:
            self.open_dashboard()
            self._dashboard.pages.select_incident(*saved)

    def show_recap(self, _sender=None):
        self.open_dashboard()
        self.reliability.handle(self, "what_happened")
        self.reliability.refresh(self, force=True)

    @rumps.clicked("Open dashboard")
    def open_dashboard_clicked(self, sender):
        self.open_dashboard(sender)

    def status_snapshot(self) -> str:
        """What the console's `:status` shows.

        Read live off the state machine and the ping monitor for the reason
        status.py records about the title: the gate's current state is the
        truth, and anything driven off "last report" goes stale the moment the
        network recovers, because recovery produces no report at all.

        Snapshotted once, through `_display_snapshot`, for the reason recorded
        there.
        """
        resolution_failed, resolution_total, _ping, ping_down, stats, flap_gate = (
            self._display_snapshot()
        )
        return build_status_report(
            flap_state=flap_gate.state,
            last_classification=self.last_classification,
            consecutive_failures=flap_gate.consecutive_failures,
            ping_down=ping_down,
            stats=stats,
            resolution_failed=resolution_failed,
            resolution_total=resolution_total,
            last_report_path=self.last_report_path,
            last_tick_error=self.last_tick_error,
            poll_interval_seconds=self.config.get("poll_interval_seconds"),
            # anchor_domains, not config["domains"]: the control domain is
            # probed too, and after the reconcile the learned names are what
            # make the probe list interesting in the first place.
            domains=anchor_domains(self.config),
        )

    def open_console(self, _sender=None):
        """Open the console, building it on first use.

        Takes `_sender=None` so the dashboard button can call this directly:
        both surfaces land on the one controller held at `self.console`, which
        is what keeps them the same console rather than two with separate
        working directories and separate history.

        Guarded, an idea carried over from the failover line's console: building
        an AppKit window can fail, and a failure to open the console must cost
        the console and nothing else. rumps 0.4.0 catches an exception in
        MenuItem.callback_, so the timers would survive one, but the click would
        do nothing visible and a half-built controller would be kept. `console_window`
        itself imports AppKit inside its methods rather than at module scope, so
        the import at the top of this file is safe; it is `show()` that can raise.
        """
        text = self._unavailable_text("shell_console", "the console")
        if text is not None:
            self._notify("Console", text)
            return
        try:
            if self.console is None:
                from netdnsmonitor.console_window import ConsoleWindowController

                self.console = ConsoleWindowController(status=self.status_snapshot)
            self.console.show()
        except Exception as exc:  # noqa: BLE001 - a failed window must say so
            # Cleared so a later attempt rebuilds rather than reusing a
            # half-constructed controller.
            self.console = None
            self._notify(
                "Console",
                f"Could not open the console window ({type(exc).__name__}). "
                "`python3 -m netdnsmonitor.cli console` is the terminal equivalent.",
            )

    def open_remediation_editor(self, _sender=None):
        """Open the remediation-script editor, building it on first use.

        Guarded for the reason `open_console` is: a window that fails to build must
        cost the editor and nothing else, and a half-built controller must not be
        kept. The editor runs scripts through the live executor, so what its test
        run reports is what an incident would record.
        """
        text = self._unavailable_text("remediation_editor", "the remediation script editor")
        if text is not None:
            self._notify("Remediation scripts", text)
            return
        try:
            if self.remediation_window is None:
                from netdnsmonitor.remediation_editor import EditorSession
                from netdnsmonitor.remediation_window import RemediationWindowController

                session = EditorSession(
                    self.remediation_store,
                    run_source=getattr(self.state_machine.repair_executor, "run_source", None),
                )
                self.remediation_window = RemediationWindowController(session)
            self.remediation_window.show()
        except Exception as exc:  # noqa: BLE001 - a failed window must say so
            self.remediation_window = None
            self._notify(
                "Remediation scripts",
                f"Could not open the editor window ({type(exc).__name__}). The scripts are "
                f"plain files in {self.remediation_store.user_dir}.",
            )

    @rumps.clicked("Toggle mini window")
    def toggle_mini_window_clicked(self, _sender):
        self.toggle_mini_window()

    def _refresh_failover_menu(self):
        """Repaint the three indicator rows. Never raises: this runs from menu
        callbacks and from the tick guard, and a broken indicator must not take
        anything else down with it.
        """
        try:
            snapshot = self.failover.snapshot() if self.failover else None
        except Exception as exc:  # noqa: BLE001 - display unavailable when a status read fails
            snapshot = type(exc).__name__
        self._paint_failover(snapshot)

    def _paint_failover(self, snapshot):
        self._snapshot_at = time.time()
        self._last_snapshot = snapshot if isinstance(snapshot, dict) else None
        try:
            lines = (
                [f"Failover: status unavailable ({snapshot})"]
                if isinstance(snapshot, str)
                else build_failover_lines(
                    snapshot, read_only=not self.capabilities.network_order_write
                )
            )
        except Exception as exc:  # noqa: BLE001 - an indicator is not worth a crash
            lines = [f"Failover: status unavailable ({type(exc).__name__})"]
        # strict=False: the padded list is longer than the rows on purpose.
        for row, text in zip(
            self.failover_rows, lines + [""] * len(self.failover_rows), strict=False
        ):
            # An empty title would leave a clickable-looking blank row.
            row.title = text or " "

    def _manual_switch(self, target: str, label: str):
        text = self._unavailable_text("network_order_write", f"switching to the {label} network")
        if text is not None:
            # Ahead of the configuration check: no config can make this work here.
            self._notify("Network failover", text)
            return
        if self.failover is None:
            self._notify(
                "Network failover",
                "Not configured — set failover_preferred_service and "
                "failover_backup_service in config.yaml.",
            )
            return
        try:
            policy = getattr(self.state_machine, "policy", None)
            if policy and policy.mode == "observe":
                outcome = "skipped: observe mode"
            elif (
                policy
                and policy.mode == "assist"
                and not self.choice_prompt(
                    "Switch networks?",
                    f"Promote the {label} network in the service order.",
                    "Switch",
                    "Cancel",
                )
            ):
                outcome = "Cancelled. Nothing changed."
            elif policy and policy.profiles and not policy.profiles.still_here():
                outcome = "skipped: network trust changed"
            else:
                outcome = self.failover.switch_now(target)
        except Exception as exc:  # noqa: BLE001 - translate failures to a safe notification
            outcome = f"failed: {type(exc).__name__}"
        self.forensic.note(forensic_log.STEP, "manual", detail=f"Switch to {label}", result=outcome)
        self._refresh_failover_menu()
        self._notify(f"Switch to {label}", outcome)

    def switch_to_backup(self, _sender):
        self._manual_switch(BACKUP, "backup")

    def switch_to_preferred(self, _sender):
        self._manual_switch(PREFERRED, "preferred")

    def refresh_failover(self, _sender):
        self._refresh_failover_menu()
        text = failover_status_text(self.failover)
        unavailable = self._unavailable_text("network_order_write", "switching networks")
        if unavailable is not None:
            # With no failover configured, the config.yaml hint would be wrong
            # here; the unavailable text alone is the whole answer.
            text = unavailable if self.failover is None else f"{text} {unavailable}"
        self._notify("Network failover", text)

    def open_last_report(self, _sender=None) -> str:
        """Through `url_opener`, as the privacy policy is: see
        open_url_with_workspace for why not `webbrowser`. Reached from the menu
        and from the dashboard's "Open last incident report".
        """
        path = self.last_report_path
        if not path:
            outcome = "No report has been generated yet."
            self._notify("Last report", outcome)
            return outcome
        detail = ""
        try:
            # as_uri() percent-encodes: the default reports_dir sits under
            # "Application Support", and a raw space makes an invalid file URL.
            # resolve() first: as_uri() raises ValueError on a relative path, and
            # a relative reports_dir is what save_report returns for one.
            opened = bool(self.url_opener(pathlib.Path(path).resolve().as_uri()))
        except Exception as exc:  # noqa: BLE001 - class name only, never raised into the menu
            opened = False
            detail = f" ({type(exc).__name__})"
        if not opened:
            outcome = f"failed: could not open {path}{detail}"
            self._notify("Last report", outcome)
            return outcome
        return f"ok: opened {path}"

    @rumps.clicked("Test network alert")
    def test_network_alert(self, _sender) -> str:
        """Request a test banner. Only the user can tell whether it appeared."""
        return alert.notify("This is a test notification.", title=f"{alert.APP_NAME} · Test alert")

    # --- router ------------------------------------------------------------

    def _notify(self, subtitle: str, message: str, *, identifier: str | None = None):
        """A notification that cannot raise into a menu callback."""
        try:
            if identifier or (subtitle == "Connection recovered" and self._notice_id):
                alert.notify(
                    message,
                    title=alert.APP_NAME,
                    subtitle=subtitle,
                    identifier=identifier or self._notice_id,
                )
            else:
                alert.notify(message, title="Net/DNS Monitor", subtitle=subtitle)
        except Exception:  # noqa: BLE001 - a lost banner must not cost the click
            traceback.print_exc()

    def _router_unavailable(self) -> bool:
        """True, after announcing it, in a build without the router.

        The store build's menu has no Router submenu, so this only matters to a
        caller that reaches these handlers some other way.
        """
        text = self._unavailable_text("router", "the router")
        if text is None:
            return False
        self._notify("Router", text)
        return True

    def _open_router_window(self):
        """Raises on failure; each caller reports it where its user is looking."""
        if self._router_unavailable():
            return
        try:
            if self.router_window is None:
                # A getter and the path, not a copy of the dict: the window writes
                # its own keys through save_config, and reads the live config.
                # The key through the credential store: an app started by
                # LaunchServices has no shell environment, so a Keychain key is
                # the only one it can have.
                from netdnsmonitor.router_window import RouterWindowController

                self.router_window = RouterWindowController(
                    config_getter=lambda: self.config,
                    config_path=self.config_path,
                    app=self,
                    api_key_getter=lambda: self.credentials.get("ANTHROPIC_API_KEY"),
                )
            self.router_window.show()
        except Exception:
            # Cleared so a later attempt rebuilds rather than reusing a
            # half-constructed controller.
            self.router_window = None
            raise

    def open_router_window(self, _sender=None):
        try:
            self._open_router_window()
        except Exception as exc:  # noqa: BLE001 - a failed window must say so
            self._notify(
                "Router console",
                f"Could not open the router console window ({type(exc).__name__}).",
            )

    def configure_router(self, _sender=None):
        """Open the config file this app actually loaded, creating it if absent.

        `open -t` on a missing file exits non-zero and shows nothing, and the
        path used to be hardcoded rather than the one passed to the app.
        """
        if self._router_unavailable():
            return
        path = self.config_path
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            if not os.path.exists(path):
                with open(path, "a", encoding="utf-8"):
                    pass
            result = self.router_run_fn([OPEN_BIN, "-t", path], check=False, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            self._notify("Router", f"Could not open {path} ({type(exc).__name__}).")
            return
        code = getattr(result, "returncode", 0)
        if code != 0:
            self._notify("Router", f"Could not open {path} (open exited {code}).")

    def _router_or_notify(self):
        if self._router_unavailable():
            return None
        if self.router is None:
            self._notify("Router", "Router disabled (set router_enabled)")
        return self.router

    def _start_router_worker(
        self,
        slot: str,
        label: str,
        work: Callable[[], object],
        reveal: bool = False,
    ) -> bool:
        """Run `work` on a worker and queue its text for the UI tick to show.

        Two slots, so a diagnostics read is not refused while the admin dialog
        for Start waits on a password -- and two Starts never stack. `reveal`
        opens the dashboard for output too long for a notification.
        """
        running = getattr(self, slot)
        if running is not None and running.is_alive():
            self._notify("Router", f"{label}: the previous router action is still running.")
            return False

        def runner():
            try:
                outcome = work()
            except Exception as exc:  # noqa: BLE001 - a worker must not die silently
                outcome = f"failed: {type(exc).__name__}"
            self._router_results.put((label, str(outcome), reveal))

        thread = threading.Thread(target=runner, name=f"router{slot}", daemon=True)
        try:
            thread.start()
        except RuntimeError as exc:
            self._notify(
                "Router", f"{label}: failed: could not start a worker ({type(exc).__name__})"
            )
            return False
        setattr(self, slot, thread)
        return True

    def _drain_router_results(self):
        """Main thread: print each outcome to the results pane and announce it.

        The pane, rather than rumps.alert, because an alert is modal: it holds
        the run loop, and with it every monitoring timer, until someone clicks OK.
        """
        while True:
            try:
                label, text, reveal = self._router_results.get_nowait()
            except queue.Empty:
                return
            if reveal:
                try:
                    self.open_dashboard()
                except Exception:  # noqa: BLE001 - the notification still reports it
                    traceback.print_exc()
            self._append_output(f"\n>>> {label}\n{text}\n")
            first = text.strip().splitlines()[0] if text.strip() else "(no output)"
            self._notify("Router", f"{label}: {first[:200]}")

    def start_router(self, _sender=None):
        router = self._router_or_notify()
        if router is not None:
            self._start_router_worker("_router_thread", "Start router", router.start)

    def stop_router(self, _sender=None):
        router = self._router_or_notify()
        if router is not None:
            self._start_router_worker("_router_thread", "Stop router", router.stop)

    def _router_interfaces(self) -> tuple:
        router = self.router
        if router is not None:
            return router.wan_if, router.lan_if
        return self.config["wan_interface"], self.config["lan_interface"]

    def list_interfaces(self, _sender=None):
        if self._router_unavailable():
            return
        run_fn = self.router_run_fn

        def work() -> str:
            from netdnsmonitor.router_window import get_interfaces

            names = get_interfaces(run_fn)
            if not names:
                return "Could not list network interfaces."
            return "\n".join(names)

        self._start_router_worker("_router_info_thread", "Network interfaces", work, reveal=True)

    def troubleshoot_router(self, _sender=None):
        if self._router_unavailable():
            return
        run_fn = self.router_run_fn
        wan, lan = self._router_interfaces()

        def work() -> str:
            from netdnsmonitor.router_window import collect_diagnostics

            lines = collect_diagnostics(run_fn, wan, lan)
            lines.append("\n" + router_nat_text(run_fn))
            return "\n".join(lines)

        self._start_router_worker("_router_info_thread", "Router diagnostics", work, reveal=True)

    # --- login item ----------------------------------------------------------

    def toggle_login(self, sender):
        """Install or remove this item's LaunchAgent, then show what is on disk.

        The checkmark is set from the files after the write, never flipped
        before it: a write that failed used to leave the item checked with no
        agent installed. The service script's agent is reported but not
        removed here -- it carries the supervision flag, and
        `net-dns-monitor-service uninstall` is what takes it out.
        """
        text = self._unavailable_text("launch_agent_login_item", "Start at Login")
        if text is not None:
            # The reason already names the replacement: System Settings' Login Items.
            self._notify("Start at Login", text)
            return
        own = login_agent_path(LOGIN_AGENT_LABEL)
        service = login_agent_path(SERVICE_AGENT_LABEL)
        try:
            if os.path.exists(own):
                os.remove(own)
            elif not os.path.exists(service):
                _install_login_agent(own)
            if os.path.exists(service):
                if _service_supervision_enabled():
                    self._notify(
                        "Start at Login",
                        "Still on: net-dns-monitor-service installed its own login agent. "
                        "Run `net-dns-monitor-service uninstall` to remove it.",
                    )
                else:
                    self._notify(
                        "Start at Login",
                        "Off: supervised startup is stopped. Run "
                        "`net-dns-monitor-service start` to turn it on.",
                    )
        except OSError as exc:
            self._notify("Start at Login", f"Not changed ({type(exc).__name__}).")
        sender.state = login_item_enabled()


STARTUP_FAILED_TITLE = "Net-DNS-Monitor could not start"


def show_startup_alert(title: str, message: str) -> None:
    """Modal, which is acceptable only here: no timer has started, so there is
    no monitoring for it to hold up. rumps.App.run activates the shared
    application before any alert of its own; this runs before run(), so it
    does the same.
    """
    from AppKit import NSApplication

    NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
    rumps.alert(title=title, message=message)


def main(
    app_factory: Optional[Callable[..., rumps.App]] = None,
    startup_alert: Callable[[str, str], object] = show_startup_alert,
    config_path: str = DEFAULT_CONFIG_PATH,
) -> None:
    factory = NetDnsMonitorApp if app_factory is None else app_factory
    try:
        app = factory(config_path=config_path)
    except (ConfigError, ValueError, TypeError, OSError, yaml.YAMLError) as exc:
        # Started from Finder, the Dock or a LaunchAgent, a traceback on stderr
        # reaches nobody: the app never appears, and Settings, which could fix
        # the file, never opens. config_error_text keeps a YAML message, which
        # quotes the file, out of both. TypeError is a value of the wrong type
        # that load_config has no check for; OSError is a config file this
        # account cannot open. Either way the class name is all that is shown.
        problem = config_error_text(exc)
        print(f"{STARTUP_FAILED_TITLE}: {problem}", file=sys.stderr)
        print(f"Config file: {config_path}", file=sys.stderr)
        try:
            startup_alert(STARTUP_FAILED_TITLE, f"{problem}\n\nConfig file: {config_path}")
        except Exception:  # noqa: BLE001 - stderr already has it; still exit 2
            traceback.print_exc()
        sys.exit(2)
    if isinstance(app, NetDnsMonitorApp):
        from netdnsmonitor import freeze_shortcut

        app._freeze_shortcut = freeze_shortcut.install(app.mark_stall)
        try:
            app.run()
        finally:
            if app._freeze_shortcut:
                app._freeze_shortcut.close()
    else:
        app.run()


if __name__ == "__main__":
    main()

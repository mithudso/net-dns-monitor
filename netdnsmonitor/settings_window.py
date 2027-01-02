"""Edit every configurable option in a window, instead of in a text editor.

**Saving rewrites the live config, and that loses its comments.** The repo's
tracked default `config.yaml` carries ~100 lines of them, and they are not
decoration -- the note explaining why `failover_probe_timeout_seconds` has to
grow with the target list is the kind of thing someone needs to read again a
year later. YAML round-tripping with comments intact needs ruamel.yaml, a
dependency this project does not have and would have to freeze into the bundle.

So instead:

* Every save first copies the current file, byte for byte, to
  `config.yaml.bak-<epoch>` (with `-1`, `-2`, ... appended if that name is
  taken). A single fixed `.bak` would be overwritten by the second save with the
  already-stripped version, and the only commented copy would be gone -- exactly
  when someone is clicking Save repeatedly. A bare one-second timestamp fails the
  same way for two saves inside one second.
* The written file carries a header pointing back at the default `config.yaml`
  that ships with the app, which still has every explanation. That is a
  *different* file from the one being overwritten: this window writes the
  per-machine copy at `~/.config/net-dns-monitor/config.yaml`, which install.sh
  first copied from it. The header names the backup it took, and says nothing
  about a backup when none could be taken.
* The window says so before you click, not after.
* Nothing is written unless the whole resulting config passes the same checks
  `load_config` applies. A file it rejects would leave the app unable to start.

**Most changes need a restart**, because they are read once in `App.__init__` --
timer intervals, alert thresholds, the peer windows. The window says which, since
otherwise someone changes a threshold, sees no difference, and reasonably
concludes the setting does not work.
"""

import json
import os
import shutil
import time
import traceback
import weakref
from functools import cache
from typing import Callable, Optional

import yaml

from netdnsmonitor import monitoring_profiles, service_alerts, ui_style
from netdnsmonitor.config import (
    DEFAULT_CONFIG,
    PATH_KEYS,
    ConfigError,
    min_learn_interval,
    normalize_config,
    target_problem,
    validate_config,
)
from netdnsmonitor.service_monitor import _PRESETS as SERVICE_PRESETS
from netdnsmonitor.service_monitor import validate_checks
from netdnsmonitor.settings_recovery import Draft, config_revision, previous_settings
from netdnsmonitor.ui_catalog import CONTROL_TIPS, GROUP_TIPS, SETTING_TIPS

# (key, label, kind). Grouped in display order. `kind` drives parsing, and a
# wrong kind is the difference between 5 and "5" reaching bind() or a timer.
GROUPS = [
    (
        "Application monitoring",
        [
            ("service_checks", "Custom endpoints (comma separated)", "list"),
            ("monitoring_profiles", "Monitoring profiles", "list"),
            ("service_alerts", "Local service alerts", "bool"),
            ("weekly_reports", "Save weekly reports on this Mac", "bool"),
        ],
    ),
    (
        "Recovery and alerts",
        [
            ("profile_label", "Label for next trusted network", "str"),
            ("recovery_mode", "New trusted network recovery", "str"),
            ("repair_budget", "Repairs per hour", "int"),
            ("repair_cooldown_seconds", "Cooldown per repair (seconds)", "int"),
            ("maintenance_window", "Pause repairs (HH:MM-HH:MM)", "str"),
            ("recovery_notifications", "Notify on confirmed recovery", "bool"),
            ("peer_require_auth", "Require a shared peer key", "bool"),
        ],
    ),
    (
        "Performance intelligence",
        [
            ("performance_enabled", "Monitor network performance", "bool"),
            ("adaptive_capture", "Capture slowdowns automatically", "bool"),
            ("low_power_mode", "Low-power mode", "bool"),
            ("performance_active_probes", "Additional connectivity checks", "bool"),
            ("performance_sensitivity", "Warning sensitivity", "float"),
            ("performance_baseline_rtt", "Learn latency baseline", "bool"),
            ("performance_baseline_loss", "Learn packet loss baseline", "bool"),
            ("performance_baseline_dns", "Learn DNS time baseline", "bool"),
            ("performance_baseline_throughput", "Learn throughput baseline", "bool"),
            ("performance_baseline_apps", "Compare application response times", "bool"),
        ],
    ),
    (
        "Analysis and updates",
        [
            ("deferred_analysis", "Retry diagnosis after recovery", "bool"),
            ("local_ai_model", "Local Ollama model", "str"),
            ("automatic_updates", "Automatic direct app updates", "bool"),
        ],
    ),
    (
        "Ping heartbeat",
        [
            ("menu_sparkline", "Show menu bar latency trend", "bool"),
            ("ping_host_v6", "IPv6 host to ping first (blank = off)", "str"),
            ("ping_host", "Host to ping", "str"),
            ("ping_fallback_host", "Fallback host to ping (blank = off)", "str"),
            ("ping_host_name", "Last IPv6 host name (blank = off)", "str"),
            ("ping_interval_seconds", "Ping every (seconds)", "int"),
            ("ping_timeout_seconds", "Ping timeout (seconds)", "float"),
            ("ping_failure_threshold", "Alert after N failed pings", "int"),
            ("ping_alert_repeat_seconds", "Re-alert every (0 = never)", "int"),
            ("ping_loss_window", "Loss averaged over N pings", "int"),
        ],
    ),
    (
        "Incident detection",
        [
            ("external_targets", "Internet targets (IP:port)", "targets"),
            ("internal_targets", "LAN targets (IP:port)", "targets"),
            ("poll_interval_seconds", "Probe every (seconds)", "int"),
            ("failure_threshold", "Incident after N failures", "int"),
            ("success_threshold", "Clear after N successes", "int"),
            ("dns_controls", "Independent DNS controls", "list"),
            ("domains", "Domains to check", "list"),
            ("log_lookback", "Log lookback window", "str"),
            ("sensitive_strings", "Redact from escalations", "list"),
        ],
    ),
    (
        "Resolution monitor",
        [
            ("resolution_interval_seconds", "Batch every (seconds)", "int"),
            ("resolution_stall_seconds", "Counts as a stall at (seconds)", "float"),
            ("resolution_batch_deadline_seconds", "Batch deadline (seconds)", "int"),
            ("resolution_timeout_seconds", "Per-lookup timeout (advisory)", "float"),
            ("resolution_max_workers", "Parallel lookups", "int"),
        ],
    ),
    (
        "Windows and graphs",
        [
            ("open_dashboard_at_launch", "Open dashboard at launch", "bool"),
            ("auto_open_console", "Open console at launch", "bool"),
            ("ui_refresh_seconds", "Window refresh (seconds)", "int"),
            ("dock_refresh_seconds", "Dock tile refresh (seconds)", "int"),
            ("history_max_samples", "Graph history samples", "int"),
        ],
    ),
    (
        "LAN peer discovery",
        [
            ("peer_discovery_enabled", "Broadcast hostname and health", "bool"),
            ("peer_port", "UDP port", "int"),
            ("peer_announce_seconds", "Announce every (seconds)", "int"),
            ("peer_current_seconds", "Counts as current for (seconds)", "int"),
            ("peer_recent_seconds", "Counts as recent for (seconds)", "int"),
            ("peer_probe_wait_seconds", "Wait for peer replies (seconds)", "int"),
        ],
    ),
    (
        "System log viewer",
        [
            ("log_view_enabled", "Enabled", "bool"),
            ("log_view_errors_only", "Start with errors only", "bool"),
            ("log_view_backfill_window", "Backfill window at launch", "str"),
            ("log_view_poll_window", "Poll window", "str"),
            ("log_view_poll_seconds", "Poll every (seconds)", "int"),
            ("log_view_timeout_seconds", "Read timeout (seconds)", "int"),
            ("log_view_max_entries", "Entries held in memory", "int"),
            ("log_view_row_limit", "Rows drawn in the pane", "int"),
            ("log_view_announce_limit", "New errors announced per poll", "int"),
            ("log_view_noise_patterns", "Drop entries containing (comma separated)", "list"),
        ],
    ),
    (
        # Service names are free text on purpose: they must match
        # `networksetup -listallnetworkservices` exactly, and a dropdown built
        # from a cached list would go stale the moment an adapter is unplugged.
        "Network failover",
        [
            ("failover_enabled", "Fail over automatically", "bool"),
            ("failover_preferred_service", "Preferred service", "str"),
            ("failover_backup_service", "Backup service", "str"),
            ("failover_backup_services", "Additional backup services", "list"),
            ("failover_trigger_classifications", "Trigger on (comma separated)", "list"),
            ("failover_failback_threshold", "Healthy ticks before failback", "int"),
            ("failover_cooldown_seconds", "Switch cooldown (seconds)", "int"),
            ("failover_max_switches_per_hour", "Maximum switches per hour", "int"),
            (
                # "targets", not "list": these are host/port pairs and need the
                # same parser `external_targets` uses. As a plain list the window
                # would save ["192.168.68.1:53"] -- strings, not pairs -- and the
                # prober would silently probe nothing.
                "failover_probe_targets",
                "Reachability targets (IP:port)",
                "targets",
            ),
            ("failover_probe_timeout_seconds", "Probe budget (0 = default)", "float"),
            ("failover_speedtest_host", "Throughput probe host", "str"),
            ("failover_speedtest_path", "Throughput probe path", "str"),
            ("failover_speedtest_port", "Throughput probe port", "int"),
            ("failover_speedtest_timeout_seconds", "Throughput probe timeout (seconds)", "float"),
            ("failover_speedtest_max_bytes", "Throughput probe max bytes", "int"),
        ],
    ),
    (
        "Domain learning",
        [
            # "float", not "int": the default is 2.0, and int(float("0.5")) is 0 --
            # a timeout that makes every connect fail at once.
            ("probe_timeout_seconds", "Probe timeout (seconds)", "float"),
            ("control_domain", "Control domain (known-good name)", "str"),
            ("learn_domains_from_logs", "Learn domains from the log", "bool"),
            ("max_learned_domains", "Maximum learned domains", "int"),
            ("domain_learn_interval_seconds", "Learn every (seconds)", "int"),
        ],
    ),
    (
        # The two secrets are deliberately absent: the Slack webhook URL comes
        # from SLACK_WEBHOOK_URL and the SMTP password from SMTP_PASSWORD, so a
        # config file that gets shared or synced carries no credential. Putting
        # either in this window would write it straight into config.yaml.
        "Notifications",
        [
            ("slack_enabled", "Send to Slack", "bool"),
            ("email_enabled", "Send email", "bool"),
            ("email_recipients", "Email recipients (comma separated)", "list"),
            ("email_from", "From address", "str"),
            ("smtp_host", "SMTP host", "str"),
            ("smtp_port", "SMTP port", "int"),
            ("smtp_username", "SMTP username", "str"),
            ("smtp_starttls", "Use STARTTLS", "bool"),
            ("notify_timeout_seconds", "Send timeout (seconds)", "int"),
        ],
    ),
    (
        "Remediation scripts",
        [
            ("custom_remediation_scripts_enabled", "Run my edited and custom scripts", "bool"),
            ("remediation_scripts_dir", "Scripts folder", "str"),
            ("remediation_script_timeout_seconds", "Script timeout (seconds)", "float"),
        ],
    ),
    (
        "Fleet reporting",
        [
            ("fleet_reporting_enabled", "Report to a central server", "bool"),
            ("fleet_server_address", "Server address (blank = broadcast)", "str"),
            ("fleet_port", "Fleet UDP port", "int"),
            ("fleet_heartbeat_seconds", "Heartbeat (seconds)", "float"),
            ("fleet_machine_name", "Machine name (blank = host name)", "str"),
            ("fleet_allow_unsigned", "Accept unsigned reports", "bool"),
            ("fleet_server_enabled", "Run the server in headless mode", "bool"),
            ("fleet_server_log_path", "Server event log", "str"),
            ("fleet_server_state_path", "Server state file", "str"),
            ("fleet_keys_path", "Server machine keys", "str"),
            ("fleet_stale_seconds", "Silent after (seconds)", "float"),
        ],
    ),
    (
        "Files and folders",
        [
            ("reports_dir", "Incident reports", "str"),
            ("learned_domains_path", "Learned domains", "str"),
            ("failover_state_path", "Failover state", "str"),
            ("resolution_log_path", "Resolution log", "str"),
            ("forensic_log_path", "Forensic journal", "str"),
            ("forensic_episodes_dir", "Forensic episodes", "str"),
            ("peer_record_path", "Peer record", "str"),
            ("history_path", "Graph history", "str"),
        ],
    ),
    (
        # The in-app router conflicts with the standalone router/ stack: both
        # rewrite pf NAT rules and run DHCP on the LAN interface.
        "Router (not with the router/ stack)",
        [
            ("router_enabled", "Enable Router menu (bootpd; admin)", "bool"),
            ("wan_interface", "Upstream interface (e.g. en3)", "str"),
            ("lan_interface", "LAN interface (e.g. en0)", "str"),
            ("lan_ip", "LAN address", "str"),
            ("lan_netmask", "LAN netmask", "str"),
            ("dhcp_start", "DHCP range start", "str"),
            ("dhcp_end", "DHCP range end", "str"),
        ],
    ),
]

# Read once in App.__init__, so editing them changes nothing until a restart.
NEEDS_RESTART = {
    "recovery_mode",
    "repair_budget",
    "repair_cooldown_seconds",
    "maintenance_window",
    "peer_require_auth",
    "open_dashboard_at_launch",
    "auto_open_console",
    "external_targets",
    "internal_targets",
    "reports_dir",
    "resolution_log_path",
    "forensic_log_path",
    "forensic_episodes_dir",
    "peer_record_path",
    "history_path",
    "ping_interval_seconds",
    "ping_failure_threshold",
    "ping_alert_repeat_seconds",
    "ping_loss_window",
    "poll_interval_seconds",
    "failure_threshold",
    "success_threshold",
    "dns_controls",
    "domains",
    "log_lookback",
    "sensitive_strings",
    "resolution_interval_seconds",
    "ui_refresh_seconds",
    "history_max_samples",
    # Turning discovery off at runtime only makes peer_tick return early. The
    # socket and its reader keep answering PROBE with this machine's hostname and
    # health until a restart closes them.
    "peer_discovery_enabled",
    "peer_port",
    "peer_announce_seconds",
    "peer_current_seconds",
    "peer_recent_seconds",
    # The log viewer's timer, buffer, reader and starting filter are all built
    # once in App.__init__. The window's own controls change the live filter; the
    # config values behind them do not take effect until a restart.
    "log_view_enabled",
    "log_view_errors_only",
    "log_view_backfill_window",
    "log_view_poll_seconds",
    "log_view_timeout_seconds",
    "log_view_max_entries",
    # The prober, the learner and its store are built once in build_state_machine,
    # and the notifier once in App.__init__ -- editing any of these changes
    # nothing until a restart.
    "probe_timeout_seconds",
    "control_domain",
    "learn_domains_from_logs",
    "learned_domains_path",
    "max_learned_domains",
    "domain_learn_interval_seconds",
    "slack_enabled",
    "email_enabled",
    "email_recipients",
    "email_from",
    "smtp_host",
    "smtp_port",
    "smtp_username",
    "smtp_starttls",
    "notify_timeout_seconds",
    # NetworkFailover and its store are built once in App.__init__ too.
    "failover_enabled",
    "failover_preferred_service",
    "failover_backup_service",
    "failover_backup_services",
    "failover_trigger_classifications",
    "failover_failback_threshold",
    "failover_cooldown_seconds",
    "failover_max_switches_per_hour",
    "failover_state_path",
    "failover_probe_targets",
    "failover_probe_timeout_seconds",
    "failover_speedtest_host",
    "failover_speedtest_path",
    "failover_speedtest_port",
    "failover_speedtest_timeout_seconds",
    "failover_speedtest_max_bytes",
    # The script store and the executor's timeout are built once in App.__init__.
    "custom_remediation_scripts_enabled",
    "remediation_scripts_dir",
    "remediation_script_timeout_seconds",
    # Fleet reporting and the server are built when the headless process starts.
    "fleet_reporting_enabled",
    "fleet_server_address",
    "fleet_port",
    "fleet_heartbeat_seconds",
    "fleet_machine_name",
    "fleet_allow_unsigned",
    "fleet_server_enabled",
    "fleet_server_log_path",
    "fleet_server_state_path",
    "fleet_keys_path",
    "fleet_stale_seconds",
    # The Router is built once in App.__init__ but never started there: only
    # Router > Start or the router window starts it. That object is built from
    # these keys at launch, so a change here needs a restart to reach it.
    "router_enabled",
    "wan_interface",
    "lan_interface",
    "lan_ip",
    "lan_netmask",
    "dhcp_start",
    "dhcp_end",
}

FIELDS = [(key, label, kind) for _group, fields in GROUPS for key, label, kind in fields]
LABELS = {key: label for key, label, _kind in FIELDS}

HEADER = """# Written by Net-DNS-Monitor's settings window.
#
# Comments from a hand-edited config are NOT preserved by that window. The
# tracked default config.yaml in the Net-DNS-Monitor repository -- the file
# install.sh copies into place on first install -- still explains every key below.
"""

# Appended only when a backup was actually written, so the file never claims a
# copy that does not exist.
BACKUP_NOTE = """#
# The previous version of this file was saved alongside it as {name}.
"""


def format_field(kind: str, value) -> str:
    """Config value -> text for the field."""
    if kind == "bool":
        return "yes" if value else "no"
    if kind == "list":
        parts = [str(v) for v in (value or [])]
        # Plain comma-separated input remains convenient for domains. A JSON
        # list preserves literal commas, whitespace and empty suppression or
        # redaction tokens when an unrelated setting is saved.
        if any(
            not part or part != part.strip() or any(c in part for c in ',"[]\r\n') for part in parts
        ):
            return json.dumps(parts, ensure_ascii=False)
        return ", ".join(parts)
    if kind == "targets":
        # An entry that is not a pair is shown as written, not unpacked. An older
        # window saved ["192.168.68.1:53"] as plain strings, and unpacking one
        # raised inside open_settings, so the Settings window never opened.
        parts = []
        for target in value or []:
            if isinstance(target, (list, tuple)) and len(target) == 2:
                parts.append(f"{target[0]}:{target[1]}")
            else:
                parts.append(str(target))
        return ", ".join(parts)
    if value is None:
        return ""
    return str(value)


def parse_field(kind: str, text: str, label: str = ""):
    """Text from the field -> a typed config value.

    Raises ValueError naming the field. A silently wrong type here is worse than
    an error: `peer_port` as the string "45737" reaches `bind()` and raises
    TypeError deep in a worker, and `ping_interval_seconds` as a string makes a
    timer that never fires.
    """
    text = (text or "").strip()
    name = label or kind
    if kind == "bool":
        if text.lower() in ("yes", "true", "1", "on"):
            return True
        if text.lower() in ("no", "false", "0", "off"):
            return False
        raise ValueError(f"{name}: expected yes or no, got {text!r}")
    if kind == "list":
        if text.startswith("["):
            try:
                values = json.loads(text)
            except (ValueError, RecursionError):
                raise ValueError(f"{name}: expected a JSON list of strings") from None
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError(f"{name}: expected a JSON list of strings")
            return values
        return [part.strip() for part in text.split(",") if part.strip()]
    if kind == "targets":
        # app.py does `tuple(t)` on each entry and the prober unpacks host, port,
        # so a malformed entry has to be rejected here rather than raising inside
        # a probe on a background timer.
        # rpartition, so an IPv6 address keeps its own colons: fe80::1%en0:53.
        targets = []
        for part in (p.strip() for p in text.split(",")):
            if not part:
                continue
            host, _, port = part.rpartition(":")
            host, port = host.strip(), port.strip()
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            if not host or not (port.isascii() and port.isdigit()):
                raise ValueError(f"{name}: expected IP:port entries, got {part!r}")
            target = [host, int(port)]
            problem = target_problem(target)
            if problem is not None:
                raise ValueError(f"{name}: {problem} (in {part!r})")
            targets.append(target)
        return targets
    if kind == "int":
        try:
            as_float = float(text)
            # "5.9" used to become 5 silently. A fraction is a typo or a
            # misunderstanding of the unit; saving a different number than the
            # one typed hides it.
            if as_float != int(as_float):
                raise ValueError(text)
            value = int(as_float)
        except (ValueError, OverflowError):
            # OverflowError is not hypothetical: float("inf") parses fine and
            # int() then refuses it, and that exception is not a ValueError -- so
            # it escaped past the window's handler into an AppKit callback, where
            # the click simply appeared to do nothing.
            raise ValueError(f"{name}: expected a whole number, got {text!r}") from None
        # Zero stays legal: it means "never" or "use the default" for several
        # keys. Below zero reaches rumps.Timer as an interval.
        if value < 0:
            raise ValueError(f"{name}: expected a whole number of 0 or more, got {text!r}")
        return value
    if kind == "float":
        try:
            value = float(text)
        except ValueError:
            raise ValueError(f"{name}: expected a number, got {text!r}") from None
        # inf/nan parse as floats and would reach a timer interval or a timeout.
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"{name}: expected a finite number, got {text!r}")
        if value < 0:
            raise ValueError(f"{name}: expected a number of 0 or more, got {text!r}")
        return value
    return text


# Keys whose consumers treat 0 as "off by accident": a zero threshold or window
# would divide, never fire, or fire on nothing. Zero stays legal elsewhere.
MIN_ONE = frozenset(
    {"failure_threshold", "success_threshold", "ping_failure_threshold", "ping_loss_window"}
)


def collect(values: dict, current_config: Optional[dict] = None) -> dict:
    """Parse a {key: text} mapping into typed config values.

    Every field is parsed before anything is written, so one bad value means
    nothing is saved rather than half a config being applied.
    """
    parsed = {}
    for key, label, kind in FIELDS:
        if key in values:
            parsed[key] = parse_field(kind, values[key], label)
            if key in MIN_ONE and parsed[key] < 1:
                raise ValueError(
                    f"{label}: expected a whole number of 1 or more, got {values[key]!r}"
                )
    if "domain_learn_interval_seconds" in parsed:
        # load_config raises a too-short interval to 2 x poll without a word, so
        # the file would keep a number the app never uses. Refuse it here, judged
        # against the poll in the same submission, else the running config's.
        poll = parsed.get("poll_interval_seconds")
        if poll is None:
            poll = (current_config or {}).get(
                "poll_interval_seconds", DEFAULT_CONFIG["poll_interval_seconds"]
            )
        floor = min_learn_interval(poll)
        if parsed["domain_learn_interval_seconds"] < floor:
            raise ValueError(
                f"{LABELS.get('domain_learn_interval_seconds', 'domain_learn_interval_seconds')}: "
                f"must be at least {floor:g} seconds (twice the poll interval)"
            )
    # The checks load_config applies, on the fields that were sent. A value it
    # would refuse has to be refused here, before a file the app cannot start
    # from is written.
    try:
        validate_config(parsed)
    except ConfigError as exc:
        raise ValueError(f"{LABELS.get(exc.key, exc.key)}: {exc}") from None
    return parsed


def backup_path(
    path: str,
    clock: Callable[[], float] = time.time,
    exists: Callable[[str], bool] = os.path.exists,
) -> str:
    """`<path>.bak-<epoch>`, with -1, -2, ... appended until the name is free.

    The epoch has one-second resolution. Without the suffix, two saves inside
    one second pick the same name, and the second backup -- already stripped of
    comments -- replaces the only commented copy.
    """
    base = f"{path}.bak-{int(clock())}"
    candidate, n = base, 1
    while exists(candidate):
        candidate = f"{base}-{n}"
        n += 1
    return candidate


def _collapse_home(value):
    """/Users/<name>/x -> ~/x. load_config expands `~` on every read, so the file
    only needs the portable form. An absolute home path pins the file to one
    account, and under the App Store sandbox `~` resolves inside the app's
    container, so a saved absolute path would point outside it.
    """
    home = os.path.expanduser("~")
    if not isinstance(value, str) or home in ("", "~", os.sep):
        return value
    if value == home:
        return "~"
    if value.startswith(home + os.sep):
        return "~" + value[len(home) :]
    return value


def save_config(
    path: str,
    updates: dict,
    existing: Optional[dict] = None,
    clock: Callable[[], float] = time.time,
    writer: Optional[Callable[[str, str], None]] = None,
) -> dict:
    """Write the config, backing up whatever was there first.

    Returns {"path", "backup"} where backup is None if there was nothing to back
    up. The merge is onto the file's own contents rather than onto the running
    config, so a key the window does not expose is preserved rather than being
    silently reset to its default.

    Raises ValueError (a config.ConfigError naming the key), before anything is
    written, if load_config would refuse the merged result.
    """
    if writer is None:
        from netdnsmonitor.report_storage import _atomic_write

        writer = _atomic_write

    # A symlinked config.yaml (a dotfiles checkout, say) is written through to its
    # target. os.replace on the link path swaps the link for a regular file, and
    # the target silently stops receiving changes.
    real = os.path.realpath(path)

    on_disk = {}
    if existing is not None:
        on_disk = dict(existing)
    elif os.path.isfile(real):
        try:
            with open(real, encoding="utf-8") as f:
                loaded = yaml.safe_load(f)
            if isinstance(loaded, dict):
                on_disk = loaded
        except (OSError, UnicodeError, yaml.YAMLError):
            # An unreadable or malformed file must not block saving a good one --
            # that is the situation someone opens this window to get out of.
            # UnicodeError specifically: a config that is not valid UTF-8 raises
            # UnicodeDecodeError, which is not an OSError, and it escaped.
            on_disk = {}

    merged = {**on_disk, **updates}
    candidate = {**DEFAULT_CONFIG, **merged}
    normalize_config(candidate)
    validate_config(candidate)
    for key in PATH_KEYS:
        if key in merged:
            merged[key] = _collapse_home(merged[key])

    backup = None
    if os.path.isfile(real):
        backup = backup_path(real, clock)
        try:
            with open(real, "rb") as f:
                raw = f.read()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                # Not UTF-8, so the text writer cannot take it. Copy the bytes:
                # skipping the backup here would overwrite the only copy of a
                # file nobody has been able to read back.
                shutil.copyfile(real, backup)
            else:
                writer(backup, text)
        except OSError:
            # Failing to back up must not stop the save -- but it must be
            # reported as "no backup" rather than claimed.
            backup = None

    header = HEADER
    if backup is not None:
        header += BACKUP_NOTE.format(name=os.path.basename(backup))
    body = yaml.safe_dump(merged, default_flow_style=False, sort_keys=True, allow_unicode=True)
    os.makedirs(os.path.dirname(real) or ".", exist_ok=True)
    writer(real, header + "\n" + body)
    return {"path": path, "backup": backup}


def _same(before, after) -> bool:
    # A null string setting is shown as a blank field, which parses back as "".
    # That round trip is not a change.
    return before == after or (before in (None, "") and after in (None, ""))


# How each build restarts. The store build ships no service script, so naming
# it there sends someone after a command that does not exist.
SERVICE_RESTART_HINT = "Run: net-dns-monitor-service restart"
STORE_RESTART_HINT = "Quit and reopen Net-DNS-Monitor."

# Where the direct build keeps its config. The store build's is inside its
# sandbox container, so the app passes the real path there instead.
DEFAULT_CONFIG_PATH_DISPLAY = "~/.config/net-dns-monitor/config.yaml"


RESTART_KEYS_SHOWN = 4


def restart_note(
    updates: dict,
    previous: Optional[dict] = None,
    restart_hint: str = SERVICE_RESTART_HINT,
    changed: Optional[set] = None,
) -> str:
    """Which of these need a restart, in words for the window.

    `changed` is an alternative to `previous`: the set of keys whose text differs
    from what the window loaded.

    The window sends every field, so `updates` alone names every restart-only key
    whether or not it changed. Pass `previous` (the config as loaded before the
    save) to name only the keys whose value actually changed.
    """
    keys = list(updates)
    if previous is not None:
        keys = [key for key in keys if not _same(previous.get(key), updates[key])]
    if changed is not None:
        keys = [key for key in keys if key in changed]
    pending = sorted(key for key in keys if key in NEEDS_RESTART)
    if not pending:
        return "Saved. These take effect immediately."
    # The status label holds about three lines. A full list pushed the restart
    # instruction out of view, which is the one line that matters.
    named = ", ".join(pending[:RESTART_KEYS_SHOWN])
    if len(pending) > RESTART_KEYS_SHOWN:
        named += f" and {len(pending) - RESTART_KEYS_SHOWN} more"
    return f"Saved. These need a restart to take effect ({len(pending)}): {named}.\n{restart_hint}"


def settings_notice(
    config_path_display: str = DEFAULT_CONFIG_PATH_DISPLAY,
    restart_hint: str = SERVICE_RESTART_HINT,
) -> str:
    """The warning above the fields. The path gets a line of its own: a sandbox
    container path is longer than the label is wide.
    """
    name = os.path.basename(config_path_display) or "config.yaml"
    return (
        "Saving rewrites this file and does not keep its comments:\n"
        f"{config_path_display}\n"
        f"The previous file is backed up as {name}.bak-<timestamp>.\n"
        f"Most changes need a restart. {restart_hint}"
    )


# --- the window ------------------------------------------------------------

WINDOW_WIDTH = 700
ROW_HEIGHT = 26
LABEL_WIDTH = 300
FIELD_WIDTH = 210
GROUP_GAP = 24
# Room for the notice's path line to wrap once: a sandbox container path runs
# past the width of the window.
NOTICE_HEIGHT = 70
SUMMARY_HEIGHT = 32
FILTER_HEIGHT = 36
CHROME_HEIGHT = 76 + NOTICE_HEIGHT + SUMMARY_HEIGHT + FILTER_HEIGHT
SERVICE_HEIGHT = 80
ALERT_HEIGHT = 34
PRESET_HEIGHT = 38
# Existing shortcuts leave the console setting alone. Quiet startup is opt-in.
DISPLAY_PRESETS = {
    "menu": ("Compact", False, False),
    "trend": ("Trend", True, False),
    "dashboard": ("Dashboard", True, True),
    "quiet": ("Menu bar only", None, False),
}


def _combine_services(saved: list[str], selected: list[str], custom: list[str]) -> list[str]:
    """Keep existing presets in their original case and position on unrelated saves."""
    result = []
    endpoints = iter(custom)
    for item in saved:
        if item.lower() in SERVICE_PRESETS:
            if item.lower() in selected:
                result.append(item)
        else:
            endpoint = next(endpoints, None)
            if endpoint is not None:
                result.append(endpoint)
    result.extend(endpoints)
    existing = {s.lower() for s in saved}
    result.extend(key for key in selected if key not in existing)
    return result


# The row of options that are not config keys (login item, credentials, ...).
APP_ROW_HEIGHT = 40


@cache
def _document_class():
    import AppKit

    class NDMSettingsForm(AppKit.NSView):
        # Keep a short list of search matches against the top of the scroll view.
        def isFlipped(self):
            return True

        def controlTextDidChange_(self, notification):
            if (owner := self.owner()) is not None:
                owner._edited()

        def controlTextDidEndEditing_(self, notification):
            # Keep a row in place while the user edits it back to its saved value.
            if (owner := self.owner()) is not None and owner.changed_only.state():
                owner._filter(reset=False)

    return NDMSettingsForm


class SettingsWindow:
    """A field per option, in a scrolling list. Retained by App, like the others."""

    def __init__(
        self,
        on_save: Callable[[dict], str],
        config_path_display: Optional[str] = None,
        restart_hint: Optional[str] = None,
        hidden_keys: frozenset = frozenset(),
        app_options: Optional[list] = None,
        on_app_action: Optional[Callable[[str], None]] = None,
        running_config: Optional[dict] = None,
        store_build: bool = False,
        on_restart: Optional[Callable[[dict], str]] = None,
    ):
        import AppKit

        from netdnsmonitor.dashboard import _label, _make_button_target

        self.on_save = on_save
        self.on_app_action = on_app_action
        self.app_options = list(app_options or [])
        self.app_controls = {}
        self.fields = {}
        self.active_labels = {}
        self.service_buttons = {}
        self.display_buttons = {}
        self._saved_services = []
        self._saved = {}
        self._path = config_path_display
        self._revision = None
        self._previous_preview = False
        self._store_build = store_build
        self._service_status = None
        self._pending = set()
        self._sections = {}
        self._rows = {}
        self._first_load = True
        self._draft = None
        self._running = running_config
        self._on_restart = on_restart
        self.restart_button = None
        # Features the current build cannot run are not offered. A hidden key
        # has no field, so collect never sees it and save never writes it.
        self.hidden_keys = frozenset(hidden_keys)
        visible_groups = [
            (g, [f for f in fields if f[0] not in self.hidden_keys]) for g, fields in GROUPS
        ]
        visible_groups = [(g, fields) for g, fields in visible_groups if fields]
        # Field text as of the last load(), so a save can say which keys changed.
        self._loaded: dict[str, str] = {}
        self._target = _make_button_target(self._handle)

        rows = sum(len(fields) for _g, fields in visible_groups)
        content_height = rows * ROW_HEIGHT + len(visible_groups) * GROUP_GAP + 20
        if "service_checks" not in self.hidden_keys:
            content_height += SERVICE_HEIGHT
        if "service_alerts" not in self.hidden_keys:
            content_height += ALERT_HEIGHT
        content_height += PRESET_HEIGHT
        visible_height = min(500 - FILTER_HEIGHT, content_height)
        app_row = APP_ROW_HEIGHT if self.app_options else 0

        self.window = AppKit.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            AppKit.NSMakeRect(0, 0, WINDOW_WIDTH, visible_height + CHROME_HEIGHT + app_row),
            AppKit.NSWindowStyleMaskTitled
            | AppKit.NSWindowStyleMaskClosable
            | AppKit.NSWindowStyleMaskResizable,
            AppKit.NSBackingStoreBuffered,
            False,
        )
        # Keep room for the fixed-width option row and footer. Only the
        # scrolling form gives up height when the window is shortened.
        self.window.setContentMinSize_(
            (WINDOW_WIDTH, CHROME_HEIGHT + app_row + min(visible_height, 5 * ROW_HEIGHT))
        )
        self.window.setTitle_("Net-DNS-Monitor Settings")
        self.window.setReleasedWhenClosed_(False)
        self.window.center()
        outer = self.window.contentView()

        # The warning goes above the fields, not in a dialog after saving: by then
        # the comments are already gone.
        self.notice = _label(
            AppKit,
            AppKit.NSMakeRect(
                16,
                visible_height + 62 + SUMMARY_HEIGHT + FILTER_HEIGHT,
                WINDOW_WIDTH - 32,
                NOTICE_HEIGHT,
            ),
            settings_notice(
                config_path_display or DEFAULT_CONFIG_PATH_DISPLAY,
                restart_hint or SERVICE_RESTART_HINT,
            ),
            9.5,
        )
        self.notice.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewMinYMargin)
        outer.addSubview_(self.notice)

        y = visible_height + 56 + FILTER_HEIGHT
        self.summary = _label(
            AppKit,
            AppKit.NSMakeRect(16, y, WINDOW_WIDTH - (212 if on_restart else 32), 22),
            "",
            10.5,
        )
        self.summary.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewMinYMargin)
        outer.addSubview_(self.summary)
        if on_restart:
            button = AppKit.NSButton.alloc().initWithFrame_(
                AppKit.NSMakeRect(WINDOW_WIDTH - 185, y, 165, 28)
            )
            button.setTitle_("Restart and apply…")
            button.setAutoresizingMask_(AppKit.NSViewMinXMargin | AppKit.NSViewMinYMargin)
            button.setIdentifier_("restart")
            button.setTarget_(self._target)
            button.setAction_("invoke:")
            button.setEnabled_(False)
            ui_style.style_button(AppKit, button)
            ui_style.tip(
                button, "Confirm a restart of this supervised app to apply saved settings."
            )
            outer.addSubview_(button)
            self.restart_button = button

        scroll = AppKit.NSScrollView.alloc().initWithFrame_(
            AppKit.NSMakeRect(16, 52, WINDOW_WIDTH - 32, visible_height)
        )
        scroll.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewHeightSizable)
        scroll.setHasVerticalScroller_(True)
        ui_style.style_pane(AppKit, scroll)
        document = (
            _document_class()
            .alloc()
            .initWithFrame_(AppKit.NSMakeRect(0, 0, WINDOW_WIDTH - 52, content_height))
        )
        document.owner = weakref.ref(self)
        self.document = document
        self._add_filters(AppKit, outer, visible_height + 56)
        self._add_display_presets(AppKit, document, 10)
        self.empty = _label(AppKit, AppKit.NSMakeRect(8, 14, WINDOW_WIDTH - 70, 24), "", 11)
        document.addSubview_(self.empty)
        # All controls stay alive while filtering, including incomplete edits.
        y = 0
        for group, fields in visible_groups:
            heading = _label(AppKit, AppKit.NSMakeRect(8, y, LABEL_WIDTH, 18), group.upper(), 10.0)
            ui_style.tip(heading, GROUP_TIPS.get(group, group))
            document.addSubview_(heading)
            headings = [heading]
            self._sections[group] = (headings, [key for key, _, _ in fields])
            for x, title in (
                (LABEL_WIDTH + 12, "SAVED / EDIT"),
                (LABEL_WIDTH + FIELD_WIDTH + 22, "ACTIVE NOW"),
            ):
                heading = _label(AppKit, AppKit.NSMakeRect(x, y, 112, 18), title, 10.0)
                document.addSubview_(heading)
                headings.append(heading)
            for key, label, kind in fields:
                if key == "service_checks":
                    self._add_services(AppKit, document, 0, store_build)
                suffix = "  (restart)" if key in NEEDS_RESTART else ""
                row_label = _label(
                    AppKit,
                    AppKit.NSMakeRect(8, y + 3, LABEL_WIDTH, 18),
                    label + suffix,
                    10.5,
                )
                ui_style.tip(row_label, SETTING_TIPS[key])
                document.addSubview_(row_label)
                frame = AppKit.NSMakeRect(LABEL_WIDTH + 12, y, FIELD_WIDTH, 21)
                if kind == "bool":
                    field = AppKit.NSButton.checkboxWithTitle_target_action_(
                        "Enabled", self._target, "invoke:"
                    )
                    field.setFrame_(frame)
                else:
                    field = AppKit.NSTextField.alloc().initWithFrame_(frame)
                    field.setDelegate_(document)
                    field.setFont_(
                        AppKit.NSFont.monospacedSystemFontOfSize_weight_(
                            10.5, AppKit.NSFontWeightRegular
                        )
                    )
                if key == "service_checks":
                    field.setPlaceholderString_("https://example.com")
                elif key == "service_alerts":
                    field.setTitle_(
                        "Saved preference only" if store_build else "On trusted networks"
                    )
                    field.setEnabled_(not store_build)
                    self.alert_guidance = _label(
                        AppKit, AppKit.NSMakeRect(8, y, 630, ALERT_HEIGHT - 2), "", 10.5
                    )
                    self.alert_guidance.cell().setWraps_(True)
                    document.addSubview_(self.alert_guidance)
                elif key == "monitoring_profiles":
                    field.setPlaceholderString_("Work=teams+dns+vpn")
                    row_label.setFrameSize_((145, 18))
                    self.profile_menu, _ = ui_style.make_pulldown(
                        AppKit,
                        AppKit.NSMakeRect(157, y, 147, 24),
                        "Add or edit…",
                        SETTING_TIPS[key],
                        [],
                        self._target,
                    )
                    self.profile_menu.setAccessibilityLabel_("Add or edit monitoring profiles")
                    document.addSubview_(self.profile_menu)
                elif kind in ("list", "targets"):
                    field.setPlaceholderString_("Separate entries with commas")
                field.setIdentifier_(key)
                field.setAccessibilityLabel_(row_label.stringValue())
                ui_style.tip(field, SETTING_TIPS[key])
                document.addSubview_(field)
                self.fields[key] = field
                active = _label(
                    AppKit,
                    AppKit.NSMakeRect(LABEL_WIDTH + FIELD_WIDTH + 22, y + 3, 112, 18),
                    "",
                    10.0,
                )
                active.cell().setLineBreakMode_(AppKit.NSLineBreakByTruncatingTail)
                active.setAccessibilityLabel_(f"{label} active now")
                document.addSubview_(active)
                self.active_labels[key] = active
                self._rows[key] = (row_label, field, active)

        self._kinds = {key: kind for key, _, kind in FIELDS if key in self.fields}
        if self._path:
            self._draft = Draft(self._path, self._kinds)
        self._filter()
        scroll.setDocumentView_(document)
        outer.addSubview_(scroll)

        for index, (title, action, key) in enumerate(
            [("Save", "save", "s"), ("Reload", "reload", "r")]
        ):
            button = AppKit.NSButton.alloc().initWithFrame_(
                AppKit.NSMakeRect(WINDOW_WIDTH - 32 - (index + 1) * 104, 14, 96, 28)
            )
            button.setAutoresizingMask_(AppKit.NSViewMinXMargin)
            button.setTitle_(title)
            ui_style.style_button(AppKit, button, prominent=action == "save")
            ui_style.tip(button, CONTROL_TIPS[action])
            button.setTarget_(self._target)
            button.setAction_("invoke:")
            button.setIdentifier_(action)
            button.setKeyEquivalent_(key if action == "save" else "")
            outer.addSubview_(button)

        # Fills the footer up to the buttons, three lines tall. A long message
        # still keeps its full text in the tooltip (see set_status).
        self.status = _label(
            AppKit, AppKit.NSMakeRect(16, 6, WINDOW_WIDTH - 32 - 2 * 104 - 16, 44), "", 9.5
        )
        ui_style.tip(self.status, CONTROL_TIPS["editor_status"])
        self.status.setAutoresizingMask_(AppKit.NSViewWidthSizable)
        outer.addSubview_(self.status)

        self._add_app_options(AppKit, outer, visible_height + CHROME_HEIGHT)
        self.glass_kind = ui_style.apply_window_glass(AppKit, self.window)

    def _add_filters(self, AppKit, outer, y):
        self.search = AppKit.NSSearchField.alloc().initWithFrame_(AppKit.NSMakeRect(16, y, 312, 26))
        self.search.setPlaceholderString_("Search settings")
        self.search.setAccessibilityLabel_("Search settings")
        self.search.setSendsSearchStringImmediately_(True)
        self.changed_only = AppKit.NSButton.checkboxWithTitle_target_action_(
            "Changed only", self._target, "invoke:"
        )
        self.changed_only.setFrame_(AppKit.NSMakeRect(342, y, 162, 26))
        self.previous = AppKit.NSButton.alloc().initWithFrame_(AppKit.NSMakeRect(508, y, 176, 28))
        self.previous.setTitle_("Preview previous")
        self.previous.setEnabled_(bool(self._path))
        ui_style.style_button(AppKit, self.previous)
        for control, key, tip in (
            (
                self.search,
                "settings_search",
                "Find a name, setting key, group or service. Clear to show all.",
            ),
            (
                self.changed_only,
                "changes",
                "Show unsaved edits and saved values that differ from the running app.",
            ),
            (
                self.previous,
                "previous",
                "Review the latest backup without applying it. Redaction strings and hidden settings stay as they are.",
            ),
        ):
            control.setIdentifier_(key)
            control.setTarget_(self._target)
            control.setAction_("invoke:")
            control.setAutoresizingMask_(AppKit.NSViewMinYMargin)
            ui_style.tip(control, tip)
            outer.addSubview_(control)

    def _editor_values(self) -> dict:
        try:
            return self.values()
        except ValueError:
            # A half-typed JSON list must remain findable and editable.
            values = {key: f.stringValue() for key, f in self.fields.items()}
            values["service_checks"] = None
            return values

    def _filter(self, *, reset: bool = True) -> None:
        self._profile_options()
        words = self.search.stringValue().casefold().split()
        edits = self.changed_keys(self._editor_values()) if self._loaded else set()
        changes = edits | self._pending
        self.changed_only.setTitle_(f"Changed only ({len(changes)})")
        only = self.changed_only.state()

        def place(view, visible, top):
            view.setHidden_(not visible)
            if visible:
                view.setFrameOrigin_((view.frame().origin.x, top))

        show_presets = not only and all(
            word in "display presets compact trend dashboard menu bar only quiet startup launch"
            for word in words
        )
        place(self.preset_title, show_presets, 14)
        for button in self.display_buttons.values():
            place(button, show_presets, 10)
        y = 10 + PRESET_HEIGHT * show_presets
        for group, (headings, keys) in self._sections.items():
            matches = set()
            for key in keys:
                if only and key not in changes:
                    continue
                terms = f"{group} {LABELS[key]} {key} {SETTING_TIPS[key]}".casefold()
                if key == "service_checks":
                    terms += (
                        " " + " ".join(f"{k} {v[0]}" for k, v in SERVICE_PRESETS.items()).casefold()
                    )
                if all(word in terms for word in words):
                    matches.add(key)
            for heading in headings:
                place(heading, matches, y)
            if matches:
                y += GROUP_GAP
            for key in keys:
                visible = key in matches
                if key == "service_checks":
                    place(self.service_guidance, visible, y)
                    for button in self.service_buttons.values():
                        place(button, visible, y + 54)
                    if visible:
                        y += SERVICE_HEIGHT
                label, field, active = self._rows[key]
                if key == "monitoring_profiles":
                    place(self.profile_menu, visible, y)
                place(label, visible, y + 3)
                place(field, visible, y)
                place(active, visible, y + 3)
                if visible:
                    y += ROW_HEIGHT
                if key == "service_alerts":
                    place(self.alert_guidance, visible, y)
                    if visible:
                        y += ALERT_HEIGHT
        self.empty.setHidden_(y > 10)
        self.empty.setStringValue_("No matching settings." if words else "No changes to review.")
        self.document.setFrameSize_((WINDOW_WIDTH - 52, max(52, y + 10)))
        if reset:
            self.document.scrollPoint_((0, 0))

    def _edited(self, preset: str = "") -> None:
        if not self._loaded:
            return
        self._profile_options()
        values = self._editor_values()
        edits = self.changed_keys(values)
        self.changed_only.setTitle_(f"Changed only ({len(edits | self._pending)})")
        if preset:
            self.set_status(preset)
        if self._draft is None:
            return
        if self._previous_preview:
            # A partial backup could include a mode change without its matching
            # network targets. The backup on disk remains the recovery source.
            self.set_status(
                "Backup preview is for this session only. Save to apply or Reload to discard."
            )
            return
        typed = {}
        for key in edits:
            if values[key] is None:
                continue
            try:
                typed[key] = parse_field(self._kinds[key], values[key])
            except ValueError:
                continue
        try:
            count = self._draft.write(self._saved, typed)
        except (ValueError, OSError):
            self.set_status("Could not save a private draft. Keep this window open until you save.")
            return
        if not preset:
            self.set_status(
                f"Unsaved edits · {count} recoverable on this Mac · {len(edits) - count} this session only. "
                "Save to apply or Reload to discard."
                if edits
                else ""
            )

    def _preview(self, values: dict, source: str) -> None:
        for key, value in values.items():
            if key in self.fields and key != "sensitive_strings":
                self._set_field(key, self._kinds[key], value)
        self.search.setStringValue_("")
        self.changed_only.setState_(1)
        self._filter()
        self.set_status(
            f"{source} · Preview only. Review all changes. Save to apply or Reload to discard."
        )

    def _previous(self) -> None:
        if self.has_edits():
            self.set_status("Save or Reload your edits before previewing the previous settings.")
            return
        try:
            config = previous_settings(self._path, self._store_build)
        except FileNotFoundError:
            self.set_status("No previous settings backup found.")
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            self.set_status("Cannot read or validate the latest backup. Nothing changed.")
        else:
            self._previous_preview = True
            self._preview(config, "Previous settings except redaction strings")

    def _profile_options(self) -> None:
        """Rebuild only for changed profile text, including backup previews."""
        field = self.fields.get("monitoring_profiles")
        if field is None or field.stringValue() == getattr(self, "_profile_text", None):
            return
        self._profile_text = field.stringValue()
        menu = self.profile_menu
        while menu.numberOfItems() > 1:
            menu.removeItemAtIndex_(1)
        try:
            groups = monitoring_profiles.parse_profiles(parse_field("list", self._profile_text))
        except ValueError:
            menu.setEnabled_(False)
            return
        menu.setEnabled_(True)
        for i, name in enumerate([name for name, _ in groups] + [""]):
            if i == monitoring_profiles.MAX_PROFILES:
                break
            menu.addItemWithTitle_(f"Edit {name}…" if name else "Add profile…")
            item = menu.lastItem()
            item.setIdentifier_(f"edit_profile_{i}")
            item.setTarget_(self._target)
            item.setAction_("invoke:")
            ui_style.tip(item, "Choose the name and checks shown together in Overview.")

    def _profile_sheet(self, index: int, *, present: Callable | None = None) -> None:
        """Stage edits in the form. A sheet keeps the polling run loop active."""
        import AppKit

        values = self.values()
        checks = parse_field("list", values.get("service_checks", ""))
        validate_checks(checks)
        entries = parse_field("list", values["monitoring_profiles"])
        groups = monitoring_profiles.parse_profiles(entries)
        editing = index < len(entries)
        name, chosen = groups[index] if editing else ("", [])
        names = dict(monitoring_profiles.DEPENDENCIES)
        for item in checks:
            names[item.lower()] = SERVICE_PRESETS.get(item.lower(), (item,))[0]
        for key in chosen:
            names.setdefault(key, f"{key} (not selected)")

        alert = AppKit.NSAlert.alloc().init()
        alert.setMessageText_("Edit monitoring profile" if editing else "New monitoring profile")
        guidance = (
            "Choose existing checks to group in Overview. To add an application, select it in "
            "Settings first. Profiles never turn on checks."
        )
        alert.setInformativeText_(guidance)
        alert.addButtonWithTitle_("Update" if editing else "Add")
        alert.addButtonWithTitle_("Cancel")
        if editing:
            alert.addButtonWithTitle_("Remove profile")
        columns = 1 if len(names) <= 12 else 2
        height = ((len(names) + columns - 1) // columns) * 24 + 38
        width = 340 if columns == 1 else 480
        view = AppKit.NSView.alloc().initWithFrame_(((0, 0), (width, height)))
        title = AppKit.NSTextField.alloc().initWithFrame_(((0, height - 25), (width, 24)))
        title.setStringValue_(name)
        title.setPlaceholderString_("Profile name, e.g. Work or Gaming")
        title.setAccessibilityLabel_("Monitoring profile name")
        ui_style.tip(title, "A unique local name of up to 32 characters.")
        view.addSubview_(title)
        buttons = {}
        for i, (key, label) in enumerate(names.items()):
            button = AppKit.NSButton.checkboxWithTitle_target_action_(label, None, None)
            x = (i % columns) * width // columns
            y = height - 58 - 24 * (i // columns)
            button.setFrame_(((x, y), (width // columns - 6, 22)))
            button.setState_(int(key in chosen))
            button.setAccessibilityLabel_(f"Include {label}")
            ui_style.tip(button, f"Include {label} in this profile.")
            view.addSubview_(button)
            buttons[key] = button
        if self._store_build and "vpn" not in chosen:
            buttons["vpn"].setEnabled_(False)
            ui_style.tip(buttons["vpn"], "VPN detection is unavailable in this edition.")
        alert.setAccessoryView_(view)
        alert.window().setInitialFirstResponder_(title)

        def show():
            if present is None:
                alert.beginSheetModalForWindow_completionHandler_(self.window, apply)
            else:
                present(alert, apply)

        def apply(response):
            updated = list(entries)
            if response == AppKit.NSAlertThirdButtonReturn and editing:
                del updated[index]
            elif response == AppKit.NSAlertFirstButtonReturn:
                selected = "+".join(key for key, button in buttons.items() if button.state())
                updated[index : index + 1] = [f"{title.stringValue().strip()}={selected}"]
                try:
                    monitoring_profiles.parse_profiles(updated)
                except ValueError as exc:
                    from PyObjCTools.AppHelper import callAfter

                    alert.setInformativeText_(str(exc))
                    callAfter(show)
                    return
            else:
                return
            self.fields["monitoring_profiles"].setStringValue_(format_field("list", updated))
            self._edited("Profile changes staged. Save to apply or Reload to discard.")
            self._filter(reset=False)

        show()

    def _add_display_presets(self, AppKit, document, y):
        from netdnsmonitor.dashboard import _label

        self.preset_title = _label(
            AppKit,
            AppKit.NSMakeRect(8, y + 4, 126, 20),
            "Display presets",
            11,
        )
        document.addSubview_(self.preset_title)
        for i, (key, (title, trend, dashboard)) in enumerate(DISPLAY_PRESETS.items()):
            button = AppKit.NSButton.alloc().initWithFrame_(
                AppKit.NSMakeRect(140 + i * 122, y, 118 if key != "quiet" else 140, 28)
            )
            button.setTitle_(title)
            button.setTarget_(self._target)
            button.setAction_("invoke:")
            button.setIdentifier_(f"display_{key}")
            ui_style.style_button(AppKit, button)
            ui_style.tip(
                button,
                "Keep windows closed at launch. Save to use this on the next launch."
                if key == "quiet"
                else f"Menu trend {'on' if trend else 'off'}. Open dashboard at launch {'on' if dashboard else 'off'}. Reload cancels edits.",
            )
            document.addSubview_(button)
            self.display_buttons[key] = button

    def _add_services(self, AppKit, document, y, store_build):
        from netdnsmonitor.dashboard import _label

        policy = (
            "On all networks in this App Store edition."
            if store_build
            else "Only on networks you trust in this app."
        )
        self.service_guidance = _label(
            AppKit,
            AppKit.NSMakeRect(8, y + 26, 630, 52),
            f"Checks contact selected hosts. {policy}\n"
            "No credentials, paths or call data. Up to 12 services. Leave all blank to stop.\n"
            "Use https://example.com, tcp://host:443 or vpn://host:443. VPN checks use TCP.",
            10.5,
        )
        document.addSubview_(self.service_guidance)
        x = 8
        for key, (title, host) in SERVICE_PRESETS.items():
            control = AppKit.NSButton.checkboxWithTitle_target_action_(
                title, self._target, "invoke:"
            )
            control.setIdentifier_(f"service_{key}")
            control.setFrame_(AppKit.NSMakeRect(x, y, 139 if key == "microsoft365" else 120, 22))
            control.setAccessibilityLabel_(f"Check {title} at {host}")
            ui_style.tip(
                control,
                f"Check HTTPS access to {host} without signing in. This measures reachability only.",
            )
            document.addSubview_(control)
            self.service_buttons[key] = control
            x += control.frame().size.width

    def _add_app_options(self, AppKit, outer, top):
        """The options that are not config keys, in a row above the notice."""
        x = 16
        for spec in self.app_options:
            if spec[0] == "check":
                _kind, action_id, title, tooltip = spec
                control = AppKit.NSButton.checkboxWithTitle_target_action_(
                    title, self._target, "invoke:"
                )
                width = len(title) * 7 + 28
                control.setFrame_(AppKit.NSMakeRect(x, top + 8, width, 22))
                x += width + 6
            elif spec[0] == "menu":
                _kind, title, tooltip, entries = spec
                control, items = ui_style.make_pulldown(
                    AppKit,
                    AppKit.NSMakeRect(x, top + 6, 112, 26),
                    title,
                    tooltip,
                    entries,
                    self._target,
                )
                action_id = f"menu_{title.lower()}"
                self.app_controls.update(items)
                x += 118
            else:
                _kind, action_id, title, tooltip = spec
                control = AppKit.NSButton.alloc().initWithFrame_(
                    AppKit.NSMakeRect(x, top + 6, 104, 26)
                )
                control.setTitle_(title)
                control.setTarget_(self._target)
                control.setAction_("invoke:")
                ui_style.style_button(AppKit, control)
                x += 110
            control.setAutoresizingMask_(AppKit.NSViewMinYMargin)
            control.setIdentifier_(action_id)
            ui_style.tip(control, tooltip)
            outer.addSubview_(control)
            self.app_controls[action_id] = control

    def set_app_state(self, state: dict):
        """Tick the checkboxes to match what is actually on disk."""
        if "service_alert_status" in state:
            self.set_service_status(state["service_alert_status"])
        for action_id, on in state.items():
            control = self.app_controls.get(action_id)
            if control is not None:
                control.setState_(1 if on else 0)

    def set_service_status(self, status: service_alerts.Availability):
        """Refresh the active column and explanation without touching staged edits."""
        if status == self._service_status or "service_alerts" not in self.fields:
            return
        self._service_status = status
        current = self.active_labels["service_alerts"]
        current.setStringValue_(status.label)
        reload = "Reload after disk edits. " if "service_alerts" in self._pending else ""
        self.alert_guidance.setStringValue_(reload + status.detail)
        for view in (current, self.fields["service_alerts"], self._rows["service_alerts"][0]):
            ui_style.tip(view, f"Service alerts now · {status.label}. {status.detail}")

    def _handle(self, sender):
        action = str(sender.identifier() or "")
        if action.startswith("edit_profile_"):
            try:
                self._profile_sheet(int(action.removeprefix("edit_profile_")))
            except ValueError as exc:
                self.set_status(f"Check the service and profile fields. {exc}")
            return
        if action in ("settings_search", "changes"):
            self._filter()
            return
        if action == "previous":
            self._previous()
            return
        if action in LABELS or action.startswith("service_"):
            self._edited()
            if self.changed_only.state():
                self._filter(reset=False)
            return
        if action.startswith("display_"):
            title, trend, dashboard = DISPLAY_PRESETS[action.removeprefix("display_")]
            changes = {"open_dashboard_at_launch": dashboard}
            if trend is None:
                changes["auto_open_console"] = False
                detail = "Windows stay closed at launch."
            else:
                changes["menu_sparkline"] = trend
                detail = f"Menu trend {'on' if trend else 'off'}. Open dashboard at launch {'on' if dashboard else 'off'}."
            for key, value in changes.items():
                if key in self.fields:
                    self.fields[key].setState_(int(value))
            self._edited(f"{title} preview. {detail} Save to apply or Reload to undo edits.")
            return
        if action == "restart" and self._on_restart:
            try:
                if self.has_edits():
                    self.set_status("Save or reload your edits before restarting.")
                else:
                    self.set_status(self._on_restart(self._saved))
            except Exception as exc:  # noqa: BLE001 - never quit on an invalid draft or failed check
                self.set_status(
                    f"Restart cancelled. Check settings and try again ({type(exc).__name__})."
                )
            return
        if action in self.app_controls and self.on_app_action is not None:
            try:
                self.on_app_action(action)
            except Exception as exc:  # noqa: BLE001 - never raise into AppKit
                traceback.print_exc()
                self.set_status(f"Failed -- {type(exc).__name__}")
            return
        if action == "save":
            if self._path and config_revision(self._path) != self._revision:
                self.set_status(
                    "Not saved. Settings changed on disk. Review your edits before using Reload."
                )
                return
            try:
                message = self.on_save(self.values())
            except ValueError as exc:
                # A parse error names the offending field. Reported in the window
                # rather than raised into an AppKit callback, where nobody sees it.
                self.set_status(f"Not saved -- {exc}")
                return
            except Exception as exc:  # noqa: BLE001 - never raise into AppKit
                # Anything else -- a full disk, a read-only config directory. The
                # narrow ValueError catch let those escape into the ObjC callback,
                # where the click looked like it did nothing at all.
                traceback.print_exc()
                self.set_status(f"Not saved -- {type(exc).__name__}: {exc}")
                return
            self.set_status(message)
        elif action == "reload":
            # load_config raises on a malformed or refused file (YAMLError,
            # ValueError, UnicodeDecodeError). The status used to say "Reloaded
            # from disk." first and let that escape into the AppKit callback, so
            # the window claimed a reload that had not happened.
            try:
                message = self.on_save(None)
            except Exception as exc:  # noqa: BLE001 - never raise into AppKit
                # YAML exceptions include source excerpts, which can contain
                # sensitive_strings that were never successfully loaded.
                detail = type(exc).__name__
                if isinstance(exc, ConfigError) and exc.key in DEFAULT_CONFIG:
                    detail += f" (config key '{exc.key}')"
                self.set_status(f"Not reloaded -- {detail}")
                return
            self.set_status(
                message if isinstance(message, str) and message else "Reloaded from disk."
            )
        if action in ("save", "reload") and self._draft:
            try:
                self._draft.write(self._saved, {})
            except (ValueError, OSError):
                self.set_status("Settings updated. A previous draft may still be on disk.")

    def values(self) -> dict:
        """Combine visible presets and endpoints into the same validated config key."""
        values = {key: f.stringValue() for key, f in self.fields.items()}
        if self._store_build and "service_alerts" in values:
            values["service_alerts"] = str(int(bool(self._saved.get("service_alerts"))))
        if "service_checks" in values:
            selected = [key for key, button in self.service_buttons.items() if button.state()]
            custom = parse_field("list", values["service_checks"], LABELS["service_checks"])
            services = _combine_services(self._saved_services, selected, custom)
            values["service_checks"] = format_field("list", services)
        return values

    def _set_field(self, key: str, kind: str, saved) -> None:
        field = self.fields[key]
        if key == "service_checks":
            self._saved_services = list(saved or [])
            selected = {s.lower() for s in self._saved_services}
            for preset, button in self.service_buttons.items():
                button.setState_(int(preset in selected))
            saved = [s for s in self._saved_services if s.lower() not in SERVICE_PRESETS]
        if kind == "bool":
            field.setState_(int(bool(saved)))
        else:
            field.setStringValue_(format_field(kind, saved))

    def load(self, config: dict):
        self._previous_preview = False
        self._revision = config_revision(self._path) if self._path else None
        running = self._running if self._running is not None else config
        pending = set()
        for key, label, kind in FIELDS:
            field = self.fields.get(key)
            if field is None:
                continue
            self._set_field(key, kind, config.get(key))
            active = running.get(key)
            value = format_field(kind, active) or "—"
            if key == "sensitive_strings":
                value = f"{len(active or [])} entries"
            if not _same(active, config.get(key)):
                pending.add(key)
                value = ("Restart" if key in NEEDS_RESTART else "Reload") + " · " + value
            current = self.active_labels[key]
            current.setStringValue_(value)
            ui_style.tip(current, f"{label} · Active now · {value}")
        self._saved = dict(config)
        self._loaded = self.values()
        self._pending = pending
        self._service_status = None
        if self._store_build:
            self.set_service_status(service_alerts.STORE)
        restart_count = len(pending & NEEDS_RESTART)
        reload_count = len(pending) - restart_count
        messages = []
        if restart_count:
            messages.append(f"Saved changes waiting for restart · {restart_count}")
        if reload_count:
            messages.append(f"Reload disk changes · {reload_count}")
        self.summary.setStringValue_(
            " · ".join(messages) or "Saved settings match the running app."
        )
        self.set_status("")
        if self.restart_button is not None:
            self.restart_button.setEnabled_(bool(restart_count))
        self._filter(reset=False)
        # Subsequent loads include explicit Save and Reload. Only restore
        # into the unsaved form on the first open in a new process.
        if self._first_load and self._draft:
            self._first_load = False
            try:
                edits, skipped = self._draft.read(self._saved)
            except (OSError, ValueError, RecursionError):
                self.set_status("Could not read the local draft. Showing saved settings.")
                return
            if edits:
                self._preview(edits, f"Recovered {len(edits)} edits")
            if skipped:
                self.set_status(
                    f"Recovered {len(edits)} edits. Skipped {skipped} outdated or incompatible edits. Review before saving."
                )

    def has_edits(self) -> bool:
        try:
            return bool(self.changed_keys(self.values()))
        except ValueError:
            # Even an invalid draft needs to survive reopening the window.
            return True

    def changed_keys(self, values: dict) -> set:
        """Keys whose text differs from what load() put in the field."""
        return {key for key, text in values.items() if self._loaded.get(key) != text}

    def show(self):
        import AppKit

        self.window.makeKeyAndOrderFront_(None)
        AppKit.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)

    def set_status(self, text: str):
        self.status.setStringValue_(text)
        # The label can still clip a long validation message; hovering shows it whole.
        self.status.setToolTip_(text)

# Security model

This is the threat model for Net-DNS-Monitor. It lists the assets, the places
where input crosses a trust boundary, and the mitigation that exists in the code
today. Every mitigation names the file and symbol that implements it.

To report a vulnerability, follow [.github/SECURITY.md](../.github/SECURITY.md).
Open defects and owner decisions are in [known-issues.md](known-issues.md).

The original review covered the 2026-09-14 App Store preparation branch.
The 2026-11-12 supplement and 2026-12-31 reliability updates describe
source behavior. Live verification has separate limits below.
A statement marked
**UNVERIFIED** was not confirmed against the code or a live system.

## Assets

| Asset | Where it lives | Consequence of loss |
|---|---|---|
| `ANTHROPIC_API_KEY` | Environment, or the Keychain through `credentials.py` | Someone else spends on the account. |
| `SLACK_WEBHOOK_URL` | Environment or Keychain | The URL is the credential. Its holder can post to the channel. |
| `SMTP_PASSWORD` | Environment or Keychain | Someone else uses the mail account. |
| `FLEET_MACHINE_KEY` | Environment or Keychain | A holder can submit reports as this fleet machine. |
| `NETDNS_PEER_KEY` | Environment or Keychain | A holder can speak for any member of the discovery group. |
| `NETDNS_PREMIUM_ORDER_KEY` | Environment or Keychain | A holder can request Premium downloads. |
| Network configuration | The system service order, `/etc/bootpd.plist`, pf anchors, `net.inet.ip.forwarding` | A bad write takes this Mac or its LAN offline. A service name left out of `-ordernetworkservices` is removed from the order. |
| Root | `/etc/sudoers.d/net-dns-monitor`, the router's administrator scripts, the `com.custom.router.nat` LaunchDaemon | Full control of this Mac. |
| The LAN | DHCP, DNS and NAT from either router stack; peer discovery on UDP `peer_port` (default 45737) | Clients use the gateway and DNS server that DHCP names. |
| Report contents | Files under `~/Library/Application Support/net-dns-monitor/`: `reports/`, `forensic-log.jsonl`, `history.jsonl`, `resolution-log.jsonl`, `peers.json`, `failover.json` | Hostnames, IP addresses, probe results and unified-log excerpts, unredacted. |

## Attackers

| Attacker | Assumed capability |
|---|---|
| Local process running as the user | Runs code as the logged-in user. Writes the user's files. Writes lines into the unified log. Cannot write root-owned files. |
| LAN host | Sends UDP from a subnet this Mac is attached to, and forges source addresses inside it. Receives DHCP from a router stack on this Mac. |
| Network path | Reads and alters traffic between this Mac and the SMTP server, Slack or Anthropic. |
| Hostile or faulty service | Anthropic, Slack or the SMTP server returns content the app did not expect. |

Out of scope: an attacker who already has root, or who has the user's unlocked
GUI session. Either one already controls every asset above.

## Trust boundaries and entry points

| # | Boundary | Entry point | Files |
|---|---|---|---|
| 1 | User to root | Dashboard buttons "Grant elevated permissions (changes system state)" and "Revoke elevated permissions" | `netdnsmonitor/privileges.py`, `netdnsmonitor/app.py` |
| 2 | User to root | Router menu Start and Stop; Router Management Console | `netdnsmonitor/router.py`, `netdnsmonitor/router_window.py` |
| 3 | Root daemon to a script on disk | LaunchDaemon `com.custom.router.nat` | `router/scripts/install_persistent_nat.sh`, `router/scripts/enable_nat.sh` |
| 4 | User to network configuration | "Switch to backup now", "Switch back to preferred now", `netdns failover`, the `switch_to_backup_network` ladder step | `netdnsmonitor/failover.py`, `netdnsmonitor/service_order.py` |
| 5 | GUI to shell | "Open console" menu item; "Open console (arbitrary shell)" dashboard button | `netdnsmonitor/console.py`, `netdnsmonitor/console_window.py` |
| 6 | LAN to app | UDP socket on `peer_port` | `netdnsmonitor/peer_net.py`, `netdnsmonitor/peers.py` |
| 7 | This Mac to off-machine | Escalation bundle; Slack and email text; router AI check | `netdnsmonitor/escalation.py`, `netdnsmonitor/state_machine.py`, `netdnsmonitor/app.py`, `netdnsmonitor/router_window.py` |
| 8 | Untrusted evidence to LLM to human | Claude prompt and the analysis it returns | `netdnsmonitor/anthropic_escalator.py`, `netdnsmonitor/notifications.py` |
| 9 | App to mail and chat services | SMTP; Slack incoming webhook | `netdnsmonitor/notifications.py` |
| 10 | Secret store to process | Environment; Keychain | `netdnsmonitor/credentials.py`, `netdnsmonitor/config.py`, `netdnsmonitor/app.py` |
| 11 | App to App Sandbox | Mac App Store build | `netdnsmonitor/distribution.py`, `netdnsmonitor/ai_consent.py`, `packaging/appstore/` |

Each STRIDE table below lists only the categories that apply at that boundary.

### 1. Sudoers grant (`privileges.py`)

The grant writes `/etc/sudoers.d/net-dns-monitor` (`SUDOERS_PATH`), owned by
`root:wheel`, mode `0440`. It lets the user's account run these exact command
lines as root with no password:

```
/usr/bin/killall -HUP mDNSResponder
/usr/sbin/ipconfig set <enN> DHCP        (one line per Ethernet or Wi-Fi interface)
```

Mitigations in the code:

- **Validation before any prompt.** `sudoers_body` refuses, and does not escape,
  an account name outside `_USER_RE` (`^[A-Za-z0-9._-]+\Z`) and a name that
  `_RESERVED_USER_RE` matches (`ALL`, all-caps alias names, `Defaults`,
  `*_Alias`). It refuses an interface name outside `_INTERFACE_RE`
  (`^en\d+\Z`). `grant` builds the body before it runs anything.
- **Account name from the process, not the environment.** `app.py`
  `_run_grant` passes `pwd.getpwuid(os.getuid()).pw_name`.
- **Disclosure first.** `app.py` `_grant_privileges` prints
  `privileges.explanation(interfaces)` before the authentication dialog. It
  refuses to prompt until the launch probe has listed the interfaces, so the list
  shown is the list installed.
- **Inline script.** `_install_script` carries the body base64-encoded inside one
  newline-free script. `_osascript_admin` wraps it in
  `do shell script ... with administrator privileges`. No file is staged in a
  user-writable directory.
- **visudo before activation.** The script exits 3 if `/etc/sudoers` has no
  `includedir` line for `/etc/sudoers.d`. It stages the file with `mktemp` inside
  `/etc/sudoers.d` under a dot name, which sudo ignores. It sets `root:wheel`
  and `0440` and runs `visudo -cf`. On failure it deletes the staged file and
  exits 4. Only then does it rename the file to `SUDOERS_PATH`.
- **Scope.** No wildcard, no shell, no file-path argument. The script never edits
  `/etc/sudoers`.
- **Status is read from the rule, not from policy.** `status_command` runs
  `sudo -n -k -l`. `parse_granted_commands` counts only `NOPASSWD:` entries whose
  runas column includes `root` or `ALL`.
- **Revoke.** `revoke_command` runs `/bin/rm -f /etc/sudoers.d/net-dns-monitor`
  through the same administrator wrapper.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Tampering | A crafted account or interface name adds a second sudoers rule. | `sudoers_body` validation; base64 transport. | None known. |
| Tampering | The staged file is swapped between `visudo -cf` and `mv`. | Staging inside root-only `/etc/sudoers.d`. | None known. |
| Repudiation | Root commands run with no record. | sudo logs every use. | None known. |
| Denial of service | An invalid file breaks sudo for every user. | `visudo -cf` before the rename. | None known. |
| Elevation of privilege | Any process running as the user runs the granted commands as root with no prompt. | Exact command lines only. | Accepted by design. The worst effect is a restarted DNS responder or a renewed DHCP lease. The app itself renews only an interface that holds a DHCP lease, but another process using the grant skips that check: `ipconfig set <if> DHCP` replaces a hand-set IPv4 setup, and with no DHCP server the interface stays without IPv4 until the next network configuration change. |

### 2. Router administrator script (`router.py`)

The app's router mode configures `bootpd` DHCP on a LAN interface and pf NAT out
a WAN interface. It is a separate implementation from the `router/` stack; see
[router/docs/ROUTER.md](../router/docs/ROUTER.md).

Mitigations in the code:

- **Validation.** `validate` requires interface names that match `[a-z]+[0-9]+`,
  different WAN and LAN interfaces, IPv4 addresses for `lan_ip`, `dhcp_start` and
  `dhcp_end`, a valid netmask, a DHCP range inside the LAN network, and
  `dhcp_start` not after `dhcp_end`. On a `ValueError`, `Router.start` returns
  `refused: <reason>` and runs nothing.
- **Inline base64.** `start_script` embeds the `bootpd` plist and the pf rule
  base64-encoded. It stages the plist with `mktemp` inside `/etc` and renames it
  into place. The script runs through `privileges._osascript_admin`.
- **Anchor-scoped pf.** Rules load into `com.apple/netdnsmonitor_nat`
  (`PF_ANCHOR`). `stop_script` flushes that anchor only and never disables pf.
  `start_script` enables pf with `pfctl -E`.
- **Read-back.** Both scripts check the anchor and the `com.apple.bootpd` job
  after the change. `Router._run_admin` reports `ok` only on exit 0. On failure it
  reports the exit code, not stderr.
- **Refusal while the `router/` daemon exists.** `Router.start` and `Router.stop`
  return `CONFLICT_MESSAGE` while
  `/Library/LaunchDaemons/com.custom.router.nat.plist` exists. An `OSError` from
  the existence check also counts as a conflict.
- **No start at launch.** `NetDnsMonitorApp.__init__` constructs the `Router` when
  `router_enabled` is true and never starts it.
- **Bounded wait.** `DEFAULT_TIMEOUT_SECONDS` gives the authentication dialog
  180 s.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Tampering | A value typed into the router window runs as a root shell command. | `validate`; base64 transport. | None known. |
| Tampering | A script or plist in `/tmp` is swapped while the dialog is open. | No user-writable staging. | None known. |
| Denial of service | The app's stop flushes the other stack's NAT or turns off forwarding for it. | Own anchor only; refusal while `com.custom.router.nat` is installed. | Stop sets `net.inet.ip.forwarding=0` for the whole machine. |
| Denial of service | A partial start leaves the machine half-configured. | `set -e`; read-back; the outcome says earlier steps may have taken effect. | Earlier steps are not rolled back. |
| Spoofing | LAN clients receive a gateway and DNS servers from this Mac. | The operator starts the router by hand. | `bootpd_plist` hardcodes DNS servers `8.8.8.8` and `1.1.1.1`. |

### 3. Persistent NAT LaunchDaemon (`router/scripts/`)

`install_persistent_nat.sh` installs the root LaunchDaemon `com.custom.router.nat`.
The daemon runs `enable_nat.sh` at load and every 60 s. `enable_nat.sh` unloads
Apple's `bootps` job, moves `/etc/bootpd.plist` to `/etc/bootpd.plist.bak`, sets
`net.inet.ip.forwarding=1`, and loads a NAT rule for `192.168.4.0/24` into the
`com.apple/custom_nat` anchor. The rule goes out the interface that holds the
default route.

Mitigations in the installer:

- It copies `enable_nat.sh` to
  `/Library/PrivilegedHelperTools/net-dns-monitor/enable_nat.sh` with
  `install -o root -g wheel -m 755` and points `ProgramArguments` there. A process
  running as the user cannot change what the daemon runs.
- It refuses when the helper directory or the helper path is a symlink.
- It stages the plist with `mktemp` inside `/Library/LaunchDaemons`, sets
  `root:wheel` and `644`, and checks it with `plutil -lint` before the rename.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Elevation of privilege | A user process edits the script that a root daemon runs. | Root-owned copy under `/Library/PrivilegedHelperTools`. | A daemon installed by an older installer still runs the checkout's script. See residual risk 1. |
| Tampering | A predictable `/tmp` plist is pre-created or swapped. | Staging inside `/Library/LaunchDaemons`. | None known. |
| Information disclosure | The daemon's logs expose configuration. | Logs are root-owned under `/var/log`. | Both logs are world-readable (`-rw-r--r--`). Nothing in this repository rotates them. |
| Spoofing | The NAT rule follows whatever interface holds the default route. | Re-detected on every run. | If a VPN tunnel holds the default route, LAN traffic goes out the tunnel. **UNVERIFIED** with a live tunnel. |

### 4. Network service order (`failover.py`, `service_order.py`)

Mitigations in the code:

- `failover.apply_service_order` is the only place that builds the
  `networksetup -ordernetworkservices` argv. It calls
  `service_order.is_order_intact` first: same length, same set, no duplicates,
  no name that starts with `-`.
- It lists the order again right before the write. It refuses if the order
  changed since the listing that the new order was built from.
- It reads the order back after the write and reports `ok:` only when the
  read-back matches.
- A refused write is reported `NEEDS_PRIVILEGE:`. The app never asks for
  administrator rights for this write.
- `FailoverStore.save` writes `failover.json` atomically with mode `0600`.
  `NetworkFailover._do_failback` restores a recorded order only when its set of
  names equals the current set. A tampered record can reorder services but
  cannot remove one.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Tampering | A malformed order removes a network service. | `is_order_intact`; re-list before the write. | One subprocess of window remains between the re-list and the write. |
| Tampering | A user process edits `failover.json`. | Set-equality check in `_do_failback`. | The process can choose which existing service leads after a failback, and can set `failback_paused` to hold automatic failback off. |
| Denial of service | Automatic switching flaps. | Cooldown, hourly cap and failback threshold in `failover_policy.decide`. | None known. |

### 5. Shell console (`console.py`)

The console runs arbitrary shell as the user, by design. It has the same reach
as Terminal.app.

Mitigations in the code:

- `run_command` starts `/bin/sh` with `stdin=subprocess.DEVNULL` and
  `start_new_session=True`. A command that prompts, such as `sudo` or `ssh`,
  fails instead of hanging.
- After 20 s (`DEFAULT_TIMEOUT_SECONDS`), `_kill_process_group` kills the whole
  process group. `_collect` also kills the group when a background job still
  holds the output pipes after the shell exits.
- `MAX_OUTPUT_BYTES` caps output at 64 KB.
- `child_env` removes every variable in `credentials.NAMES`, including both
  LAN keys and the Premium order key, from the inherited environment.
  In the built app it also removes the py2app launcher variables
  (`FROZEN_ONLY_ENVIRONMENT`), so a child does not inherit the bundle's
  `PYTHONHOME`.
- `kill_running` kills every live command group. `app.py` registers it with
  `rumps.events.before_quit`.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Elevation of privilege | Console commands run as the user. | None, by design. There is no blocklist. | Anyone at the unlocked session can run any command the user can. With the sudoers grant installed, that includes the granted root commands. |
| Denial of service | A command that never exits, or floods output, wedges the app. | Timeout; process-group kill; output cap. | None known. |
| Tampering | Child processes outlive the app. | `kill_running` on quit. | A background job with its output redirected (`cmd > file 2>&1 &`) keeps running, by design. |

### 6. Peer discovery (`peer_net.py`)

Peer discovery starts disabled in both editions. Enabling it broadcasts
the Mac's hostname and health on UDP `peer_port` and listens for other
copies. Direct builds also require trust for the current network and a
known subnet. Monitoring continues if the listener cannot start.

Mitigations in the code:

- **On-link sender filter.** `PeerNetwork._sender_allowed` drops a sender
  outside the IPv4 subnets attached to this Mac's interfaces. Loopback is always
  allowed. The subnet list comes from `ifconfig`. The listener re-reads it after
  60 s, or after 5 s when a sender is outside the list. If `ifconfig` cannot be
  read, the filter accepts every sender.
- **Size cap.** `_read_loop` reads `MAX_DATAGRAM + 1` bytes, and `parse_message`
  drops anything over 2048 bytes.
- **Authentication.** `NetDnsMonitorApp._read_peer_key` reads `NETDNS_PEER_KEY`.
  Set `peer_require_auth` so a missing key disables the listener. With a key,
  `_PeerAuth` accepts only `ndm-peer/2`. The sender uses HMAC-SHA256 over the
  compact sorted JSON object excluding `sig`. The receiver uses
  `hmac.compare_digest` before accepting a report. See the [fleet guide](FLEET.md)
  for key setup. The desktop peer key is separate from fleet enrollment.
- **Replay.** The signed timestamp must be within 30 seconds of the receiver.
  A signed 128-bit random nonce can be used once in that window. The listener
  rejects new packets if all 4,096 cached nonces remain valid. Restarts clear
  this memory and a clock error can prevent valid peers from appearing.
- **Compatibility.** Without a key or a requirement to authenticate, the app
  accepts unsigned `ndm-peer/1` only and marks resulting verdicts low confidence.
  Keyed discovery starts a fresh registry. Cached sightings cannot prove
  group membership. `parse_message` discards malformed input silently.
- **Sanitising.** `peers.sanitise` strips non-printable characters and caps `id`
  at 64, `host` at 253 and `status` at 32 characters. `_tristate` turns `ext` and
  `dns` into `None` or a real `bool`.
- **Table cap.** `PeerRegistry` holds at most 200 peers (`MAX_PEERS`) and evicts
  the least recently seen.
- No packet field is used as a path, a command or an argument.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Spoofing | A sender claims a known peer ID. | Optional group authentication. | Any group member can claim any ID. Unsigned discovery trusts self-reports. |
| Tampering | Incorrect health readings influence fault localization. | Signed messages cover the health fields. The verdict is advisory. | A member can still report incorrect readings. |
| Information disclosure | Observers learn this Mac's hostname and health. | Disable peer discovery when inappropriate. | Signed and unsigned discovery both use plaintext UDP. |
| Denial of service | New IDs displace real peers. | Packet size, registry and nonce limits bound work and memory. | Enough accepted IDs can evict all known peers. |

### 6b. Fleet reporting (`fleet_*.py`, `headless.py`)

Headless mode sends signed UDP reports to a central server, and the server listens
on `fleet_port`. Both are off by default (`fleet_reporting_enabled`,
`fleet_server_enabled`) and absent from the store edition. Full description in
`docs/FLEET.md`.

- **A key per machine.** HMAC-SHA256 over the canonical JSON with the key enrolled for
  the claimed machine name (`fleet_keys.py`, mode 0600); `compare_digest`; a name with
  no key is refused as `unknown_machine`; a signed message is verified even in
  `fleet_allow_unsigned` mode.
- **Replay.** Signed send time must be within 600 s of the server clock; repeated
  event ids per machine are acknowledged but not logged twice.
- **Flood.** Datagrams over 4096 bytes are dropped unparsed; 30 events a minute per
  machine name; 1000 machines. Refusals are counted by reason, never logged per packet.
- **Content.** Step text is redacted with `sensitive_strings`. Incident messages
  include external reachability and DNS health summaries. They omit detailed
  probe targets and domain results, log excerpts, paths and credentials.
- **Residual.** Not encrypted (host name, classification and step outcomes are
  readable on the LAN). The server holds every machine's key (symmetric HMAC, not a key pair), so a
  compromised server exposes them all; a compromised machine exposes only its own. The
  server trusts a signed machine's self-reported status. `fleet_allow_unsigned` removes
  all of this protection.

### 7. Outbound redaction (`escalation.redact`)

`escalation.redact` replaces each string in `sensitive_strings` with
`[REDACTED]`.

What it does:

- It matches exact substrings, **case-sensitively**.
- It builds one alternation, longest needle first, so a short needle cannot
  break a longer one. It ignores empty needles and converts non-string needles
  with `str()`.
- It walks strings, dict **keys and values**, lists and tuples. When two keys
  redact to the same text, both entries survive (`[REDACTED] (2)`).
- It leaves numbers, booleans and `None` unchanged.

Where it runs:

| Outbound path | Redaction site | Also applied |
|---|---|---|
| Escalation bundle to Anthropic | `StateMachine._outbound_bundle` | After redaction, log excerpts are capped at the last 200 lines and 300 characters per line. |
| Slack and email text | `app.py`, on the incident edge, before `_send_notification` | `format_notification` omits `probe_results` and `log_excerpts`. |
| Router AI check | `router_window.redact_prompt` | MAC addresses become `[MAC]` first. |

What is not redacted:

- `sensitive_strings` defaults to `[]` (`config.py` `DEFAULT_CONFIG`). With the
  default, this list removes nothing. Separate field selection still applies.
- The on-disk report and the JSONL logs keep raw values, by design. They stay on
  this Mac.
- A case variant (`Internal-DB` for `internal-db`) and any other spelling of a
  value (a reverse-DNS name for an IP address) pass through.
- The notification carries the full report path. The path contains the
  account's home directory name unless that name is in `sensitive_strings`.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Information disclosure | Hostnames, internal IPs and log lines leave the machine. | Redaction on configured alert and escalation paths. The notification omits raw evidence. | Empty default list; case-sensitive matching. |
| Information disclosure | Truncation splits a sensitive string so that it no longer matches. | Truncation runs after redaction. | None known. |

### 8. LLM prompt and output (`anthropic_escalator.py`)

The escalation runs only when the ladder completed and the recheck is not
healthy (`escalation.should_escalate`).

Mitigations in the code:

- **Instructions apart from evidence.** `SYSTEM_PROMPT` goes in the `system`
  parameter. It says the evidence is untrusted machine output and that any
  instruction inside it is data.
- **Tagged, escaped evidence.** `build_prompt` puts each field in its own tag
  (`<classification>`, `<probe_results>`, `<ladder_results>`, `<log_excerpts>`).
  `_neutralise` escapes `&`, `<` and `>`, so evidence cannot close its tag.
- **Bounded call.** `max_tokens=512` and a 30 s timeout. `default_client` sets
  `max_retries=0`.
- **Errors carry no body.** `make_escalator` returns the exception class name and
  the HTTP status only.
- **Labelled output.** `format_notification` prefixes the analysis with
  `Claude analysis (unverified, derived from local logs):`.

The router AI check (`router_window.ai_config_check`) sends one user message
with the router form values, the routing table and the forwarding setting. It
has no system prompt and no evidence tags. The router window shows the reply.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Tampering | A local process writes a unified-log line that instructs the model. `log_watcher` collects every line whose message contains `DNS` or `network`. | System prompt; tags; escaping. | Tags reduce prompt injection. They do not prevent it. |
| Spoofing | The analysis reads as a verified diagnosis. | "unverified" label in notifications. | A human can still act on a wrong or injected analysis. |
| Information disclosure | An SDK error message copies request details into the report. | Class name and HTTP status only. | None known. |
| Denial of service | A slow API call delays monitoring. | A worker runs the timer poll. The client has a 30 s timeout and no SDK retries. | A pending poll delays the next incident check. |

### 9. Notifications (`notifications.py`)

Mitigations in the code:

- **Certificate verification.** `make_email_notifier` calls
  `starttls(context=ssl.create_default_context())`.
- **No login without TLS.** If a username and password are set and
  `smtp_starttls` is false, it returns `refusing SMTP login without TLS` before it
  connects.
- **Slack escaping.** `make_slack_notifier` escapes `&`, `<` and `>`, so the text
  cannot trigger `<!channel>`, `<@user>` or a link label.
- **Errors without secrets.** Slack errors carry the HTTP code or a fixed string,
  never `str(exc)`, which can contain the webhook URL. SMTP errors carry a fixed
  string or the exception class name. An authentication failure returns
  `SMTP authentication rejected`.
- **Delivery is checked.** Slack counts as delivered only on status 200 with body
  `ok`. Email reports refused recipients.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Information disclosure | A network-path attacker reads the SMTP login. | Verified STARTTLS; refusal without TLS. | With `smtp_starttls: false` and no login, the message goes in clear text. Implicit TLS on port 465 is not supported, because the transport is `smtplib.SMTP`. |
| Information disclosure | The webhook URL appears in an error string. | Fixed error strings. | None known. |
| Tampering | Injected text pings a Slack channel. | Slack escaping. | None known. |

### 10. Credentials (`credentials.py`)

- `DEFAULT_CONFIG` contains no credential. Use the Keychain or process environment.
- `CredentialStore.get` reads the environment first, then the Keychain. Keychain
  items are generic passwords under service `com.net-dns-monitor.credentials`,
  with the credential name as the account. `make_keychain_backend` sets no
  access-control or accessibility attribute, so the Keychain defaults apply.
- `CredentialStore.set` and `delete` return `ok:` or `failed:` with the OSStatus
  number only. `describe` reports where a value was found, never the value.
- `app.py` reads every credential through one `CredentialStore`.
  `build_escalator` reads `ANTHROPIC_API_KEY` from it, and `build_notifier`
  receives `credentials.as_env()`.
- **Credentials** saves supported credentials to the Keychain. Removing
  saved credentials leaves process environment values in effect. The
  controller refreshes peer credentials, the notifier and the escalator.
  Calls already underway may finish with earlier values.
- `NetDnsMonitorApp._open_router_window` supplies a credential getter for the
  optional router AI check. It can use an API key stored in Keychain.
- `.gitignore` lists `.env`. `.env.example` holds placeholders only.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Information disclosure | A shared or synced config file leaks a secret. | No secret keys in the config. | None known. |
| Information disclosure | A status pane or error shows a secret. | `describe`; OSStatus-only errors. | None known. |
| Tampering | A stale Keychain value overrides a freshly exported variable. | Environment first. | A leftover environment variable overrides a new Keychain value. |

### 11. Mac App Store sandbox (`distribution.py`)

- `distribution.detect` selects the store build when `APP_SANDBOX_CONTAINER_ID`
  is set, or when `NETDNS_DISTRIBUTION=appstore`. It ignores an unrecognised
  override value. The override cannot turn a sandboxed process into the direct
  build.
- In the store build, `detect` switches off the shell console, privileged
  repairs, the network-order write, the unified log, the router and the
  LaunchAgent login item, and sets `requires_ai_consent`.
- `distribution.unavailable` produces outcome text that starts with
  `UNAVAILABLE_IN_APP_STORE_BUILD` and ends with `Nothing was changed.`
- `ai_consent.ConsentStore` records a versioned permission in its own file,
  outside `config.yaml`. An unreadable or corrupt file counts as not granted.
  `gate_escalator` checks the grant on every call.
- `packaging/appstore/entitlements.plist` grants `com.apple.security.app-sandbox`,
  `network.client` and `network.server`, with no temporary exception.
  `entitlements-helper.plist` grants `app-sandbox` and `inherit` only.
- `NetDnsMonitorApp.__init__` calls `detect` once and stores the result in
  `self.capabilities`. In the store build, `app.py` does the following:
  - `_menu_layout` omits "Open console", the Router submenu, "Start at Login",
    "Switch to backup now" and "Switch back to preferred now". It adds
    "Allow Claude diagnosis…", "Withdraw Claude permission" and "Privacy Policy".
  - `GATED_DASHBOARD_ACTIONS` turns the console, router console, grant, revoke
    and log buttons into `unavailable(...)` text.
  - `build_state_machine` gives the repair executor an `unavailable_fn` for the
    privileged repairs and replaces the failover step and the log reader with
    `unavailable(...)` outcomes.
  - `_manual_switch` returns `unavailable(...)` text before it touches failover.
  - The `Router` is never constructed.
- `build_escalator` wraps the escalator with `ai_consent.gate_escalator` when
  `requires_ai_consent` is true. **Allow Claude diagnosis…** shows
  `ai_consent.DISCLOSURE` before it records a grant. "Don't Allow" withdraws an
  earlier grant.
- [APP_STORE_SUBMISSION.md §1](APP_STORE_SUBMISSION.md#1-read-this-first-what-the-store-build-can-and-cannot-do)
  is the feature contract. **UNVERIFIED:** the sandboxed GUI app has not been
  launched, so no one has seen these gates in a real sandbox.

| STRIDE | Threat | Mitigation now | Residual |
|---|---|---|---|
| Elevation of privilege | The store build asks for root or rewrites network settings. | Capabilities off in `detect`; gated menu items and actions in `app.py`; no temporary-exception entitlement. | The sandbox refuses these calls even if a gate were missed. |
| Information disclosure | Incident data goes to a third-party AI without permission. | `gate_escalator` checks the consent file on every call. | None known. |
| Information disclosure | LAN hosts reach the peer socket. | Discovery starts disabled. | Enabling it discloses plaintext health and identity on the LAN. |

### 12. Local history and optional probes

`PerformanceMonitor` uses a keyed BLAKE2b digest to associate measurements
with a connection. The random salt lives alongside the measurements. Anyone
with the file can link visits and test likely network names. Protect it as
private data. Reads reject symlinks, non-regular files, extra hard links,
foreign owners and group or public access. Writes use atomic mode-0600
replacement. If storage is unavailable, the app can learn in memory.

`ActiveProbes` is a separate opt-in. Its HTTP connectivity check can be
observed or altered in transit. It reads up to 2 KiB and follows no redirect.
A portal indication is advisory. DNS lookups and TCP probes reveal the
selected destinations to the usual network intermediaries.

`incident_history.summarize` constructs a separate shareable summary from
fixed labels, times, counts and numeric measurements. A user reviews that
summary before saving it locally. Search changes invalidate the preview.
Times and durations may still reveal activity patterns. Local reports,
journals and the diagnostic view can include sensitive details.

### 13. Analysis and recovery controls

- **Explain readings** compares retained incidents locally. On direct builds,
  a configured local model receives aggregate counts, detection type and
  durations through the loopback service. `insights._local` checks local
  model metadata and skips known remote models. The local service operator
  controls what that process stores or forwards. Use only a trusted service.
- **Deferred analysis** starts off. `StateMachine.retry_deferred` can retry a
  redacted request once after recovery using current credentials, redaction
  settings and any required consent. The in-memory queue holds eight requests
  at most, with a 24-hour limit. The local journal can contain the response.
- **Assisted recovery** uses `RecoveryPolicy.approve` to check the pending
  step, incident and current classification before running it. Observe and
  assist use shipped checks. Automatic and resilient modes can execute trusted
  custom scripts where supported. Session budgets and cooldowns cover ladder
  attempts. They reset on restart and leave explicit manual controls separate.
  `Failover.rollback` checks the reviewed order against the saved order and
  current service list. No rollback covers arbitrary script effects.

### 14. Direct updates

`updates.check_for_updates` requires a supported direct bundle. Automatic
updates start off. The client uses HTTPS to the fixed publisher host and
sends a Premium order key only in the Premium download authorization header.
It checks the image digest, Developer ID signature, team, edition and bundle
identities, Gatekeeper approval and the offered version and build. The
manifest and image share a source, so the digest alone cannot establish
publisher identity. The app validates the staged candidate again before
swapping it at quit. Protect the signing identity and order key separately.

## Residual risks

1. **Legacy NAT installations warrant review.** An old LaunchDaemon installed
   on the owner's machine ran a user-writable script as root. The project
   records its removal on 2026-10-05. Keep that retired stack disabled.
   Other installations using the older installer may still have this risk.
2. **Peer trust is limited.** Unsigned information is unverified. The group
   key proves possession, and every holder can speak for another member.
3. **The shell console runs any command as the user.** That is the feature. It
   adds no privilege beyond Terminal.app, but it can use the sudoers grant.
4. **Redaction is case-sensitive and removes nothing by default.** With
   `sensitive_strings: []`, hostnames, internal IPs and log lines go to Anthropic,
   and the report path goes to Slack and email.
5. **LLM output shown to humans is unverified.** Log excerpts that any local
   process can write feed the prompt. The analysis reaches the report, Slack and
   email. Nothing checks it against the evidence.
6. **The sudoers grant lets every process running as the user run the granted
   commands as root.** On 2026-09-14 a file existed at
   `/etc/sudoers.d/net-dns-monitor` on the owner's Mac, dated 2026-08-19. Its
   content was not read. See [runbooks/sudoers-grant.md](runbooks/sudoers-grant.md).
7. **Two router implementations remain in source.** The app's router
   refuses to run while the other daemon is installed. Stopping the app’s
   router turns off IP forwarding for the whole machine.
8. **A slow incident check delays the next one.** The timer schedules at
   most one poll. The dashboard reports stale or failed monitoring separately.

## Not verified live

- Physical Wi-Fi roaming, real captive portals, authenticated desktop groups,
  third-party diagnosis and installation of an actual signed update.
- Fleet reporting between two machines, including subnet broadcast and the Local
  Network prompt for the headless process.
- The `networksetup -ordernetworkservices` write.
- The sudoers grant, including `renew_dhcp_lease` through `sudo -n`.
- Slack and SMTP delivery.
- The sandboxed GUI app. Only `sandbox_probe` has run sandboxed.
- The rewritten `router.py` start and stop scripts against a real machine.

## 2026-11-12 maintained-feature supplement

- `FLEET_MACHINE_KEY` is a fourth environment/Keychain credential. The console
  child environment removes all names in `credentials.NAMES`. Removing saved
  credentials leaves environment values
  independent. Fleet key registry writes use exclusive mode-0600 staging files,
  and cache identity includes file metadata so revocation is not hidden behind
  an unchanged timestamp alone (`fleet_keys.py`).
- Fleet UDP is a separate administrator feature (`fleet_protocol.py`,
  `fleet_server.py`, `fleet_client.py`). Signed messages validate signature shape
  and finite timestamps before trusted actions. Unsigned mode remains an explicit
  owner-selected trial policy. Desktop discovery uses the separate group
  authentication described above. Bounded nested-packet recursion findings were
  retracted after baseline corroboration; they are not security evidence.
- `remediation_scripts.py` executes owner-editable Python with injected context.
  This is trusted local code, not a Python sandbox. The confirmation shows the
  exact captured source used for that execution. The store edition disables the
  editor, while the shipped steps remain part of its existing capability policy.
- Sudo status parsing honors later matching rules, password tags and exclusions
  conservatively. Unrecognized policy is not proof of a usable grant. The router
  stop path distinguishes failed read-back from verified absence. All privileged
  behavior remains synthetically tested; no host grant/router operation was run.
- Static retrieval respects ignored paths and refuses symlink traversal. Optional
  Chroma/Ollama infrastructure remains separately authorized. See
  [MCP.md](MCP.md) for the dated dependency advisory assessment and unresolved
  optional-server exposure questions.

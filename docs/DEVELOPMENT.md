# Development

## Prerequisites

- **macOS.** The app shells out to `dscacheutil`, `killall`, `scutil`,
  `netstat`, `networksetup`, `route` and `log show`, draws a menu bar item and
  a Dock tile through AppKit, and pins sockets with Darwin's `IP_BOUND_IF`. It
  does not run on Linux or Windows.
- **Python 3.13.** Stdlib-first. `requirements.txt` carries exactly four runtime
  dependencies — `rumps`, `anthropic`, `PyYAML`, `pyobjc-framework-Cocoa` — and
  stays that way. Do not add `requests` for something `urllib.request` does, and
  do not add a Slack or SMTP SDK. All four are **pinned exactly**, not floored:
  `scripts/start.sh` re-runs `pip install -r` on every start, so a range would
  freeze different versions into two people's bundles.
- **Test and lint tooling lives in `requirements-dev.txt`** (`pytest`, `ruff`),
  never in `requirements.txt`. `pytest` used to be a runtime dep, which meant
  `start.sh` installed it onto every end user's machine.

## Setup

```bash
python3 -m venv .venv                                  # python3 must be 3.13 or newer
source .venv/bin/activate
pip install -r requirements-dev.txt -c constraints.txt  # pulls requirements.txt in, adds pytest + ruff

mkdir -p ~/.config/net-dns-monitor
cp config.yaml ~/.config/net-dns-monitor/config.yaml
```

`constraints.txt` pins every transitive dependency to the versions CI tests. A
constraint installs nothing by itself, so the same file serves the runtime install,
the dev install and the py2app build. After bumping a pin in `requirements.txt`,
regenerate `constraints.txt` as its header describes.

Install the pre-commit hooks once per clone. `pre-commit` is not in
`requirements-dev.txt`; install it outside the app's virtualenv:

```bash
pipx install pre-commit     # or: uv tool install pre-commit
pre-commit install
```

`.pre-commit-config.yaml` runs `ruff check --fix` and then `ruff format` on each
commit. The test suite is not a hook. The hook's `rev` must match the `ruff` pin in
`requirements-dev.txt`; if they differ, the hook and CI check different rule sets.

`config.yaml` in the repo root is the **shipped default**, not a sample — two
tests enforce that every key `load_config` reads appears in it with its real
value, and that every key has a field in the settings window.
`config.example.yaml` is a separate screenshot/demo fixture used by
`scripts/appstore/shoot_screenshots.py`. It is not the source of runtime defaults;
change `config.yaml` and `netdnsmonitor/config.py` together.

Optional credentials belong in the process environment or Keychain. A
bundle launched by `scripts/start.sh` does not inherit terminal exports.
Use the Credentials menu for that bundle. Keep credentials out of `config.yaml`.
These placeholders illustrate the process environment for a direct source run.

```bash
export ANTHROPIC_API_KEY=sk-ant-...   # enables LLM escalation
export SLACK_WEBHOOK_URL=https://...  # enables the Slack channel
export SMTP_PASSWORD=...              # if the mail relay authenticates
export FLEET_MACHINE_KEY=...          # optional signed fleet reporting
```

Treat the entire Slack webhook URL as a secret. The Slack channel requires
`slack_enabled` and a webhook. Email requires `email_enabled` and a nonempty
`email_recipients` list.

## Running

Three ways, for three purposes.

```bash
./scripts/start.sh                    # launch the local .app bundle
./scripts/install.sh                  # build + install + LaunchAgent (idempotent)
python3 -m netdnsmonitor.cli --help   # the CLI; no GUI needed
```

`start.sh` is the development loop. `install.sh` is also the upgrade path after
a `git pull` — it rebuilds the bundle with py2app, reinstalls the LaunchAgent,
and **takes a running monitor down and back up**, so pick the moment.

```bash
net-dns-monitor-service status   # is it running, is it ticking
net-dns-monitor-service logs     # recent output
net-dns-monitor-service restart  # after editing config.yaml
```

Anything read once at startup — timer intervals, thresholds, the notifier, the
failover services — needs a restart. The settings window marks those fields.

**Loading the menu bar app cannot be automated.** `rumps.App().run()` never
returns and needs a GUI session, so `python3 -m netdnsmonitor.app` is a manual
check. Do not claim it as verified, and never invoke it from a script or an
agent expecting completion.

## Testing

Run the application and documentation checks from the activated environment.

```bash
ruff check . && ruff format --check . && python3 -m pytest -q
python3 scripts/check_docs.py --collect-tests
```

CI also runs the [DevSearch and storefront checks](TESTING.md#ci-gates).

`ruff` is not optional here — the lint config selects `BLE` deliberately so the
`# noqa: BLE001` markers keep meaning something, and each one marks a place
where swallowing an exception is the considered choice.

See `docs/TESTING.md` for the strategy and for what the suite deliberately does
not cover. Then exercise the paths it cannot, using the one-shot invocations in
`docs/SCRIPTS.md` — the prober, the ladder's read-only checks, the log watcher,
the domain learner and the failover dry run all behave differently against the
real OS than against fakes.

## Workflow

- **Test-first.** Add or adjust a `tests/test_*.py` case before changing
  behaviour in the module it covers.
- **Keep `app.py` thin.** It is wiring. New decision logic belongs in a module
  the suite can reach; an `if` added to `app.py` or to an AppKit shell is an
  `if` nothing tests.
- **Inject external effects.** New code that shells out, hits the network or
  calls an API takes that dependency as a parameter with a real default. Every
  `make_*` factory in the codebase is the pattern.
- **Comments explain *why*, especially where the obvious implementation is
  wrong.** The load-bearing examples: the inert `setdefaulttimeout`, the
  bracket-stripped log line, the `quit()`-then-`close()` SMTP fallback, the
  control domain's role in pruning, the clamp on the learn interval, why
  source-address binding does not pin an interface, and why the pre-failover
  order is written before the switch rather than after it succeeds. Do not
  narrate *what*.
- **Do not overclaim in a comment either.** A wrong explanation of *why* costs
  as much as wrong code, and is harder to notice.

## The rules that are not style

Five things in `CLAUDE.md`'s non-negotiables have bitten this codebase already.
In short: never claim a repair that did not happen; `None` is not `False`;
decision modules import no `socket` or `subprocess`; no credential reaches a
return value, a report or an error string; and nothing may raise out of a tick.
rumps 0.4.0 catches the exception, so the timer survives, but the rest of that tick
is skipped, and on the healthy→incident edge that loses the only report and alert
the incident gets. Read that section before changing a repair path, a probe result,
or a tick.

## Env vars

| Var | Required | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | No | Enables optional diagnosis on direct builds. Without a key in either source, reports omit analysis. The store edition also requires consent. |
| `SLACK_WEBHOOK_URL` | No | Enables the Slack channel. The URL is the credential. |
| `SMTP_PASSWORD` | No | Only if the relay authenticates. |
| `FLEET_MACHINE_KEY` | No | Signs reports for an enrolled machine. See [FLEET.md](FLEET.md). |
| `NETDNS_PEER_KEY` | No | Shared secret for signed discovery on trusted networks. See [peer setup](RELIABILITY.md#compare-nearby-macs). |
| `NETDNS_PREMIUM_ORDER_KEY` | No | Private order key for direct Premium updates. |
| `NETDNS_REMEDIATION_DIR` | No | Isolates the remediation editor's files for development and tests. |
| `NETDNS_EDITION`, `NETDNS_TEAM_ID` | Build only | The [direct builder](DIRECT_RELEASE.md) supplies the edition and team for packaging. |
| `NETDNS_DISTRIBUTION` | No | `appstore` forces the Mac App Store feature set outside the sandbox, so the gated paths can be exercised without building and signing a bundle. |

`netdnsmonitor/credentials.py` reads each credential from the environment first,
then from the Keychain (service `com.net-dns-monitor.credentials`, account = the
variable name). A sandboxed Mac App Store build has no shell environment, so it relies
on the Keychain. `docs/APP_STORE_SUBMISSION.md` covers building, signing and
submitting that build.

## Troubleshooting

- **No menu bar icon.** `rumps` needs a GUI session — run from a real Terminal,
  not over SSH.
- **`log show` empty or permission-denied.** Grant Full Disk Access to the
  terminal or to the app in System Settings → Privacy & Security. If `log show`
  times out (10s) or fails, `log_watcher` returns one line starting with
  `[net-dns-monitor] no log evidence:`; an empty list means the read ran and
  matched nothing. See `docs/known-issues.md`.
- **DNS flush reports `partial`.** Expected without the privilege grant. See
  `docs/known-issues.md`.
- **Failover says both links are unreachable while the network works.** Also
  expected on a machine with a VPN tunnel up, and explained in
  `docs/known-issues.md` → Confirmed limitations.
- **Config edit did nothing.** Most keys are read once at startup;
  `net-dns-monitor-service restart`.

## Maintenance boundaries

The offline wiki starts at [wiki/index.md](wiki/index.md). The component map and
retrieval census include the existing headless, fleet and remediation modules.
`check_docs.py` compares the census with current nonignored Git paths, checks
runtime component entries and enforces the Ruff hook/dev pin match. The static
census excludes symlinks, including symlink ancestors, and tracked paths that
now match ignore rules. Its shallow cards do not establish a deep semantic index.

Hold `scripts.rotate_workflow_logs.journal_lock(path)` across each automated
journal read/write cycle. Rotation and cooperating writers share that persistent
lock inode; a noncooperating editor can still race a later replacement. Preserve
editor swap-file refusals. See [INSTALLATION.md](INSTALLATION.md) for inspected
manual recovery of directory reservations left by abrupt process termination.

The optional semantic indexer serializes same-file changes with persistent
advisory locks under `.semantic-index-locks/`. Its watcher coalesces pending
changes and avoids overlapping callback runs. These are source-level guarantees,
not evidence of a refreshed live index. Queries, model execution and index writes
require separate authorization.

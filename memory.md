# Work Memory

Versioned operator log: active task, completed work, next steps. Newest last.
Record facts with evidence; correct earlier entries in a later version rather
than rewriting them.

## v1 - 2026-09-01 - Router NAT reboot recovery

Delta: 1

What was done:
- Inspected `router/scripts` and `router/docs/ROUTER.md`.
- Confirmed the router interface `en15` has `192.168.4.1`, upstream default route is `en13`, `net.inet.ip.forwarding` is enabled, and dnsmasq/Unbound are running.
- Reapplied NAT with `router/scripts/enable_nat.sh` using macOS administrator privileges.
- Verified PF reported `nat on en13 inet from 192.168.4.0/24 to any -> (en13)` and `Status: Enabled` during the repair run.
- Updated `router/scripts/install_persistent_nat.sh` so the LaunchDaemon re-runs every 60 seconds and writes stdout/stderr logs under `/var/log`.
- Reinstalled `/Library/LaunchDaemons/com.custom.router.nat.plist` from the updated installer.
- Verified launchd loaded the job with `StartInterval = 60`, last exit code `0`, and log paths configured.
- Verified local DNS with `dig @192.168.4.1 google.com +short +time=2 +tries=1`.

Remaining steps:
- Client systems may need DHCP renewal, reconnect, or reboot if they cached a bad lease while NAT was down.
- If routing breaks again, inspect `/var/log/com.custom.router.nat.err.log` and `/var/log/com.custom.router.nat.out.log`.

## v2 - 2026-09-14 - Deep code optimization, repo standard, Mac App Store preparation

Delta: 1

Correction to v1:
- The installer edit v1 describes never reached the repository. On 2026-09-14 neither the tracked `router/scripts/install_persistent_nat.sh` nor the main checkout's copy contained `StartInterval` or the `/var/log` paths. The installed daemon had them. Branch `feat/appstore-prep` restores both in the installer.

What was done (branch `feat/appstore-prep`, worktree `.claude/worktrees/appstore-prep`):
- **Deep code optimizer.** Three audit-and-fix iterations plus two blind re-audit gates. The suite went from 1098 to 1878 tests. The second blind gate still reported 1 High and 4 Medium; those were fixed afterwards but not re-audited by a third blind pass (cdo status BLIND-AUDIT-DISSENT). Owner decisions are recorded in `docs/known-issues.md`.
- **Security fixes:**
  - The router no longer runs a root script from `/tmp`.
  - The NAT LaunchDaemon installer now copies the script to a root-owned path.
  - SMTP STARTTLS now verifies certificates.
  - Redaction now covers dict keys.
  - Escalation errors no longer echo exception messages.
- **Mac App Store preparation:**
  - Added `distribution.py` (sandbox capability gating), `credentials.py` (Keychain) and `ai_consent.py` (Guideline 5.1.2(i)).
  - Added `scripts/appstore/` (build, icon, sandbox probe), `packaging/appstore/` entitlements, and `docs/APP_STORE_SUBMISSION.md` / `docs/PRIVACY_POLICY.md`.
- **Sandbox measurements** (ad-hoc build, macOS 26):
  - Work: ping, networksetup read, scutil, netstat, route, `IP_BOUND_IF`, UDP DNS, HTTPS, Keychain.
  - Refused: `log show` ("Cannot run while sandboxed").

Security action still needed on this machine (it cannot be fixed from the repo):
- The installed `/Library/LaunchDaemons/com.custom.router.nat.plist` runs `enable_nat.sh` as root from the user-owned checkout. Any process running as the user can edit that script and gain root. Re-run the fixed `router/scripts/install_persistent_nat.sh` with sudo, which installs a root-owned copy under `/Library/PrivilegedHelperTools/net-dns-monitor/`.

Remaining steps:
- Decide which router stack is canonical: `router.py` (bootpd) or `router/` (dnsmasq/unbound).
- Run the release build with real Apple certificates and submit (see `docs/APP_STORE_SUBMISSION.md`).
- Launch the sandboxed GUI build by hand once, and press Cmd-V in Credentials > Set Anthropic API key. Automation cannot do either.
- Merging this branch to master changes the live resolver: /opt/homebrew/etc/unbound/unbound.conf and dnsmasq.conf are symlinks into the main checkout, so the narrowed unbound access list and `username: "nobody"` apply at the next unbound restart.
- Inspect the older `/etc/sudoers.d/net-dns-monitor` (2026-08-19) with `sudo cat`; it predates the current grant code.

## v3 - 2026-09-14 - Owner decisions applied

Delta: 1

Owner answers to the seven open questions, and what was done:
- **Reinstall the NAT LaunchDaemon: yes.** It needs the owner's sudo password, so the owner runs `sudo router/scripts/install_persistent_nat.sh` from the merged master checkout.
- **Merge `feat/appstore-prep` into master: yes.** The background session is not allowed to merge. The owner fast-forwards master after moving 17 untracked stub files out of the way. The branch tracks newer versions of all of them.
- **Router stacks: keep both.** Recorded under "Decided" in `docs/known-issues.md`. The app's router still refuses to run while the `router/` LaunchDaemon is installed.
- **App Privacy label: conservative.** Diagnostics → Other Diagnostic Data and Other Data → Other Data Types, not linked, no tracking, App Functionality.
- **Export compliance: exempt.** The release command now always passes `--declare-exempt-encryption`.
- **Gateway failback: fixed.** A manual switch to a backup pauses automatic failback (persisted `failback_paused` in `failover.json`) until a manual switch back or the order returns to preferred. The misleading refusal reason is reworded.
- **Old sudoers file: inspect.** Also needs the owner's sudo password (`sudo cat /etc/sudoers.d/net-dns-monitor`).

Test count: 1878.

## v5 - 2026-10-04 - macOS networking expertise

Delta: 1

What was done:
- Loaded the macOS networking reference from `/Users/mitch/.claude/skills/devops-linux-admin/references/macos-networking.md` and the DNS reference from `/Users/mitch/.claude/skills/networking/references/dns-deep-dive.md`, after reading their migrated skill entrypoints.
- Read `/Users/mitch/dev/net-dns-monitor/CLAUDE.md` and focused Stele recall on macOS, DNS, mDNSResponder and interface-bound probing. Tracking task: TASK-374. Scope decision: KNOW-375.
- Checked Apple guidance on Local Network privacy and IPv6 DNS64/NAT64. Sources: https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy and https://developer.apple.com/support/ipv6/.
- Prepared to distinguish system DNS from direct DNS queries, configured state from observed connectivity, IPv4 from IPv6 failures, VPN routing from physical-link faults, and permission failures from network outages.
- Recorded the exact prompt. No runtime code or host network settings changed. Existing unrelated edits in the main checkout were preserved by using an isolated worktree.

Continuation:
- This was a learning request, not a live diagnosis. No particular network fault was supplied or reproduced.
- For a later diagnosis, collect evidence from the affected process and actual destination. Treat version-sensitive reference claims as leads to verify, not live measurements.
- Do not claim mastery or live validation from reading documentation. Existing project verification gaps remain as described in the project instructions.

Remaining requested steps: none after committing and publishing these records.

## v4 - 2026-09-17 - App Store readiness pass

Delta: 1

What was done (branch `feat/appstore-prep`):
- Merged `master` (c31d044) into the branch (`a78fa0f`): the semantic-index scripts, `config.example.yaml` and the doc stubs arrived; `AGENTS.md` stayed the pointer (master's copy was a stale CLAUDE.md duplicate); the file index kept this branch's entries plus master's three router files. The four indexer scripts were then brought under the ruff gate.
- `setup.py` now declares `NSLocalNetworkUsageDescription` for every build: macOS 15+ gates the peer broadcast and the gateway probe behind the Local Network permission (Apple TN3179). `build_appstore.py` refuses a bundle whose Info.plist lacks that key, the bundle id, either version string, the category or the minimum system version, and gained `--icon <designed.icns>` with an ICNS element check (ic09/ic10). Six tests added; 1884 total.
- Verified on this Mac (macOS 27.0, Xcode 27.0): 1884 tests pass in 22 s; ruff clean; ad-hoc sandboxed build succeeds (58 MB, arm64, minimum macOS 26.0, signature valid, three entitlements, no `itms-services`); the probe run inside the bundle matches the 2026-09-14 table exactly (`log show` and the real `~/.config` refused, everything else works).
- Facts re-checked against Apple: `altool` 27.0.5 still documents `--upload-package`; 5.1.2(i) names third-party AI; the privacy-manifest rule and the 2026-04-28 Xcode 26 SDK floor do not name macOS; quarantine attribute rule since 2025-02-18; age-rating questionnaire changed 2026-01-31; EU DSA trader status required.
- Team ID is `L9ELX85ZFD` (OU field of the Apple Development certificate; the Xcode template in the main checkout agrees). This Mac still has no Apple Distribution or Mac Installer Distribution certificate, so release mode remains unrun.
- Wrote `docs/APP_STORE_CHECKLIST.md`: verified state, owner-only steps in order with the release command filled in, manual GUI checks, metadata sections, open non-blocking items.

Remaining steps (owner):
- Steps 0 to 9 of `docs/APP_STORE_CHECKLIST.md`: bundle id, paid membership check, certificates and profile, hosting the privacy policy (repo is private, so not this repo's Pages), the manual sandboxed-GUI checks, the release build, upload, metadata, submit.
- Merge to `master` after approval, minding the resolver symlinks.

## v6 - 2026-10-04 - Reconcile and publish pending work

Delta: 1

Committed the nine pending ICMP fallback changes before merging remote master. Preserved IPv6-first heartbeat behavior and integrated the additional fallback target into the shared heartbeat path. Kept all failed-target reasons in diagnostics. Blank or null disables the fallback. Preserved the newer App Store response and remote changes. Tracking: TASK-376; scope decision: KNOW-377.

Validation: lint and format checks passed; all 2150 offline tests passed. Updated test counts. Publication and final CI status are recorded in TASK-376. Use a merge commit to retain both histories and allow master to fast-forward. No further product changes are required. No live GUI or network behavior has been verified in this session.

CI found a pre-existing console test race (tests/test_console.py:535, assert 1 == 3). Track newly created thread identities instead of requiring a global count to stay equal. This keeps the no-leaked-reader check while allowing unrelated threads to finish.

## v7 - 2026-10-04 - Networking review, code optimizer and repo bootstrapper

Delta: 2

Completed the five audit groups, 18 active passes with disclosed partial coverage, two remediation iterations, desktop bootstrap implementation and two fresh-context reviews. Tracking: TASK-379; substeps TASK-389 through TASK-393. Baseline b8672f1, branch fix/macos-networking-audit. The report docs/macos-networking-audit.md records 28 fixed findings, scopes, primary sources, capped diffs, regression red gates and three existing architectural residuals. docs/repo-bootstrap-audit-2026-10-04.md records the desktop manifest pass.

Fixed DNS answer validation and both-family route evidence, bound address-family selection, fresh peer unknown state, DHCP reserved ranges, Slack response secrecy, resolver worker exceptions, daemon override persistence, save observability, GUI queue/class lifetime, router save/start ordering, compaction NaN semantics, probe budgets/cache races and failback honesty. Isolated inherited test credentials and released orphan test workers. Corrected native/direct DNS, NAT64, console and dated-release guidance. Added static path/census/output/count checks in CI, 106 high-signal paths and a 221-path shallow dossier with 10 outputs. Deep content cards remain partial; no semantic index/Ollama activity occurred.

Verification: baseline2150pass; final2203pass in26.56s using a clean Python3.13.12 environment and constrained runtime/dev/build packages. Ruff0.16.9 lint/format, bash syntax, git diff --check and check_docs --collect-tests pass. Second independent review:498focusedtests pass and no new Medium+ regression. Existing .venv was left intact (Python3.14.7 / Ruff0.16.1 differed from repo pins). The clean environment exposed missing httpx2/httpcore2/truststore constraints and the Objective-C class bug; both were fixed. Deterministic final failover comparison reported STABLE-REWRITE (ratio0.0138); final optimizer status CONVERGED with3blockedintentrows, not CLEAN.

Publication: green Dependabot Ruff PR29 merged as9a74be7; red Dependabot PR28 is excluded by the green-bot sweep limit and its independent pydantic-core pin conflicts with the paired pydantic constraint. Commit/push/CI/merge/sync completion is recorded in TASK-393 and the resulting PR receipt. No force push or host network mutation is authorized by these changes.

Remaining follow-up choices: redesign GUI incident ordering, cancellable/bounded resolver workers, stalled-domain seeding/rotation and retention policy. TASK-335 now records implemented compaction and its remaining domain-cardinality bound. Actual GUI, NAT64-only, permission, privileged and alert-delivery acceptance remain unverified. The optional local Chroma dependency has reachability-qualified HTTP-server advisories; its transitive closure was not completely audited. Holdout graphs26cases is below empirical minimum30; no quality/benchmark gain or auto-promotion claimed.

Snapshot and isolated verification env: /Users/mitch/.claude/skill-consolidation/backups/code-deep-optimizer-net-dns-monitor-20261004-165400. Source snapshots, .iter1/.iter2 and run-stub.jsonl preserve continuation. Requested code/doc work is complete; task/PR records hold final publication state.

## v8 - 2026-10-04 - Repo bootstrapper convergence pass

Delta: 1

Active task: TASK-405. Re-audit after the v7 pass (PR #33, 1313b89) against the
repo-bootstrapper checklist. Baseline gate green: ruff clean, 2203 tests pass,
`check_docs.py --collect-tests` passes.

Gaps found: `.github/copilot-instructions.md` lacks the checklist's commands,
architecture and conventions sections and the no-invention and workflow-log
rules; `CLAUDE.md` lacks `Repository shape` and `Commands`; no workflow-log
rotation tool exists. Out of scope (KNOW-275, KNOW-380): operations registry,
tool inventory, CODEOWNERS, editor workspace files, `.mcp.json`,
CODE_OF_CONDUCT. No code-deep-optimizer or crawl rerun: v7 converged today and
no source changed since.

Remaining steps: add the sections, add `scripts/rotate_workflow_logs.py` with
tests, update the ledger and test counts, run the gate, commit and push.

Completed (v8): added the copilot-instructions and CLAUDE.md sections, the
rotation script with six tests, test counts (2209), index/overview/SCRIPTS rows,
a regenerated static dossier (223 cards) and the ledger re-audit section.
Verification: Ruff lint/format clean, 2209 tests pass, `check_docs.py
--collect-tests` passes, `git diff --check` clean. Remaining: commit and push.

## v9 - 2026-10-04 - MCP self-test and Dependabot PR #28

Delta: 1

Owner answers to v8 questions: add the MCP `--self-test` flag; resolve PR #28's
conflicts and merge it (this replaced the earlier "close it" answer).
`scripts/mcp_server.py --self-test` lists tools through FastMCP `list_tools()`
(present in both the local 3.2.4 and the pinned 4.0.10) without serving; three
offline tests use a fake FastMCP. Tests: 2212.

Follow-up (v9): owner chose to close PR #28 and ignore `pydantic-core` in
`.github/dependabot.yml`; it moves by hand with `pydantic` (KNOW-407).

## v10 - 2026-10-05 - Code deep optimizer, second run

Delta: 1

Active task: TASK-408. Second code-deep-optimizer run. The v7 run grouped files
into five bundles and deep-read 33 modules; this run fans out per file over a
50-file triage set led by the files v7 did not deep-read. Three BLOCKED
residuals (`_tick` pipeline, uncancellable resolver workers, stall_log
seeding) stay out of scope. Snapshot of HEAD 6b1280c: /Users/mitch/.claude/skill-consolidation/backups/code-deep-optimizer-net-dns-monitor-20261005-000312.
Verify gate: `ruff check .`, `ruff format --check .`, `pytest -q`,
`scripts/check_docs.py --collect-tests`. Empirical mode off (no reserved
held-out eval set). Remaining: collect findings, verify, fix, gate, report, ship.

Completed (v10): 35 diagnostic units over 52 files, 10 fix agents over disjoint
file sets, then a fresh review of the fix diff (round 2: 7 Medium, all fixed).
Iteration 1 raised 8 High and 133 Medium rows (about 8 duplicates); all fixed or
retracted except 6 BLOCKED owner decisions listed in
`docs/code-deep-optimizer-2026-10-05.md`. Also fixed: the test suite posted real
"network failed" notifications (conftest now stubs `rumps.notification`, KNOW-409).
Verification: ruff clean, 2521 tests pass, check_docs passes, bash -n clean,
notification leak recorder 0. Status CONVERGED (not CLEAN: BLOCKED rows remain).
Remaining: commit, push, CI.

## v11 - 2026-10-05 - Owner decisions on the optimizer's open questions

Delta: 1

Active task: TASK-416. Strip credentials from console children; `netdns ladder`
partial exit code; app router start uses `launchctl load -F` so bootpd is never
persistently enabled (DHCP opt-in); Settings restart note compares normalized
values (screenshot showed 62 false "restart" keys) and fits its label. Decision 1
(connection refused = reachable) awaits an explanation to the owner. Live boot-time
DHCP services (homebrew.mxcl.dnsmasq, com.apple.bootpd overrides enabled) need sudo;
commands go to the owner.

Completed (v11): console strips credentials; `netdns ladder` exits 3 for
partial/unknown/NOT_AUTOMATED (1 still wins for a hard failure); router start uses
`launchctl load -F`; Settings note names 4 keys plus a count, bigger label,
tooltip. The 62-key report was the Sep 17 `dist/` build (predates the
changed-keys comparison); current code finds 0 changes against the real config.
Verification: ruff clean, 2529 tests pass. Remaining: commit, push, CI; owner
runs the sudo commands to disable boot-time dnsmasq/bootpd/NAT daemons.

## v12 - 2026-10-05 - Connection refused counts as reachable

Delta: 1

`prober.default_connect` and `interface_probe.default_bound_connect` return True
on ConnectionRefusedError (an RST is the target answering). Verified read-only:
`launchctl print-disabled system` shows homebrew.mxcl.dnsmasq, com.apple.bootpd
and com.custom.router.nat disabled; no dnsmasq/bootpd process. 2532 tests pass.

## v13 - 2026-10-17 - Apple rejection audit (TASK-417)

Delta: 1

Active task: TASK-417 (claimed by the parent session). Agent: apple-review-rejection-auditor.
Constraints: no upload, submit, altool, Transporter, App Store Connect or message to
Apple; no GUI launch; CLAUDE.md non-negotiables 1-10 bind every fix; never obfuscate
code to pass a scan (2.5.19); commit to master and push, never force-push.
Plan: walk catalog 3A/3B/3C against a fresh store bundle build, then an adversarial
pass; fix repo-owned FAILs with the smallest change; run the CI gate and
`scripts/check_docs.py --collect-tests`; commit only this session's files.
Starting state: HEAD abc9cd2, clean tree.

Completed (v13, commit 1): built the store bundle (`build_appstore.py adhoc`, 97 MB) and walked
catalog 3A/3B/3C against it. Fixed: the bundle shipped the shell console, router and `netns`
CLI modules (2.5.19/2.4.5(v)); `prune_store_bundle` now deletes them and a bundle-interpreter
import check proves the rest still imports (app.py imports became function-level); a
valid `PrivacyInfo.xcprivacy` (the build applies the TN3181 invalid cases; an EMPTY
required-reason array is invalid); `NSLocalNetworkUsageDescription` names what triggers the
prompt; consent text v2 names interface names, IP addresses, router/DNS addresses and search
domains (the step outcomes are raw `scutil`/`netstat` output); heartbeat ends with
`ping_host_name` (`dns.google`) over ping6 for IPv6-only NAT64 networks (2.5.5); setup.py
excludes 28 unused third-party/stdlib packages (97 MB to 64 MB, funding strings gone);
review Notes, reply, policy and submission docs rewritten to match. Found, not fixed: the
hosted privacy policy is stale and its site nav carries a funding link (other repo);
`NSUserNotificationCenter` is still deprecated tech; `privileges.py`/`repair_executor.py`/
`failover.py` still ship dormant (disclosed in Notes); LSMinimumSystemVersion is now 27.0
(Homebrew Python is built for macOS 27; GA 2026-09-14). Another session (TASK-418) is editing
repair_executor, app.py and the build script for editable remediation scripts: its store
gating must keep `remediation_editor` off and the scripts directory out of reach
(Guideline 2.5.2). Verification: isolated worktree at HEAD plus these hunks, ruff clean,
2559 passed, check_docs passes.

Commit 2 (docs): the live listing's description bullet "bound to each network interface"
describes a feature the store edition lacks (interface probing serves only failover and the
CLI), so the owner edits it in App Store Connect; Notes wording for "Refresh network
status" fixed; the Support page's Local Network paragraph is stale and its site navigation
links /donate/ (both in the llms-explorer repo, owner action). Gate-1 checks that need no
credentials passed: entitlements per Mach-O (sandbox, plus inherit on the helper), no
`._*`, no private symbols, `codesign --verify --strict`, profile decoded offline (team,
app id and Apple Distribution certificate match, expires 2027-09-27). Open: NAT64 run,
`altool --validate-app`, GUI launch, Local Network prompt, notification banner, macOS 26 floor.


## v14 - 2026-10-17 - Editable remediation scripts and in-app IDE (TASK-418)

Delta: 1

Active task: TASK-418 (Stele). Decision: KNOW-419.
Constraints: CLAUDE.md non-negotiables 1-10; no GUI launch (window is a thin shell,
logic lives in an offline-testable module); App Store build runs bundled built-ins
only (no overrides, custom scripts or editor, Guideline 2.5.2); another session has
uncommitted edits in app.py, setup.py, scripts/appstore/build_appstore.py and three
test files, so stage only this task's hunks.
Plan: (1) `builtin_remediations/*.py`, one documented script per ladder step, run with
an injected `ctx`; (2) `remediation_scripts.py` store/loader/runner; (3)
`make_repair_executor` dispatches through it with identical outcome strings; (4)
custom steps join `ladder_for`; (5) `remediation_editor.py` logic + `remediation_window.py`
shell, menu and dashboard entry; (6) store bundle prune + package data; (7)
`docs/REMEDIATION_SCRIPTS.md`, tests, counts.
Done: all seven plan items. Gate (clean tree of this task alone): ruff check and format
clean, 2617 tests pass, `check_docs.py --collect-tests` passes. Headless AppKit smoke
run of the editor window built it, checked, saved, and ran a script (it caught a real
bug: a helper method on the NSObject subclass was read as a selector).
Store bundle check (2026-10-17, `build_appstore.py adhoc`, exit 0, ad-hoc signed): the editor
and window modules were pruned, `remediation_scripts.py` and all nine `remediations/*.py` are in
the bundle, and the pruned bundle imports. The editor window has not been used by hand in the
menu-bar app (cannot be automated); the owner runs that click-through.
The store bundle's `exec(compile(...))` in `remediation_scripts.execute` runs bundled,
signed built-ins only; a 2.5.2 reviewer scanning for `exec` may ask.

## v15 - 2026-10-17 - Liquid Glass UI, dropdowns, tooltips, full settings (TASK-422)

Delta: 1

Active task: TASK-422 (Stele). Constraints: CLAUDE.md non-negotiables; AppKit windows stay
thin shells, decisions live in offline-testable modules; no launch of the menu-bar app; the
store build keeps hiding gated actions; NSGlassEffectView exists here (macOS 27.2, PyObjC
12.2.2) but falls back to NSVisualEffectView; master may move under another session, so land
with `git update-ref` and the old value.
Done: click-through steps saved as `docs/runbooks/remediation-editor-click-through.md`.
Plan: (1) read dashboard/settings/mini/router/editor windows and config keys; (2) shared
`glass.py` helper (material, fallback, tooltips contract); (3) group dashboard actions into
pull-down menus by category, keeping gating; (4) tooltips everywhere + test that walks every
control; (5) settings fields for every config key + test; (6) docs, counts, gates.
Done: all six plan items. `ui_catalog.py` (tips, dashboard groups, app-options row spec),
`ui_style.py` (glass with vibrancy fallback, `tip`, tooltip walker), dashboard actions in
five pull-down menus (Checks, Repairs, Tools, Reports, Permissions) with two buttons,
tooltips on every control of every window, Settings row for non-config options, three new
config keys (`remediation_scripts_dir`, `custom_remediation_scripts_enabled`,
`remediation_script_timeout_seconds`), `docs/USER_INTERFACE.md`. Gate: ruff clean, 2678
tests pass, check_docs passes. Headless screenshots of the dashboard and Settings checked
(windows were not key, so button text looks dim there).
Open: nobody has looked at the glass in the running app or used the menus by hand; the
dashboard graph area was empty in the screenshots (no history fed), so graph appearance on
glass is unchecked; the console and mini windows are checked only by a smoke script.

## v16 - 2026-10-17 - Alerts move to UserNotifications (TASK-424)

Delta: 1

Active task: TASK-424 (Stele). Constraints: CLAUDE.md non-negotiables 3-5; `requirements.txt` stays at four packages (no `pyobjc-framework-UserNotifications`, verified absent from the venv, so the framework loads through `objc.loadBundle`); the menu-bar app is not launched; real banner delivery is not claimed.
Done: new `netdnsmonitor/user_notify.py` (`post` returns `queued`, `denied`, `no-bundle`, `unavailable` or `failed:<Class>`; authorization is asked once per launch, the first banner is held until the answer; `backend_fn` and `bundle_fn` are injected). `alert.notify` calls it through an injectable `post_fn`, falls back to `osascript` only for `no-bundle`, `unavailable`, `failed:*` and never for `denied` or in the store build. Every `rumps.notification` call in `app.py` now goes through `alert.notify`/`App._notify`. `tests/conftest.py` stubs `user_notify.post`, the loader and the bundle probe for all tests except `test_user_notify`. Docs updated (known-issues, review response, submission, COMPONENTS, external-calls, counts).
Measured: under Homebrew framework `python3`, `NSBundle.mainBundle()` reports `org.python.python` at `.../Python.app`, so identifier plus `.app` is not enough; `has_app_bundle` rejects the interpreter's bundle. `objc.loadBundle` of the system framework works and content/request objects build; the center itself was deliberately not called outside a bundle.
Gate: ruff clean, 2700 tests pass, check_docs passes.
Open (UNVERIFIED): the `requestAuthorizationWithOptions:` and `addNotificationRequest:withCompletionHandler:` block metadata registered by hand in `load_backend` has never run against the real center; authorization prompt, banner, and denied path need the signed app. Owner check: build the app, click **Test network alert**, expect the permission prompt, then a banner after Allow; after Don't Allow expect no banner and `notification authorization denied` in `~/Library/Logs/net-dns-monitor.launchd.log`.

## v17 - 2026-10-17 - Support macOS 26 in the store build (TASK-423)

Delta: 1

Active task: TASK-423 (Stele). Constraints: CLAUDE.md non-negotiables; install nothing
system-wide (temp venv only); no upload, no App Store Connect, no GUI launch; never claim a
minos that was not read with `vtool`; plist floor, productbuild and every Mach-O minos must
agree (ITMS-90264); avoid `netdnsmonitor/alert.py` (another session).
Plan: (1) measure minos of Homebrew Python vs uv python-build-standalone 3.14.7; (2) build the
bundle from a temp venv on the standalone interpreter; (3) survey every Mach-O; (4) adapt
`build_appstore.py` (non-framework layout, floor 26.0, gate) and `setup.py`; (5) docs, tests,
gates, commit, push.
Finding so far: uv's standalone 3.14.7 reports `minos 11.0`; py2app 0.28.10 bundles it as a
non-framework `libpython3.14.dylib` but crashes on `zlib.__file__` (zlib is built in).
Done: option (a) worked. uv python-build-standalone 3.14.7 (minos 11.0) in a temp venv; py2app
0.28.10 bundles it as `Frameworks/libpython3.14.dylib`. `setup.py` shims py2app's
`zlib.__file__` copy; `build_appstore.py` finds libpython, writes `SUPPORTED_MACOS` 26.0 as
the plist floor and refuses any Mach-O above it (`minimum_system_version`, 2 new tests).
Ad-hoc bundle: 15 Mach-O, highest minos 26.0 (two rebuilt launchers), interpreter/libpython
11.0, extensions 10.15/11.0; plist 26.0; codesign strict deep valid; `productbuild
--synthesize` gives `os-version min="26.0"`; probe not run. Gate: ruff clean, 2680 tests,
check_docs passes. Docs updated (SUBMISSION s4/4.3, CHECKLIST, REVIEW_RESPONSE, SCRIPTS,
INSTALLATION). `.venv-store/` gitignored.
Open (owner only): launch on a real macOS 26 Mac; `altool --validate-app` on a package built
from `.venv-store`; the app uses NSGlassEffectView (macOS 26) with a vibrancy fallback, not
exercised on 26.
## v18 - 2026-10-17 - Headless mode and central fleet reporting server (TASK-426)

Delta: 1

Active task: TASK-426 (Stele); decision KNOW-427. Constraints: CLAUDE.md non-negotiables (no secret in a
message, outbound text redacted, nothing raises out of a tick, never credit a repair that did not
happen); decision modules stay free of socket/subprocess; no launch of the menu-bar app; owner
overrides the earlier no-server scoping (KNOW-275).
Plan: (1) `fleet_protocol.py` signed UDP messages; (2) `fleet_client.py` reporter + outbox;
(3) `fleet_server.py` listener, JSONL log, state, report; (4) `headless.py` + LaunchAgent install;
(5) CLI `headless`/`server`/`fleet`; (6) config keys, Settings tooltips/fields, FLEET_SHARED_SECRET;
(7) docs, tests, counts, gates.
Done: all seven plan items. New modules `fleet_protocol.py`, `fleet_client.py`, `fleet_store.py`,
`fleet_server.py`, `headless.py`; CLI `headless` (`--install/--no-start/--uninstall`), `server`,
`fleet`; ten `fleet_*` config keys with Settings group "Fleet reporting" and tooltips; credential
`FLEET_SHARED_SECRET`; capability `fleet_reporting` (false in the store edition, modules pruned,
settings hidden); `docs/FLEET.md`, SECURITY.md section 6b. Gate: ruff clean, 2745 tests pass,
check_docs passes. Loopback CLI smoke (`server` + real reporter + `fleet`) logged online, incident,
resolved with steps.
Open: never run between two Macs (broadcast, Local Network prompt); LaunchAgent never loaded by
launchctl; menu-bar app does not report; outbox is memory-only.

## v19 - 2026-10-18 - Per-machine fleet keys as authentication (TASK-428)

Delta: 1

Active task: Stele follow-up to TASK-426. Owner: one shared network for now (broadcast default,
fleet_server_address overrides); a unique key per box is the authentication; menu-bar app need not
report; owner will test on a second Mac.
Constraint: four runtime deps, so the key is a per-machine HMAC key (symmetric), not an
asymmetric key pair; say so plainly.
Plan: (1) fleet_keys.py registry (0600, enroll/revoke/list); (2) parse_message verifies against the
claimed id's key, unknown id refused; (3) server signs acks with that key; (4) credential renamed
FLEET_MACHINE_KEY; (5) CLI fleet enroll/revoke/keys, report lists never-reported machines; (6)
fleet_keys_path setting + tooltip; (7) docs, tests, gates.
Done: all seven plan items. `fleet_keys.py` registry (0600, enroll/revoke/names, re-read within 1 s,
damaged file keeps loaded keys); `parse_message(key_for=...)` verifies against the claimed id's key,
`unknown_machine` refusal; server acks signed with that machine's key; credential renamed
`FLEET_MACHINE_KEY`; CLI `fleet enroll|revoke|keys`; report lists enrolled-never-heard machines;
`fleet_keys_path` setting + tooltip; store build omits `fleet_keys`. Gate: ruff clean, 2787 tests,
check_docs passes. Loopback CLI smoke: enroll, server, enrolled machine accepted, unenrolled refused
and counted, keys.json mode 0600.
Open: symmetric keys (server holds all); never run between two Macs.

## v20 - 2026-10-19 - Console contrast, repair scripts in Repairs menu, stale peer addresses

Delta: 1

Task: three small fixes. Constraints: store build unchanged (no editor, no privileged repairs).
Done: console transcript/input now white on fixed dark ground (`console_window.py`); dashboard
Repairs menu lists every valid, enabled `KIND = "repair"` script from the store
(`App._repair_scripts`, `ui_catalog.group_actions` files stray repairs under Repairs), and
`_single_step` runs them (failover and custom scripts are not on `step_by_name`'s ladders);
`PeerRegistry.observe` drops same-hostname rows at other addresses with more than 5 missed
heartbeats (`MISSED_BEFORE_ADDRESS_DROP`).
Verified: ruff clean, 2792 tests, check_docs passes. Not verified: the GUI (console colour,
menu contents) is a manual check.
Open: running switch_to_backup_network from the menu is a real failover attempt.

## v21 - 2026-11-12 - Full owned-repository maintenance

Delta: 1

Active task: NetDNS full bootstrap and maintained-source optimization, TASK-1779; queued modernization TASK-61. Work uses an isolated fetched-master worktree. Primary master is clean but divergent and stays untouched. Both retired routers, live resolver configuration, installed apps, services, Keychain, signing/submission and semantic stores/embeddings remain protected.

The initial uncapped diagnostic round reviewed all 198 maintained executable/declarative targets across all 270 tracked paths, including current fleet/headless and editable-remediation features. The safety guard confines outbound traffic, OS-management execution and filesystem writes; synthetic factories protect Keychain/notifications and system resolution. Baseline collected 2792 tests: 2768 passed, 17 synthetic UDP cases were held locally and 7 failed. Failures include a username-hardcoded test, another UDP case, a real-interface-dependent test and four Foundation atomic-image writes incompatible with owned-only host write access. Full fresh CI remains required.

Corroborated regression probes cover privilege policy precedence, malformed fleet/peer packets, timestamp-preserving revocation, key-file permissions and reporter exception containment. Source repairs, targeted advisory pin updates, current documentation/static indexes, final checks and bounded blind review are in progress. No model/semantic run or live repair is part of this maintenance. Existing owner-deferred GUI pipeline ordering remains a recorded limitation. Delivery is not complete until the final PR is merged and exact remote content verified.

Correction during corroboration: the original combined probe run had six failures and four passes. The bounded nested peer and fleet packet examples were passing, including explicit recursion limit 1000. Independent file workers caught the overstatement; the packet-recursion findings are retracted. Signature/NaN timestamp, privilege precedence, key permissions/revocation and reporter-error probes remain reproduced. A later immutable-baseline check also safely refused both packets on Python 3.13, 3.14 and 3.15. A larger persisted-log decoder failure is separate evidence.

## v22 - 2026-11-12 - User pause checkpoint

Delta: 1

Status: PAUSED_USER. The owner requested stop after the active YouTube release. NetDNS source and all child readers are stopped; no further fixes, diagnostics, blind gates or merge will run. The initial198-target round and first repair batch are preserved. The changed-source round has37/104 complete reports,67 remaining, plus97 unchanged hash-matching reports; no blind attempt has started. Last aggregate:3035 collected across84 modules,3013 passed and22 explicitly held for isolated fresh CI. Fenced journal headings have a confirmed synthetic red and remain unfixed. Documentation/static dossier and final reports remain unfinished. See docs/maintenance-paused-2026-11-12.md and the private batch netdns-pause-continuation.json. Keep this task and queued modernization active but paused; retain the divergent primary, live resolver hashes, guard proofs, snapshots and limits. Resume only on explicit owner instruction.

## v23 - 2026-11-12 - Selected maintenance resume

Delta: 1

Active task: TASK-1779, resumed by TASK-1942 / KNOW-1943. Retired claim handoff verified; clean PR41 checkpoint b0a1c818 retained. Continue missing 67/104 changed-source reviews with two contexts; preserve 198/198 initial reports, five-iteration cap and two unused blind attempts. Primary master remains divergent and live resolver hashes protected. Tests use the existing combined network/exec/filesystem guard with fake Keychain/scratch HOME. Eighteen UDP and four Foundation tests remain local-held pending fresh macOS CI. The synchronous GUI pipeline remains explicitly deferred. No live service, model, semantic or installer activation. Next: finish reviews, corroborate findings, fix journal fenced headings, refresh factual docs/static census, verify and deliver PR41.

## v24 - 2026-11-12 - Bounded maintenance delivery candidate

Delta: 1

Task TASK-1779 continues the selected owner resume. The initial full audit covered
198 targets; the next rounds completed 104 changed reports and 49 changed reports.
All 207 maintained targets are accounted for. Final source hashes match 176
diagnostic reports; 31 files contain focused post-diagnostic repairs with owned
diff review and passing regressions. The canonical per-file app comparison is
STABLE-REWRITE at 0.0051, yielding NO_CHANGE after three of five iterations. The
High synchronous incident pipeline remains explicitly owner-deferred. No blind
attempt was used and no CLEAN claim is made.

Final local verification: 3171 passed, 22 explicitly held, 3193 collected in
90 modules; pinned Ruff lint/format and the static paths/component/count guard
pass. Held cases remain 18 UDP integrations and four Foundation PNG atomic writes.
Shared test setup establishes scratch HOME and captured synthetic credential and
notification defaults before collection. Fresh-process sentinels verify this.
Actual models, indexes, Keychain items, router/service state, signing and
privileged network actions were not activated.

The static dossier remains shallow and partial. Optional Chroma advisories and
the unverified privileged-shell timeout lifetime remain explicit residuals.
The divergent original checkout and protected resolver configuration stay held.
PR41 https://github.com/mithudso/net-dns-monitor/pull/41 is the delivery record;
verify its final checks, merge state and remote content before repeating work.
The external task receipt retains exact heads, checks, content proof and cleanup.

Fresh source-equivalent macOS CI on 911bfc7 passed 3191 cases with two headless graph skips (run43284421759). All 22 local UDP/Foundation holds were exercised. Final PR41 head checks remain the delivery gate; this entry does not activate or synchronize the protected original checkout.

## v25 - 2026-11-17 - Application deep optimizer

Delta: 4

TASK-429 covers the menu bar, CLI, incident handoffs, App Store, headless and
fleet workflows, the router boundary, and the fresh checkout and deployment
journeys. The optimizer frozen plan has 11 journey cells and 211 selected
methods of 240. The baseline is `cff5ff0`. The synchronous GUI incident
pipeline remains owner-deferred. Live services, router, credentials, index,
and model activity are excluded from verification. The baseline remote
macOS job failed while trying to fetch a private development dependency
(https://github.com/mithudso/net-dns-monitor/actions/runs/43596434375).
The repair changes priority labels in the menu and CLI, coordinates the
standalone and supervised login writers, restores public development setup,
and corrects the fleet disclosure of health summaries. The nine targeted
cases reproduced the two behavior defects and pass on the repaired source.
The first full run exposed one console assertion for the old wording. That
assertion now checks the new priority label. Fresh isolated CLI help, empty
fleet status and unconfigured failover were exercised without live writes.

Independent source review of `50da7fa` caught five further defects in
headless heartbeat, install/uninstall, supervised login status, and disabled
preferred service handling. Eight focused cases reproduced these defects on
that candidate and passed after the repairs. The fresh collection has
3207 cases, including the optional parity comparison.

The second source review caught a manual failback pause regression and a
pre-existing exact-restore bug. A temporarily disabled raw-head backup
keeps its pause. When an exact restoration would prioritize a backup,
failback promotes the enabled preferred service. Two targeted tests now
replay those cases against the candidate and the final source.

The synchronous incident pipeline remains owner-deferred. The public privacy
notice also needs a coordinated cross-repository update. Live GUI, privilege
changes, delivery, signed App Store and two-Mac fleet runs remain unverified.
The application review is in docs/application-deep-optimizer-2026-11-17.md.
Next: inspect the final local and remote verification receipts and confirm
the merged tree. Resume the remaining application evidence from the versioned
local run record (run 2026-11-17.BaXUDj) when the needed operating environment
or owner decisions are available.

## v26 - 2026-11-18 - Todoist Automations MCP

Delta: 2

Registered `todoist` with `https://ai.todoist.net/mcp/automations` over
Streamable HTTP in the local user profiles for Codex, Claude Code,
Antigravity, Copilot CLI, and Copilot in VS Code. The installed commands
for the four CLI clients recognized the exact endpoint. The VS Code user
profile parsed with a matching entry. The endpoint answered an unauthenticated
MCP initialize request with HTTP 401 and published Todoist OAuth metadata.
Codex and Claude Code reported that sign-in was pending.

Remaining: approve Todoist access in the clients that will use it, then verify
authenticated tool discovery. VS Code runtime discovery remains unverified.
Stele tracks configuration in TASK-451 and verification in TASK-449.

## v27 - 2026-11-18 - Storefront implementation

Delta: 1

Task TASK-454 covers the public Cloudflare site, three editions, checkout, and delivery acceptance. The site will compare Free automatic logging with Premium opt-in remediation and show the Apple edition's actual availability. Preserve the MIT license and the App Store release worktree. Reject unpaid download requests. Verify Cloudflare routing and package integrity before enabling checkout. Stripe setup awaits the owner's selection of a live merchant account. This storefront changes no existing App Store release.

The Cloudflare Worker is live on both hostnames. The Free and Premium 1.0 source ZIPs are built, verified on Apple silicon, and uploaded to private R2. The public Free download matched SHA-256 87200f63af0cf2bbaf7f35d1397b9d9a608bba7225588a7146422ca9d5e419cc. Premium SHA-256 is 00e4224429c4c5f9f9f974f1320313571a9696199a492c0fc6b3bb4ab64f5025. D1 migration applied. Live Free delivery and unpaid Premium denial passed. Stripe's webhook is configured. Production Stripe checkout still needs the merchant's restricted key and tax instructions before creation of the USD price. PayPal Business credentials and Venmo eligibility still need confirmation. Apple build 1.0 (5) was Waiting for Review, and the public listing lookup returned no results on November 18.

Tests passed for the simulated Stripe and PayPal purchase paths. The live storefront component can ship separately while the purchase goal remains open. Do not enable payment until the proper merchant configuration is present and the delivery path is verified.

## v28 - 2026-11-18 - North Carolina checkout setup

Delta: 1

Continuation of TASK-454. The owner reports an existing North Carolina sales and use tax license and possesses PayPal Business credentials. Stripe Tax Settings shows a configured North Carolina head office and lists no registrations. The registration write returned “Stripe Tax isn’t active for this account” and directs account activation through the Dashboard. The user has been asked to activate Stripe Tax, add their existing North Carolina registration, and confirm the intended software audience before choosing a Stripe product tax code. Put payment keys directly in the Cloudflare Worker secrets. Continue with tax-aware PayPal and Venmo checkout using server-side Stripe Tax quotes. Leave public payment controls disabled pending configuration and verification.

The checkout update adds a D1 migration for tax quotes and reporting. Stripe Checkout requires automatic tax on live orders. PayPal and Venmo ask for the buyer's billing address, quote applicable tax in Stripe, then check the quoted payment amount before capture. Paid off-Stripe orders retain the calculation reference for a scheduled retry of Stripe Tax reporting. Buyer addresses stay out of D1. Local tests passed for disabled live checkout, Stripe's completed tax calculation, North Carolina registration failure, taxed Venmo capture, changed and expired totals, and tax reporting retry. The offline app suite passed with 3,209 tests and one optional skip.

Live checkout still requires merchant Dashboard activation and active North Carolina registration, the confirmed product tax classification, and payment secrets in Cloudflare. The Stripe API read still returned zero active registrations after the write error. No live order was placed.

## v29 - 2026-11-18 - Stripe Managed Payments blueprint

Delta: 1

Continuation of TASK-454. The owner confirmed personal and business buyers and requested Stripe-only Managed Payments. North Carolina is active in Stripe Tax. Stripe's current eligibility catalog supports downloadable software tax codes txcd_10202001 and txcd_10202003. Both products were created with $29 USD one-time default prices: ndm_premium_personal and ndm_premium_business. A live configuration probe returned managed_payments.enabled and automatic_tax.liability.type=stripe. No live payment was made. A restricted Worker key is still needed. Preserve the free download, paid order validation, and Apple listing state. Apply the supplied Managed Payments blueprint and keep Checkout gated pending verification.

The isolated sandbox tested both hosted Checkout paths with Stripe's test card. The North Carolina personal test showed $2.10 tax and $31.10 total. The Oregon business test showed $0 tax and $29.00 total. Stripe CLI forwarded the signed checkout.session.completed events. Each event unlocked the Premium ZIP before the browser return ran. Both browser downloads matched SHA-256 00e4224429c4c5f9f9f974f1320313571a9696199a492c0fc6b3bb4ab64f5025. The browser also exposed an opaque Origin on same-origin form POSTs under no-referrer. The Worker now accepts that case only with Sec-Fetch-Site: same-origin. Card payment was tested and Cash App Pay was visible in the US sandbox. No live payment was made.

Deploy the managed checkout and remove the previous PayPal tax Cron Trigger. Production opens once the Worker has a restricted live Stripe key. When the user adds the key, verify both storefront-generated live sessions and the Stripe account's merchant-of-record configuration without charging a live card. The App Store listing remains awaiting public availability.

## v30 - 2026-11-18 - Live Stripe checkout acceptance

Delta: 1

The owner confirmed the live key had been entered. Cloudflare's active version had the new value under STRIPE_WEBHOOK_SECRET. Created a version from the same reviewed 75be58e Worker modules and asset configuration. Cloudflare inherited the new value as STRIPE_SECRET_KEY and restored the Stripe signing secret from version 020edb02-b602-41b5-ac0c-0fd595140f14. No credential was copied into the project. The corrected Worker 7119ec68-dbed-4a2e-8490-c15ffebeef1c created both Managed Payments Checkout Sessions at a 0% traffic allocation. Stripe confirmed live mode, the correct one-time USD 29.00 price per buyer type, the private return, and Stripe tax liability. Promoted the verified version to 100%.

Production Chromium opened both hosted checkout screens with the expected product and 29.00 USD. No live payment was submitted. The earlier signed sandbox payment proof covers successful delivery. An independent live check confirmed the expected Worker at 100%, public checkout choices, the Free release checksum, and rejection of unpaid Premium requests. Apple public lookup still returned no listing for app 6816765128. Future Stripe verification should preserve the distinct checkout and webhook secret names and the original order proof.

## v31 - 2026-11-18 - AdSense storefront verification

Delta: 1

TASK-457 publishes three supplied Google AdSense ownership verification methods for the storefront. All three screenshots use publisher ID 1706083044457708. Put the asynchronous loader and publisher meta tag in the public homepage head. Serve the exact seller record as plain text at the root ads.txt URL. Limit the homepage script policy to the supplied loader URL path and keep private order and checkout responses on the existing policy. Document the Google request in the website privacy notice. Verify the exact text, CSP isolation, asset serving, and live Stripe and Free availability before delivery. Google must verify the site separately and control its review and ad serving.

Local verification passed four storefront tests, 3,209 application tests with one optional skip, Ruff, the static documentation census, and the Worker packaging dry run. The existing Cloudflare version has both Stripe secret names. Continue from the merged revision. Upload a candidate, verify its public verification files and checkout controls at zero traffic, then promote and recheck the public domain.

## v32 - 2026-11-19 - Fleet search discovery

Delta: 1

The Net DNS Monitor storefront discovery work is tracked as Stele TASK-459. On the canonical website the home and privacy pages are reachable, and the sitemap and two LLM discovery paths returned 404 at baseline. The sitemap should cover both canonical HTML pages. The protected order, checkout, webhook and archive routes stay outside discovery. Use the isolated storefront branch and verify the Worker against its normal asset binding before deployment.

Implemented four public files in the storefront asset binding, including discovery through robots.txt. The sitemap lists only the canonical product and privacy HTML pages. Privacy now declares its own canonical URL and title description, and home links directly to it. Scoped Worker tests passed 5/5. The pinned Mac app suite passed 3,209 tests with one existing skip. Ruff lint and format passed, and the Wrangler dry-run produced the asset and Worker bundle. The required static source census now includes the four new public files.

After GitHub checks and merge, deploy the reviewed Worker revision with existing configuration preserved. Verify the live asset bodies, canonical links, redirect aliases, free-download HEAD and protected paths. Search engine inclusion and field metrics require provider data.

## v33 - 2026-11-19 - Canonical HTTPS storefront aliases

Delta: 1

The public discovery release merged under PR 49 and deployed. Its first post-deploy edge sweep found that cleartext HTTP reads to the apex delivered 404 while the matching HTTPS storefront was healthy. The follow-up sends safe public GET and HEAD aliases to canonical HTTPS with the same path and query. Unsupported hosts, private order paths, and checkout writes retain their existing handling. The Worker suite passed all 5 tests. Pinned Ruff, 3,209 Python tests, the existing one skip and the documentation census passed again. Complete the checked GitHub merge, deploy the reviewed follow-up, and repeat the HTTPS, alias, order and R2 controls.

## v34 - 2026-12-15 - In-place repository optimization

Delta: 2

The optimizer inventoried 310 tracked files at d77fecf and focused its review
on foreground TCP and DNS timing, background resolution, and history compaction.
A concurrent checkout lease required a private worktree after the initial
journal entries. The four existing untracked paths were excluded from delivery.

TCP and DNS now share the deadline from before worker startup. Late successes
cannot mark a probe healthy. Never-started names stay out of learned-domain
pruning. The dashboard explains incomplete measurements. Batch workers pull
names until expiry and preserve input order. Compaction streams the atomic
replacement and skips unreadable nested records like the history reader.

On Python 3.13.12 with 10 workers and 10,000 instant fake lookups, peak traced
allocations fell from 20.3 MB to 2.3 MB. Median batch time over three runs fell
from 39 ms to 6 ms. Compaction of 50,001 synthetic rows for 20,000 domains
reduced peak traced allocations from 38.4 MB to 20.8 MB with byte-identical
output. These measurements exclude live DNS latency and total process memory.

Twelve regression cases brought collection to 3,222. Local checks passed with
3,221 Python passes, one optional supervisor parity skip, five storefront
passes, Ruff lint and formatting, and the documentation check. An independent
loopback run verified real TCP and localhost DNS and returned both delayed
probes within 81 ms for an 80 ms deadline. The documented Python 3.14.7 ad-hoc
build passed imports and signature verification. Its five changed modules
matched the source. The 3.13 packaging environment could not locate libpython.
No installed app, GUI, live network settings or service was changed.

Delivery requires the final pull request checks, squash merge and remote
tree comparison. Synchronize the original checkout when the peer lease permits.

## v35 - 2026-12-15 - Local semantic indexer restore

Delta: 1

Active task: restore the optional developer semantic indexer of `docs/MCP.md` on the owner's Mac (LaunchAgent `com.local.semantic_indexer`, `scripts/watch_and_index.py`, `.chroma_db`, Ollama `nomic-embed-text`). The owner's request names "the plugin"; it is read here as the MCP search tool of `scripts/mcp_server.py`, which is the only consumer of this index. Version numbers skip one because a concurrent session holds v33 (prompts) and v34 (memory) uncommitted in the primary checkout.

Found before any change: the LaunchAgent plist and its logs were absent; `.venv` had been recreated by `uv` on 2026-11-18 15:48 from an untracked `pyproject.toml` (`mcp`, `openai-agents`), which removed `chromadb`, `fastmcp` and `watchdog`; Ollama was not listening on `127.0.0.1:11434`, with `nomic-embed-text` still present on disk; `.chroma_db` (254 MB, last written 2026-11-18) and `.semantic-index-locks` (2026-11-19) were intact. Who removed the plist is not established.

Constraints: no tracked source changes; the primary checkout is held by a concurrent optimizer session, so journals are written in a private worktree; the untracked `pyproject.toml`, `main.py`, `uv.lock` and `.opencode/` are left alone; the Codex `local_chromadb` MCP entry stays `enabled = false`.

Completed on the host: started Ollama.app (0.40.21, `nomic-embed-text` answered with 768 dimensions); installed `requirements-index.txt` into the primary checkout's `.venv` with `uv pip`, plus `ollama==0.6.5`, which Chroma's Ollama embedding function imports and the file did not list; dropped 1,998 stale or excluded sources from `.chroma_db` (21,469 chunks to 4,891, most from old `.claude/worktrees` copies that reconcile cannot remove) after copying the store aside; re-embedded with `--reconcile` (277 files, exit 0); ran `launchctl enable gui/501/com.local.semantic_indexer`, because launchd held the label disabled and the installer's bootstrap failed with `Bootstrap failed: 5: Input/output error`; ran `scripts/install_indexer_daemon.sh` (exit 0). Three other indexer labels of other projects are disabled the same way and were not touched.

Completed in the repository: `requirements-index.txt` pins `ollama==0.6.5`; `docs/MCP.md` names the disabled-label failure, the catch-up reconcile and the reconcile limit.

Verification: `launchctl print` shows the agent running, one run, no exit; `semantic_indexer.err` is empty; the index holds 4,917 chunks from 278 sources with none stale; a probe file was indexed by the watcher 2 s after creation and its chunk removed 2 s after deletion; `scripts/query_index.py` returned `service_order` sources for a service-order question; `scripts/mcp_server.py --self-test` passed with one tool; `scripts/check_docs.py` passed. Advisory recheck on 2026-12-15: Chroma 1.5.9 is still the latest release with the same four unpatched server-side advisories, FastMCP 4.1.8 is outside every listed range, watchdog has none. The pytest suite was not run locally; no Python source changed.

Remaining: Ollama.app is not a login item, so after a reboot the watcher runs but every index call fails until Ollama is started. A later `uv sync` in the primary checkout would remove the index packages again, because the untracked `pyproject.toml` does not list them. The installer still fails opaquely on a disabled label, and reconcile still keeps chunks of excluded sources; neither is changed here. The MCP tool is registered in no enabled client.

## v36 - 2026-12-15 - Semantic indexer follow-up decisions

Delta: 1

The owner answered the four open questions of v35. The indexer meant was the Global AI Hub idle indexer (`com.global-ai-hub.idle-indexer`), not this repository's watcher; the watcher restored in v35 stays running, because the other three answers build on it.

Completed on the host: deleted the untracked `pyproject.toml`, `main.py` and `uv.lock` from the primary checkout, so a `uv sync` there no longer removes the index packages; set `enabled = true` on `[mcp_servers.local_chromadb]` in `~/.codex/config.toml` (backup `~/.codex/config.toml.bak-20261215-local-chromadb`); added the LaunchAgent `com.mitch.ollama-login`, which runs `/usr/bin/open -g -a /Applications/Ollama.app` at login. A real login item was not possible without a click: macOS holds Ollama's own login item `disallowed`, and an item added through System Events is merged into that entry.

Verification: `codex mcp list` shows `local_chromadb` enabled, and a stdio `tools/call` of `search_codebase` returned source chunks with `isError` false; `launchctl print` shows `com.mitch.ollama-login` ran once with exit 0 and Background Items lists it `enabled, allowed`; the watcher is still running with an empty error log. Not observed: Ollama starting after a real login or reboot.

Remaining: the watcher and Ollama both start at login, and an index call made before Ollama listens on `127.0.0.1:11434` fails and is not retried until that file changes again. The idle indexer was not restarted: its checkout `~/.global-ai-hub` holds scripts and a `config.yaml` older than its own HEAD since a 2026-12-13 sync, and that needs the owner's decision in that repository.

## v37 - 2026-12-15 - App Review for build 1.0 (5)

Delta: 2

On November 18 Apple asked for a justification of the server entitlement or
its removal. Retain it. The archived 1.0 (5) package and prior Notes matched
the release receipt for 725bf87. The signature verified. LAN peer discovery
starts off and uses an incoming UDP listener when enabled. Shipped modules
loaded with an external interpreter received an unsolicited announcement
and answered a probe over loopback. The separate sandbox probe verified UDP
bind. Two physical Macs and the permission prompt remain unverified.

Updated the reply, full Notes, submission guide, checklist and project
guidance. The November message is separate from the September 2.1 request.
No app or entitlement changes. Kept private receipts and recordings outside
Git. Local lint, formatting, documentation checks and five storefront tests
passed. Pytest passed 3,221 tests with one optional launchd dependency skip.

The review page required sign-in. No Apple account changes, reply or
resubmission. After checking for newer messages, save the Notes and reply
in the existing thread. Wait for Apple's response before resubmitting.

## v38 - 2026-12-15 - Workspace search design

Delta: 1

Reviewed the checkout indexer and both readers. A wider watcher root
would disconnect search from the updated collection. Documented a separate
opt-in local catalog, independent lexical and vector updates, recovery,
access controls, resource limits and pilot criteria. Kept host inventory
and prompt review evidence private. No watcher or model changes.

Local checks passed for lint, formatting, documentation and pytest
(3,221 passed, one skipped). Remaining work after the design is a separately
authorized pilot to measure retrieval quality, coverage and resource use.

## v39 - 2026-12-15 - Local workspace search

Delta: 1

Implemented the first rollout of the v38 design as a separate per-user
developer tool with local SQLite FTS5, CPU-only Jina embeddings, native
filesystem events, a durable queue and capped resource use. The launcher
and installer are separate from the DNS app and existing watcher. Refreshed
the static source inventory. Kept model weights and host data out of Git.

The installed daemon and command matched reviewed source. A temporary file
was found via CLI, native palette and scoped stdio MCP. Its edit produced a
new vector and old and deleted content stopped appearing. The fixture was
removed. The offline developer suite passed 65 tests. Disk sizing and a
held-out retrieval check support a bounded semantic pilot only.

The workspace inventory is ongoing. Review coverage, storage, latency and
recovery after a week before broadening semantic scope. Large files over
1 MiB are metadata-only. No VoiceOver session or sustained load certification.

## v40 - 2026-12-30 - Repository optimization and bootstrap

Delta: 1

Reviewed the application, CLI, fleet, workspace search, storefront, tooling
and guides from ef4f077, then ran repo-bootstrapper. Fixed stale health and
escalation reporting, diagnostic text, Settings layout and field labels,
queue selection, worker cleanup, offer availability and documentation checks.
Updated startup guidance, the CI and module maps and the static dossier.

See [the audit](docs/repo-bootstrap-audit-2026-12-30.md) for the verification
matrix and partial coverage. The app suite passed 3,248 cases with one
optional skip. DevSearch passed 70 and the storefront passed eight.
Standalone 3.14.7 built the ad-hoc app and probe. No release, network repair,
model run, indexing or service change. Local editor state remains private.

Delivery uses the maintenance/optimizer-bootstrap-20261230 branch and the
GitHub pull request for that branch. Check the merged revision before
resuming. Remaining follow-up includes the synchronous GUI incident path,
dashboard resizing, VoiceOver, live acceptance and published privacy wording.

## v41 - 2026-12-31 - Network reliability roadmap

Delta: 1

Implemented the eight recommendations after PR 61 on branch
`product/reliability-20261231`. A single background poll delivers incident
onset and completion to the native UI. Fresh installs check configured DNS
anchors. Added an independent read-only setup check, Overview, History,
Diagnostics, optional performance measurements and LAN authentication,
bounded recovery policies, reviewed rollback, privacy-filtered exports,
local explanations and optional deferred analysis. Added isolated Free and
Premium disk image builds, a direct update path and storefront support.

Local verification on macOS included 3,418 passing tests and one optional
skip (the separate launchd_supervisor library is absent), 70 developer
tool tests, 10 storefront tests, Ruff, documentation collection, hidden
AppKit journeys with fakes, and read-only system checks. Both local disk
images passed verification, mount, copy and import checks. The sandboxed
ad hoc build with probe also passed. No live repairs, Keychain provisioning,
model inference, paid delivery, service changes or production deployment.

PR 62 is https://github.com/mithudso/net-dns-monitor/pull/62
The first CI run exposed AppKit subpixel rounding. The follow-up changes
only the legacy-scrollbar test tolerance and this entry. The local builds
and hidden AppKit acceptance use the same runtime sources.
Verify the final checks for this pull request and its squash content
on `github/master` before resuming. Production distribution still needs
Developer ID signing, notarization, Gatekeeper and signed update acceptance.
No usable Developer ID Application identity was present. Release work also
includes publishing matched storefront assets and privacy wording. Visible
desktop and VoiceOver checks, two physical Macs, wireless roaming and
privileged switching remain hardware checks. The local user guide and
release procedure are in the reliability and direct release guides.

## v42 - 2026-12-31 - Direct download signing

Delta: 1

Built private Free and Premium 1.1 (2) disk images for Apple silicon
on macOS 26 or later from the clean PR 62 merge at `ccace4f1`.
The Developer ID Application certificate paired with the existing key.
Apple accepted both apps and both disk images without issues. Verified
the four uploads against the notarization records, validated stapled
tickets, checked signatures and Gatekeeper on the images and copied
apps, and matched each release manifest to the final disk image.

Final SHA-256 digests

- Free `d9cac75c555d9538fd1b629ffa3b6757159f5c7a7ec378ef6d38f03189cf9cd1`
- Premium `45ab96ea0aacdb906b2165eda8c08f29a881ec117a244d6b8efd8db5a236e207`

Both copied apps matched the reviewed Python sources plus the intended
edition stamp. Tested the edition restrictions in isolation. A local
storefront rehearsal used the signed files and simulated orders to check
the manifests, downloads, pinned purchases and refund handling. The
app suite passed 3,418 tests with one optional launchd supervisor skip.
DevSearch passed 70 tests and the storefront passed 10. Ruff and the
documentation checks passed.

The installers and Apple records remain private. No website, production
downloads or Mac App Store releases changed. Before promoting, test
Finder installation, first launch, Free restrictions, Premium features
and the upgrade from the previous distribution on a clean Mac. Recheck
the storefront assets, privacy wording and download settings at promotion.

## v43 - 2026-12-31 - Connection insights and reliability

Delta: 1

Implemented the eight recommendation groups for direct 1.2 (3).
The desktop monitor requests independent confirmation after ping loss,
distinguishes DNS failures from individual names, separates sleep from
downtime and retains a five-minute recap. Added per-network recovery
choices, durable repair limits, trusted discovery, optional service checks,
native history controls, warning outcomes and reviewed provider PDFs.
New installations start in Observe. The App Store version is independent.

After integration the applicable deep optimizers ran. The bootstrap pass
started at implementation commit `3a2773c`. It corrected the manual test
notification and updated the guides, defaults and static source maps.
See [the review](docs/repo-bootstrap-audit-2026-12-31.md) for evidence,
uncertified paths and remaining limits. No semantic work or live repairs.

The first macOS CI run found two system search buttons without help.
Explicit search and clear controls now preserve tooltips across layouts.
Final local checks passed 3,536 app tests, 70 DevSearch tests and 10
storefront tests. The optional supervisor comparison lacked its reference
package. Ruff, documentation, hidden AppKit and PDFKit checks passed.
Both direct images and the sandboxed build with probe were local ad-hoc
builds. The signed 1.1 artifacts and production services were unchanged.

Deliver through the pull request checks and verify the merged tree.
Before distribution, verify Finder installation and upgrade, roaming,
VoiceOver, notifications and real network behavior on test hardware.

## v44 - 2026-12-31 - Incident timeline and network health

Delta: 1

Direct 1.3 (4) started at e6d8afe. The incident timeline retains transient
timeouts and recoveries across restarts. Provider reports isolate the chosen
network and invalidate the preview on filter changes. Independent capture
checks stay outside the incident gate, alert streaks and downtime totals.
History adds application timings, comparison by network, weekly reports,
trend scoring and Wi-Fi advice. Settings distinguish active and saved choices.

The optimizer sweep reached 342 routed assignments across 370 tracked files
and three local metadata entries. Initial approval of the chart, capture
and alert logic changed after synthetic boundary tests. Corrected mixed
15-minute buckets, recovery visibility and delayed alert streaks. All three
counterexamples passed on the revised sources. Full per-file review,
semantic checks and real field validation remain incomplete.

The repo-bootstrapper ran on fe3ab8f after the optimizer passes. Two
scaffolds matched. The audit corrected stale guidance and a misleading
no-match message on an unreadable measurement database. The final
regression keeps the incident list, clears the preview and blocks export.
See docs/repo-bootstrap-audit-2026-12-31-1.3.md for coverage and limits.

Ruff, documentation collection, 3,606 app tests, 70 DevSearch tests and
10 storefront tests passed. One optional LaunchAgent comparison skipped.
Rebuilt both direct editions and repeated private test upgrades from 1.2.
Both preserved settings and readings. The Store test build passed packaging
checks. Use the testing guide for the remaining physical-device scenarios.

Verify the pull request checks and the tree on the default branch after
merge. Production downloads, signing, policy publication and Store submission
remain separate release work.

## v45 - 2027-01-01 - Publish Net DNS Monitor 1.3

Delta: 1

Built from 7e6f684. Kept the first direct candidate private because a
restrictive build mask made installed resources unreadable to other users.
Use a private parent directory, a clean source tree with readable files
and umask 022 during packaging. Inspect the final mounted app and installer
payload, including copied source, before upload.

Free and Premium 1.3 (5) passed notarization for both apps and disk images,
Gatekeeper, isolated installation and signed upgrades from 1.1 (2).
Checked the mounted and installed permissions. Downloaded both disk images
and update manifests from private release storage and compared every byte.
Switched the storefront configuration to those four objects. Existing
purchase links keep their original archives. Billing settings are unchanged.

The Store installer 1.3 (6) passed signature, profile, sandbox and payload
checks. Transporter delivered it to App Store Connect. Updated the version,
description and review notes. Sent the approved reply about the optional
UDP listener and two-Mac test. Confirmed four messages in the review thread.
The support and privacy page changes merged separately in llms-explorer #474.

Merged #66 as 374a34b. The production deployment took 100% of traffic
at 05:27 UTC on January 1. The public Free download and both manifests
matched their signed release artifacts. Premium downloads still require
payment. Both public support and privacy links returned the updated pages.

App Store Connect confirmed 1.3 (6) Waiting for Review at 05:26 UTC with
automatic release after approval. Check Apple's decision before tagging
the Store release. Enable the listing link only once the app is public.
Independent clean-Mac, interactive menu-bar and two-Mac tests remain unverified.

## v46 - 2027-01-01 - Local installation upgrade

Delta: 1

Backed up the previous bundles, login item, configuration and monitoring
data privately. Installed signed direct Premium 1.3 (5) in the per-user
Applications folder and refreshed the previous standalone launch path.
Pointed the existing login item at the installed app. The separate
system-owned Store submission package remains untouched.

Verified the live manifest digest, notarization tickets, Gatekeeper and
code signatures. The only active monitor loaded the installed executable
and bundled runtime. Its 96 source files matched 7e6f684. The dashboard
was visible and new readings followed the retained history. Configuration
and existing reports were unchanged. No local upgrade steps remain.

## v47 - 2027-01-01 - Incident diagnosis and replay

Delta: 1

Implemented 1.4 (direct build 6). History retains six-minute captures and
exports reviewed single-incident reports. Network changes end the previous
observation with recovery unconfirmed. Service history now separates HTTP
responses, unavailable measurements and diagnostic checks. Overview adds
readiness, cause confidence, limits, next steps and installation checks.
Grouped native notifications and repair follow-up use observed outcomes.
Automatic extra sampling and low-power mode are opt-in.

The offline suite passed 3698 tests. The optional supervisor parity check
skipped because its dependency was absent. DevSearch passed 70 tests and
the storefront passed 10. Ruff, formatting and documentation checks passed.
Verified the ad hoc Store build (7), its packaged modules and PDFKit output.
The same 120 graph refreshes drew 72 images in place of 360, with similar
peak memory. A single local benchmark cannot predict battery life.

Delivery checkpoint: verify the signed direct binaries against this tree,
back up the 1.3 app and private data before migration, verify the active
Premium process and record delivery in the project tracker. Restoring 1.3
requires its database backup. Public distribution and App Store submission
are separate from this implementation.

## v48 - 2027-01-01 - Application health and troubleshooting

Delta: 1

Implemented all eight recommendations for 1.5. Overview separates network
estimates from service checks. Test again uses the existing read-only targets.
Two consecutive regular failures on an identified connection open a service
incident with single-incident review and export. Manual readings cannot change
a failure streak or confirm recovery. The timeline aligns four traces with
application failures, repairs and connection events. Settings adds search,
Changed only, recovery of supported edits, previous backup preview and Menu
bar only. Application baselines compare matching outcomes on one network.

The 172,800-poll synthetic archive refresh kept 2,997 chart readings and
one network label. Peak RSS fell from 165.4 to 98.9 MiB and CPU time from
0.567 to 0.365 seconds in paired local runs. These figures describe the
archive workload only. Diagnostics reuse log counts between revisions.

Verified 3,762 application tests, 70 DevSearch tests and 10 storefront tests.
The optional launchd_supervisor parity comparison skipped. Ruff, formatting,
documentation and ad hoc local packaging passed for Free and Premium build 7
and sandbox build 8. No on-device configuration migration or public submission.
The running 1.4 session has pending user edits and was left intact.

Delivery checkpoint: confirm the PR checks and merged tree on the default
branch, then close the project task with the merge and verification receipt.

## v49 - 2027-01-01 - Incident follow-up

Delta: 1

Implemented the eight 1.6 recommendations. An intermediate HTTP reply
leaves a confirmed service incident open for a scheduled follow-up.
The menu shows current application problems. Named groups reuse configured
readings. Activation opens a saved incident through a private notification
ID. Control–Option–Command–F toggles the reported freeze independently
of the minute of diagnostics. Replay and reviewed PDF text include observed
network changes, before/after comparisons, symptom timing and recovery
evidence. DNS names stay local to the live retest. Unknown results, gaps
and manual tests cannot establish a successful scheduled recovery.

Offline application checks passed 3,833 tests with the optional supervisor
comparison skipped. DevSearch passed 70 tests and the storefront passed 10.
Ruff, formatting, documentation counts and the static source map passed.
The documented standalone Python 3.14.7 toolchain fixed the Python 3.13.12
packaging linkage issue. Local ad hoc Free and Premium 1.6 (8) and sandbox
1.6 (9) builds passed signing and import checks. Synthetic callbacks exercised
the native shortcut and notification bridges. A packaged comparison exposed
a WinAnsi failure for the arrow in PDF output. The preview spells it out
before review, with regression tests for DNS, service and symptom exports.
No real user notifications,
keystrokes, installation, network changes or public submission.

Delivery checkpoint: confirm final PR checks and the merged master tree,
then close the project task. Keep the existing installed session intact.

## v50 - 2027-01-02 - Troubleshooting and application reliability

Delta: 1

Version 1.7 follows reported freezes through Working again using scheduled
readings beyond the first minute. Replays show gaps, related incidents and
anonymous peer counts. The 150-second offline scenario recovered the missed
60 seconds of measured downtime without extending extra probes.

Setup reports individual DNS failures and expires stale results. Profile
buttons test enabled dependencies without changing scheduled statistics.
Settings and Apps explain effective alert availability. Simultaneous service
failures and recoveries use separate grouped links to their exact records.
Search matches apps, stages, networks, dates, symptoms and retests before
menu limits. Export follows the selected result. Weekly reports compare
recurring failures, measured returns to service, reported durations and
recent network changes without inferring a cause.

The full application run passed 3,892 tests with one optional supervisor
comparison skipped. The first run identified stale search text on picker
selection. The fix restores the applied search, including an empty search.
DevSearch passed 70 tests and the storefront passed 10. Ruff lint, format,
documentation counts, static map checks and whitespace checks passed.
Ad hoc builds for Free and Premium 1.7 (9) and sandbox 1.7 (10) passed
packaging checks. Kept the installed app and its settings unchanged.

Delivery checkpoint for this commit is to verify the pull request checks,
merge the tested changes, compare the master tree and close the project task.
Public release and App Store submission are separate operations.

## v51 - 2027-01-02 - Freeze diagnosis and incident continuity

Delta: 1

Version 1.8 adds a diagnosis and an exact replay shortcut after Working
again is saved. The comparison separates up to five minutes before, the
reported interval and the following minute. The heartbeat buffer is bounded.
Only continuous scheduled readings establish measured downtime. Anonymous
peer evidence distinguishes mixed reports from a possible shared failure.

An affected app label is optional and local. The user can edit, clear and
search it. The current weekly view recalculates label counts without copying
them into exports or saved weekly snapshots. Profile tests persist outcomes
and skip reasons, including when all dependencies were unavailable. Partial
DNS results remain visible through reports and repair follow-up. Confirmed
app incidents count once at the second failure across weekly boundaries.
The weekly selector links to the original measurements. Local dates apply
to episodes, actions and replays. Provider period exports keep UTC times.

A SQLite regression exposed missing event text in repair comparison.
Nullable labels are now ignored. The integrated application suite passed
3,944 cases with one optional supervisor comparison skipped. The separate
DevSearch and storefront suites passed 70 and 10 cases. Ruff, formatting,
documentation paths and collected counts passed. Ad hoc Free and Premium
1.8 (10) and sandbox 1.8 (11) builds completed. No production release,
installation, live probes or App Store submission.

Delivery checkpoint for this commit is to confirm package behavior, final
pull request checks, the merged master tree and project task closure.

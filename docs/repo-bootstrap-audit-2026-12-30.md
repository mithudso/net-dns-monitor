# Repository optimization and bootstrap, 2026-12-30

Version 1.0.0 · Delta 1

The review started at `ef4f077` on the default branch. The optimizer passes
preceded the bootstrap audit. The changes target source, offline behavior
and contributor guidance. The product version and distribution settings
are unchanged.

## Results that affect users

- A headless heartbeat needs a fresh successful poll to say healthy.
  Inconclusive polls preserve warnings. An incident reports Claude analysis
  only when the call returned usable text. The CLI explains missing readings
  and refuses contradictory headless options before changing a service.
- Settings keeps the action buttons reachable on resize and labels every
  configuration field for accessibility. The DevSearch palette updates its
  tooltip when the search status changes.
- DevSearch reads pending files and eligible jobs in index order. Deferred
  work still allows a later ready job to run. A failed worker start releases
  both pipe endpoints.
- The storefront can still show one download when the other archive lookup
  fails. A missing price disables checkout and the page preserves cents when
  the price is fractional. Checkout still checks the selected archive.
- Startup guidance now accounts for the default DNS control domain and
  credentials saved in Keychain. The install guide separates updating a
  supervised copy from removing it.

## Optimizer coverage

The router classified 299 of 328 tracked paths on the baseline. Another 29
paths, including configuration files, manifests and the service wrapper, had no
automatic route. Targeted checks also covered configuration and packaging.
The Git worktree pointer and two journal locks were outside the tracked census.

| Review | Evidence and limits |
|---|---|
| Application | Of 240 methods, 153 had partial evidence, 59 lacked required observations and 28 were outside scope. Live acceptance remains open. The existing synchronous GUI incident path is still a high-priority limitation. |
| Code and commands | All 18 review categories and the command check ran at repository or group level. Source checks covered 223 planned inputs plus five additional configuration and wrapper inputs. All 223 inputs have file-level compatibility or syntax checks. The review explored changed paths in more detail. No file is certified across every pass. |
| SQL | SQLite plans and result ordering were compared on synthetic data. A separate comparison matched 720 results across 180 sets. The storefront D1 queries received source review only. |
| UI and design | Hidden AppKit tests cover resizing and field labels. Local Chromium and WebKit checks cover the storefront. Of 70 storefront UI methods, 38 had partial evidence, two were unavailable and 30 did not apply. No VoiceOver or installed app walkthrough ran. |
| Search visibility | Of 90 methods, 12 passed locally, 23 had partial evidence, one was unavailable and 54 did not apply. No search ranking, public crawl or production performance claim. |
| Documents and static retrieval | Review covered operating instructions, privacy, test counts, entry points and generated maps. Static checks cover the full path census. Historical documents retain their original dates. The guides remain shallow and have no new semantic evaluation. |
| Prompt | Structural review covered 14 of 16 passes. Eight helper self-checks passed. No inference, prompt rewrite or quality comparison was performed. |
| Configuration and defensive checks | Reviewed instruction routing, distribution boundaries, consent, redaction, privilege fixtures and build signatures. No external service or deployed system assessment ran. |
| Other family members | No repository skill definitions, agent definitions, skill evaluation suites, MongoDB aggregation pipelines or trading strategies were identified. |

### Search measurements

With 50,000 synthetic file rows and 50,000 queued jobs, the median time
to select a 16-file batch fell from 3.475 ms to 0.0132 ms across nine
samples. A scoped literal scan began returning rows in 0.0063 ms, down
from 1.454 ms. These are local query measurements. They exclude rendering,
encoding, file reads and live service load.

## Bootstrap findings

The repository bootstrapper 5.8.1 audit used the established desktop
[scope and exceptions](repo-bootstrap-audit-2026-11-12.md). Running the
scaffold twice in a scratch directory identified 26 baseline files. Every
corresponding repository file already contained content. The review then
checked the actual documentation, configuration, tooling and CI.

| Area | Outcome |
|---|---|
| Setup | Fixed YAML quoting in the existing funding file and excluded local optimizer, editor, Worker and development state. The App Store quick reference uses the separate packaging environment. |
| Instructions | The project guide now states the semantic execution boundary. The contributor and Copilot instructions distinguish the app, workspace search and storefront suites. The pull request template includes rollback. |
| Navigation | The [overview](codebase-overview.md), [wiki](wiki/index.md) and 155-entry curated map cover edition stamping, workspace search and the storefront. Four root guides mirror the generated copies. |
| Documentation checks | A single source inventory drives the component and path checks. Missing guides, stale copies and duplicate test rows fail the check. The new count command prints a Markdown table only after successful collection. |
| Operations | Updated [external calls](external-calls.md), [observability](logging.md) and [queue behavior](caching-and-optimization.md). The local products still use separate error reporting and recovery mechanisms. The generic server registry and universal per-call dashboard criteria remain unmet. |

The configuration checker flagged the agent pointer as shadowed. Its
semantic restrictions are also in the main project guide. The longer guide
retains safety and incident history. Host launchers are outside the checkout.
Static retrieval lint reported no high findings. The four root copies share
the canonical manifest. The two public guides omit a separate manifest and
small variant. These layout advisories remain open.

The Python journal rotator, watcher and CI documentation guard remain the
project equivalents of the generic helpers. Rotation creates its archive
directory when needed. The audit retained the existing solo-maintainer
choices for editor templates, reviewer assignments and manual activation.
It did not install hooks, register a service, run a model or update an index.

## Verification and remaining work

The offline app suite collected 3,249 cases. Locally 3,248 passed and the
optional supervisor parity test skipped because the comparison package was
absent. The separate DevSearch suite passed 70 cases with FastMCP installed.
Eight storefront cases passed. The [testing guide](TESTING.md) describes
the commands and the lighter dependency set used in CI.

Standalone Python 3.14.7 produced a sandboxed ad-hoc bundle with a probe.
The app and probe passed signature checks. The 3.13.12 packaging failure
is documented in the [build guide](APP_STORE_SUBMISSION.md). Neither
binary was launched. The build does not establish App Store acceptance.

See [known issues](known-issues.md) for dashboard sizing and GUI work.
Live network changes, notifications, billing, private downloads and
between-machine fleet delivery remain unverified. The separate published
privacy page was outside this repository. Its wording needs comparison
before the next publication. No release, deployment or service restart
was part of the maintenance run.

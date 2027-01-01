# Incident history and repository audit, 2026-12-31

Version 1.0.0 · Delta 1

The direct app moved from 1.2 (3) to 1.3 (4) on top of `e6d8afe`.
The optimizer review preceded the bootstrap audit of implementation
commit `fe3ab8f`. The App Store build keeps independent numbering.

## What changed for users

A Teams timeout followed by a success now leaves both observations in
the five-minute recap. The sequence survives a restart. A test with
a healthy home network at 25 ms and one minute of hotspot downtime
at 1,234 ms showed 0.0 minutes down at home and 1.0 minute on the hotspot
in both text and the rendered PDF. Changing the selection revoked the
reviewed preview until the new measurements were ready.

The [connection guide](RELIABILITY.md) explains the one-minute capture,
optional service alerts, application charts, comparisons and local weekly
reports. The [privacy policy](PRIVACY_POLICY.md) describes new local data
and the destinations contacted by these checks. Product distribution and
the separate published policy page remain release work.

## Optimizer coverage

The folder sweep saw 370 tracked files and three local metadata files.
It routed 342 entries and left 31 without a matching route. Separate
checks covered 29 of those inputs. Two were local metadata. Of the
routed entries, 27 met their scoped checks. The router records the other
315 as failed because verification was incomplete. They comprise 251
code files, 47 documents, 14 retrieval maps and three web UI files.
See the limits by pass below. These counts describe the initial sweep.

| Pass | Result and limit |
|---|---|
| Application and code | Exercised 23 methods locally, with 15 partial, 187 unavailable and 15 excluded. All 251 code paths matched the compatibility ledger. The grouped 18-pass review provides partial file coverage. |
| Regression checks | The same inputs demonstrated and then cleared three errors. Networks sharing a 15-minute bucket now retain separate points. A 14-second gap at a one-second cadence breaks the alert streak. A successful extra check after a failure appears in the recap. |
| Commands and data handling | Five CLI equivalence cases passed. The local privacy review had 27 partial, 13 unavailable and 100 excluded checks. No deployment assurance follows from this review. |
| SQL | All three storefront migrations ran against an isolated SQLite fixture. Integrity, defaults and indexed order lookups passed. At 400,000 synthetic events the scoped seven-day query took about 38 ms locally. An extra index reduced this to 25 ms but would duplicate network keys on every write. The timestamp index remains in use. |
| Design, interface and search | Eleven design passes, 58 local captures and 12 browser exercises. The Apps heading retains the network when the picker scrolls away. Single-hour text now uses the singular. UI had 10 passes, 35 partial, three unavailable and 22 excluded. SEO had 25 passes, 24 partial and 41 unavailable. |
| Documentation and prompts | Structural checks covered 69 routes. The apparent broken links in the historical macOS audit are in a literal diff. Fixed discovery defaults, retention guidance and weekly controls. Excluded an empty journal lock. Three embedded prompts passed local structural checks. A stale dependency review and the absence of authorized model trials limit the prompt assessment. |
| Project instructions and retrieval | The agent instructions intentionally delegate to the project guide. Kept that pointer and the safety guidance. Verified 14 static lookups, four root mirrors and source anchors. Seven layout advisories concern shared or absent manifests and the small storefront guide. No semantic probes ran. |
| Other family members | No repo-local skills, agent definitions, skill eval suites, MongoDB queries or trading strategies to optimize. |

## Bootstrap and verification

Two clean scratch runs produced the same 26 scaffold files. All have
nonempty counterparts. The manifest check considered 61 paths including
alternative stacks. The [earlier scope](repo-bootstrap-audit-2026-11-12.md)
still applies. This project uses Python journal rotation and CI checks.
It has no generic server operation registry. Automatic remediation and
per-call dashboard coverage remain incomplete. No new indexing job,
external source sync, host setting or unrelated service was activated.

The inventory found 203 possible Python effects in 59 files. Seven apparent
missing environment variables were router diagnostics. The [call inventory](external-calls.md),
[architecture](ARCHITECTURE.md) and [logging guide](logging.md) now
distinguish regular polls, supplementary observations and report errors.
A damaged temporary database reproduced a misleading no-match result.
The repaired flow reports unavailable measurements, keeps the incident
list and withholds both exports. The curated map has 171 entries. The
generated file census remains shallow.

Final local checks passed Ruff and documentation collection. The app suite
passed 3,606 tests with one optional LaunchAgent parity check skipped.
DevSearch passed 70 tests and the storefront passed 10. Native checks
exercised failed reads and successful retries in light and dark appearances.

Both direct editions passed private image-copy and atomic replacement
checks on an Apple silicon Mac. Settings and nine earlier measurements
survived. The Store test bundle passed packaging and entitlement checks.
Its UI tests used an external interpreter. [Field checks](TESTING.md#field-checks-for-connection-history)
remain for Finder and sandbox launches, a second Mac, roaming, VPN,
sleep and wake, notifications, VoiceOver and physical failover. Production
signing, distribution and Store submission were outside this change.

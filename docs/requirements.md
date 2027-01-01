# Requirements

## Functional

1. **Monitor.**
   - Check TCP reachability to configured IP targets.
   - Check DNS resolution of configured domains and a control domain.
   - Show missed ICMP replies as a warning and request a confirmation poll.
   - Require independent failed reference domains before declaring a DNS outage.
   - Check selected services separately from the connection incident gate.
   - Track per-interface reachability.
2. **Classify.** Label each tick healthy, network, dns or unclassified. A value that was not probed (`None`) produces unclassified, never a guess.
3. **Declare incidents** only on the healthy-to-incident edge after the anti-flap threshold. One outage gives one report and one alert.
4. **Troubleshoot** with an offline ladder. Each step records exactly what it did; repairs that did not run say so.
5. **Fail over** to a backup network service, only after reading the service order back (direct build only).
6. **Escalate** to Claude when the ladder cannot resolve an incident. This needs the user's API key, plus explicit in-app permission in the App Store build.
7. **Report.** Write an IT-ready report and forensic episode on disk. Optionally alert Slack or email with redacted text.
8. **Control recovery and sharing.** Start new installations in Observe
   with discovery off. Restrict direct network actions to trusted profiles,
   enforce attempt limits across restarts and qualify peer evidence by trust.
9. **Report a fleet** through the optional headless role and separate signed-UDP
   receiver. Preserve per-machine enrollment, bounded retries, authenticated
   acknowledgements and explicit inferred recovery. See [Fleet](FLEET.md).
10. **Edit remediation** in the direct build through injected-context scripts.
    Confirm repairs against the actual editor source and preserve unsaved
    drafts unless the user explicitly discards them. The App Store capability
    profile excludes the editor and user overrides. See
    [Remediation scripts](REMEDIATION_SCRIPTS.md).
11. **Explain a stall.** Provide a five-minute recap, charts and before/after
    measurements where available. Separate missed measurements from healthy
    time. Show the observed outcomes of earlier warnings.
12. **Share a summary.** Compare adjacent periods and display coverage.
    Export the reviewed text or PDF locally. See [connection history](RELIABILITY.md).

## Non-functional

- **Honesty.** No output may claim a repair, switch or measurement that did not happen (CLAUDE.md 1, 2).
- **Offline testability.** Every side effect is injected. The suite opens no sockets beyond loopback.
- **Responsiveness.** Nothing raises into the rumps timer. Domain lookups in a tick share one deadline.
- **Secrets.** Credentials come from the environment or the Keychain. They never appear in reports, logs, errors or notifications.
- **Dependencies.**
  - Four runtime packages (`requirements.txt`), pinned exactly, with transitive versions frozen in `constraints.txt`.
  - Python 3.13 for app tests. Follow the separate [packaging guide](DIRECT_RELEASE.md) for bundle builds.
- **Distribution.**
  - Direct Free and Premium disk images, or a supervised development build.
  - The Mac App Store build, sandboxed with no temporary exceptions (APP_STORE_SUBMISSION.md).

## Runtime dependencies

| Package | Why |
|---|---|
| `rumps` | Menu bar app and timers |
| `pyobjc-framework-Cocoa` | AppKit windows, the Dock tile, and Keychain access through the PyObjC bundle loader |
| `PyYAML` | `config.yaml` |
| `anthropic` | Claude escalation |

Development only (`requirements-dev.txt`): `pytest`, `ruff`. The store build also needs `py2app` and Xcode.

## Dependency review — 2026-11-12

The four runtime package pins remain unchanged. The constraint set updates
`certifi` to 2026.10.23 and build tooling `setuptools` to 84.1.0 after their
[certificate-bundle](https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2)
and [legacy Windows installation](https://github.com/pypa/setuptools/security/advisories/GHSA-xmj3-9gf7-h52w)
advisories. Both are absent from the tested runtime/development profile alone;
these are latent/build constraint repairs, not evidence of an exploited runtime
path. The constrained development/build dependency resolution passed without
building, signing or installing the application.

Optional index tooling has its own requirements profile and dated dependency
limits in [MCP](MCP.md). Changing a requirements file does not upgrade a live
environment or authorize an index, model, watcher or service activation.

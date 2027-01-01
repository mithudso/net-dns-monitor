# Installation

Choose the installation path for your edition.

| Way | For | Guide |
|---|---|---|
| Direct download, Free or Premium | Install the edition and format offered on the download page | [Net DNS Monitor](https://netdnsmonitor.com) and the package's `START-HERE.md` |
| Direct build, supervised LaunchAgent | Daily use on your own Mac, with every feature | [HOWTO.md](../HOWTO.md) → Installation, then `./scripts/install.sh` |
| From source | Development | [DEVELOPMENT.md](DEVELOPMENT.md) |
| Mac App Store build | Distribution through the store (reduced edition) | [APP_STORE_SUBMISSION.md](APP_STORE_SUBMISSION.md) |

## Prerequisites

- macOS on Apple silicon. macOS 26 or later for the store build (`LSMinimumSystemVersion` 26.0, set by `scripts/appstore/build_appstore.py`).
- Python 3.13. `scripts/install.sh` and `scripts/start.sh` refuse older versions.
- Xcode 26 or later, only for the Mac App Store build.

## Website downloads

Check the format and version on the download page. For a disk image,
follow the [direct install and update guide](DIRECT_RELEASE.md).
It includes the Python runtime. An earlier order may still link to its
original source package.

Source ZIPs contain complete source packages. Each runs the same setup
script on the buyer's Mac using Python 3.13 and first-run internet access.
Free records incidents and runs diagnostics. Premium can also run repairs.
Premium's elevated repairs need permissions. On 1.2, select a trusted
network and a [recovery mode](RELIABILITY.md) before allowing changes.
Automatic failover requires Resilient and configured services. It starts off.

To assemble both packages for distribution, run this from the checkout root
and specify a fresh artifact directory.

```bash
python3 scripts/build_direct_release.py /path/to/release-artifacts
```

The script reads the checked-out application sources and a public sample
configuration. Each ZIP includes setup instructions and the MIT license.
The script prints the package checksums. Keep the Premium ZIP in private
storage for delivery after checkout.

## Verify an install

### Source ZIP or standalone development launch

After `scripts/start.sh` reports that the app process is running, choose
**Open dashboard** from the menu bar and check for fresh readings. The
bundle runs from `dist/Net-DNS-Monitor.app` inside the extracted folder
or checkout. Keep that folder to launch the app again. This setup does
not install a supervising agent.

### Supervised installation

After `scripts/install.sh`, check the installed bundle and service status
from the checkout. Look for **yes** beside **supervised**, **agent loaded**
and **running**, plus a process ID.

```bash
ls -d "$HOME/Applications/Net-DNS-Monitor.app"
scripts/net-dns-monitor-service status
```

### One-time network check

From a source checkout, the following command runs a separate network
probe. Exit code 0 means healthy. Exit code 1 includes incomplete results,
so check the classification and individual measurements.

```bash
.venv/bin/python -m netdnsmonitor.cli status
```

## Upgrade and uninstall

To move from the menu bar's **Start at Login** to the supervised service, turn
off the menu item first. If the standalone agent was loaded earlier in this
session, log out and back in before installing the supervised service. Its
installer refuses to replace the bundle or register a second job while the
standalone agent is installed or loaded.

With the supervised service installed, **Start at Login** reflects whether
supervision is enabled. A stopped supervisor leaves the box unchecked. Use
`net-dns-monitor-service start` to re-enable its startup job.

### Update the supervised app

After building the new bundle, run this command from the checkout root.

```bash
NDM_SOURCE_BUNDLE="$PWD/dist/Net-DNS-Monitor.app" scripts/net-dns-monitor-service update
```

### Remove supervision

To stop the supervised app and remove its LaunchAgent, run the following
command from the checkout root.

```bash
scripts/net-dns-monitor-service uninstall
```

The app bundle, settings and reports remain in `~/Applications/`,
`~/.config/net-dns-monitor/` and `~/Library/Application Support/net-dns-monitor/`.
The Mac App Store edition keeps its files in its own sandbox container.
Saved credentials stay in Keychain until you remove them separately.

## Build and service reservations

`start.sh` and `install.sh` reserve `.netdns-build.lock` in the checkout and
`startup.lock` under the user's Application Support directory. The service
wrapper and the **Start at Login** writer share `service-install.lock`; the optional indexer installer reserves
its plist's `.install.lock`. A concurrent owner causes a refusal. Normal exits
remove only reservations created by that invocation. An abrupt `SIGKILL` can
leave an empty directory reservation behind.

Recovery is manual: identify the exact reported lock, inspect the owning build,
installer or service command and wait for it to finish. Remove only that empty
reservation with `rmdir` after confirming no owner remains. Do not use recursive
removal or steal an active reservation. This is separate from the persistent
advisory lock files used by journal rotation and semantic indexing; do not unlink
those inodes.

The source fingerprint `dist/.netdns-source.sha256` records the inputs to a
successful direct build. It invalidates cached bundles when source changes.
Maintenance source checks do not build, install, restart or activate the app.
The headless and fleet commands are documented in [FLEET.md](FLEET.md); they do
not replace the menubar install automatically.

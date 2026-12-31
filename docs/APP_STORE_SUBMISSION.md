# Submitting Net-DNS-Monitor to the Mac App Store

This is the complete path from this repository to a submitted build, with the
decisions that are yours to make called out. Facts were checked against
Apple's documentation on 2026-09-14 and re-checked on 2026-09-17; each source
is linked where it is used. `docs/APP_STORE_CHECKLIST.md` is the ordered
checklist that points back here: what is done, what only the account owner
can do, and the commands with this Mac's values filled in.

## 1. Read this first: what the store build can and cannot do

Every Mac App Store app runs in the App Sandbox, and Mac App Store apps may not
ask for root ([Guideline 2.4.5](https://developer.apple.com/app-store/review/guidelines/#2.4.5)).
Several features of the direct build therefore cannot ship in the store
build. The app detects the sandbox at startup
(`netdnsmonitor/distribution.py`). It switches those features off, and a
report says "not available in the Mac App Store build" rather than failing in
a way that looks like a network fault.

The table below was **measured** on 2026-09-14 on macOS 26 and re-measured on
2026-09-17 on macOS 27.0 with the same result. The test was an ad-hoc-signed,
sandboxed build of this repo running `sandbox_probe` (§4.1 shows how to repeat
it). "Apple docs" means the row rests on Apple's documentation,
not on a measurement.

| Feature | Direct build | Store build | Evidence |
|---|---|---|---|
| TCP reachability probes | yes | yes | measured |
| DNS lookups (system resolver and UDP to 1.1.1.1) | yes | yes | measured |
| Per-interface probe (`IP_BOUND_IF`) | yes | yes | measured, en0 connected |
| Ping heartbeat (`/sbin/ping`) | yes | yes | measured |
| Throughput counters (`netstat -ibn`) | yes | yes | measured |
| Ladder read-only checks (`scutil --nwi`, `scutil --dns`, `netstat -rn`, `route`) | yes | yes | measured |
| Failover **status** (`networksetup -listnetworkserviceorder`) | yes | yes, read-only | measured |
| Failover **switch** (`-ordernetworkservices`) | yes | no | Apple docs: the sandbox forbids "Configuring network settings" ([source](https://developer.apple.com/documentation/security/protecting-user-data-with-app-sandbox)) |
| DNS flush, DHCP renew, sudoers grant | yes | no | Guideline 2.4.5(v): no root |
| System log evidence, log pane, learned domains | yes | no | measured: `log: Cannot run while sandboxed` |
| Arbitrary-shell console | yes | no | Guideline 2.5.2 risk. Commands would also run sandboxed. |
| Router (pf, bootpd, dnsmasq, unbound) | yes | no | Guideline 2.4.5(ii) and (v) |
| Start at Login (LaunchAgent plist) | yes | no | Outside the container. Users add the app in System Settings → General → Login Items. |
| Keychain credentials | yes | yes | measured round trip |
| Reading `~/.config/net-dns-monitor/config.yaml` | yes | no | measured: blocked. The store build keeps its config in its container. |
| Claude diagnosis | yes, if key set | yes, after an explicit in-app permission | Guideline 5.1.2(i) |
| Slack and email alerts | yes | yes | network client entitlement; not delivered live |

**Decision for you:** if the failover switch, repairs, log evidence or router
are the reason you use this app, the store build is a reduced edition. The
full app can still ship outside the store with Developer ID signing and
notarization (§10). Both can coexist.

## 2. What is already done in this repo

- `netdnsmonitor/distribution.py` detects the sandbox and says which features are off.
- The dashboard's troubleshooting grid omits the buttons for those features (`App.dashboard_actions`, 2026-09-27): no "Open console (arbitrary shell)", router, prewarm-from-log, DNS-flush or elevated-permissions button in the store build. The menu already omitted them (§5.1), and `handle_dashboard_action` keeps its gate for any other path in. The store build's dashboard also has no system-log column (`DashboardWindow(log_column=False)`): in the sandbox it could only say the log is unavailable.
- `netdnsmonitor/credentials.py` reads API keys from the Keychain as well as the environment. A sandboxed app launched from Finder has no shell environment.
- `netdnsmonitor/ai_consent.py` holds explicit, versioned, revocable permission before anything goes to Anthropic.
- `packaging/appstore/entitlements.plist` and `entitlements-helper.plist` define the sandbox, network client and network server entitlements, with no temporary exceptions.
- `scripts/appstore/build_appstore.py` builds, fixes and signs the bundle, then packages it:
  - rebuilds py2app's launcher against the current SDK;
  - strips the `itms-services` string that App Review has rejected in bundled Python ([cpython#120522](https://github.com/python/cpython/issues/120522));
  - deletes the first-party modules this edition never runs (shell console, router, `netdns` command-line tool: `STORE_OMITTED_MODULES`) and the checkout's stale bytecode for other Python versions, then imports the pruned bundle with its own interpreter to prove nothing it needs went with them (Guideline 2.5.19);
  - refuses a bundle whose `Contents/Resources/PrivacyInfo.xcprivacy` is missing or fails the TN3181 invalid-manifest checks (ITMS-91056);
  - deletes rpaths that point outside the bundle, and refuses any link to a library outside the bundle or the OS;
  - sets the minimum macOS version from the bundled binaries;
  - signs inside-out, verifies, and runs `productbuild`.
- `scripts/appstore/make_icon.py` draws the app icon (teal-to-navy body, wireframe globe, heartbeat equator; reviewed 2026-09-27) as an ICNS with the 512 and 512@2x sizes App Store Connect requires. `make_icon.py preview.png` renders one 1024px PNG to look at.
- `scripts/appstore/sandbox_probe.py` measures sandbox behaviour (§4.1).
- `docs/PRIVACY_POLICY.md` is the privacy policy (publisher, contact and effective date filled in 2026-09-27); its public copy is <https://llms-explorer.com/net-dns-monitor/privacy/>, with the support page at <https://llms-explorer.com/net-dns-monitor/>.
- `setup.py` declares `NSLocalNetworkUsageDescription` for every build. macOS 15
  and later ask the user before an app sends to local-network addresses, and
  this app does so on purpose: the peer announcement is a UDP broadcast and the
  interface probe reaches the gateway
  ([TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)).
  The build refuses a bundle whose `Info.plist` lacks that key, the bundle
  identifier, either version string, the category or the minimum system version.
- `build_appstore.py --icon <other.icns>` ships a hand-made icon instead of
  the drawn one, after checking that the file holds the 512x512 and
  512x512@2x elements (`ic09`, `ic10`) that ITMS-90236 requires.

**Not verified here:**
- **Current review status.** Apple asked about the incoming network entitlement in
  build 1.0 (5) on November 18, 2026. Check the latest message before acting.
  The [review response](APP_STORE_REVIEW_RESPONSE.md) records what was verified
  against the archived release and what still requires two Macs.
- **Local Network permission prompt.** On a test Mac with no previous decision,
  enable LAN peer discovery, save, quit and reopen. Check the prompt against
  `NSLocalNetworkUsageDescription`. Test denial separately and verify the core
  checks continue. An empty peer list alone cannot establish the cause.
- **Two-Mac peer discovery.** The build 5 walkthrough used a sandboxed demonstration
  copy. The separate UDP bind check and loopback exchange do not verify discovery
  between two Macs running the distribution build.
- **Store file opening and notification display need a manual check.** The app
  opens HTTP(S) URLs through NSWorkspace. Files and folders still use
  `/usr/bin/open`; that path is not verified in the sandbox. The alert
  returns the `user_notify` status after a non-queued result instead of invoking
  `osascript` there. Neither a successful API return nor offline tests establish that macOS
  displayed a banner or opened the requested folder.
- **Pasting into the credentials dialog needs a manual check.** The app now installs a standard Edit menu, so ⌘V should paste into Credentials → Set Anthropic API key…. No automated test can send a real keystroke. Try it once in the ad-hoc build before submitting.

## 3. One-time Apple setup

You need an [Apple Developer Program](https://developer.apple.com/programs/) membership ($99/year) and Xcode 26 or later. Xcode 27.0 (27A266a) is installed on this Mac as of 2026-09-17, on macOS 27.0.

**Your Team ID is `L9ELX85ZFD`.** The `Apple Development: Mitchell Hudson (…)`
certificate already in the login keychain carries it in its OU field (checked
2026-09-17 with
`security find-certificate -c "Apple Development" -p | openssl x509 -noout -subject`;
the value in the certificate's parentheses is a different identifier), and the
stock Xcode project created in the main checkout on 2026-09-15
(`net-dns-monitor/net-dns-monitor.xcodeproj`, unrelated to this build) records
the same `DEVELOPMENT_TEAM`. [Membership details](https://developer.apple.com/account)
shows the same value. That development certificate cannot sign a store upload;
§3.3 covers the two you need.

### 3.1 Choose the bundle identifier

Use reverse-DNS on a domain or name you control, for example
`com.<yourname>.netdnsmonitor`. The default in `setup.py`
(`com.net-dns-monitor.app`) is only a placeholder for local builds.
**You cannot change a bundle ID after the first upload.**

### 3.2 Register the App ID

1. Go to [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/identifiers/list) → Identifiers → **+** → App IDs → App.
2. Platform: **macOS**. Enter a description. Choose **Explicit** and enter your bundle ID.
3. Capabilities: leave all unchecked. The sandbox is an entitlement, not a portal capability.

### 3.3 Create the two certificates

Either use Xcode → Settings → Accounts → your team → **Manage Certificates** → **+**, or create a CSR in Keychain Access and upload it on the Certificates page.

- **Apple Distribution** signs the app. Older name: "Mac App Distribution" / "3rd Party Mac Developer Application".
- **Mac Installer Distribution** signs the `.pkg`. Its identity is named `3rd Party Mac Developer Installer: <Name> (<TEAMID>)`.

Check that both are installed:

```bash
security find-identity -v -p codesigning   # shows "Apple Distribution: …"
security find-identity -v                  # also shows "3rd Party Mac Developer Installer: …"
```

The installer identity only appears without `-p codesigning`
([Apple forum](https://developer.apple.com/forums/thread/740423)). Your Team
ID is the 10-character value in parentheses.

### 3.4 Create the provisioning profile

Profiles → **+** → Distribution → **Mac App Store Connect** → select the App ID →
select the Apple Distribution certificate → name it → Download. The build
embeds it as `Contents/embedded.provisionprofile`. It is required for
TestFlight (otherwise ITMS-90889) ([Apple forum](https://developer.apple.com/forums/thread/733942)).

### 3.5 Create the app record in App Store Connect

[App Store Connect](https://appstoreconnect.apple.com/) → Apps → **+** → New App:

| Field | Value |
|---|---|
| Platforms | macOS |
| Name | `Net-DNS-Monitor` (30 characters max, must be unique on the store) |
| Primary language | English (U.S.) |
| Bundle ID | the one from §3.1 |
| SKU | any private string, e.g. `NETDNSMONITOR001` |
| User access | Full access |

### 3.6 Create an API key for uploads

App Store Connect → Users and Access → Integrations → App Store Connect API →
Team Keys → **+**, role **App Manager**. Download `AuthKey_<KEYID>.p8` once;
Apple does not let you download it again. Save it to
`~/.appstoreconnect/private_keys/`, where `altool` looks for it. Note the
**Key ID** and the **Issuer ID** shown on that page.

## 4. Build

Run from the repository root. The store build needs a venv whose Python was built
for an old macOS, because the bundle's minimum macOS is the highest `minos` of
the interpreter it embeds. Homebrew's Python reports `minos 27.0`, so a bundle
built from the ordinary `.venv` is refused by `build_appstore.py` (it stops with
"a bundled binary needs macOS 27.0"). Use a
[python-build-standalone](https://github.com/astral-sh/python-build-standalone)
interpreter from `uv` (`minos 11.0`) in a separate venv, `.venv-store`:

```bash
uv python install 3.14.7            # user-level, under ~/.local/share/uv/python
~/.local/share/uv/python/cpython-3.14.7-macos-aarch64-none/bin/python3 -m venv .venv-store
.venv-store/bin/pip install -r requirements-dev.txt -c constraints.txt
.venv-store/bin/pip install py2app -c constraints.txt
vtool -show-build .venv-store/bin/python3 | grep minos    # expect: minos 11.0
```

Use `.venv-store/bin/python` wherever the commands below say `.venv/bin/python`.
On 2026-12-30 the ad-hoc build with the probe passed with standalone
3.14.7. A standalone 3.13.12 build failed with
`Library not loaded: @rpath/libpython3.13.dylib`. The loader searched the
bundle's `Contents/lib` while the library was in `Contents/Frameworks`.
Use the tested 3.14.7 environment for packaging. Keep 3.13 for the app tests.
`setup.py` carries a shim for one py2app 0.28.10 bug on this kind of Python (zlib
is built in, so `zlib.__file__` does not exist).

### 4.1 Ad-hoc build and sandbox probe (no Apple account needed)

```bash
.venv-store/bin/python scripts/appstore/build_appstore.py adhoc --with-probe
build/appstore/adhoc/dist/Net-DNS-Monitor.app/Contents/MacOS/sandbox_probe
```

The probe prints JSON and writes it to the probe's own container. Do this
after any change that adds a subprocess or file access, then update the table
in §1.

To try the sandboxed GUI app itself, run
`open build/appstore/adhoc/dist/Net-DNS-Monitor.app`. Quit your normal copy
first: two copies alert and fail over independently.

### 4.2 Release build

```bash
.venv-store/bin/python scripts/appstore/build_appstore.py release \
  --team-id <TEAMID> \
  --bundle-id <your.bundle.id> \
  --version 1.0 --build-number 1 \
  --copyright "2026 <Your Name>" \
  --privacy-policy-url "https://<where you host PRIVACY_POLICY.md>" \
  --declare-exempt-encryption \
  --app-identity "Apple Distribution: <Your Name> (<TEAMID>)" \
  --installer-identity "3rd Party Mac Developer Installer: <Your Name> (<TEAMID>)" \
  --profile ~/Downloads/<profile>.provisionprofile
```

- `--declare-exempt-encryption` is included because encryption is declared exempt (§6.5).
- Increase `--build-number` on every upload. App Store Connect rejects a reused build number for the same version.

The build refuses to continue if:
- the privacy policy URL is missing, is not https, or still holds a placeholder;
- the profile belongs to a different app ID;
- the probe is in the bundle;
- `itms-services` survives anywhere;
- a module that stays still imports an omitted module at module level, or an omitted module is still in the bundle, or the pruned bundle does not import;
- `PrivacyInfo.xcprivacy` is missing or invalid;
- any binary links a library outside the bundle or `/System` / `/usr/lib`.

Output: `build/appstore/release/Net-DNS-Monitor-<version>-<build>.pkg`.

### 4.3 Facts about the resulting bundle

| Property | Value |
|---|---|
| Architecture | arm64 only |
| Minimum macOS | 26.0 (`LSMinimumSystemVersion`; measured 2026-10-17 on an ad-hoc build from a python-build-standalone venv) |
| Size | 78 MB (standalone Python 3.14.7 venv, 2026-10-17, after the prune and the `setup.py` excludes) |
| Category | `public.app-category.utilities` |

The minimum is 26.0 because the owner decided on 2026-10-17 to support macOS 26.
`build_appstore.py` writes `SUPPORTED_MACOS` (26.0) as `LSMinimumSystemVersion`,
rebuilds the launcher stubs with `-mmacosx-version-min=26.0`, and stops if any
bundled Mach-O has a higher `minos`. The same value reaches the installer package:
`productbuild --synthesize` on the ad-hoc bundle wrote `<os-version min="26.0"/>`.

Measured with `vtool -show-build` on every Mach-O in the ad-hoc bundle (15 files,
2026-10-17): the embedded interpreter `Contents/MacOS/python` and
`Contents/Frameworks/libpython3.14.dylib` report `minos 11.0` (sdk 15.0); the two
rebuilt launchers (`Net-DNS-Monitor`, `sandbox_probe`) report `minos 26.0`; the
extension modules report `minos 10.15` and `11.0`. The highest is 26.0, so no
binary asks for more than the plist. Binaries below the plist are fine; the
check that matters is that none is above it.

Earlier notes said 27.0. Homebrew builds every Python for macOS 27 on Apple silicon
(3.12.15, 3.13.16 and 3.14.8 all report `minos 27.0`, `sdk 27.0`, measured
2026-10-17), and that Python is why the floor was raised to 27.0 that day. A
python-build-standalone interpreter from `uv` (3.13.12 and 3.14.7, `minos 11.0`)
removes the constraint. py2app 0.28.10 bundles it as a non-framework
`Frameworks/libpython3.14.dylib` (not `Python.framework`); `build_appstore.py` and
`setup.py` handle that layout. The 27.0 build and its Homebrew `liblzma` cause are
history: the store build still excludes `lzma` (`setup.py`), which nothing uses.

NOT verified: launching this bundle on a macOS 26 machine. This build Mac runs macOS 27.2
and has no macOS 26 install, so a launch on 26 is an owner-only check (see
`docs/APP_STORE_CHECKLIST.md` step 5). Also not verified: that Apple's validator
(`altool --validate-app`) accepts the package; it was not run.

Intel Macs are still out of scope: the bundle is arm64 only.

## 5. Validate and upload

```bash
xcrun altool --validate-app build/appstore/release/Net-DNS-Monitor-1.0-1.pkg \
  --api-key <KEY_ID> --api-issuer <ISSUER_ID>

xcrun altool --upload-package build/appstore/release/Net-DNS-Monitor-1.0-1.pkg \
  --api-key <KEY_ID> --api-issuer <ISSUER_ID> --wait
```

Syntax is from the local `altool` help (26.40.1 on 2026-09-14; 27.0.5 on
2026-09-17 still lists `--validate-app` and `--upload-package` with no
deprecation notice). Alternatively, drag the `.pkg` into Apple's
**Transporter** app, installed at `/Applications/Transporter.app`. Processing takes minutes to an hour.
The build then appears under the app's TestFlight tab. Mac TestFlight
installs it through the TestFlight app, which is the closest you can get to
the real store environment before review.

### 5.1 Menus in each build

Measured from the menu model after rumps registers its handlers. rumps adds "Quit" last in both builds, and three failover status rows sit at the top.

| Build | Top-level menu |
|---|---|
| Store | Open dashboard · Toggle mini window · Open last report · — · Test network alert · Credentials ▸ · Allow Claude diagnosis… · Withdraw Claude permission · Privacy Policy · — · Refresh network status |
| Direct | Open dashboard · Open console · Toggle mini window · Open last report · — · Router ▸ · Start at Login · Test network alert · Credentials ▸ · — · Switch to backup now · Switch back to preferred now · Refresh network status |

Credentials ▸ (both builds): Set Anthropic API key… · Set Slack webhook URL… · Set SMTP password… · — · Remove saved credentials.

Use these titles for screenshots and in the review notes below.

## 6. App Store Connect metadata

### 6.1 App Information

| Field | Proposed value | Notes |
|---|---|---|
| Subtitle | `Network & DNS troubleshooter` | 28 of 30 characters |
| Category | Primary **Utilities**; secondary **Developer Tools** | Must match `LSApplicationCategoryType` |
| Content rights | Does not contain third-party content | |
| Age rating | Answer the questionnaire truthfully | No web browsing, user-generated content, gambling or mature content. The app can show AI-written diagnostic text; say so if asked. The questionnaire changed on 2026-01-31 (tiers 4+, 9+, 13+, 16+, 18+), so answer it fresh rather than copying an older app's. ([age ratings](https://developer.apple.com/help/app-store-connect/reference/app-information/age-ratings-values-and-definitions), [requirement](https://developer.apple.com/news/upcoming-requirements/)) |
| Privacy Policy URL | `https://llms-explorer.com/net-dns-monitor/privacy/` | Required for macOS. This repository is **private** (checked 2026-09-17), so the policy is published on a site the publisher controls: the `llms-explorer` repository's `site/src/pages/net-dns-monitor/privacy.astro`, deployed by Cloudflare Pages. The URL must be `https://` and live before the release build, which refuses to run without it. |

### 6.2 Pricing and Availability

Choose a price tier (free is fine) and territories. Pricing must be set before
you can submit ([source](https://developer.apple.com/help/app-store-connect/manage-app-pricing/set-a-price)).

### 6.3 App Privacy ("nutrition label")

The publisher receives no data and the app has no analytics.

The optional Claude diagnosis sends incident data from the user's Mac to
Anthropic under the user's own API key, and Anthropic may keep API data for a
period. Apple counts data as "collected" when it leaves the device and is
kept "longer than what is necessary to service the transmitted request in
real time" ([definition](https://developer.apple.com/app-store/app-privacy-details/)).

**Decided (2026-09-14): the conservative answer.** In App Store Connect → App Privacy, answer **Yes, we collect data**, then declare:

| Data type | Linked to the user | Used for tracking | Purpose |
|---|---|---|---|
| Diagnostics → Other Diagnostic Data | No | No | App Functionality |
| Other Data → Other Data Types | No | No | App Functionality |

The alternative that was not chosen, for the record:

- **Data Not Collected.** Defensible because nothing reaches the publisher, and the only destinations that receive incident content are services the user configures (Anthropic, Slack, email). It is weaker if a reviewer treats Anthropic as a third-party partner of the app. Note that the default connectivity checks (1.1.1.1, 8.8.8.8, a DNS lookup of api.anthropic.com) run without configuration, and the LAN peer announcement runs once the user turns it on (off by default in the store build since build 4); they carry no incident content, and the privacy policy discloses them.

Slack and email alerts go to destinations the user controls. They are
disclosed in the privacy policy either way.

### 6.4 Version information (1.0)

**Promotional Text** (144 of 170 characters; editable at any time without a review):

```
Is it your Mac, your network or DNS? Net-DNS-Monitor watches your connection from the menu bar and writes an incident report you can hand to IT.
```

**Description** (1,296 of 4,000 characters; as entered 2026-09-27):

```
Net-DNS-Monitor watches your Mac's internet and DNS connectivity from the menu bar and tells you what is actually wrong when it breaks.

When a check fails, it separates the three things that look identical from a browser: your Mac's own link, the local network, and DNS. It runs an offline troubleshooting ladder, records what each step found, and writes an incident report you can hand to IT.

• Live round-trip time, packet loss and throughput in the menu bar and Dock
• Reachability checks against addresses you choose
• DNS checks with a control domain, so a DNS outage is not mistaken for a dead network
• An anti-flap gate: one outage, one alert
• Incident reports and a forensic timeline stored on your Mac
• Read-only view of your network service order
• Optional: ask Claude (your own Anthropic API key) for a diagnosis when the checks cannot explain an outage. Nothing is sent until you explicitly allow it, and you can withdraw permission at any time.
• Optional: compare notes with other Macs running the app on the same network

The app never claims a repair it did not perform. Anything the Mac App Store sandbox does not allow, such as changing network settings, is reported as unavailable rather than attempted.

No account, no analytics, no ads.
```

**Edit the live listing (2026-10-17 audit, TASK-417).** The description above is the
corrected draft. The text entered on 2026-09-27 also said "bound to each network
interface", and the store edition has no such feature: interface-bound probing
(`interface_probe.py`) is used only by the failover and the `netdns` command-line tool,
and the build gives neither to a store user. A description of a feature the binary
lacks is a Guideline 2.3.1 / 5.1.1 mismatch. The owner changes the bullet in App Store
Connect (a metadata edit; no new build).

Two changes from the first draft. The Slack/email bullet is out because no live
Slack or SMTP delivery has been observed (CLAUDE.md, Known-unverified areas), and
"Test network alert" only draws the local banner; add it back once a real alert
arrives. "This edition" became "the Mac App Store sandbox", so the listing does
not hint at a fuller build sold elsewhere.

**Keywords** (94 of 100 bytes):

```
wifi,internet,outage,ping,latency,packet loss,connectivity,diagnostics,router,offline,menu bar
```

Apple: "Don't repeat any words included in your app name, subtitle, or
category" ([App Store search](https://developer.apple.com/app-store/search/)).
Network, DNS, monitor and troubleshooter are already searchable from the name
and subtitle, so the bytes go to other terms.

| Field | Value |
|---|---|
| Support URL | `https://llms-explorer.com/net-dns-monitor/` (required ([source](https://developer.apple.com/help/app-store-connect/reference/app-information/platform-version-information))); contact e-mail on the page |
| Marketing URL | optional |
| Copyright | `2026 Mitchell Hudson` |
| Build | select the processed upload |

**Screenshots:** 1 to 10 images, 16:10, exactly 1280x800, 1440x900, 2560x1600
or 2880x1800, JPEG or PNG with no alpha
([spec](https://developer.apple.com/help/app-store-connect/reference/app-information/screenshot-specifications)).
The three shipped ones are produced by two scripts (2026-09-27):

```bash
.venv/bin/python scripts/appstore/shoot_screenshots.py build/appstore/screenshots/raw
.venv/bin/python scripts/appstore/compose_screenshots.py build/appstore/screenshots/raw build/appstore/screenshots
```

`shoot_screenshots.py` runs the app from source as the store edition, isolated
under its output directory (its own config with every path the app writes
moved there, alerts off, an empty credential store, its own consent file),
waits for each of the app's own readiness signals, and renders the dashboard,
the dashboard after "Run full diagnosis" and the Claude permission dialog
in-process, so it needs no screen-recording permission. It clicks the
diagnosis only while the network is healthy, because on an unhealthy one the
capture would show an incident instead. `compose_screenshots.py`
places each render, framed by its point size so 1x and Retina captures come
out alike, on a 2880x1800 brand-gradient background with a shadow and writes
PNGs without an alpha channel. `docs/SCRIPTS.md` has both entry points.

For a one-off shot of something the scripts do not cover (the menu bar menu
open, an incident report, Settings), capture on a Retina display at 1440x900
"looks like" so it comes out at 2880x1800, then strip alpha:

```bash
sips -s format jpeg shot.png --out shot.jpg
sips -g pixelWidth -g pixelHeight shot.jpg   # must read 2880 x 1800
```

### 6.5 Export compliance

The app uses HTTPS to Anthropic and Slack, and STARTTLS for SMTP, through
Python's `ssl` module and the OpenSSL library bundled in the app, not the
operating system's. Apple says encryption built into the OS is typically
exempt. Standard algorithms in a bundled library are a separate question you
must answer ([Apple](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations),
[overview](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance)).

**Decided (2026-09-14): exempt.** Making the app available in App Store
territories outside the United States counts as an export, even though you
ship nothing yourself. The app's only encryption is standard TLS protecting
data in transit, which is the exempt case. Build with
`--declare-exempt-encryption`, which writes
`ITSAppUsesNonExemptEncryption = NO`, so App Store Connect does not ask on
each upload. If App Store Connect still asks, answer that the app uses
encryption only through standard HTTPS/TLS and qualifies for the exemption.

### 6.6 EU trader status (Digital Services Act)

Before an app can be distributed in the European Union, App Store Connect
requires the account to declare whether it is a *trader* under the DSA
([requirement](https://developer.apple.com/news/upcoming-requirements/)).
A free app with no revenue fits a non-trader declaration; a trader must publish
contact details on the product page. Decide this when you choose territories
(§6.2), or leave the EU out of the territory list.

It is an account setting, not a per-app question: the territories page does
not ask (observed 2026-09-27). App Store Connect → Business → Agreements tab →
Compliance → Digital Services Act → Complete Compliance Requirements → "This is
not a trader account". An account with no status is asked at its first
submission ([Apple](https://developer.apple.com/help/app-store-connect/manage-compliance-information/manage-european-union-digital-services-act-trader-requirements/)).

### 6.7 App Review Information

| Field | Value |
|---|---|
| Sign-in required | No |
| Contact | your name, phone, email |

For build 1.0 (5), save section 2 of the [review response](APP_STORE_REVIEW_RESPONSE.md)
in **Notes**, then send section 1 in **Reply to App Review**. The November 18
message asks for both. Keep the attached launch walkthrough. Wait for Apple's
answer before starting another submission.

For later builds, recheck the listening port, default state, settings labels,
restart behavior, dashboard result and attached recording against the candidate.
Keep the explanation of incoming announcements and health-check replies in Notes.

## 7. Submit

Add the build to the 1.0 version and complete every section marked
incomplete. Click **Add for Review**, then **Submit to App Review**. Most
reviews finish within a few days. Answer rejections in Resolution Center;
you can reply without a new build when a note is enough.

## 8. Rejection risks and what to do

| Risk | Status | Mitigation |
|---|---|---|
| 2.4.5 incoming network entitlement | Explanation requested for 1.0 (5) | LAN peer discovery receives unsolicited UDP announcements and answers incoming health checks. Give reviewers the two-Mac steps in §6.7. |
| 2.5.2: bundled Python flagged for `itms-services` | Mitigated | Build strips and scans for it |
| 2.5.2: bundled interpreter treated as executing code | Unverified; no Apple text either way | Review notes state all code ships in the bundle and nothing is downloaded |
| 5.1.2(i): third-party AI without permission | Mitigated | Versioned consent gate, disclosure dialog, revoke menu |
| 5.1.1(i): privacy policy link inside the app | Mitigated | The store build's Privacy Policy menu item opens the bundled `NDMPrivacyPolicyURL`; release builds refuse to run without `--privacy-policy-url` |
| 2.4.5(viii): deprecated technologies | Mitigated, unverified | Alerts post through `UNUserNotificationCenter` (`netdnsmonitor/user_notify.py`), loaded with `objc.loadBundle` so `requirements.txt` stays at four packages. `rumps` itself still imports `NSUserNotificationCenter` inside `rumps.notification`, but no code here calls that function. Authorization and banner delivery have not been run from the signed bundle; the offline tests use a fake backend. Direct builds fall back to `osascript` only when UserNotifications is unavailable or the process has no app bundle, never after the user denied permission. |
| 4.2: minimum functionality | Low | Native menu bar utility with a real window |
| Icon quality | Done (2026-09-27) | `make_icon.py` draws the designed icon; review `make_icon.py preview.png` after any change to it |
| ITMS-90236 (icon sizes) | Mitigated | ICNS includes 512 and 512@2x; `--icon` checks a designed icon for the same |
| Local Network privacy prompt (macOS 15+) | Mitigated | `NSLocalNetworkUsageDescription` is in the plist and the build refuses a bundle without it. It names what triggers the prompt: LAN peer discovery (off by default in this edition) or a local address the user adds. The default configuration contacts only public addresses and the system resolver. A denial is not detectable from inside the app; see `docs/known-issues.md` |
| 2.5.19: hidden, dormant or undocumented features | Mitigated for the console and router; privileged-repair and failover source remains | The build deletes `cli`, `cli_console`, `commands`, `console`, `console_window`, `router` and `router_window` from the bundle. `privileges.py` (the sudoers writer and its administrator dialog), `repair_executor.py` and `failover.py` still ship, switched off by `distribution.detect()`. The Notes describe the restriction on privileged repairs. Nothing is obfuscated. Removing `privileges.py` needs a split of the privilege probes the tick path calls (`docs/APP_STORE_REVIEW_RESPONSE.md` section 4) |
| 2.5.5: IPv6-only network | Mitigated, never run on NAT64 | The heartbeat ends with `ping_host_name` (`dns.google`) over `ping6`, which uses the NAT64-synthesized address; the TCP probes resolve IPv4 literals through `getaddrinfo`. Test on Apple's NAT64 network before submitting (`docs/APP_STORE_REVIEW_RESPONSE.md` section 4) |
| Privacy manifest / required-reason API (ITMS-91053, ITMS-91056) | Mitigated, enforcement on macOS unknown | `packaging/appstore/PrivacyInfo.xcprivacy` ships in `Contents/Resources`: tracking off, the two collected-data types the App Privacy label declares, and the one required-reason category the app demonstrably uses (system boot time via `time.monotonic()`, reason 35F9.1). The build lints it and applies the TN3181 invalid cases, because an empty `NSPrivacyAccessedAPITypes` array is itself invalid. Apple's required-reason text names iOS, iPadOS, tvOS, visionOS and watchOS only ([source](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api)), so whether macOS uploads are checked is unverified; the interpreter's own file-timestamp calls are not declared |
| SDK floor for uploads (Xcode 26, since 2026-04-28) | Not applicable | The requirement names the iOS-family SDKs, not macOS ([source](https://developer.apple.com/news/upcoming-requirements/)). The launcher is rebuilt against the installed SDK regardless |
| Quarantine attribute in the upload | Mitigated | `xattr -cr` runs before signing; Apple rejects `com.apple.quarantine` in uploads since 2025-02-18 ([source](https://developer.apple.com/news/upcoming-requirements/)) |
| Signing / provisioning errors | Release path unrun | Fix identities or profile per the error text, then re-run §4.2 |

## 9. Every upload

1. Bump `--build-number` (and `--version` for a new release).
2. Run `.venv/bin/python -m pytest -q`, then the ad-hoc build and probe (§4.1).
3. Run the release build (§4.2) with `--icon` for the designed icon, then validate and upload (§5).
4. Update "What's New" and submit.

## 10. The full-featured alternative: Developer ID

Outside the store, the sandbox is optional and every feature works. The steps:

1. Sign the py2app bundle inside-out with a **Developer ID Application** certificate, `--options runtime --timestamp`.
2. Run `xcrun notarytool submit Net-DNS-Monitor.zip --keychain-profile <profile> --wait`.
3. Run `xcrun stapler staple Net-DNS-Monitor.app`, then distribute the app or a DMG from your own site.

`scripts/install.sh` builds that bundle today, but no signing or
notarization script exists for it yet.

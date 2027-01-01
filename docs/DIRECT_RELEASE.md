# Direct Mac releases

On January 1, 2027 the website began serving Free and Premium 1.3 (5)
as signed, notarized disk images for Apple silicon on macOS 26 or later.
Check each edition's label. A source ZIP still needs Python 3.13
and internet access for setup. A disk image includes the interpreter,
dependencies, license and release notes. Switching formats requires a
separate release and storefront deployment. Existing purchases keep their
original download.

## Install and update

1. Quit any running edition. Open the disk image and drag Net-DNS-Monitor
   to Applications. For a per-user install, use your own Applications folder.
   Launch the installed copy and eject the disk image.
2. Check the version and review the release notes before accepting a manual
   update. For automatic installation, enable automatic updates in Settings.
   This is optional. Leave it off to check only on request.
3. Premium users can save the private order key in Credentials. Copy only
   the 64 characters following `key=` from the private order page. Keep
   the full link for later downloads. Never put a key in a report or YAML.
4. After an update is ready, quit normally and reopen the app. Confirm the
   new version before relying on it. Force-quit can interrupt installation.
   If you lack write access to the Applications folder, download the
   current edition from the website and use Finder to install it.

Only a signed direct app has an update channel. Source packages, local
ad-hoc builds and Mac App Store downloads do not use this updater. The Mac
App Store supplies its own updates. Direct updates check the edition's
metadata over HTTPS. A Premium download sends the order key only in an
authorization header to the storefront. Requests include no incident
reports. The app accepts no redirect or arbitrary download URL.

Before mounting an update, the app checks the disk image's checksum,
Developer ID team, identifier and Gatekeeper assessment. It checks the
copied app's edition, signature and requested version and build. It checks
again at normal quit before exchanging directories atomically. Automatic
updates require continued consent. A failed exchange leaves the original
in place. After a successful exchange, rollback requires a fresh install
of a retained prior signed build.

## Build and test locally

Use the separate Python 3.14.7 standalone packaging environment in the
[Mac packaging guide](APP_STORE_SUBMISSION.md#4-build). On a clean checkout
run the following from the repository root with a fresh output directory.

```bash
.venv-store/bin/python scripts/build_direct_release.py build/direct/local --bundle adhoc --version 1.3 --build-number 4
.venv/bin/python -m pytest -q tests/test_direct_release.py tests/test_updates.py tests/test_appstore_build.py
node --test storefront/worker.test.mjs
```

The version and build above are local examples. Each edition builds from
an isolated copy of tracked sources. For local work only, pass
`--include-module` once per new untracked Python module, using its name
without the extension. The builder checks minimum macOS, library linkage,
the privacy manifest and signatures. It verifies each disk image, mounts
it read-only, copies the app, then imports the copied application with its
embedded interpreter and checks the edition and TLS roots. It never starts
the menu bar. Ad-hoc images have a LOCAL-ONLY suffix and no update manifest.
They have no signing team and cannot exercise hardened library validation.

## Sign and notarize a release

Keep the output parent directory private. Package from a clean checkout
with readable source files and a build process umask of `022`. A restrictive
mask or source file mode can leave a signed application that only the build
account can read. Before publishing, check the mounted app and the installed
copy for readable resources and traversable directories. In a Store installer,
also inspect the payload permissions because the installer assigns ownership
to root.

Use an installed Developer ID Application certificate with its private key and a preconfigured
notarytool Keychain profile. The Apple Distribution certificate used for
Mac App Store submissions cannot sign these releases. Supply a numeric
version, a strictly increasing positive build number and a UTF-8 plain
text file of one to 4,000 characters describing the changes. The following
command submits both signed apps and both disk images to Apple's
notarization service. It does not publish to the storefront.

```bash
.venv-store/bin/python scripts/build_direct_release.py "$OUTPUT_DIRECTORY" \
  --bundle release --version "$VERSION" --build-number "$BUILD_NUMBER" \
  --identity "$DEVELOPER_ID_APPLICATION" --notary-profile "$NOTARY_PROFILE" \
  --notes "$RELEASE_NOTES"
```

The builder signs nested code first with hardened runtime and secure
timestamps. It requires accepted notarization, stapling, ticket validation
and Gatekeeper approval for each app and image. Save the printed SHA-256
digests. Test both editions on a clean Mac, including drag-install, actual
launch, the Free repair restrictions, Premium capabilities and an upgrade
from the previous build before enabling downloads.

## Publish and roll back

Keep all R2 artifacts private. Place each disk image and its adjacent
JSON sidecar under the corresponding `free/` or `premium/` prefix.
Never reuse an object key. Update `FREE_RELEASE` and `PREMIUM_RELEASE`
to the new disk image keys only after both objects for that edition
are verified. Keep old archives for pinned purchases. The Worker accepts
the generated release names and rejects LOCAL-ONLY images.

Use the [storefront guide](../storefront/README.md) to test in isolation.
Check both release manifests, Free downloads, the Premium paid and
revoked states, and access to a previously purchased ZIP. Metadata and
notes are public. The Premium binary requires an active paid order.
A valid prior buyer can get the latest Premium app through the private
order page. To withdraw a release, restore the previous Worker object
keys and verify the previous artifacts. Already upgraded clients will
not automatically downgrade.

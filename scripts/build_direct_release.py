#!/usr/bin/env python3
"""Build direct Free and Premium source ZIPs or self-contained macOS disk images."""

import argparse
import ast
import hashlib
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.appstore import build_appstore as mac  # noqa: E402

RELEASE_FILES = (
    "LICENSE",
    "HOWTO.md",
    "constraints.txt",
    "requirements.txt",
    "setup.py",
    "scripts/install.sh",
    "scripts/net-dns-monitor-service",
    "scripts/start.sh",
    "docs/INSTALLATION.md",
    "docs/PRIVACY_POLICY.md",
)
EDITION_FILE = "netdnsmonitor/_direct_edition.py"
INSTALL = """# Net DNS Monitor {name} {version}

This download contains the source package. The setup script builds the macOS
app on your Mac and launches it when the build is ready.

Requirements: Apple silicon Mac, Python 3.13, and internet access for the
first setup. Get the macOS installer from https://www.python.org/downloads/macos/
or use Homebrew's `python@3.13`.

1. Unzip the download and open Terminal.
2. Type `cd ` followed by a space, drag the extracted folder into Terminal,
   then press Return.
3. Run `PYTHON_BIN=python3.13 /bin/bash ./scripts/start.sh`. If Python 3.13
   isn't on your PATH after installation, open a fresh Terminal window.
4. Open **Net/DNS** in the menu bar and choose **Open dashboard**. The app
   starts collecting DNS and connection evidence while it runs.

{edition_description}

To reopen the app, use the same setup command from this folder. The first run
builds the app and installs pinned Python dependencies into the folder. Later
runs reuse the build if the inputs match. If you already run another edition,
quit it before starting this one. Existing monitoring settings and saved
reports are stored separately from the extracted folder.

For product help, visit https://netdnsmonitor.com or see HOWTO.md in this
download. The source package includes the MIT license in LICENSE.
"""
EDITIONS = {
    "Free": """Free runs read-only diagnostics and keeps automatic monitoring,
local incident reports and available unified-log evidence. Network repairs,
system network changes and the arbitrary shell console require Premium.""",
    "Premium": """Premium can attempt built-in repairs when it diagnoses a fault.
Some repairs require elevated permissions. Backup failover requires configured
network services and is off by default. Read HOWTO.md before enabling failover
or granting elevated permissions.""",
}


def source_paths() -> list[str]:
    # Git supplies the allowlist, so local logs, bytecode, settings and secrets
    # beside the app source never enter the customer archive.
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "--", "netdnsmonitor/"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout.decode()
    files = set(tracked.split("\0")) - {"", EDITION_FILE}
    return sorted({*RELEASE_FILES, *files})


def read_source(path: str) -> tuple[bytes, int]:
    source = ROOT / path
    if source.is_symlink() or not source.is_file() or not source.resolve().is_relative_to(ROOT):
        raise ValueError(f"Release input must be a regular file in the checkout: {path}")
    mode = 0o755 if source.stat().st_mode & stat.S_IXUSR else 0o644
    return source.read_bytes(), mode


def release_version(setup_source: bytes) -> str:
    for node in ast.parse(setup_source).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "PLIST" for target in node.targets
        ):
            return ast.literal_eval(node.value)["CFBundleShortVersionString"]
    raise ValueError("setup.py has no direct-build PLIST")


def write_entry(archive: ZipFile, path: str, data: bytes, mode: int = 0o644) -> None:
    info = ZipInfo(path)
    info.create_system = 3  # Preserve the launch script's executable bit on macOS.
    info.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(info, data, compress_type=ZIP_DEFLATED, compresslevel=9)


def build(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    inputs = {path: read_source(path) for path in source_paths()}
    version = release_version(inputs["setup.py"][0])
    # A pristine buyer should receive the documented sample instead of any
    # live configuration from the machine that built the download.
    inputs["config.yaml"] = read_source("config.example.yaml")
    for name, edition_description in EDITIONS.items():
        stem = f"Net-DNS-Monitor-{name}-{version}"
        path = output / f"{stem}.zip"
        edition = "free" if name == "Free" else "direct"
        with ZipFile(path, "x") as archive:
            for filename, (data, mode) in inputs.items():
                write_entry(archive, f"{stem}/{filename}", data, mode)
            write_entry(
                archive,
                f"{stem}/{EDITION_FILE}",
                f"EDITION = {edition!r}\n".encode(),
            )
            write_entry(
                archive,
                f"{stem}/START-HERE.md",
                INSTALL.format(
                    name=name, version=version, edition_description=edition_description
                ).encode(),
            )
        print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path}")


def check_release_identity(identity: str, identities: str) -> str:
    match = re.fullmatch(r"Developer ID Application: .+ \(([A-Z0-9]{10})\)", identity)
    if not match or f'"{identity}"' not in identities:
        raise SystemExit("A valid Developer ID Application signing identity is required.")
    return match.group(1)


def notarize(upload: Path, artifact: Path, profile: str) -> None:
    result = subprocess.run(
        [
            "xcrun",
            "notarytool",
            "submit",
            upload,
            "--keychain-profile",
            profile,
            "--wait",
            "--output-format",
            "json",
        ],
        check=True,
        text=True,
        capture_output=True,
    )
    if json.loads(result.stdout).get("status") != "Accepted":
        raise SystemExit(f"Apple did not accept {artifact.name}. Do not distribute.")
    mac.run(["xcrun", "stapler", "staple", artifact])
    mac.run(["xcrun", "stapler", "validate", artifact])


def sign(path: Path, identity: str, identifier: str | None = None) -> None:
    args = ["codesign", "--force", "--sign", identity]
    if identity != "-":
        args += ["--timestamp"]
    if identifier:
        args += ["--identifier", identifier]
    elif identity != "-":
        # Ad-hoc signatures have no Team ID, so hardened library validation
        # cannot match the bundled interpreter to its extension modules.
        args += ["--options", "runtime"]
    mac.run([*args, path])


def stage_source(folder: Path, inputs: dict[str, bytes], name: str) -> None:
    # Never edit the checkout stamp, even momentarily. Separate stages also
    # prevent py2app from reusing an old edition's module or bytecode cache.
    for relative, content in inputs.items():
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    stamp = "free" if name == "Free" else "direct"
    (folder / EDITION_FILE).write_text(f"EDITION = {stamp!r}\n")


def check_edition(app: Path, name: str) -> None:
    lib = next((app / "Contents/Resources/lib").glob("python3.*"))
    package = lib / "netdnsmonitor"
    expected = "free" if name == "Free" else "direct"
    if (package / "_direct_edition.py").read_text() != f"EDITION = {expected!r}\n":
        raise SystemExit("Unexpected edition stamp in direct build.")
    if not (package / "updates.py").is_file():
        raise SystemExit("Missing direct updater. Check the tracked application inputs.")
    mac.import_smoke_test(app, omitted=())
    paths = [*lib.parent.glob("python3*.zip"), lib, lib / "lib-dynload"]
    with tempfile.TemporaryDirectory() as home:
        code = (
            "import ssl; from netdnsmonitor import distribution, updates; "
            f"assert distribution.detect({{}}).distribution == {expected!r}; "
            f"assert updates.__file__.startswith({str(package)!r}); "
            "assert ssl.create_default_context().cert_store_stats()['x509_ca'] > 0"
        )
        mac.run(
            [app / "Contents/MacOS/python", "-S", "-B", "-c", code],
            cwd=home,
            env={
                "PATH": "/usr/bin:/bin",
                "HOME": home,
                "PYTHONPATH": os.pathsep.join(map(str, paths)),
            },
        )


def build_image(
    stage: Path,
    name: str,
    args: argparse.Namespace,
    team: str,
    notes: str,
    inputs: dict[str, bytes],
    icon: Path,
) -> None:
    from netdnsmonitor import updates

    edition = name.lower()
    identifier = f"com.net-dns-monitor.{edition}"
    source = stage / "source"
    stage_source(source, inputs, name)
    dist = stage / "dist"
    env = {
        **os.environ,
        "NETDNS_BUILD": "direct",
        "NETDNS_EDITION": edition,
        "NETDNS_VERSION": args.version,
        "NETDNS_BUILD_NUMBER": str(args.build_number),
        "NETDNS_BUNDLE_ID": identifier,
        "NETDNS_TEAM_ID": team,
        "NETDNS_ICON": str(icon),
    }
    env.pop("PYTHONPATH", None)
    mac.run(
        [sys.executable, "setup.py", "py2app", "--dist-dir", dist, "--bdist-base", stage / "bdist"],
        env=env,
        cwd=source,
    )
    app = dist / updates.APP_NAME
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if (info.get("CFBundleIdentifier"), info.get("NDMEdition"), info.get("NDMTeamIdentifier")) != (
        identifier,
        edition,
        team,
    ):
        raise SystemExit("Unexpected direct build identity.")
    floor = mac.minimum_system_version(mac.highest_minos(mac.macho_files(app)))
    mac.rebuild_launchers(app, floor)
    binaries = mac.macho_files(app)
    mac.strip_external_rpaths(app, binaries)
    problems = mac.check_linkage(app, binaries)
    if problems:
        raise SystemExit("External dependencies:\n" + "\n".join(problems))
    mac.set_info_plist(app, {"LSMinimumSystemVersion": floor})
    mac.check_privacy_manifests(app)
    main = app / "Contents/MacOS" / info["CFBundleExecutable"]
    mac.run(["xattr", "-cr", app])
    for path, _kind in mac.sign_plan(app, binaries, main):
        sign(path, args.identity)
    mac.run(["codesign", "--verify", "--strict", "--deep", app])
    check_edition(app, name)

    release = args.bundle == "release"
    if release:
        upload = stage / "app.zip"
        mac.run(["ditto", "-c", "-k", "--keepParent", app, upload])
        notarize(upload, app, args.notary_profile)
        updates.verify_signature(app, team, identifier)
    image_root = stage / "contents"
    image_root.mkdir()
    app.rename(image_root / app.name)
    (image_root / "Applications").symlink_to("/Applications")
    (image_root / "Release Notes.txt").write_text(notes + "\n")
    (image_root / "LICENSE").write_bytes(inputs["LICENSE"])
    stem = f"Net-DNS-Monitor-{name}-{args.version}-{args.build_number}"
    if not release:
        stem += "-LOCAL-ONLY"
    image = stage / f"{stem}.dmg"
    mac.run(
        [
            "hdiutil",
            "create",
            "-srcfolder",
            image_root,
            "-volname",
            f"Net DNS Monitor {name}",
            "-format",
            "UDZO",
            "-fs",
            "HFS+",
            image,
        ]
    )
    mac.run(["hdiutil", "verify", image])
    if release:
        sign(image, args.identity, identifier + ".disk")
        notarize(image, image, args.notary_profile)
        updates.verify_signature(image, team, identifier + ".disk", disk=True)
    # Exercise the same copy path as the updater and import from the
    # mounted product's copy, isolated from the repository and build venv.
    copied = stage / "copied" / updates.APP_NAME
    copied.parent.mkdir()
    updates.copy_image_contents(image, copied)
    mac.run(["codesign", "--verify", "--strict", "--deep", copied])
    check_edition(copied, name)
    if release:
        updates.verify_signature(copied, team, identifier)
    if image.stat().st_size > updates.MAX_BYTES:
        raise SystemExit("The disk image exceeds the direct updater's size limit.")
    with image.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    ready = stage.parent / "ready"
    if release:
        metadata = dict(
            edition=edition,
            version=args.version,
            build=args.build_number,
            notes=notes,
            minimum_macos=floor,
            sha256=digest,
        )
        (ready / f"{image.name}.json").write_text(
            json.dumps(metadata, ensure_ascii=False, indent=2) + "\n"
        )
    image.rename(ready / image.name)
    print(f"{digest}  {image.name}")


def build_bundles(args: argparse.Namespace) -> None:
    from netdnsmonitor import updates

    output = args.output_directory.resolve()
    if output.exists():
        raise SystemExit("Choose a new output directory. Existing releases are immutable.")
    if not updates.VERSION.fullmatch(args.version) or not 0 < args.build_number < 1_000_000_000:
        raise SystemExit(
            "Use a numeric X.Y or X.Y.Z version and a positive build number up to nine digits."
        )
    release = args.bundle == "release"
    team = ""
    if release:
        if not args.notary_profile or not args.notes or args.include_module:
            raise SystemExit("Release requires --notary-profile, --notes and tracked inputs only.")
        team = check_release_identity(
            args.identity, mac.capture(["security", "find-identity", "-v", "-p", "codesigning"])
        )
        if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT):
            raise SystemExit("Release requires a clean checkout.")
    elif args.identity != "-" or args.notary_profile:
        raise SystemExit("Ad-hoc builds must not use release credentials.")
    notes = (
        args.notes.read_text().strip()
        if args.notes
        else "Ad-hoc build for local verification only."
    )
    if not notes or len(notes) > updates.MAX_NOTES:
        raise SystemExit(f"Release notes must have 1–{updates.MAX_NOTES} characters.")
    paths = set(source_paths()) | {"packaging/appstore/PrivacyInfo.xcprivacy"}
    for module in args.include_module:
        if not module.isidentifier():
            raise SystemExit("Invalid ad-hoc module name.")
        paths.add(f"netdnsmonitor/{module}.py")
    inputs = {path: read_source(path)[0] for path in paths}
    if "netdnsmonitor/updates.py" not in inputs:
        raise SystemExit("Updater missing from release inputs.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".direct-", dir=output.parent) as tmp:
        workspace = Path(tmp)
        ready = workspace / "ready"
        ready.mkdir()
        icon = workspace / "AppIcon.icns"
        mac.run([sys.executable, ROOT / "scripts/appstore/make_icon.py", icon])
        for name in EDITIONS:
            build_image(workspace / name, name, args, team, notes, inputs, icon)
        ready.rename(output)
    print(f"Completed {args.bundle} disk images in {output}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_directory", type=Path)
    parser.add_argument(
        "--bundle", choices=("adhoc", "release"), help="Build DMGs instead of source ZIPs"
    )
    parser.add_argument("--version")
    parser.add_argument("--build-number", type=int)
    parser.add_argument("--notes", type=Path, help="Plain text release notes")
    parser.add_argument("--identity", default="-", help="Developer ID Application signing identity")
    parser.add_argument("--notary-profile", help="Notarytool Keychain profile for release only")
    parser.add_argument(
        "--include-module",
        action="append",
        default=[],
        help="Extra untracked Python module name for local builds only",
    )
    args = parser.parse_args()
    if args.bundle:
        if not args.version or not args.build_number:
            parser.error("--bundle requires --version and --build-number")
        build_bundles(args)
    elif (
        args.version
        or args.build_number is not None
        or args.identity != "-"
        or args.notary_profile
        or args.notes
        or args.include_module
    ):
        parser.error("Choose --bundle adhoc or --bundle release before supplying bundle options.")
    else:
        build(args.output_directory.resolve())


if __name__ == "__main__":
    main()

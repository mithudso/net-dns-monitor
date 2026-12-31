#!/usr/bin/env python3
"""Build, sign and package Net-DNS-Monitor for the Mac App Store.

Two modes:

  adhoc    Build and sign with the ad-hoc identity ("-") and the real sandbox
           entitlements. Needs Xcode, no Apple account. The result runs inside
           the App Sandbox exactly like the store build, so this is how to learn
           what works in the sandbox before paying for a review cycle.
           --with-probe adds the `sandbox_probe` executable (never packaged).

  release  Build, sign with your Apple Distribution identity, embed the
           provisioning profile, and write a signed .pkg ready for
           `xcrun altool --upload-package`.

Everything py2app cannot do is here, in order:

1. Rebuild py2app's launcher stubs against the installed SDK. py2app 0.28 ships
   prebuilt stubs stamped with the macOS 11.3 SDK. Apple does not currently
   publish a macOS SDK floor for uploads, but the launcher is the binary App
   Store Connect inspects first, so it should not be five SDKs behind the
   interpreter it loads.
2. Remove the literal "itms-services" from the bundled urllib/parse.pyc. App
   Review rejected Python apps for that string under Guideline 2.5.2
   (python/cpython#120522). CPython's --with-app-store-compliance applies the
   same one-line change at build time; Homebrew and python.org builds do not.
   The whole bundle, zip members included, is then scanned, and the build stops
   if the string is anywhere else.
3. Delete rpaths that point outside the bundle, then refuse any Mach-O that
   links a library outside the bundle or the OS, or an @rpath library no
   bundle-relative rpath resolves (a Homebrew dylib would work on this Mac and
   crash on every other one).
3b. Delete the first-party modules the store edition never runs (the shell
   console, the router and the command-line tool; `STORE_OMITTED_MODULES`), so
   Guideline 2.5.19 ("hidden, dormant, or undocumented features") has nothing
   to find, then import the pruned bundle to prove nothing still needs them.
4. Set LSMinimumSystemVersion to `SUPPORTED_MACOS` (26.0) and refuse a bundle
   whose highest `minos` is above it. The plist, the launcher stubs and every
   bundled Mach-O must agree (ITMS-90264), and a plist below a binary's minos
   installs on a Mac the app cannot launch on. Homebrew's Python is stamped for
   the host macOS (27.0), so build from a python-build-standalone venv (minos
   11.0); docs/APP_STORE_SUBMISSION.md section 4.1 has the recipe.
5. Strip extended attributes (uploads must not carry com.apple.quarantine).
6. Sign inside-out: libraries without entitlements, then frameworks, then
   helper executables with the inherit entitlements, then the app. No --deep,
   per Apple's signing guidance.
7. Verify the signature, and in release mode build and check the installer
   package.

Run from the repository root with the python-build-standalone venv `.venv-store` (see docs/APP_STORE_SUBMISSION.md section 4):

  .venv-store/bin/python scripts/appstore/build_appstore.py adhoc --with-probe
  .venv-store/bin/python scripts/appstore/build_appstore.py release \\
      --team-id ABCDE12345 --bundle-id com.example.netdnsmonitor \\
      --version 1.0 --build-number 1 \\
      --app-identity "Apple Distribution: Jane Doe (ABCDE12345)" \\
      --installer-identity "3rd Party Mac Developer Installer: Jane Doe (ABCDE12345)" \\
      --profile ~/Downloads/NetDNSMonitor_AppStore.provisionprofile
"""

from __future__ import annotations

import argparse
import ast
import fcntl
import os
import plistlib
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PACKAGING = REPO / "packaging" / "appstore"
BUILD_ROOT = REPO / "build" / "appstore"
APP_NAME = "Net-DNS-Monitor"
PROBE_NAME = "sandbox_probe"
DEFAULT_BUNDLE_ID = "com.net-dns-monitor.app"
# The oldest macOS the store edition supports (owner decision 2026-10-17). It is
# the plist's LSMinimumSystemVersion; no bundled Mach-O may require more.
SUPPORTED_MACOS: tuple[int, ...] = (26, 0)

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
}

ALLOWED_LIBRARY_PREFIXES = (
    "/System/Library/",
    "/usr/lib/",
    "@executable_path/",
    "@loader_path/",
    "@rpath/",
)

FORBIDDEN_STRING = b"itms-services"

# ICNS element types for 512x512 and 512x512@2x. App Store Connect rejects an
# icon without both (ITMS-90236); make_icon.py writes them, a designed icon
# from `iconutil -c icns` has them when the iconset had icon_512x512.png and
# icon_512x512@2x.png.
ICNS_REQUIRED_TYPES = frozenset({"ic09", "ic10"})


# --- pure helpers (tested in tests/test_appstore_build.py) -----------------


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.strip().split("."))


def format_version(parts: Sequence[int]) -> str:
    parts = list(parts)
    while len(parts) < 2:
        parts.append(0)
    return ".".join(str(p) for p in parts)


def minimum_system_version(
    highest: Sequence[int], supported: Sequence[int] = SUPPORTED_MACOS
) -> str:
    """The plist floor, or a SystemExit when a binary needs a newer macOS.

    Raising the plist to the binary's minos would silently drop macOS 26 buyers;
    lowering the binary's minos by hand would crash on 26. So the build stops.
    """
    width = max(len(highest), len(supported))
    binary_floor = tuple(highest) + (0,) * (width - len(highest))
    supported_floor = tuple(supported) + (0,) * (width - len(supported))
    if binary_floor > supported_floor:
        raise SystemExit(
            f"a bundled binary needs macOS {format_version(highest)}, above the supported "
            f"{format_version(supported)}. Build from a python-build-standalone venv "
            "(minos 11.0), not Homebrew's Python: docs/APP_STORE_SUBMISSION.md section 4.1."
        )
    return format_version(supported)


def parse_minos(vtool_output: str) -> list[tuple[int, ...]]:
    """Every `minos X.Y` in `vtool -show-build` output (one per architecture)."""
    return [version_tuple(m) for m in re.findall(r"^\s*minos\s+([0-9.]+)\s*$", vtool_output, re.M)]


def parse_otool_libraries(otool_output: str) -> list[str]:
    """Install names from `otool -L`, skipping the per-architecture header lines."""
    libraries = []
    for line in otool_output.splitlines():
        if not line.startswith(("\t", " ")):
            continue
        name = line.strip().split(" (compatibility", 1)[0].strip()
        if name:
            libraries.append(name)
    return libraries


BUNDLE_RELATIVE_RPATH_PREFIXES = ("@executable_path/", "@loader_path/")


def parse_rpaths(otool_l_output: str) -> list[str]:
    """Every LC_RPATH path in `otool -l` output, in load-command order."""
    return re.findall(
        r"cmd LC_RPATH\s*\n\s*cmdsize \d+\s*\n\s*path (.+?) \(offset \d+\)", otool_l_output
    )


def external_rpaths(rpaths: Iterable[str]) -> list[str]:
    """Search paths that point outside the bundle.

    An absolute rpath such as /opt/homebrew/lib (60 binaries in a Homebrew-built
    bundle carry it) lets dyld satisfy an @rpath link from the build Mac's
    Homebrew. The app then works here and fails to import on every other Mac.
    """
    return [r for r in rpaths if not r.startswith(BUNDLE_RELATIVE_RPATH_PREFIXES)]


def resolve_rpath_library(
    binary: Path, name: str, rpaths: Iterable[str], app: Path, exists=os.path.exists
) -> Path | None:
    """The bundle file an `@rpath/...` install name resolves to, or None."""
    if not name.startswith("@rpath/"):
        return None
    tail = name[len("@rpath/") :]
    executable_dir = app / "Contents" / "MacOS"
    for rpath in rpaths:
        if rpath.startswith("@loader_path/"):
            base = binary.parent / rpath[len("@loader_path/") :]
        elif rpath.startswith("@executable_path/"):
            base = executable_dir / rpath[len("@executable_path/") :]
        else:
            continue
        candidate = (base / tail).resolve()
        if candidate.is_relative_to(app.resolve()) and exists(candidate):
            return candidate
    return None


def resolve_direct_library(binary: Path, name: str, app: Path) -> Path | None:
    if name.startswith("@loader_path/"):
        candidate = binary.parent / name[len("@loader_path/") :]
    elif name.startswith("@executable_path/"):
        candidate = app / "Contents" / "MacOS" / name[len("@executable_path/") :]
    else:
        return None
    candidate = candidate.resolve()
    return candidate if candidate.is_relative_to(app.resolve()) and candidate.is_file() else None


@contextmanager
def build_lock(mode: str) -> Iterator[None]:
    """Keep a second invocation from deleting this mode's active output."""
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    path = BUILD_ROOT / f".{mode}.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SystemExit(f"another {mode} build owns {path}") from exc
        yield
    finally:
        os.close(fd)


def disallowed_libraries(libraries: Iterable[str], own_install_name: str = "") -> list[str]:
    offenders = []
    for name in libraries:
        if name == own_install_name:
            continue
        if not name.startswith(ALLOWED_LIBRARY_PREFIXES):
            offenders.append(name)
    return offenders


def remove_itms_services(source: str) -> str:
    """Apply CPython's app-store-compliance change to urllib/parse.py source.

    Removes the scheme from `uses_netloc` and nothing else. Raises if the
    string is still present afterwards, because a silent partial patch would
    ship exactly the bytes review rejects.
    """
    patched = re.sub(r",\s*'itms-services'", "", source)
    patched = re.sub(r"'itms-services'\s*,\s*", "", patched)
    if "itms-services" in patched:
        raise ValueError("itms-services is still present after patching urllib/parse.py")
    return patched


def entitlements(base: dict, team_id: str | None, bundle_id: str | None) -> dict:
    result = dict(base)
    if team_id:
        if not re.fullmatch(r"[A-Z0-9]{10}", team_id):
            raise ValueError(f"team id {team_id!r} is not a 10-character Apple Team ID")
        if not bundle_id:
            raise ValueError("a release build needs --bundle-id alongside --team-id")
        result["com.apple.application-identifier"] = f"{team_id}.{bundle_id}"
        result["com.apple.developer.team-identifier"] = team_id
    return result


def framework_roots(paths: Iterable[Path]) -> list[Path]:
    """The `X.framework/Versions/N` directories that contain any of `paths`."""
    roots = set()
    for path in paths:
        parts = path.parts
        for i, part in enumerate(parts):
            if part.endswith(".framework") and i + 2 < len(parts) and parts[i + 1] == "Versions":
                roots.add(Path(*parts[: i + 3]))
                break
    return sorted(roots)


def sign_plan(
    app: Path, macho_paths: Iterable[Path], main_executable: Path
) -> list[tuple[Path, str]]:
    """Inside-out signing order: (path, kind) where kind is library, framework,
    helper or app.

    Deepest paths first within each kind, so a nested item is always signed
    before whatever contains it.
    """
    macho_paths = sorted(set(macho_paths))
    frameworks = framework_roots(macho_paths)
    macos_dir = app / "Contents" / "MacOS"
    libraries, helpers = [], []
    for path in macho_paths:
        if path == main_executable:
            continue
        if path.parent == macos_dir:
            helpers.append(path)
        else:
            libraries.append(path)
    by_depth = lambda p: (-len(p.parts), str(p))  # noqa: E731 - sort key
    plan = [(p, "library") for p in sorted(libraries, key=by_depth)]
    plan += [(p, "framework") for p in sorted(frameworks, key=by_depth)]
    plan += [(p, "helper") for p in sorted(helpers, key=by_depth)]
    plan.append((app, "app"))
    return plan


# First-party modules the Mac App Store edition never runs: the arbitrary-shell
# console, the router (root LaunchDaemons, pf, an administrator dialog) and the
# `netdns` command-line tool. distribution.detect() already switches the
# features off, but a switched-off feature is still "dormant" to Guideline
# 2.5.19, and the router and console carry the `sudo`, `osascript`, `pfctl` and
# `shell=True` text a reviewer's strings pass reads first. py2app copies the
# whole `netdnsmonitor` package and re-adds it through its detect_dunder_file
# recipe, so `excludes` cannot drop these (measured); they are deleted after the
# build, before signing. Deleting is not hiding: Notes for Review says so.
STORE_OMITTED_MODULES = (
    "updates",  # Direct app updates are never offered in the App Store.
    "cli",
    "cli_console",
    "commands",
    "console",
    "console_window",
    "router",
    "router_window",
    "remediation_editor",
    "remediation_window",
    "headless",
    "fleet_client",
    "fleet_keys",
    "fleet_protocol",
    "fleet_server",
    "fleet_store",
)


def _imported_package_modules(node: ast.AST) -> list[str]:
    """Names of first-party modules one import statement pulls in."""
    if isinstance(node, ast.ImportFrom) and node.module:
        if node.module == "netdnsmonitor":
            return [alias.name for alias in node.names]
        if node.module.startswith("netdnsmonitor."):
            return [node.module.split(".")[1]]
    elif isinstance(node, ast.Import):
        return [
            alias.name.split(".")[1]
            for alias in node.names
            if alias.name.startswith("netdnsmonitor.")
        ]
    return []


def module_nodes(tree):
    """Walk statements executed during import, excluding deferred bodies."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.If) and (
            isinstance(node.test, ast.Name)
            and node.test.id == "TYPE_CHECKING"
            or isinstance(node.test, ast.Attribute)
            and isinstance(node.test.value, ast.Name)
            and node.test.value.id == "typing"
            and node.test.attr == "TYPE_CHECKING"
        ):
            for statement in node.orelse:
                yield statement
                yield from module_nodes(statement)
            continue
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            yield from module_nodes(node)


def module_level_imports_of_omitted(
    package: Path, omitted: Iterable[str] = STORE_OMITTED_MODULES
) -> list[str]:
    """Remaining modules that import an omitted module before any function runs.

    Module-executed compound statements are read; an import inside a function (which the
    store build never reaches) is allowed and one at the top of a file (which
    would raise ImportError at launch) is not.
    """
    omitted = set(omitted)
    problems = []
    for source in sorted(package.glob("*.py")):
        if source.stem in omitted:
            continue
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in module_nodes(tree):
            for name in _imported_package_modules(node):
                if name in omitted:
                    problems.append(f"{source.name}:{node.lineno} -> {name}")
    return problems


def prune_store_bundle(app: Path, omitted: Iterable[str] = STORE_OMITTED_MODULES) -> list[str]:
    """Delete the omitted modules (source and every cached bytecode) from the bundle.

    Returns the bundle-relative paths removed. Raises SystemExit when a module
    that stays would still import one of them at module level.
    """
    omitted = tuple(omitted)
    libs = sorted((app / "Contents" / "Resources" / "lib").glob("python3.*/netdnsmonitor"))
    if len(libs) != 1:
        raise SystemExit(f"expected one bundled netdnsmonitor package, found {libs}")
    package = libs[0]
    removed = []
    for name in omitted:
        candidates = [package / f"{name}.py", *(package / "__pycache__").glob(f"{name}.*.pyc")]
        for path in candidates:
            if path.exists():
                path.unlink()
                removed.append(str(path.relative_to(app)))
    # py2app copies the source tree's __pycache__ whole, so a bundle for 3.14
    # also carried the checkout's 3.13 bytecode: never loaded, and a second copy
    # of every first-party module for a strings pass to read.
    running = "cpython-" + package.parent.name.removeprefix("python").replace(".", "")
    for path in (package / "__pycache__").glob("*.pyc"):
        if f".{running}." not in path.name:
            path.unlink()
            removed.append(str(path.relative_to(app)))
    problems = module_level_imports_of_omitted(package, omitted)
    if problems:
        raise SystemExit(
            "omitted modules are still imported at module level:\n  " + "\n  ".join(problems)
        )
    return removed


def omitted_modules_present(app: Path, omitted: Iterable[str] = STORE_OMITTED_MODULES) -> list[str]:
    """Omitted modules still on disk anywhere under the bundle's package directory."""
    found = []
    for package in (app / "Contents" / "Resources" / "lib").glob("python3.*/netdnsmonitor"):
        for name in omitted:
            found += [
                str(path.relative_to(app))
                for path in [
                    package / f"{name}.py",
                    *(package / "__pycache__").glob(f"{name}.*.pyc"),
                ]
                if path.exists()
            ]
    return found


# Valid reason codes per required-reason API category (Apple's
# NSPrivacyAccessedAPIType page; the codes TN3181 checks against).
PRIVACY_API_REASONS = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": {"DDA9.1", "C617.1", "3B52.1", "0A2A.1"},
    "NSPrivacyAccessedAPICategorySystemBootTime": {"35F9.1", "8FFB.1", "3D61.1"},
    "NSPrivacyAccessedAPICategoryDiskSpace": {"85F4.1", "E174.1", "7D9E.1", "B728.1"},
    "NSPrivacyAccessedAPICategoryActiveKeyboards": {"3EC4.1", "54BD.1"},
    "NSPrivacyAccessedAPICategoryUserDefaults": {"CA92.1", "1C8F.1", "C56D.1", "AC6B.1"},
}


def privacy_manifest_problems(manifest: Mapping) -> list[str]:
    """Why App Store Connect would call this PrivacyInfo.xcprivacy invalid (TN3181).

    Mirrors the invalid cases TN3181 lists, so the build fails before upload with
    ITMS-91056 spelled out. `plutil -lint` (run by the build) checks only that the
    file is a property list.
    """
    problems = []
    tracking = manifest.get("NSPrivacyTracking")
    if not isinstance(tracking, bool):
        problems.append("NSPrivacyTracking must be a Boolean")
    domains = manifest.get("NSPrivacyTrackingDomains", [])
    if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
        problems.append("NSPrivacyTrackingDomains must be an array of strings")
    elif tracking is True and not domains:
        problems.append("NSPrivacyTracking is true but NSPrivacyTrackingDomains is empty")
    elif tracking is False and domains:
        problems.append("NSPrivacyTracking is false but NSPrivacyTrackingDomains is not empty")
    collected = manifest.get("NSPrivacyCollectedDataTypes")
    if not isinstance(collected, list):
        problems.append("NSPrivacyCollectedDataTypes must be an array")
    else:
        for entry in collected:
            keys = (
                "NSPrivacyCollectedDataType",
                "NSPrivacyCollectedDataTypeLinked",
                "NSPrivacyCollectedDataTypeTracking",
                "NSPrivacyCollectedDataTypePurposes",
            )
            if not isinstance(entry, dict) or any(key not in entry for key in keys):
                problems.append(f"NSPrivacyCollectedDataTypes entry lacks one of {', '.join(keys)}")
    if "NSPrivacyAccessedAPITypes" in manifest:
        api_types = manifest["NSPrivacyAccessedAPITypes"]
        if not isinstance(api_types, list) or not api_types:
            problems.append("NSPrivacyAccessedAPITypes must be absent or a non-empty array")
            api_types = []
        for entry in api_types:
            category = entry.get("NSPrivacyAccessedAPIType") if isinstance(entry, dict) else None
            reasons = (
                entry.get("NSPrivacyAccessedAPITypeReasons") if isinstance(entry, dict) else None
            )
            if category not in PRIVACY_API_REASONS:
                problems.append(f"unknown NSPrivacyAccessedAPIType {category!r}")
            elif not isinstance(reasons, list) or not reasons:
                problems.append(f"{category} has no NSPrivacyAccessedAPITypeReasons")
            else:
                bad = sorted(set(map(str, reasons)) - PRIVACY_API_REASONS[category])
                if bad:
                    problems.append(f"{category} has reason codes it does not define: {bad}")
    return problems


def privacy_policy_problem(url: str, mode: str) -> str | None:
    """Why this URL cannot ship, or None.

    Guideline 5.1.1(i) requires the policy link in App Store Connect and inside
    the app, so a release build without one would be rejected after upload.
    """
    if not url:
        return "a release build needs --privacy-policy-url" if mode == "release" else None
    if not re.fullmatch(r"https://[^\s/$.?#][^\s]*", url):
        return f"privacy policy URL must be an https:// URL, got {url!r}"
    if "<" in url or "PLACEHOLDER" in url.upper():
        return "privacy policy URL still contains a placeholder"
    return None


# Keys App Store Connect or the OS reads from the main Info.plist. The first
# five are what validation rejects an upload for; the last is what macOS 15+
# shows in the local-network permission prompt (TN3179), which LAN peer discovery
# and a user-added local monitor target trigger.
REQUIRED_PLIST_KEYS = (
    "CFBundleIdentifier",
    "CFBundleShortVersionString",
    "CFBundleVersion",
    "LSApplicationCategoryType",
    "LSMinimumSystemVersion",
    "NSLocalNetworkUsageDescription",
)


def missing_plist_keys(info: Mapping, required: Sequence[str] = REQUIRED_PLIST_KEYS) -> list[str]:
    """Required Info.plist keys that are absent or empty, in `required` order."""
    return [key for key in required if not info.get(key)]


def icns_types(data: bytes) -> set[str]:
    """Element types in an ICNS container: 'icns', total length, then (type, length) chunks."""
    if len(data) < 8 or data[:4] != b"icns":
        raise ValueError("not an ICNS file")
    total = int.from_bytes(data[4:8], "big")
    if total != len(data):
        raise ValueError("corrupt ICNS container length")
    types: set[str] = set()
    offset = 8
    while offset + 8 <= min(total, len(data)):
        kind = data[offset : offset + 4].decode("ascii", "replace")
        length = int.from_bytes(data[offset + 4 : offset + 8], "big")
        if length < 8 or offset + length > total:
            raise ValueError(f"corrupt ICNS element {kind!r}")
        types.add(kind)
        offset += length
    if offset != total:
        raise ValueError("corrupt ICNS trailing bytes")
    return types


def icon_problem(path: Path, read=lambda p: Path(p).read_bytes()) -> str | None:
    """Why `--icon` cannot ship, or None."""
    if path.suffix != ".icns":
        return f"--icon must be an .icns file, got {path.name!r}"
    try:
        types = icns_types(read(path))
    except (OSError, ValueError) as exc:
        return f"{path}: {exc}"
    missing = sorted(ICNS_REQUIRED_TYPES - types)
    if missing:
        return f"{path} lacks the 512x512 sizes App Store Connect requires ({', '.join(missing)})"
    return None


def probe_identifier(bundle_id: str) -> str:
    return f"{bundle_id}.sandbox-probe"


def embedded_info_plist(identifier: str, app_info: dict) -> dict:
    """The app's Info.plist with the probe's own identity.

    The py2app launcher reads PyRuntimeLocations and friends from whatever
    NSBundle.mainBundle reports, and an embedded __info_plist becomes that
    dictionary for a bare executable. A minimal plist therefore starts the
    sandbox and then fails to find Python.
    """
    info = dict(app_info)
    info.update(
        {
            "CFBundleIdentifier": identifier,
            "CFBundleName": PROBE_NAME,
            "CFBundleExecutable": PROBE_NAME,
        }
    )
    return info


def scan_bytes_for(data: bytes, needle: bytes = FORBIDDEN_STRING) -> bool:
    return needle in data


def upload_commands(pkg: Path) -> list[str]:
    return [
        f'xcrun altool --validate-app "{pkg}" --api-key <KEY_ID> --api-issuer <ISSUER_ID>',
        f'xcrun altool --upload-package "{pkg}" --api-key <KEY_ID> --api-issuer <ISSUER_ID> --wait',
    ]


# --- side-effecting steps ---------------------------------------------------


def failure_message(cmd: Sequence[str], error: subprocess.CalledProcessError) -> str:
    """A build failure that says what the tool said, not just a traceback."""
    detail = error.stderr or b""
    if isinstance(detail, bytes):
        detail = detail.decode("utf-8", "replace")
    tool = str(cmd[0]) if cmd else "command"
    return f"{tool} exited {error.returncode}: {detail.strip() or '(no stderr captured)'}"


def run(cmd: Sequence[str], **kwargs) -> subprocess.CompletedProcess:
    print("+", " ".join(str(c) for c in cmd), flush=True)
    try:
        return subprocess.run([str(c) for c in cmd], check=True, **kwargs)
    except subprocess.CalledProcessError as error:
        raise SystemExit(failure_message(cmd, error)) from error


def capture(cmd: Sequence[str]) -> str:
    try:
        return subprocess.run(
            [str(c) for c in cmd], check=True, capture_output=True, text=True
        ).stdout
    except subprocess.CalledProcessError as error:
        raise SystemExit(failure_message(cmd, error)) from error


def is_macho(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(4) in MACHO_MAGICS
    except OSError:
        return False


def macho_files(app: Path) -> list[Path]:
    found = []
    for root, _dirs, files in os.walk(app):
        for name in files:
            path = Path(root) / name
            if not path.is_symlink() and path.is_file() and is_macho(path):
                found.append(path)
    return found


def py2app_build(args, dist: Path, bdist: Path, icon: Path | None) -> Path:
    env = dict(os.environ)
    env.update(
        {
            "NETDNS_BUILD": "appstore",
            "NETDNS_BUNDLE_ID": args.bundle_id,
            "NETDNS_VERSION": args.version,
            "NETDNS_BUILD_NUMBER": args.build_number,
            "NETDNS_COPYRIGHT": args.copyright,
            "NETDNS_WITH_PROBE": "1" if getattr(args, "with_probe", False) else "0",
            "NETDNS_PRIVACY_POLICY_URL": args.privacy_policy_url or "",
        }
    )
    if icon is not None:
        env["NETDNS_ICON"] = str(icon)
    run(
        [sys.executable, "setup.py", "py2app", "--dist-dir", dist, "--bdist-base", bdist],
        cwd=REPO,
        env=env,
    )
    app = dist / f"{APP_NAME}.app"
    if not app.is_dir():
        raise SystemExit(f"py2app did not produce {app}")
    return app


def rebuild_launchers(app: Path, min_version: str) -> None:
    import py2app.apptemplate

    source = Path(py2app.apptemplate.__file__).parent / "src" / "main.c"
    info = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
    macos = app / "Contents" / "MacOS"
    main = macos / info["CFBundleExecutable"]
    # py2app on a framework Python bundles Python.framework; on a standalone
    # (non-framework) Python it bundles Frameworks/libpython3.X.dylib instead.
    frameworks = app / "Contents" / "Frameworks"
    python_binary = next(
        iter(
            [
                *frameworks.glob("Python.framework/Versions/*/Python"),
                *frameworks.glob("libpython3.*.dylib"),
            ]
        )
    )
    archs = capture(["lipo", "-archs", python_binary]).split()
    arch_flags = [flag for arch in archs for flag in ("-arch", arch)]
    targets = [(main, [], None)]
    probe = macos / PROBE_NAME
    if probe.exists():
        targets.append(
            (probe, ["-DPY2APP_SECONDARY"], probe_identifier(info["CFBundleIdentifier"]))
        )
    for target, defines, embedded_identifier in targets:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "stub"
            if embedded_identifier:
                # A sandboxed executable outside the main bundle slot has no
                # Info.plist of its own, and secinit kills it at launch:
                # "Info.plist from code signature information has no value for
                # kCFBundleIdentifierKey". Linking one into __TEXT,__info_plist
                # gives the signature a bundle identifier to build a container
                # from. Only the probe needs this; `python` uses `inherit`.
                embedded = Path(tmp) / "Info.plist"
                embedded.write_bytes(plistlib.dumps(embedded_info_plist(embedded_identifier, info)))
                defines = [*defines, "-sectcreate", "__TEXT", "__info_plist", str(embedded)]
            run(
                [
                    "xcrun",
                    "--sdk",
                    "macosx",
                    "clang",
                    "-Os",
                    *arch_flags,
                    f"-mmacosx-version-min={min_version}",
                    "-w",
                    *defines,
                    "-o",
                    out,
                    source,
                    "-framework",
                    "Cocoa",
                ],
                env={**os.environ, "MACOSX_DEPLOYMENT_TARGET": min_version},
            )
            mode = target.stat().st_mode
            shutil.copyfile(out, target)
            os.chmod(target, mode)


def patch_stdlib_zip(app: Path) -> list[str]:
    """Replace urllib/parse.pyc in the bundled stdlib zip; return remaining hits."""
    zips = list((app / "Contents" / "Resources" / "lib").glob("python3*.zip"))
    if len(zips) != 1:
        raise SystemExit(f"expected one bundled stdlib zip, found {zips}")
    stdlib_zip = zips[0]
    bundled = stdlib_zip.stem.replace("python", "")
    running = f"{sys.version_info.major}{sys.version_info.minor}"
    if bundled != running:
        raise SystemExit(
            f"bundled Python is {bundled} but this build runs {running}; the patched "
            "bytecode would not load. Run the build with the same interpreter py2app bundled."
        )
    import sysconfig

    source_path = Path(sysconfig.get_paths()["stdlib"]) / "urllib" / "parse.py"
    patched_source = remove_itms_services(source_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        src = tmp / "parse.py"
        src.write_text(patched_source, encoding="utf-8")
        pyc = tmp / "parse.pyc"
        py_compile.compile(str(src), cfile=str(pyc), dfile="urllib/parse.py", doraise=True)
        rebuilt = tmp / stdlib_zip.name
        with zipfile.ZipFile(stdlib_zip) as old, zipfile.ZipFile(rebuilt, "w") as new:
            for item in old.infolist():
                data = pyc.read_bytes() if item.filename == "urllib/parse.pyc" else old.read(item)
                new.writestr(item, data)
        shutil.copyfile(rebuilt, stdlib_zip)
    return find_forbidden_string(app)


def find_forbidden_string(app: Path) -> list[str]:
    hits = []
    for root, _dirs, files in os.walk(app):
        for name in files:
            path = Path(root) / name
            if path.is_symlink():
                continue
            if path.suffix == ".zip":
                with zipfile.ZipFile(path) as archive:
                    hits += [
                        f"{path}!{member}"
                        for member in archive.namelist()
                        if scan_bytes_for(archive.read(member))
                    ]
            elif scan_bytes_for(path.read_bytes()):
                hits.append(str(path))
    return hits


IMPORT_SMOKE_TEST = """
import sys
import netdnsmonitor.app
from netdnsmonitor import distribution
omitted = {omitted!r}
loaded = sorted(m for m in omitted if "netdnsmonitor." + m in sys.modules)
assert not loaded, "omitted modules were imported: " + ", ".join(loaded)
assert netdnsmonitor.app.__file__.startswith({root!r}), netdnsmonitor.app.__file__
from netdnsmonitor.anthropic_escalator import default_client
default_client(api_key="x")
import ssl
ssl.create_default_context()
caps = distribution.detect({{"NETDNS_DISTRIBUTION": "appstore"}})
assert not (caps.shell_console or caps.router), caps
print("import ok:", netdnsmonitor.app.__file__)
"""


def import_smoke_test(app: Path, omitted: Iterable[str] = STORE_OMITTED_MODULES) -> None:
    """Import the pruned bundle's app module with the bundle's own interpreter.

    Uses `Contents/MacOS/python` because the extension modules link
    `@executable_path/../Frameworks/libssl.3.dylib`, which only resolves for an
    executable inside the bundle. Runs before signing, with bytecode writing off
    (a `.pyc` written now would be unsealed content inside the signed app). It
    proves the pruned bundle imports and that nothing it still needs was
    deleted; it does not start the GUI.
    """
    interpreter = app / "Contents" / "MacOS" / "python"
    lib = next((app / "Contents" / "Resources" / "lib").glob("python3.*"))
    paths = [str(z) for z in sorted(lib.parent.glob("python3*.zip"))]
    paths += [str(lib), str(lib / "lib-dynload")]
    code = IMPORT_SMOKE_TEST.format(omitted=list(omitted), root=str(lib))
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [str(interpreter), "-S", "-B", "-c", code],
            cwd=tmp,
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ.get("PATH", ""),
                "HOME": tmp,
                "PYTHONPATH": os.pathsep.join(paths),
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
    if result.returncode != 0:
        raise SystemExit(
            "the pruned bundle does not import:\n"
            + (result.stderr.strip() or result.stdout.strip() or "(no output)")
        )
    print(result.stdout.strip())


def check_privacy_manifests(app: Path) -> None:
    """Every PrivacyInfo.xcprivacy in the bundle must lint and satisfy TN3181; the app's must exist."""
    manifests = sorted(app.rglob("PrivacyInfo.xcprivacy"))
    top = app / "Contents" / "Resources" / "PrivacyInfo.xcprivacy"
    if top not in manifests:
        raise SystemExit(f"{top} is missing; setup.py installs it from packaging/appstore")
    for manifest in manifests:
        run(["plutil", "-lint", manifest])
        problems = privacy_manifest_problems(plistlib.loads(manifest.read_bytes()))
        if problems:
            raise SystemExit(
                f"ITMS-91056 would reject {manifest.relative_to(app)}:\n  " + "\n  ".join(problems)
            )


def strip_external_rpaths(app: Path, binaries: Iterable[Path]) -> int:
    """Delete every rpath that points outside the bundle; return how many.

    Runs before signing, because install_name_tool invalidates signatures.
    """
    removed = 0
    for binary in binaries:
        for rpath in dict.fromkeys(external_rpaths(parse_rpaths(capture(["otool", "-l", binary])))):
            run(["install_name_tool", "-delete_rpath", rpath, binary])
            removed += 1
    return removed


def otool_slices(output: str) -> dict[str, str]:
    """Keep universal-binary load commands in their architecture namespace."""
    slices: dict[str, list[str]] = {}
    arch = ""
    for line in output.splitlines():
        match = re.search(r"\(architecture ([^)]+)\):$", line)
        if match:
            arch = match.group(1)
        slices.setdefault(arch, []).append(line)
    return {arch: "\n".join(lines) for arch, lines in slices.items()}


def check_linkage(app: Path, binaries: Iterable[Path]) -> list[str]:
    problems = []
    for binary in binaries:
        libraries = otool_slices(capture(["otool", "-L", binary]))
        loads = otool_slices(capture(["otool", "-l", binary]))
        identities = otool_slices(capture(["otool", "-D", binary]))
        for arch, output in libraries.items():
            names = parse_otool_libraries(output)
            rpaths = parse_rpaths(loads.get(arch, ""))
            id_output = identities.get(arch, "").splitlines()
            own = id_output[-1].strip() if len(id_output) > 1 else ""
            where = str(binary.relative_to(app)) + (f" ({arch})" if arch else "")
            for rpath in external_rpaths(rpaths):
                problems.append(f"{where} searches {rpath}")
            for name in names:
                if name == own:
                    continue
                if name.startswith("@rpath/"):
                    if resolve_rpath_library(binary, name, rpaths, app) is None:
                        problems.append(f"{where} links {name}, which no bundle rpath resolves")
                elif name.startswith(BUNDLE_RELATIVE_RPATH_PREFIXES):
                    if resolve_direct_library(binary, name, app) is None:
                        problems.append(
                            f"{where} links {name}, which is missing or outside the bundle"
                        )
                elif name in disallowed_libraries([name]):
                    problems.append(f"{where} links {name}")
    return problems


def highest_minos(binaries: Iterable[Path]) -> tuple[int, ...]:
    best: tuple[int, ...] = (11, 0)
    for binary in binaries:
        for minos in parse_minos(capture(["vtool", "-show-build", binary])):
            best = max(best, minos)
    return best


def set_info_plist(app: Path, updates: dict) -> None:
    path = app / "Contents" / "Info.plist"
    info = plistlib.loads(path.read_bytes())
    info.update(updates)
    path.write_bytes(plistlib.dumps(info))


def profile_application_identifier(profile: Path) -> str:
    cmd = ["security", "cms", "-D", "-i", str(profile)]
    try:
        decoded = subprocess.run(cmd, check=True, capture_output=True).stdout
    except subprocess.CalledProcessError as error:
        raise SystemExit(failure_message(cmd, error)) from error
    data = plistlib.loads(decoded)
    ents = data.get("Entitlements", {})
    return ents.get("com.apple.application-identifier") or ents.get("application-identifier", "")


def codesign_args(
    kind: str,
    path: Path,
    bundle_id: str,
    app_entitlements: Path,
    helper_entitlements: Path,
) -> tuple[Path | None, str | None]:
    """(entitlements file, identifier) for one sign_plan entry.

    Libraries and frameworks carry no entitlements; the probe helper gets the
    app's (it must run sandboxed with the same grants) under its own identifier.
    """
    if kind == "helper" and path.name == PROBE_NAME:
        return app_entitlements, probe_identifier(bundle_id)
    if kind == "helper":
        return helper_entitlements, None
    if kind == "app":
        return app_entitlements, None
    return None, None


def version_problem(value: str, label: str) -> str | None:
    """App Store Connect accepts one to three dot-separated integers."""
    if not re.fullmatch(r"\d+(\.\d+){0,2}", value or ""):
        return f"{label} must be 1-3 dot-separated integers, got {value!r}"
    return None


def release_input_problem(args) -> str | None:
    """Release inputs that would otherwise fail only after the py2app build."""
    if not args.bundle_id:
        return "a release build needs an explicit --bundle-id (no default is registered)"
    for value, label in ((args.version, "--version"), (args.build_number, "--build-number")):
        problem = version_problem(value, label)
        if problem:
            return problem
    return None


def profile_problem(found: str, team_id: str, bundle_id: str) -> str | None:
    expected = f"{team_id}.{bundle_id}"
    if found != expected:
        return f"provisioning profile is for {found!r}, this build is {expected!r}"
    return None


def codesign(
    path: Path, identity: str, entitlements_file: Path | None, identifier: str | None = None
) -> None:
    cmd = ["codesign", "--force", "--sign", identity]
    if identity != "-":
        # The store rejects a signature with no secure timestamp; an ad-hoc
        # identity cannot take one.
        cmd.append("--timestamp")
    if identifier:
        cmd += ["--identifier", identifier]
    if entitlements_file is not None:
        cmd += ["--entitlements", entitlements_file]
    run([*cmd, path])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("adhoc", "release"):
        p = sub.add_parser(name)
        p.add_argument("--bundle-id", default=None)
        p.add_argument("--version", default="1.0")
        p.add_argument("--build-number", default="1")
        p.add_argument("--copyright", default="")
        p.add_argument("--declare-exempt-encryption", action="store_true")
        p.add_argument(
            "--icon",
            type=Path,
            default=None,
            help="an .icns to ship instead of the one make_icon.py draws",
        )
        p.add_argument(
            "--privacy-policy-url",
            default="",
            help="public https URL of the hosted privacy policy (required for release)",
        )
        if name == "adhoc":
            p.add_argument("--with-probe", action="store_true")
        else:
            p.add_argument("--team-id", required=True)
            p.add_argument("--app-identity", required=True)
            p.add_argument("--installer-identity", required=True)
            p.add_argument("--profile", required=True, type=Path)
    args = parser.parse_args(argv)

    if sys.platform != "darwin":
        raise SystemExit("App Store builds need macOS and Xcode")
    # Only an ad-hoc build may fall back to a default; release demands --bundle-id.
    if args.mode == "adhoc" and not args.bundle_id:
        args.bundle_id = DEFAULT_BUNDLE_ID
    problem = privacy_policy_problem(args.privacy_policy_url, args.mode)
    if problem:
        raise SystemExit(problem)
    team_id = getattr(args, "team_id", None)
    if args.mode == "release":
        problem = release_input_problem(args)
        if problem:
            raise SystemExit(problem)
        # Fail on a bad team id or a mismatched profile before the slow build.
        try:
            entitlements({}, team_id, args.bundle_id)
        except ValueError as error:
            raise SystemExit(str(error)) from error
        problem = profile_problem(
            profile_application_identifier(args.profile), team_id, args.bundle_id
        )
        if problem:
            raise SystemExit(problem)

    with build_lock(args.mode):
        return build_output(args, team_id)


def build_output(args: argparse.Namespace, team_id: str | None) -> int:
    out = BUILD_ROOT / args.mode
    if out.exists():
        shutil.rmtree(out)
    dist, bdist = out / "dist", out / "py2app"

    icon = out / "AppIcon.icns"
    out.mkdir(parents=True)
    if args.icon is not None:
        problem = icon_problem(args.icon)
        if problem:
            raise SystemExit(problem)
        shutil.copyfile(args.icon, icon)
    else:
        # The icon is drawn in code (make_icon.py) so the repo carries no binary
        # asset; --icon exists for a hand-made replacement.
        run([sys.executable, REPO / "scripts" / "appstore" / "make_icon.py", icon])

    app = py2app_build(args, dist, bdist, icon)
    info = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
    main_executable = app / "Contents" / "MacOS" / info["CFBundleExecutable"]

    if args.mode == "release" and (app / "Contents" / "MacOS" / PROBE_NAME).exists():
        raise SystemExit("refusing to package a bundle that contains the sandbox probe")

    min_os = minimum_system_version(highest_minos(macho_files(app)))
    rebuild_launchers(app, min_os)

    remaining = patch_stdlib_zip(app)
    if remaining:
        raise SystemExit("itms-services is still present in:\n  " + "\n  ".join(remaining))

    pruned = prune_store_bundle(app)
    print(f"removed {len(pruned)} file(s) of modules this edition never runs")
    leftovers = omitted_modules_present(app)
    if leftovers:
        raise SystemExit("omitted modules are still in the bundle:\n  " + "\n  ".join(leftovers))
    import_smoke_test(app)

    binaries = macho_files(app)
    removed = strip_external_rpaths(app, binaries)
    print(f"removed {removed} rpath(s) pointing outside the bundle")
    problems = check_linkage(app, binaries)
    if problems:
        raise SystemExit("libraries outside the bundle or the OS:\n  " + "\n  ".join(problems))

    min_os = minimum_system_version(highest_minos(binaries))
    plist_updates = {"LSMinimumSystemVersion": min_os}
    if args.declare_exempt_encryption:
        plist_updates["ITSAppUsesNonExemptEncryption"] = False
    set_info_plist(app, plist_updates)
    missing = missing_plist_keys(plistlib.loads((app / "Contents" / "Info.plist").read_bytes()))
    if missing:
        raise SystemExit("Info.plist is missing required keys: " + ", ".join(missing))
    check_privacy_manifests(app)

    base = plistlib.loads((PACKAGING / "entitlements.plist").read_bytes())
    app_entitlements = out / "app.entitlements"
    app_entitlements.write_bytes(plistlib.dumps(entitlements(base, team_id, args.bundle_id)))
    helper_entitlements = PACKAGING / "entitlements-helper.plist"

    if args.mode == "release":
        shutil.copyfile(args.profile, app / "Contents" / "embedded.provisionprofile")
        identity = args.app_identity
    else:
        identity = "-"

    run(["xattr", "-cr", app])

    for path, kind in sign_plan(app, binaries, main_executable):
        ents, identifier = codesign_args(
            kind, path, args.bundle_id, app_entitlements, helper_entitlements
        )
        codesign(path, identity, ents, identifier)

    run(["codesign", "--verify", "--strict", "--deep", "--verbose=2", app])
    run(["codesign", "--display", "--entitlements", "-", "--xml", app])

    print(f"\nApp: {app}\nMinimum macOS: {min_os}")
    if args.mode == "release":
        pkg = out / f"{APP_NAME}-{args.version}-{args.build_number}.pkg"
        run(
            [
                "productbuild",
                "--component",
                app,
                "/Applications",
                "--sign",
                args.installer_identity,
                pkg,
            ]
        )
        run(["pkgutil", "--check-signature", pkg])
        print(f"Package: {pkg}\n\nNext:")
        for line in upload_commands(pkg):
            print(f"  {line}")
    else:
        print("\nAd-hoc build: sandboxed like the store build, not uploadable.")
        if getattr(args, "with_probe", False):
            print(f"Probe: {app / 'Contents' / 'MacOS' / PROBE_NAME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

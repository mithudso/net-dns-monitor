"""Opt-in updates for Developer ID editions, never the App Store or source.

The manifest describes an offer, not an authority to execute code. Check
the signed disk image before mounting, then the copied app against the
installed app's Developer ID, edition and expected release. Exchange the
directories atomically only at quit so lazy imports cannot mix two builds.
"""

import ctypes
import hashlib
import http.client
import json
import os
import platform
import plistlib
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from netdnsmonitor import distribution
from netdnsmonitor.credentials import CredentialStore

HOST = "netdnsmonitor.com"
APP_NAME = "Net-DNS-Monitor.app"
MAX_BYTES = 256 * 1024 * 1024
MAX_NOTES = 4000
VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,2}")
_lock = threading.Lock()


@dataclass(frozen=True)
class UpdateResult:
    status: str
    message: str
    notes: str = ""
    version: str = ""
    build: int = 0
    digest: str = ""


@dataclass(frozen=True)
class Bundle:
    path: Path
    edition: str
    team: str
    version: str
    build: int

    @property
    def identifier(self) -> str:
        return f"com.net-dns-monitor.{self.edition}"


@dataclass
class Pending:
    current: Bundle
    offer: UpdateResult
    folder: tempfile.TemporaryDirectory
    consent: Callable[[], bool] = field(repr=False)

    @property
    def staged(self) -> Path:
        return Path(self.folder.name) / APP_NAME


_pending: Pending | None = None


def _version(value: str) -> tuple[int, ...]:
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise ValueError("invalid version")
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (3 - len(parts))


def _bundle(path: Path) -> Bundle:
    if path.is_symlink() or not path.is_dir():
        raise ValueError("invalid application")
    info = plistlib.loads((path / "Contents/Info.plist").read_bytes())
    edition = info["NDMEdition"]
    team = info["NDMTeamIdentifier"]
    version = info["CFBundleShortVersionString"]
    build = info["CFBundleVersion"]
    _version(version)
    if (
        edition not in {"free", "premium"}
        or not re.fullmatch("[A-Z0-9]{10}", team)
        or not re.fullmatch("[1-9][0-9]{0,8}", build)
        or info["CFBundleIdentifier"] != f"com.net-dns-monitor.{edition}"
    ):
        raise ValueError("invalid direct release")
    return Bundle(path, edition, team, version, int(build))


def _running() -> Bundle | None:
    caps = distribution.detect()
    if caps.is_app_store or not getattr(sys, "frozen", False):
        return None
    from Foundation import NSBundle

    path = Path(NSBundle.mainBundle().bundlePath())
    try:
        current = _bundle(path)
    except (KeyError, TypeError, ValueError, OSError, plistlib.InvalidFileException):
        return None
    if current.edition != ("free" if caps.is_free else "premium"):
        return None
    return current


def is_supported() -> bool:
    return _running() is not None


def _run(*args: str | Path) -> None:
    subprocess.run(args, check=True, capture_output=True, timeout=60)


def verify_signature(
    path: Path, team: str, identifier: str, *, disk: bool = False, run=_run
) -> None:
    """Require the same Apple-issued Developer ID team, plus Gatekeeper approval."""
    requirement = (
        f'=anchor apple generic and identifier "{identifier}" '
        f'and certificate leaf[subject.OU] = "{team}" '
        "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    )
    run("/usr/bin/codesign", "--verify", "--strict", "--deep", "-R", requirement, path)
    target = ("open", "--context", "context:primary-signature") if disk else ("execute",)
    run("/usr/sbin/spctl", "--assess", "--type", *target, path)


def _fetch(
    edition: str, *, output: Path | None = None, key: str = "", connect=http.client.HTTPSConnection
) -> bytes:
    # No redirects or credential-bearing URLs. Only the Premium binary
    # request, never a routine version check, carries proof of purchase.
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    suffix = "/download" if output else ""
    connection = connect(HOST, timeout=20)
    try:
        connection.request("GET", f"/updates/{edition}{suffix}", headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise OSError("update unavailable")
        if output is None:
            body = response.read(32769)
            if len(body) > 32768:
                raise ValueError("oversized update metadata")
            return body
        deadline = time.monotonic() + 300
        digest = hashlib.sha256()
        with output.open("xb") as target:
            while chunk := response.read(1024 * 1024):
                if target.tell() + len(chunk) > MAX_BYTES or time.monotonic() > deadline:
                    raise ValueError("download limit")
                target.write(chunk)
                digest.update(chunk)
        return digest.digest()
    finally:
        connection.close()


def _offer(current: Bundle, body: bytes, macos: str) -> UpdateResult:
    data = json.loads(body)
    if not isinstance(data, dict) or data.get("edition") != current.edition:
        raise ValueError("edition mismatch")
    build, version = data["build"], data["version"]
    notes, digest = data["notes"], data["sha256"]
    if (
        type(build) is not int
        or not 0 < build < 1_000_000_000
        or not isinstance(notes, str)
        or not notes.strip()
        or len(notes) > MAX_NOTES
        or not re.fullmatch("[a-f0-9]{64}", digest)
    ):
        raise ValueError("invalid offer")
    target = _version(version)
    if build <= current.build or target < _version(current.version):
        return UpdateResult("current", "No newer release is available.", version=current.version)
    if _version(macos) < _version(data["minimum_macos"]):
        return UpdateResult(
            "disabled", f"This update requires macOS {data['minimum_macos']} or later."
        )
    return UpdateResult(
        "available",
        f"Version {version} (build {build}) is available.",
        notes,
        version,
        build,
        digest,
    )


def _validate_candidate(pending: Pending, verify=verify_signature) -> None:
    old = pending.current
    target = _bundle(pending.staged)
    if (
        _bundle(old.path) != old
        or target.edition != old.edition
        or target.team != old.team
        or target.build != pending.offer.build
        or target.version != pending.offer.version
        or target.build <= old.build
        or _version(target.version) < _version(old.version)
    ):
        raise ValueError("installed or offered release changed")
    verify(pending.staged, old.team, old.identifier)


def copy_image_contents(image: Path, destination: Path, run=_run) -> None:
    mount = image.parent / "volume"
    mount.mkdir()
    run(
        "/usr/bin/hdiutil",
        "attach",
        "-readonly",
        "-nobrowse",
        "-noautoopen",
        "-mountpoint",
        mount,
        image,
    )
    try:
        source = mount / APP_NAME
        if source.is_symlink() or not source.is_dir():
            raise ValueError("missing app in update")
        run("/usr/bin/ditto", source, destination)
    finally:
        run("/usr/bin/hdiutil", "detach", mount)


def _swap(old: Path, new: Path) -> None:
    # Darwin renamex_np(RENAME_SWAP) leaves the original untouched on failure.
    libc = ctypes.CDLL(None, use_errno=True)
    swap = libc.renamex_np
    swap.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    swap.restype = ctypes.c_int
    if swap(os.fsencode(old), os.fsencode(new), 0x00000002):
        raise OSError(ctypes.get_errno(), "Application exchange failed")


def _failure() -> UpdateResult:
    return UpdateResult(
        "error",
        "Update unavailable or verification failed. Retry later or download from the storefront.",
    )


def apply_pending(*, verify=verify_signature, swap=_swap) -> UpdateResult:
    """Called by the direct app's before_quit callback. Never wait for a download."""
    global _pending
    if not _lock.acquire(blocking=False):
        return UpdateResult("disabled", "The update was still in progress.")
    try:
        pending, _pending = _pending, None
        if pending is None:
            return UpdateResult("disabled", "No update is queued.")
        with pending.folder:
            if not pending.consent():
                return UpdateResult("disabled", "Automatic updates are off.")
            _validate_candidate(pending, verify)
            swap(pending.current.path, pending.staged)
            return UpdateResult("installed", "Update installed.", version=pending.offer.version)
    except Exception:  # noqa: BLE001 - a failure must never prevent the app from quitting
        return _failure()
    finally:
        _lock.release()


def check_for_updates(
    *,
    automatic: bool = False,
    install: bool = False,
    expected: UpdateResult | None = None,
    consent: Callable[[], bool] = lambda: False,
    running=_running,
    fetch=_fetch,
    verify=verify_signature,
    copy_image=copy_image_contents,
    order_key=lambda: CredentialStore().get("NETDNS_PREMIUM_ORDER_KEY"),
    macos=lambda: platform.mac_ver()[0],
) -> UpdateResult:
    """Run off the UI thread. Fetch the exact reviewed offer or honor current opt-in."""
    global _pending
    if not _lock.acquire(blocking=False):
        return UpdateResult("disabled", "An update check is already running.")
    try:
        if automatic and not consent():
            return UpdateResult("disabled", "Automatic updates are off.")
        current = running()
        if current is None:
            return UpdateResult("disabled", "Updates require a signed direct download.")
        if _pending is not None:
            return UpdateResult("ready", "Quit and reopen the app to finish the pending update.")
        verify(current.path, current.team, current.identifier)
        offer = _offer(current, fetch(current.edition), macos())
        if not install or offer.status != "available":
            return offer
        if not automatic and offer != expected:
            return UpdateResult(
                "error", "The offered update changed. Check again before installing."
            )
        key = ""
        if current.edition == "premium":
            key = (order_key() or "").strip()
            if not re.fullmatch("[0-9a-f]{64}", key):
                return UpdateResult(
                    "error",
                    "Save the Premium order key from your private order link in Credentials before updating.",
                )
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "update.dmg"
            if fetch(current.edition, output=image, key=key).hex() != offer.digest:
                raise ValueError("release checksum mismatch")
            verify(image, current.team, current.identifier + ".disk", disk=True)
            folder = tempfile.TemporaryDirectory(prefix=".netdns-update-", dir=current.path.parent)
            pending = Pending(current, offer, folder, consent if automatic else lambda: True)
            try:
                copy_image(image, pending.staged)
                _validate_candidate(pending, verify)
                if not pending.consent():
                    folder.cleanup()
                    return UpdateResult("disabled", "Automatic updates are off.")
            except BaseException:
                folder.cleanup()
                raise
            _pending = pending
        return UpdateResult(
            "ready",
            f"Version {offer.version} will install when you quit. Reopen the app to use it.",
            offer.notes,
            offer.version,
            offer.build,
        )
    except Exception:  # noqa: BLE001 - never include response data, URLs or order keys
        return _failure()
    finally:
        _lock.release()

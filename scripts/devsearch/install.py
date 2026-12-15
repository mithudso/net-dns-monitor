"""Install an isolated per-user DevSearch release. Removal keeps all index data."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import plistlib
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

LABEL = "io.local.devsearch"
OWNER = "Managed by devsearch.install v1"
DOMAIN = f"gui/{os.getuid()}"
SERVICE = f"{DOMAIN}/{LABEL}"
HOME = Path.home()
LIB = HOME / ".local/lib/devsearch"
STATE = HOME / ".local/share/devsearch"
CLI = HOME / ".local/bin/devsearch"
PLIST = HOME / "Library/LaunchAgents" / f"{LABEL}.plist"
SOURCE = Path(__file__).resolve().parent
CONSTRAINTS = SOURCE.parents[1] / "constraints.txt"


def source_hash(files: list[Path]) -> str:
    result = hashlib.sha256()
    for file in sorted(files):
        result.update(file.name.encode())
        result.update(file.read_bytes())
    return result.hexdigest()


def prepare(sources: list[Path], release: Path, version: str) -> Path:
    python = release / "bin/python"
    marker = release / ".ready"
    if not marker.exists():
        if release.exists():
            raise FileExistsError(f"Incomplete or unrelated release at {release}")
        subprocess.run(["uv", "venv", "--python", "3.13", release], check=True)
        subprocess.run(
            [
                "uv",
                "pip",
                "install",
                "--python",
                python,
                "-r",
                SOURCE / "requirements.txt",
                "-c",
                CONSTRAINTS,
            ],
            check=True,
        )
        destination = release / "lib/python3.13/site-packages/devsearch"
        destination.mkdir()
        for source in sources:
            (destination / source.name).write_bytes(source.read_bytes())
    subprocess.run(["uv", "pip", "check", "--python", python], check=True)
    loaded = subprocess.check_output(
        [
            python,
            "-I",
            "-B",
            "-c",
            "import AppKit,fastmcp,pathspec,psutil,_watchdog_fsevents,onnxruntime,tokenizers; "
            "from devsearch.service import version;print(version())",
        ],
        text=True,
    ).strip()
    if loaded != version:
        raise RuntimeError("Installed code differs from reviewed source")
    if not marker.exists():
        marker.write_text(version)
    subprocess.run([python, "-I", "-B", "-m", "devsearch.encoder", STATE / "model"], check=True)
    return python


def artifacts(python: Path, root: Path, canary: Path | None) -> dict[Path, bytes]:
    args = [str(python), "-I", "-B", "-m", "devsearch"]
    command = f'#!/bin/sh\n# {OWNER}\nexec {shlex.join(args)} "$@"\n'
    job = args + ["daemon", "--root", str(root)]
    if canary:
        job.extend(["--canary", str(canary)])
    agent = dict(
        Label=LABEL,
        Comment=OWNER,
        ProgramArguments=job,
        RunAtLoad=True,
        KeepAlive=True,
        ProcessType="Background",
        ThrottleInterval=60,
        Nice=10,
        LowPriorityIO=True,
        Umask=0o077,
    )
    return {CLI: command.encode(), PLIST: plistlib.dumps(agent)}


def snapshot() -> dict[Path, bytes | None]:
    old = {}
    for path in (CLI, PLIST):
        if path.is_symlink():
            raise FileExistsError(f"Refusing to replace a link at {path}")
        data = path.read_bytes() if path.exists() else None
        if data is not None:
            if path == PLIST:
                record = plistlib.loads(data)
                ours = record.get("Comment") == OWNER and record.get("Label") == LABEL
            else:
                ours = data.startswith(f"#!/bin/sh\n# {OWNER}\n".encode())
            if not ours:
                raise FileExistsError(f"Unmanaged file at {path}")
        old[path] = data
    return old


def publish(path: Path, data: bytes | None) -> None:
    if data is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), 0o700 if path == CLI else 0o600)
            os.fsync(out.fileno())
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def loaded() -> bool:
    result = subprocess.run(
        ["/bin/launchctl", "print", SERVICE], capture_output=True, text=True, timeout=10
    )
    if result.returncode:
        if result.returncode != 113 and "Could not find service" not in result.stderr:
            raise RuntimeError("Unable to check LaunchAgent ownership")
        return False
    if not any(line.strip() == f"path = {PLIST}" for line in result.stdout.splitlines()):
        raise RuntimeError("Another LaunchAgent owns the DevSearch label")
    return True


def wait_for_writer(version: str, started: float) -> None:
    # Bootstrap can succeed even when the daemon immediately fails.
    deadline = time.monotonic() + 30
    database = (STATE / "catalog.sqlite").as_uri() + "?mode=ro"
    while time.monotonic() < deadline:
        try:
            with closing(sqlite3.connect(database, uri=True, timeout=0.5)) as db:
                info = dict(db.execute("SELECT k,v FROM meta"))
            if (
                info.get("version") == version
                and float(info.get("started", 0)) >= started
                and float(info.get("heartbeat", 0)) >= started
                and (STATE / "query.sock").is_socket()
            ):
                return
        except sqlite3.Error:
            pass
        time.sleep(0.25)
    raise RuntimeError("No new DevSearch heartbeat within 30 seconds")


def unload() -> None:
    # launchd accepts bootout before the label and its writer have both gone.
    # Bootstrap during this interval can fail with EIO, including on rollback.
    subprocess.run(["/bin/launchctl", "bootout", SERVICE], check=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if not loaded():
            try:
                with (STATE / "writer.lock").open("r") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except FileNotFoundError:
                return
            except BlockingIOError:
                pass
        time.sleep(0.1)
    raise RuntimeError("Previous DevSearch job has not released its label and writer lock")


def bootstrap(expected: dict[Path, bytes | None], *, replacing: bool) -> None:
    # The retiring label can briefly remain reserved even after print loses it.
    deadline = time.monotonic() + 10
    while True:
        if snapshot() != expected or loaded():
            raise RuntimeError("DevSearch targets changed before bootstrap")
        try:
            subprocess.run(["/bin/launchctl", "bootstrap", DOMAIN, PLIST], check=True)
            return
        except subprocess.CalledProcessError as exc:
            if not replacing or exc.returncode != 5 or time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


def activate(files: dict[Path, bytes], version: str, old: dict[Path, bytes | None]) -> None:
    if snapshot() != old:
        raise RuntimeError("Installer targets changed while preparing release")
    active = loaded()
    if active and not old[PLIST]:
        raise RuntimeError("Cannot restore an active job without its original plist")
    expected = old.copy()
    registered = False
    if active:
        unload()
    try:
        if snapshot() != old or loaded():
            raise RuntimeError("DevSearch ownership changed during unload")
        for path in old:
            publish(path, files.get(path))
            expected[path] = files.get(path)
        if files:
            started = time.time()
            bootstrap(expected, replacing=active)
            registered = True
            wait_for_writer(version, started)
    except BaseException as exc:
        if snapshot() != expected:
            raise RuntimeError(
                "DevSearch targets changed during activation, rollback stopped"
            ) from exc
        if loaded():
            if not registered:
                raise RuntimeError(
                    "Another job acquired the DevSearch label, rollback stopped"
                ) from exc
            unload()
        if snapshot() != expected:
            raise RuntimeError("DevSearch targets changed during rollback") from exc
        for path, data in old.items():
            publish(path, data)
        if active:
            bootstrap(old, replacing=True)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--canary", type=Path)
    mode.add_argument("--all", action="store_true")
    mode.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    if args.uninstall and args.root:
        parser.error("Omit --root for removal")
    if not args.uninstall:
        if not args.root:
            parser.error("--root is required")
        root = args.root.expanduser().resolve(strict=True)
        canary = args.canary.expanduser().resolve(strict=True) if args.canary else None
        if (
            not root.is_dir()
            or STATE.resolve().is_relative_to(root)
            or LIB.resolve().is_relative_to(root)
        ):
            parser.error("Select a directory outside the service state and releases")
        if canary and (not canary.is_dir() or canary == root or not canary.is_relative_to(root)):
            parser.error("Canary must be a directory strictly inside the root")
    sources = [p for p in SOURCE.glob("*.py") if not p.name.startswith("test_")]
    version = source_hash(sources)
    release = LIB / source_hash([*sources, *SOURCE.glob("*requirements.txt"), CONSTRAINTS])
    if args.dry_run:
        snapshot()
        print("Remove" if args.uninstall else f"Install {release}", CLI, PLIST, sep="\n")
        return
    if sys.platform != "darwin" or os.getuid() == 0:
        parser.error("Run from a macOS user account")
    os.umask(0o077)
    LIB.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (LIB / "installer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = snapshot()
        files = {}
        if not args.uninstall:
            python = prepare(sources, release, version)
            files = artifacts(python, root, canary)
        activate(files, version, old)
        print(f"DevSearch active {version}" if files else "DevSearch removed. Local data retained.")


if __name__ == "__main__":
    main()

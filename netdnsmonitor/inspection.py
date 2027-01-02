"""Local-only, read-only installation checks and dashboard guidance."""

import os
import plistlib
import sys
import time
from pathlib import Path

_EDITION = {
    "com.net-dns-monitor.app": "App Store",
    "com.mitchhudson.netdnsmonitor": "Store build",
    "com.net-dns-monitor.premium": "Premium",
    "com.net-dns-monitor.free": "Free",
}


def _metadata(path):
    try:
        # A missing or broken file is inconclusive. Never display arbitrary plist contents.
        if path.is_file() and path.stat().st_size <= 1024 * 1024:
            with path.open("rb") as stream:
                value = plistlib.load(stream)
            if isinstance(value, dict):
                return value
    except (OSError, ValueError, TypeError, OverflowError, plistlib.InvalidFileException):
        pass
    return {}


def _version(info):
    def number(key):
        value = str(info.get(key, ""))
        return value if 0 < len(value) < 24 and value.replace(".", "").isdigit() else "?"

    return f"{number('CFBundleShortVersionString')} (build {number('CFBundleVersion')})"


def installation_report(bundle, binary, info, edition, store, jobs, flag, roots, active_label):
    """Inspect known local locations. No process launch, fixes or access to config."""
    lines = [f"Running · {edition} {_version(info)}", str(bundle or binary)]
    if store:
        return "\n".join(lines + ["The sandbox limits this check to the running app."])
    found = []
    for label, path in jobs:
        if not path.exists():
            continue
        agent = _metadata(path)
        args = agent.get("ProgramArguments")
        service = label == jobs[1][0]
        name = "Supervisor" if service else "Start at Login"
        if service and not flag.is_file():
            lines.append("Supervisor · disabled")
            continue
        keep = agent.get("KeepAlive")
        if (
            agent.get("Label") != label
            or not isinstance(args, list)
            or not args
            or not isinstance(args[0], str)
            or not os.path.isabs(args[0])
            or (
                service
                and (not isinstance(keep, dict) or keep.get("PathState") != {str(flag): True})
            )
            or (not service and agent.get("RunAtLoad") is not True)
        ):
            lines.append(f"{name} · check configuration")
            continue
        found.append(label)
        try:
            matches = os.path.samefile(binary, args[0])
        except (OSError, ValueError):
            matches = False
        state = "this executable" if matches else "different or missing executable"
        lines.append(
            f"{name} · configured for {state}"
            + (" · launched this session" if active_label == label else "")
        )
    if len(found) > 1:
        lines.append("Two startup jobs configured. Keep only the intended startup method.")
    if not found:
        lines.append("No enabled startup job verified.")
    seen = {bundle.resolve()} if bundle else set()
    duplicates = []
    for root in roots:
        for candidate in sorted(root.glob("Net-DNS-Monitor*.app")):
            try:
                actual = candidate.resolve()
            except (OSError, RuntimeError):
                continue
            if actual in seen:
                continue
            seen.add(actual)
            details = _metadata(candidate / "Contents/Info.plist")
            identifier = details.get("CFBundleIdentifier")
            if isinstance(identifier, str) and identifier in _EDITION:
                duplicates.append(f"{_EDITION[identifier]} {_version(details)} · {candidate}")
    if duplicates:
        lines += ["Other copies · verify the version before opening one", *duplicates]
    else:
        lines.append("No other matching copies found in the user and system Applications folders.")
    return "\n".join(lines)


def check_installation(caps, jobs, flag):
    from Foundation import NSBundle

    main = NSBundle.mainBundle()
    bundle = Path(main.bundlePath()) if main.bundlePath() else None
    binary = Path(main.executablePath() or sys.executable)
    packaged = bundle and bundle.suffix == ".app"
    edition = "App Store" if caps.is_app_store else "Free" if caps.is_free else "Premium"
    return installation_report(
        bundle if packaged else None,
        binary,
        dict(main.infoDictionary() or {}) if packaged else {},
        edition if packaged else f"Source · {edition} capabilities",
        caps.is_app_store,
        jobs,
        flag,
        (Path.home() / "Applications", Path("/Applications")),
        os.environ.get("XPC_SERVICE_NAME"),
    )


def _change(rows, network, now):
    """Compare only adjacent observations from the same known connection."""
    from netdnsmonitor.observations import continuous

    if not rows or not 0 <= now - rows[-1]["at"] <= 300:
        return "Waiting for current readings."
    current = rows[-1]
    if not network or current.get("network") != network:
        return "Network identity unavailable. Comparisons are paused."
    if len(rows) < 2:
        return "Waiting for a second reading on this connection."
    previous = rows[-2]
    if previous.get("network") and previous["network"] != network:
        return "Network changed. Earlier readings are separate."
    if not continuous(previous, current):
        return "A gap in observations prevents comparison."
    labels = {
        "healthy": "Checks passed",
        "degraded": "Partial DNS warning",
        "ping": "Ping unavailable",
        "network": "Address check failed",
        "dns": "DNS failed",
    }
    fields = []
    if previous["status"] != current["status"]:
        fields.append(f"{labels[previous['status']]} → {labels[current['status']]}")
    for name, label in (("rtt_ms", "Ping"), ("dns_ms", "DNS")):
        old, new = previous.get(name), current.get(name)
        if old is not None and new is not None:
            fields.append(f"{label} {old:g} → {new:g} ms")
    return "Last two checks · " + ("   ".join(fields) or "Same status")


def add_guidance(app, data):
    from netdnsmonitor.readiness import assess

    controller = app.reliability
    activity = controller.activity
    profile = getattr(app, "profiles", None)
    key = getattr(profile, "key", None)
    now = time.time()
    services = ()
    if (
        profile is not None
        and (key or app.capabilities.is_app_store)
        and activity.service_key == key
        and 0 <= now - activity.service_at <= max(60, 2 * app.config["poll_interval_seconds"])
        and (data["service_current"] if "service_current" in data else profile.can_check_services())
    ):
        services = activity.services
    stale = data.get("confidence") in {"Current state unknown", "Unknown"}
    recent = () if stale else activity.recent
    if recent and recent[-1]["status"] in {"healthy", "ping"}:
        # A heartbeat can change between ordinary polls. Never present a healthy
        # estimate during a missed-ping warning, or repeat a resolved warning.
        ping = app.ping_stats
        at = ping.get("at")
        current = (
            at is not None
            and 0 <= now - at <= 3 * app.config["ping_interval_seconds"]
            and ping.get("network", key) == key
        )
        if current and ping["down"] and recent[-1]["status"] == "healthy":
            recent = [dict(recent[-1], status="ping", rtt_ms=None)]
        elif not current or (recent[-1]["status"] == "ping" and not ping["down"]):
            recent = ()
    result = assess(recent, key, now, awake=activity.awake, services=services)
    if not data.get("recap"):
        data["recap"] = _change(activity.recent if not stale and activity.awake else (), key, now)
    data["readiness"] = tuple((s.label, s.score, s.confidence, s.detail) for s in result.scores)
    data["installation"] = getattr(controller, "installation", "")
    if not stale and activity.awake and result.cause != "Cause unknown":
        data["cause"] = result.lines[0]
        data["reasoning"] = "\n".join(result.lines[1:-1])
        if (
            "approve_repair" not in data.get("actions", ())
            and data.get("confidence") != "Pending confirmation"
        ):
            if data["next_step"].startswith(
                ("No action needed.", "Check the active link and router.")
            ):
                data["next_step"] = result.next_step
            elif result.next_step != data["next_step"]:
                data["reasoning"] += "\n" + result.next_step
    else:
        data["cause"] = ""
        data["reasoning"] = ""
    data["power"] = (
        "Low power · automatic extra sampling paused"
        if app.config.get("low_power_mode")
        else "Automatic extra sampling on"
        if app.config.get("adaptive_capture")
        else "Automatic extra sampling off"
    )

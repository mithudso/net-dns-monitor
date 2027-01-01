#!/usr/bin/env python3
"""Generate a partial static repo dossier without indexing or executing source.

This is a census and retrieval map, not the full crawl-repo-to-llms workflow.
Every card is shallow. The recorded review scope describes the separate Group 4
audit and must not be mistaken for a deep-card or executable-inventory claim.
"""

import json
import os
import subprocess
from collections import Counter
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs/llms"
REVIEWED = [
    "ai_consent",
    "alert",
    "cli",
    "cli_console",
    "commands",
    "console_window",
    "credentials_prompt",
    "dashboard",
    "distribution",
    "dock_icon",
    "domain_learner",
    "escalation",
    "flap_gate",
    "forensic_log",
    "graphs",
    "history",
    "log_watcher",
    "mini_window",
    "net_stats",
    "notifications",
    "peers",
    "ping_monitor",
    "query_log",
    "report",
    "report_storage",
    "resolution_log",
    "resolution_prober",
    "router_window",
    "settings_window",
    "stall_log",
    "state_machine",
    "status",
    "system_log",
]
MIRRORS = ("llms.txt", "llms-small.txt", "llms-facts.txt", "llms-full.txt")


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def tracked_paths(root: Path | None = None) -> list[str]:
    """Return repository sources, including untracked but nonignored additions.

    A tracked file can later match .gitignore. Respect that privacy boundary too,
    and never follow a symlink into a profile or directory outside the checkout.
    """
    root = ROOT if root is None else root

    # Git's display quoting is not a filename encoding. NUL is the only safe
    # delimiter: a tracked filename can contain tabs, newlines and whitespace.
    # Decode after reading bytes: universal-newline mode rewrites carriage
    # returns that are literal characters in a filename.
    def paths(*arguments: str) -> set[str]:
        output = os.fsdecode(
            subprocess.check_output(
                ["git", "ls-files", "-z", *arguments], cwd=root, stderr=subprocess.DEVNULL
            )
        )
        return {path for path in output.split("\0") if path}

    candidates = paths("--cached", "--others", "--exclude-standard")
    ignored = paths("--cached", "--ignored", "--exclude-standard")

    def local_path(path: str) -> bool:
        relative = Path(path)
        if relative.is_absolute() or ".." in relative.parts:
            return False
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                return False
        return True

    return sorted(path for path in candidates - ignored if local_path(path))


def census_paths(root: Path | None = None) -> list[str]:
    """The exact input namespace shared by generation and the drift guard."""
    return [path for path in tracked_paths(root) if not path.startswith("docs/llms/")]


def text_path(path: str) -> str:
    """Frame control characters and dossier syntax in an unambiguous JSON string."""
    return json.dumps(path, ensure_ascii=True)


def safe_output(path: Path) -> None:
    relative = path.relative_to(ROOT)
    current = ROOT
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"unsafe dossier output: symlink {current}")


def provenance(path: str) -> str:
    try:
        size = (ROOT / path).stat().st_size
    except FileNotFoundError:
        return "[src: git]"
    return f"[src: {text_path(path)}#L1]" if size else "[src: git]"


def role(path: str) -> str:
    if (
        path.startswith("tests/")
        or (path.startswith("scripts/devsearch/test_") and path.endswith(".py"))
        or path.endswith(".test.mjs")
    ):
        return "test"
    if path.startswith(".github/"):
        return "infra"
    if path.startswith("scripts/"):
        return "tooling"
    if path.endswith((".md", ".txt")) and not path.startswith("requirements"):
        return "docs"
    if path.endswith((".yaml", ".toml", ".ini", ".plist", ".conf")):
        return "config"
    return "source"


def main() -> None:
    safe_output(OUT / "manifest.json")
    if OUT.exists() and (OUT / "manifest.json").exists():
        previous = json.loads((OUT / "manifest.json").read_text())
        if previous.get("generator") != "scripts/generate_static_dossier.py":
            raise SystemExit("Refusing to overwrite a dossier from another generator")
    elif OUT.exists():
        raise SystemExit("Refusing to overwrite an existing directory without a manifest")
    paths = census_paths()
    index = json.loads((ROOT / "docs/high_signal_file_index.json").read_text())
    importance = {entry["path"]: entry["importance"] for entry in index["files"]}
    cards = [
        {
            "path": path,
            "role": role(path),
            "importance": importance.get(path, "ordinary"),
            "read_depth": "shallow",
            "purpose": f"Filename-based {role(path)} retrieval entry. [asserted]",
            "provenance": provenance(path),
        }
        for path in paths
    ]
    commit = git("rev-parse", "--short", "HEAD")
    remote_names = git("remote").splitlines()
    remote = "remote URL omitted" if remote_names else "no-remote"
    dirty = " dirty" if git("status", "--porcelain") else ""
    generated = date.today().isoformat()

    def header(purpose: str) -> str:
        return (
            f"# net-dns-monitor — {purpose}\n"
            f"> Source: repository worktree · {remote} @ {commit}{dirty}\n"
            f"<!-- Generated {generated} by scripts/generate_static_dossier.py. Paths from repo root. -->\n"
            f"> Census: {len(paths)} enumerated / 0 deep-read / {len(paths)} shallow"
            " · partial: census only; no deep cards or executable inventory\n\n"
        )

    routes = (
        "- Product/setup: README.md. [src: README.md#L1]\n"
        "- Agent constraints and verification: CLAUDE.md. [src: CLAUDE.md#L1]\n"
        "- Runtime architecture: docs/ARCHITECTURE.md. [src: docs/ARCHITECTURE.md#L1]\n"
        "- Component APIs: docs/COMPONENTS.md. [src: docs/COMPONENTS.md#L1]\n"
        "- External effects: docs/external-calls.md; its numeric anchors are dated. "
        "[src: docs/external-calls.md#L1]\n"
        "- Stall recap, service checks, network trust, history and PDF export. [src: docs/RELIABILITY.md#L1]\n"
        "- Direct downloads, signatures and update verification. [src: docs/DIRECT_RELEASE.md#L1]\n"
        "- Fleet enrollment, heartbeat status and recovery. [src: docs/FLEET.md#L1]\n"
        "- DevSearch workspace pilot and separate checkout index. [src: docs/MCP.md#L1]\n"
        "- Storefront checkout and downloads. [src: storefront/README.md#L1]\n"
        "- Test strategy: docs/TESTING.md. [src: docs/TESTING.md#L1]\n"
        "- Known limitations: docs/known-issues.md. [src: docs/known-issues.md#L1]\n"
        "- Release evidence: docs/APP_STORE_CHECKLIST.md and docs/APP_STORE_REVIEW_RESPONSE.md. "
        "[src: docs/APP_STORE_CHECKLIST.md#L1] [src: docs/APP_STORE_REVIEW_RESPONSE.md#L1]\n"
    )
    texts = {
        "llms.txt": header("retrieval entrypoint")
        + routes
        + "\nFind every census path in docs/llms/llms-filemap.txt. [src: docs/llms/manifest.json]\n",
        "llms-small.txt": header("small retrieval guide")
        + routes
        + "\n**Connection diagnosis**\n\n"
        + "- Reconcile partial DNS and failed address checks. [src: netdnsmonitor/classifier.py]\n"
        + "- Check trust and repair permission before acting. [src: netdnsmonitor/network_profiles.py]\n"
        + "- Compare recorded time with coverage gaps. [src: netdnsmonitor/observations.py]\n"
        + "- Keep local detail out of shared summaries. [src: netdnsmonitor/incident_history.py]\n"
        + "\nEvery filemap card is shallow. The separate review scope appears "
        "in docs/llms/manifest.json. [src: docs/llms/manifest.json]\n",
        "llms-facts.txt": header("bounded static facts")
        + "- CI checks the app, DevSearch and storefront separately. [src: .github/workflows/ci.yml]\n"
        + "- The shipped defaults must match DEFAULT_CONFIG. [src: tests/test_config.py]\n"
        + "- Either missing probe result means unclassified. [src: netdnsmonitor/classifier.py]\n"
        + "- New installs start in Observe with discovery off. [src: netdnsmonitor/config.py]\n"
        + "- Release history records dated evidence of submission. [src: docs/APP_STORE_CHECKLIST.md]\n"
        + "- The checkout index and DevSearch use separate storage. [src: docs/MCP.md]\n",
        "llms-filemap.txt": header("complete source census with shallow cards")
        + "\n".join(
            f"- {text_path(card['path'])} | {card['role']} | {card['importance']} | shallow. "
            f"{card['provenance']} Role and importance are retrieval hints. [asserted]"
            for card in cards
        )
        + "\n",
        "llms-infra.txt": header("infrastructure retrieval map")
        + "\n".join(
            f"- {text_path(card['path'])}. {card['provenance']}"
            for card in cards
            if card["role"] in {"infra", "config", "tooling"}
        )
        + "\n",
        "llms-history.txt": header("dated history retrieval map")
        + "Prompts and work records are versioned in the repository journals. "
        "[src: prompts.md#L1] [src: memory.md#L1]\n"
        + "Release and review history must be read by date. "
        "[src: docs/APP_STORE_CHECKLIST.md#L1] [src: docs/APP_STORE_REVIEW_RESPONSE.md#L1]\n",
        "llms-indexes.txt": header("static and optional semantic retrieval maps")
        + "Static high-signal paths live in docs/high_signal_file_index.json. "
        "[src: docs/high_signal_file_index.json#L1]\n"
        + "Semantic tooling is developer-only and invokes an embedding service. "
        "[src: docs/MCP.md#L1]\n",
    }
    # Keep the entrypoint small. The longer guide can point directly to
    # implementation and tests without duplicating the hand-maintained map.
    diagnostics = {
        f"netdnsmonitor/{name}.py"
        for name in (
            "activity",
            "activity_chart",
            "capture",
            "classifier",
            "health_panel",
            "incident_history",
            "incident_timeline",
            "isp_pdf",
            "network_health",
            "network_profiles",
            "observations",
            "overview",
            "peer_net",
            "profile_state",
            "recovery",
            "reliability",
            "replay",
            "service_monitor",
            "status",
        )
    }
    texts["llms-full.txt"] = (
        header("bounded guide to the source tree")
        + routes
        + "\n**Critical paths**\n\n"
        + "".join(
            f"- {entry['purpose']} [src: {entry['path']}]\n"
            for entry in index["files"]
            if entry["importance"] == "critical" and entry.get("purpose")
        )
        + "\n**Diagnostic journeys**\n\n"
        + "".join(
            f"- {entry['purpose']} [src: {entry['path']}]\n"
            for entry in index["files"]
            if entry["path"] in diagnostics and entry["importance"] != "critical"
        )
        + "\n**Further reading**\n\n"
        + "- Inspect the remaining component descriptions and entry symbols. "
        "[src: docs/high_signal_file_index.json]\n"
        + "- Check shallow paths against the complete static file list. "
        "[src: docs/llms/llms-filemap.txt]\n"
    )
    assert len(texts["llms.txt"].encode()) <= 2000
    assert len(texts["llms-small.txt"].encode()) <= 8000
    emitted = sorted([*texts, "filemap.json", "manifest.json"])
    manifest = {
        "generator": "scripts/generate_static_dossier.py",
        "skill": "crawl-repo-to-llms",
        "skill_version": "1.2.0",
        "source": "repository worktree",
        "remote": remote,
        "commit": commit,
        "dirty": bool(dirty),
        "generated_at": generated,
        "enumerated": len(paths),
        "deep_read": 0,
        "shallow": len(paths),
        "partial": True,
        "partial_reason": "Static source census only; no deep cards or executable inventory.",
        "roles": dict(sorted(Counter(card["role"] for card in cards).items())),
        "tiers": dict(sorted(Counter(card["importance"] for card in cards).items())),
        "source_files": paths,
        "emitted_files": emitted,
        "deep_reviewed_paths": [f"netdnsmonitor/{name}.py" for name in REVIEWED],
        "deep_review_scope": "Group 4 maintainability audit; separate from dossier card depth.",
        "deferred_paths": paths,
        "redactions": ["absolute checkout path omitted; ignored paths and symlinks excluded"],
        "budget_used": "Static local census; no semantic service or source execution.",
    }
    destinations = [OUT / name for name in emitted]
    destinations += [ROOT / name for name in MIRRORS]
    for destination in destinations:
        safe_output(destination)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, content in texts.items():
        (OUT / name).write_text(content, encoding="utf-8")
    (OUT / "filemap.json").write_text(json.dumps(cards, indent=2) + "\n")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    for name in MIRRORS:
        (ROOT / name).write_text(texts[name], encoding="utf-8")
    print(f"Generated {len(paths)} shallow source cards and {len(emitted)} dossier files.")


if __name__ == "__main__":
    main()

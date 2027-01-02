"""Describe follow-up checks without attributing recovery to a repair."""

from collections import Counter, defaultdict

from netdnsmonitor import observations as obs

_LABELS = {
    "renew_dhcp_lease": "DHCP renewal",
    "toggle_network_service": "Service restart",
    "flush_dns_cache": "DNS flush",
    "switch_to_backup_network": "Backup switch",
}
_OTHER = "Other repair"
_GROUP = "Several repairs together"


def repair_label(attempted):
    # Never persist a script name, interface or a command's output.
    if len(attempted) != 1:
        return _GROUP
    return _LABELS.get(attempted[0].get("name"), _OTHER)


def _outcome(rows, index):
    """Require two consecutive passing address + DNS checks within five minutes."""
    start = rows[index]
    prior = start
    passed = 0
    for i in range(index + 1, len(rows)):
        row = rows[i]
        if (
            row["at"] - start["at"] > 300
            or not obs.continuous(prior, row, allow_pending=True)
            or (row.get("event") or "").startswith("Repair")
        ):
            return "incomplete"
        passed = passed + 1 if row["status"] in {"healthy", "ping"} else 0
        if passed >= 2:
            return "recovered"
        if row["at"] - start["at"] >= 300 - min(row["cadence"], 30) / 2:
            return "unconfirmed"
        prior = row
    return "incomplete"


def describe_repairs(rows, now, labels):
    """Use original chronological polls on the archive worker, never chart buckets."""
    groups = defaultdict(Counter)
    for i, row in enumerate(rows):
        key = row.get("network")
        event = row.get("event") or ""
        if not key or not now - 30 * obs.DAY <= row["at"] <= now:
            continue
        if not event.startswith("Repair · ") or " attempted · " not in event:
            continue
        method = event.split(" · ")[-1]
        if method not in (*_LABELS.values(), _GROUP, _OTHER):
            method = "Earlier repair"
        groups[key, method][_outcome(rows, i)] += 1
    sections = defaultdict(list)
    for (key, method), totals in sorted(groups.items()):
        text = (
            f"{labels.get(key) or 'Unnamed network'} · {method} · "
            f"{totals['recovered']} followed by recovery · "
            f"{totals['unconfirmed']} without confirmed recovery · {totals['incomplete']} incomplete"
        )
        sections[key].append(text)
        sections[None].append(text)
    return {key: "\n".join(lines) for key, lines in sections.items()}


def repair_summary(groups, scope):
    lines = groups.get(scope)
    if not lines:
        return "No recorded repair attempts for this selection in the past 30 days."
    return (
        "Repair follow-up · last 30 days\n"
        + lines
        + "\nRecovery requires two consecutive passing address and DNS checks within five "
        "minutes. Partial DNS resets the count. Gaps, another repair or a network change can leave the result incomplete. "
        "These observations cannot establish what caused recovery."
    )

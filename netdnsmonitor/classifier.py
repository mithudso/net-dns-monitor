"""Classify a connectivity incident as network-layer, DNS-layer, healthy, or
unclassified, based on whether raw external reachability and DNS resolution
succeeded.

The split matters because it points the troubleshooting ladder at a cause:
reachable-but-can't-resolve-names means DNS is broken with the network fine;
can't-reach-anything means the network itself is down.
"""

from enum import Enum
from typing import Optional


class Classification(Enum):
    HEALTHY = "healthy"
    NETWORK = "network"
    DNS = "dns"
    UNCLASSIFIED = "unclassified"


def classify(external_reachable: Optional[bool], dns_ok: Optional[bool]) -> Classification:
    if external_reachable is None or dns_ok is None:
        return Classification.UNCLASSIFIED
    if not external_reachable:
        return Classification.NETWORK
    if not dns_ok:
        return Classification.DNS
    return Classification.HEALTHY


def dns_health(
    anchors: list[str], details: dict[str, str], *, complete: bool
) -> tuple[bool | None, str]:
    """Separate broad DNS availability from failures of individual names.

    A name learned from a past error is useful counterevidence when it resolves,
    but its failure cannot corroborate a resolver outage. The system resolver's
    "name unavailable" can mean a missing name, no address records or filtering.
    A result like that alone cannot justify modifying the Mac's configuration.
    """
    if not complete:
        return None, "DNS check incomplete. Some lookups did not start."
    if "lookup unavailable" in details.values():
        return None, "DNS check incomplete. A lookup could not run on this Mac."
    references = {name: details[name] for name in anchors if name in details}
    if not references:
        return None, "No configured DNS reference was checked." if details else ""
    failures = sum(value != "resolved" for value in details.values())
    if "resolved" in references.values():
        if failures:
            return True, (
                f"DNS partly available · {failures} of {len(details)} names failed. "
                "Check individual names, filtering and split DNS."
            )
        return True, ""
    if "resolved" in details.values():
        return (
            None,
            "A learned name resolved but configured DNS references failed. Check the reference names.",
        )
    # Case and a trailing root dot do not make two independent controls.
    corroboration = {
        host.casefold().rstrip(".")
        for host, result in references.items()
        if result in {"timeout", "temporary failure", "lookup failed"}
    }
    if len(corroboration) >= 2:
        return (
            False,
            f"{len(corroboration)} DNS reference lookups failed. No checked name resolved.",
        )
    if "name unavailable" in references.values():
        return None, "Name unavailable. Check for a missing or blocked name before changing DNS."
    return None, "DNS failure unconfirmed. Compare a second independent reference name."

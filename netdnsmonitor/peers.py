"""Which other copies of this monitor are on the network, and how recently each
one was heard from.

Pure bookkeeping: no sockets, no threads of its own, an injected clock. peer_net.py
does the talking and calls in here. Splitting it that way is what makes the
bucketing and the eviction policy testable without opening a port.

**One lock around the table.** peer_net.py records peers from its listener
thread while the main thread reads the table for the sweep, the record file, the
dashboard and fault localization. Without the lock, a reader iterating the dict
raised "dictionary changed size during iteration" whenever a new peer arrived
mid-read. Readers therefore hand out copies taken under the lock, never the live
entries.

**The three buckets.** A peer is filed by how recently it was last heard from,
not by a flag anyone sets, so a peer that goes away is reclassified by the
passage of time alone and nothing has to notice it left:

  current   heard from within `current_seconds` (default two announce
            intervals, so one missed announcement is not a demotion)
  recent    heard from within `recent_seconds` (default a day) -- was here,
            isn't answering now
  other     known, but longer ago than that -- kept as history

**What is trusted from the wire.** PeerNetwork checks membership when a shared
key is configured. Members can still report arbitrary readings. In the
backward-compatible unsigned mode any host that
can reach the port can claim any id, including one already in the table, and can
report any hostname, status, `external_reachable` and `dns_ok`. Those values are
stored as reported and fault localization uses them as reported, so a spoofed
peer can change a verdict or move a known peer's address. What *is* defended is
the shape of the input: strings are truncated and stripped of control
characters, unknown fields are dropped, the table is capped so a flood cannot
exhaust memory, and our own id is ignored so an instance never counts itself as
its own peer. Nothing from a packet is ever used as a path, a command, or a
format string.
"""

import ipaddress
import json
import os
import threading
from datetime import datetime, timezone
from typing import Callable, Optional

CURRENT = "current"
RECENT = "recent"
OTHER = "other"
BUCKETS = (CURRENT, RECENT, OTHER)

# A hostname is at most 253 characters; anything longer is not a hostname. The
# cap exists so a peer cannot push megabytes of text into the record file.
MAX_FIELD = 253
MAX_PEERS = 200
# A peer that reappears under a new address drops its other addresses once they
# have missed more than this many heartbeat checks.
MISSED_BEFORE_ADDRESS_DROP = 5
# One source address may hold at most this many ids. A fresh id per datagram from
# a single host would otherwise evict every real peer and, by crowding the table
# with its own readings, decide the fault-localization verdict.
MAX_IDS_PER_ADDRESS = 4


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def sanitise(value, limit: int = MAX_FIELD) -> str:
    """Make an arbitrary value from the network safe to store and display.

    Control characters are stripped rather than escaped: these end up in a
    monospaced window and in a JSON record, and an embedded newline or ANSI
    escape in a "hostname" would corrupt both.
    """
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    cleaned = "".join(ch for ch in value if ch.isprintable())
    return cleaned[:limit]


class PeerRegistry:
    def __init__(
        self,
        self_id: str,
        current_seconds: float = 600,
        recent_seconds: float = 86400,
        max_peers: int = MAX_PEERS,
        clock: Callable[[], datetime] = _utc_now,
    ):
        self.self_id = self_id
        self.current_seconds = current_seconds
        self.recent_seconds = recent_seconds
        self.max_peers = max_peers
        self.clock = clock
        self.peers: dict = {}
        # Held by every write (observe, note_healthcheck_miss, load) and by the
        # snapshot every reader copies from. Re-entrant so that a method holding
        # it can call another one that takes it without deadlocking.
        self._lock = threading.RLock()

    # --- updating ----------------------------------------------------------

    def observe(
        self,
        peer_id,
        host="",
        address="",
        status="",
        via="announce",
        external_reachable=None,
        dns_ok=None,
    ) -> bool:
        """Record that a peer was heard from. Returns True if it is newly seen.

        Called for announcements and for pongs alike -- being heard from at all
        is what "healthy" means for a peer, so there is no separate liveness
        flag to drift out of step with the timestamps.
        """
        peer_id = sanitise(peer_id, 64)
        if not peer_id or peer_id == self.self_id:
            return False

        with self._lock:
            now = self.clock().isoformat()
            existing = self.peers.get(peer_id)
            is_new = existing is None
            entry = dict(existing) if existing else {"first_seen": now}

            entry.update(
                {
                    "id": peer_id,
                    "host": sanitise(host) or entry.get("host", ""),
                    "address": sanitise(address, 64) or entry.get("address", ""),
                    "status": sanitise(status, 32) or entry.get("status", ""),
                    "last_seen": now,
                    "last_seen_via": sanitise(via, 32),
                }
            )
            # Liveness and health have different meanings. A new message that
            # omits health cannot refresh a prior healthy reading: that would
            # make historical state look current to fault localization.
            for field, value in (("external_reachable", external_reachable), ("dns_ok", dns_ok)):
                entry[field] = None if value is None else bool(value)
            entry["missed_healthchecks"] = 0

            if is_new or entry["address"] != existing.get("address", ""):
                self._evict_address_overflow(entry.get("address", ""))
            if is_new:
                self._evict_if_full()
            # Swapped in whole rather than updated in place, so no reader can copy
            # an entry that is only half written.
            self.peers[peer_id] = entry
            self._drop_stale_addresses(peer_id, entry)
            return is_new

    def _drop_stale_addresses(self, peer_id: str, entry: dict) -> None:
        """Forget a host's old addresses once it is heard from at a new one.

        A host that moves (Wi-Fi to a hotspot, a new DHCP lease) is announced
        under each address it has used, and the old rows then sit in the list
        reading "healthy, 4000 missed heartbeat(s)" for ever. Only entries that
        share this one's hostname, differ in address and have missed more than
        MISSED_BEFORE_ADDRESS_DROP probes go: a quiet peer that has not been
        superseded stays. Caller holds the lock.
        """
        host, address = entry.get("host", ""), entry.get("address", "")
        if not host or not address:
            return
        for key, peer in list(self.peers.items()):
            if (
                key != peer_id
                and peer.get("host") == host
                and peer.get("address") != address
                and _as_int(peer.get("missed_healthchecks")) > MISSED_BEFORE_ADDRESS_DROP
            ):
                self.peers.pop(key)

    def note_healthcheck_miss(self, peer_id: str) -> None:
        """A probe went out and nothing came back before the next sweep."""
        with self._lock:
            peer = self.peers.get(peer_id)
            if peer is not None:
                peer["missed_healthchecks"] = _as_int(peer.get("missed_healthchecks")) + 1

    def _evict_address_overflow(self, address: str) -> None:
        """Make room for one more id from `address` without touching other hosts.

        A new id from an address already at its cap replaces that address's
        oldest entry. Caller holds the lock.
        """
        if not address:
            return
        same = [key for key, peer in self.peers.items() if peer.get("address") == address]
        while len(same) >= MAX_IDS_PER_ADDRESS:
            oldest = min(same, key=lambda key: self.peers[key].get("last_seen", ""))
            self.peers.pop(oldest)
            same.remove(oldest)

    def _evict_if_full(self) -> None:
        """Drop the least recently heard-from peer to make room.

        Without a cap, a host spraying announcements with a fresh id each time
        would grow this table and the record file without limit. The caller holds
        the lock.
        """
        while self.peers and len(self.peers) >= self.max_peers:
            # Popped by key, not by the entry's own `id`: the record file is
            # hand-editable, and an entry whose id disagrees with its key would
            # otherwise never be removed and this loop never ends.
            oldest = min(self.peers, key=lambda key: self.peers[key].get("last_seen", ""))
            self.peers.pop(oldest)

    # --- reading -----------------------------------------------------------

    def age_seconds(self, peer: dict) -> Optional[float]:
        try:
            return (self.clock() - datetime.fromisoformat(peer["last_seen"])).total_seconds()
        except (KeyError, ValueError, TypeError):
            return None

    def bucket(self, peer: dict) -> str:
        age = self.age_seconds(peer)
        if age is None:
            return OTHER
        if age <= self.current_seconds:
            return CURRENT
        if age <= self.recent_seconds:
            return RECENT
        return OTHER

    def _snapshot(self) -> list:
        with self._lock:
            return [dict(peer) for peer in self.peers.values()]

    def buckets(self) -> dict:
        grouped = {name: [] for name in BUCKETS}
        for peer in self._snapshot():
            grouped[self.bucket(peer)].append(peer)
        for entries in grouped.values():
            entries.sort(key=lambda p: p.get("last_seen", ""), reverse=True)
        return grouped

    def to_dict(self) -> dict:
        """The on-disk record.

        The bucket is written out even though it is derivable from `last_seen`:
        the file is meant to be readable on its own, and re-deriving it requires
        knowing what "now" was when it was written.
        """
        with self._lock:
            grouped = self.buckets()
            return {
                "self_id": self.self_id,
                "written_at": self.clock().isoformat(),
                "counts": {name: len(entries) for name, entries in grouped.items()},
                "peers": {
                    name: [dict(peer, bucket=name) for peer in entries]
                    for name, entries in grouped.items()
                },
            }

    def load(self, record: dict) -> None:
        """Restore known peers from a previous run's record.

        This is what makes "attempt to connect to them when starting" possible at
        all: without it, a fresh process knows nobody until somebody else happens
        to announce.
        """
        if not isinstance(record, dict):
            return
        groups = record.get("peers")
        if not isinstance(groups, dict):
            return
        with self._lock:
            self._load_groups(groups)

    def _load_groups(self, groups: dict) -> None:
        for entries in groups.values():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                peer_id = sanitise(entry.get("id"), 64)
                if not peer_id or peer_id == self.self_id or peer_id in self.peers:
                    continue
                if len(self.peers) >= self.max_peers:
                    return
                self.peers[peer_id] = {
                    "id": peer_id,
                    "host": sanitise(entry.get("host")),
                    "address": _numeric_address(entry.get("address")),
                    "status": sanitise(entry.get("status"), 32),
                    "first_seen": sanitise(entry.get("first_seen"), 64),
                    "last_seen": sanitise(entry.get("last_seen"), 64),
                    "last_seen_via": sanitise(entry.get("last_seen_via"), 32),
                    "missed_healthchecks": _as_int(entry.get("missed_healthchecks")),
                    "external_reachable": as_tristate(entry.get("external_reachable")),
                    "dns_ok": as_tristate(entry.get("dns_ok")),
                }

    def localization_view(self, fresh_seconds: float = 30) -> list:
        """Peers as localize.py wants them: each tagged with whether it has been
        heard from recently enough to count as answering *now*.

        `fresh_seconds` is much shorter than the `current` bucket on purpose.
        During an outage the question is "did this peer answer in the last few
        seconds", not "was it around this morning" -- a peer last heard from nine
        minutes ago is still `current` but tells you nothing about right now.

        Only peers inside the `current` window are included at all. localize.py
        reads every `answered: False` entry as a peer that went silent, and
        silence from a machine last seen days ago, or from a ghost entry left by
        a previous process id, says nothing about this outage. Counting it made a
        lone stale peer produce "this machine's own link" at high confidence.

        A peer with no readable `last_seen`, or one dated in the future (a
        hand-edited record, or a clock stepped back), is left out too. Its age is
        unknown, and an unknown must become neither "answered" nor "silent".

        One entry per address, the most recently heard-from id. The id is
        regenerated per launch, so a peer whose app restarted inside the window
        leaves its old id behind at the same address. Counted separately, that
        one machine was two silent peers and got past localize.py's
        single-silent-peer cap. The age filter runs first, so an entry outside
        the window cannot claim an address. Entries with no address are all kept:
        there is nothing to match them on.
        """
        cutoff = max(self.current_seconds, fresh_seconds)
        in_window = []
        for peer in self._snapshot():
            age = self.age_seconds(peer)
            if age is None or age < 0 or age > cutoff:
                continue
            in_window.append((age, peer))
        in_window.sort(key=lambda item: item[0])
        seen_addresses = set()
        view = []
        for age, peer in in_window:
            address = peer.get("address")
            if address:
                if address in seen_addresses:
                    continue
                seen_addresses.add(address)
            view.append(
                {
                    "id": peer.get("id"),
                    "host": peer.get("host"),
                    "address": peer.get("address"),
                    "answered": age <= fresh_seconds,
                    "external_reachable": peer.get("external_reachable"),
                    "dns_ok": peer.get("dns_ok"),
                }
            )
        return view

    def addresses_to_probe(self) -> list:
        """Every known peer address, most recently heard from first.

        Includes peers in every bucket on purpose: a machine that was last seen
        yesterday is exactly the one worth probing on startup.
        """
        seen = set()
        ordered = []
        grouped = self.buckets()
        for name in BUCKETS:
            for peer in grouped[name]:
                address = peer.get("address")
                if address and address not in seen:
                    seen.add(address)
                    ordered.append((peer["id"], address))
        return ordered


def _numeric_address(value) -> str:
    """A literal IP address, or "" for anything else.

    The record file is hand-editable and `address` goes straight to sendto(),
    where a hostname means a blocking name lookup on the timer thread.
    """
    address = sanitise(value, 64)
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return ""
    return address


def as_tristate(value) -> Optional[bool]:
    """A real bool when the value clearly says yes or no, otherwise None.

    Shared by the wire parser and the record loader. Both read untrusted input:
    a string "false" is truthy in Python, and an unrecognised value ("maybe",
    NaN, 2) must stay "not known" rather than become a verdict -- None is not
    False, and guessing here would send someone after the wrong fault.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "yes", "1"):
            return True
        if text in ("false", "no", "0"):
            return False
        return None
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def _as_int(value) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def save_record(registry: PeerRegistry, path: str, writer=None) -> bool:
    """Write the record file. False on any failure -- a peer file that cannot be
    written must not take the monitor down.
    """
    if writer is None:
        from netdnsmonitor.report_storage import _atomic_write

        writer = _atomic_write
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        writer(path, json.dumps(registry.to_dict(), indent=2))
        return True
    except Exception:  # noqa: BLE001 - bookkeeping must never be fatal
        return False


def load_record(path: str) -> dict:
    """Read a previous record, or an empty dict. Never raises: a truncated or
    hand-edited file must not stop the app from starting.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}

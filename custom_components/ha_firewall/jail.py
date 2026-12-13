"""Jail: an own, expiring list of clients that repeatedly hit a tripwire.

Process-wide (one per `FirewallRuntime`), consulted synchronously by the
request middleware: lookups and hits are dict operations, and a change only
schedules a delayed `Store` save (no I/O in the request path).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Network, ip_address, ip_network
import logging
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .rules import (
    IPV6_SOURCE_PREFIX,
    TRIPWIRE_CATEGORIES,
    IPAddress,
    Source,
    source_key,
)

_LOGGER = logging.getLogger(__name__)

STORE_KEY = "ha_firewall.jail"
STORE_VERSION = 1
SAVE_DELAY = 10  # seconds
MAX_ENTRIES = 10_000
MAX_COUNTERS = 10_000
HITS_TO_JAIL = 2
HIT_WINDOW = timedelta(minutes=10)


@dataclass(frozen=True, slots=True)
class JailEntry:
    """One jailed client (an IPv4 address or an IPv6 /64)."""

    since: datetime
    until: datetime | None  # None: permanent
    category: str  # tripwire category, never the raw path
    country: str | None

    def expired(self, now: datetime) -> bool:
        """Return True once the entry no longer applies."""
        return self.until is not None and self.until <= now


def jail_store(hass: HomeAssistant) -> Store[dict[str, Any]]:
    """The jail's storage file (`.storage/ha_firewall.jail`)."""
    return Store(hass, STORE_VERSION, STORE_KEY, private=True, atomic_writes=True)


class Jail:
    """Expiring jail with corroboration counters, optionally persisted."""

    def __init__(self, store: Store[dict[str, Any]] | None = None) -> None:
        """Initialize; without a store the jail lives in memory only."""
        self._store = store
        self._entries: OrderedDict[Source, JailEntry] = OrderedDict()
        # key -> (hits in the current window, start of that window)
        self._hits: OrderedDict[Source, tuple[int, datetime]] = OrderedDict()
        self._loaded = store is None
        self._load_failed = False
        # Changes made before the load finished: applied to the stored data.
        self._released_before_load: set[Source] = set()
        self._release_all_before_load = False
        self._dirty = False

    @property
    def loaded(self) -> bool:
        """True once the stored entries are in memory (or there is no store)."""
        return self._loaded

    # --- lookups --------------------------------------------------------

    def get(self, ip: IPAddress, now: datetime | None = None) -> JailEntry | None:
        """The client's unexpired entry, dropping an expired one lazily."""
        return self._get_key(source_key(ip), now or dt_util.utcnow())

    def contains(self, ip: IPAddress, now: datetime | None = None) -> bool:
        """Return True if the client is jailed."""
        return self.get(ip, now) is not None

    def peek(self, ip: IPAddress, now: datetime | None = None) -> JailEntry | None:
        """Like `get`, but read-only: no lazy removal, no save (dry run)."""
        entry = self._entries.get(source_key(ip))
        if entry is None or entry.expired(now or dt_util.utcnow()):
            return None
        return entry

    def _get_key(self, key: Source, now: datetime) -> JailEntry | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expired(now):
            del self._entries[key]
            self._changed()
            return None
        return entry

    def entries(self, now: datetime) -> list[tuple[str, JailEntry]]:
        """Unexpired entries in insertion order, keys as text."""
        return [
            (str(key), entry)
            for key, entry in self._entries.items()
            if not entry.expired(now)
        ]

    # --- changes --------------------------------------------------------

    def hit(
        self,
        ip: IPAddress,
        *,
        category: str,
        country: str | None,
        days: int,
        now: datetime,
        cross_site: bool = False,
    ) -> JailEntry | None:
        """Count one tripwire hit; return the new entry if this hit jails.

        A cross-site hit (a lure in a web page or mail) is not counted.
        """
        if cross_site:
            return None
        key = source_key(ip)
        if self._get_key(key, now) is not None:
            return None
        hits = self._hits
        count, first = hits.pop(key, (0, now))
        if now - first >= HIT_WINDOW:
            count, first = 0, now
        count += 1
        if count < HITS_TO_JAIL:
            hits[key] = (count, first)
            while len(hits) > MAX_COUNTERS:
                hits.popitem(last=False)
            return None
        entry = JailEntry(
            since=now,
            until=None if days <= 0 else now + timedelta(days=days),
            category=category,
            country=country,
        )
        self._add(key, entry)
        return entry

    def _add(self, key: Source, entry: JailEntry) -> None:
        self._entries.pop(key, None)
        self._entries[key] = entry
        # A release before load stays recorded even if the key is jailed
        # again: load must still drop the old stored record (which may be
        # permanent) before merging this newer in-memory entry.
        while len(self._entries) > MAX_ENTRIES:
            self._entries.popitem(last=False)
        self._changed()

    def release(self, ip: IPAddress) -> bool:
        """Release one client; True if it was jailed (in memory, before load)."""
        key = source_key(ip)
        self._hits.pop(key, None)
        removed = self._entries.pop(key, None) is not None
        if not self._loaded:
            self._released_before_load.add(key)
            self._changed()
        elif removed:
            self._changed()
        return removed

    def release_all(self) -> int:
        """Release every client; return how many entries were dropped."""
        count = len(self._entries)
        self._entries.clear()
        self._hits.clear()
        if not self._loaded:
            self._release_all_before_load = True
            self._released_before_load.clear()
        self._changed()
        return count

    def purge(self, now: datetime) -> None:
        """Drop expired entries and counters whose window has passed."""
        expired = [key for key, entry in self._entries.items() if entry.expired(now)]
        for key in expired:
            del self._entries[key]
        stale = [key for key, (_, first) in self._hits.items() if now - first >= HIT_WINDOW]
        for key in stale:
            del self._hits[key]
        if expired:
            self._changed()

    @callback
    def _changed(self) -> None:
        """Schedule a save; before the load (or after a failed one) never."""
        if self._store is None or self._load_failed:
            return
        if not self._loaded:
            self._dirty = True
            return
        self._store.async_delay_save(self._snapshot, SAVE_DELAY)

    def _snapshot(self) -> dict[str, Any]:
        """Immutable copy of the entries, built when the save runs."""
        return {
            "entries": {
                str(key): {
                    "since": entry.since.isoformat(),
                    "until": entry.until.isoformat() if entry.until else None,
                    "category": entry.category,
                    "country": entry.country,
                }
                for key, entry in self._entries.items()
            }
        }

    async def async_load(self) -> None:
        """Load stored entries and merge them with entries added meanwhile.

        Never raises: on a read error the jail stays memory-only and the file
        is left untouched. Called once per process (setup), after the request
        hook already enforces.
        """
        if self._loaded or self._store is None:
            return
        try:
            data = await self._store.async_load()
        except Exception as err:  # noqa: BLE001 - keep enforcing from memory
            _LOGGER.error(
                "HA Firewall: could not load the jail (%s); jail entries are "
                "kept in memory only until the next restart",
                type(err).__name__,
            )
            self._load_failed = True
            self._loaded = True
            return
        stored = _parse_entries(data)
        if self._release_all_before_load:
            stored.clear()
        for key in self._released_before_load:
            stored.pop(key, None)
        merged: OrderedDict[Source, JailEntry] = OrderedDict(stored)
        for key, entry in self._entries.items():
            previous = merged.pop(key, None)
            merged[key] = entry if previous is None else _longer(previous, entry)
        while len(merged) > MAX_ENTRIES:
            merged.popitem(last=False)
        self._entries = merged
        self._released_before_load.clear()
        self._release_all_before_load = False
        self._loaded = True
        if self._dirty:
            self._dirty = False
            self._changed()

    async def async_remove(self) -> None:
        """Forget every entry and delete the storage file (entry removal)."""
        self._entries.clear()
        self._hits.clear()
        if self._store is not None:
            await self._store.async_remove()


def _longer(a: JailEntry, b: JailEntry) -> JailEntry:
    """Merge rule: the entry that lasts longer wins (None = permanent)."""
    if a.until is None:
        return a
    if b.until is None:
        return b
    return a if a.until >= b.until else b


def _parse_key(raw: str) -> Source | None:
    """A stored key: a global IPv4 address or a global IPv6 /64 (no scope id)."""
    if "%" in raw:
        return None
    try:
        if "/" in raw:
            net = ip_network(raw, strict=True)
            if (
                isinstance(net, IPv6Network)
                and net.prefixlen == IPV6_SOURCE_PREFIX
                and net.network_address.is_global
            ):
                return net
            return None
        ip = ip_address(raw)
    except ValueError:
        return None
    return ip if isinstance(ip, IPv4Address) and ip.is_global else None


def _parse_time(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        parsed = dt_util.parse_datetime(raw)
    except ValueError:
        return None
    return parsed if parsed is not None and parsed.tzinfo is not None else None


def _parse_entries(data: object) -> dict[Source, JailEntry]:
    """Valid stored entries in file order; anything malformed is skipped."""
    result: dict[Source, JailEntry] = {}
    if not isinstance(data, dict) or not isinstance(entries := data.get("entries"), dict):
        return result
    for raw_key, raw in entries.items():
        key = _parse_key(raw_key) if isinstance(raw_key, str) else None
        if key is None or not isinstance(raw, dict):
            continue
        since = _parse_time(raw.get("since"))
        until_raw = raw.get("until")
        until = _parse_time(until_raw)
        category = raw.get("category")
        country = raw.get("country")
        if (
            since is None
            or (until_raw is not None and until is None)
            or category not in TRIPWIRE_CATEGORIES
            or not (country is None or isinstance(country, str))
        ):
            continue
        result[key] = JailEntry(since, until, category, country[:8] if country else None)
    return result

"""Jail: an own, expiring list of clients that repeatedly hit a tripwire.

Process-wide (one per `FirewallRuntime`), consulted synchronously by the
request middleware: lookups and hits are dict operations, and a change only
schedules a delayed `Store` save (no I/O in the request path).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta
import logging
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .rules import IPAddress, Source, source_key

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
        while len(self._entries) > MAX_ENTRIES:
            self._entries.popitem(last=False)
        self._changed()

    def release(self, ip: IPAddress) -> bool:
        """Release one client; True if it was jailed."""
        key = source_key(ip)
        self._hits.pop(key, None)
        removed = self._entries.pop(key, None) is not None
        if removed:
            self._changed()
        return removed

    def release_all(self) -> int:
        """Release every client; return how many entries were dropped."""
        count = len(self._entries)
        self._entries.clear()
        self._hits.clear()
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
        """Schedule a save (persistence is added in the next task)."""

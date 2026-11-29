"""Shared runtime state for HA Firewall (read by the request middleware)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import TYPE_CHECKING

from homeassistant.util import dt as dt_util

from .const import BLOCK_LOG_INTERVAL
from .rules import IPNetwork

if TYPE_CHECKING:
    from .geoip import GeoIPDatabase

MAX_TRACKED_BLOCKS = 10_000


@dataclass(frozen=True, slots=True)
class FirewallSettings:
    """Immutable settings; replaced as a whole on options changes."""

    allowed_countries: frozenset[str]
    trusted: tuple[IPNetwork, ...]
    unlock_minutes: int


@dataclass
class BlockStats:
    """Blocked-request counters and the event/log throttle."""

    day: date | None = None  # local date the count belongs to
    count: int = 0
    last_ip: str | None = None
    last_country: str | None = None
    last_rule: str | None = None
    last_path: str | None = None
    last_blocked_at: datetime | None = None
    last_logged: dict[tuple[str, str], datetime] = field(default_factory=dict)
    listeners: list[Callable[[], None]] = field(default_factory=list)

    def record(
        self, ip: str, country: str | None, rule: str, path: str, now: datetime
    ) -> bool:
        """Record a block; return True if an event/log line should be emitted."""
        if self.day is None:
            self.day = dt_util.as_local(now).date()
        self.count += 1
        self.last_ip = ip
        self.last_country = country
        self.last_rule = rule
        self.last_path = path
        self.last_blocked_at = now

        # Entries are kept in insertion (= logging) order, so purging stops at
        # the first entry that is still fresh.
        last_logged = self.last_logged
        while last_logged:
            oldest_key = next(iter(last_logged))
            if now - last_logged[oldest_key] < BLOCK_LOG_INTERVAL:
                break
            del last_logged[oldest_key]

        key = (ip, rule)
        emit = key not in last_logged
        if emit:
            last_logged[key] = now
            while len(last_logged) > MAX_TRACKED_BLOCKS:
                del last_logged[next(iter(last_logged))]

        for listener in list(self.listeners):
            listener()
        return emit

    def reset(self) -> None:
        """Reset the daily counter (the throttle map is kept)."""
        self.day = dt_util.now().date()
        self.count = 0
        self.last_ip = None
        self.last_country = None
        self.last_rule = None
        self.last_path = None
        self.last_blocked_at = None
        for listener in list(self.listeners):
            listener()


@dataclass
class FirewallRuntime:
    """State shared between the middleware, switches, sensor and setup."""

    entry_id: str
    settings: FirewallSettings
    login_lock: bool = True
    country_filter: bool = True
    geoip: GeoIPDatabase | None = None
    stats: BlockStats = field(default_factory=BlockStats)

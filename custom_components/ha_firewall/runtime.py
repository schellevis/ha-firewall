"""Shared runtime state for HA Firewall (read by the request middleware)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import TYPE_CHECKING

from homeassistant.util import dt as dt_util

from .const import BLOCK_EMIT_LIMIT, BLOCK_EMIT_WINDOW, BLOCK_LOG_INTERVAL
from .rules import IPNetwork

if TYPE_CHECKING:
    from .blocklog import BlockLog
    from .rules import AsnInfo
    from .geoip import GeoIPDatabase

MAX_TRACKED_BLOCKS = 10_000


@dataclass(frozen=True, slots=True)
class FirewallSettings:
    """Immutable settings; replaced as a whole on options changes."""

    allowed_countries: frozenset[str]
    trusted: tuple[IPNetwork, ...]
    unlock_minutes: int
    allowed_asns: frozenset[int] = frozenset()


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
    # Global emission budget (independent of the source address).
    emit_window_start: datetime | None = None
    emit_count: int = 0
    suppressed: int = 0

    def record(
        self, ip: str, country: str | None, rule: str, path: str, now: datetime
    ) -> bool:
        """Record a block; return True if an event/log line should be emitted.

        `path` and `country` must already be sanitized by the caller
        (`rules.sanitize`; escaping twice would double the backslashes).
        """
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
            emit = self._take_emit_budget(now)
        if emit:
            last_logged[key] = now
            while len(last_logged) > MAX_TRACKED_BLOCKS:
                del last_logged[next(iter(last_logged))]

        for listener in list(self.listeners):
            listener()
        return emit

    def _take_emit_budget(self, now: datetime) -> bool:
        """Consume one unit of the global emission budget (fixed window)."""
        start = self.emit_window_start
        if start is None or not start <= now < start + BLOCK_EMIT_WINDOW:
            self.emit_window_start = now
            self.emit_count = 0
        if self.emit_count >= BLOCK_EMIT_LIMIT:
            # Not marked in last_logged, so the source can still be logged
            # once the budget allows it again.
            self.suppressed += 1
            return False
        self.emit_count += 1
        return True

    def take_suppressed(self) -> int:
        """Return and clear the number of emissions dropped by the budget."""
        suppressed, self.suppressed = self.suppressed, 0
        return suppressed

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
    # Opt-in (switch): write every blocked request to the block log file.
    log_blocked: bool = False
    geoip: GeoIPDatabase | None = None
    # Always set by async_setup_entry (one object per process, see __init__).
    asn_db: GeoIPDatabase[AsnInfo] | None = None
    stats: BlockStats = field(default_factory=BlockStats)
    # Process-wide writer; only active while `log_blocked` is set.
    block_log: BlockLog | None = None
    hook_installed: bool = True
    # True for the runtime a first setup publishes before its first await;
    # replaced by the final runtime in the setup's publication turn.
    provisional: bool = False

    def sync_block_log(self) -> None:
        """Run the block log writer exactly while `log_blocked` is on."""
        if self.block_log is None:
            return
        if self.log_blocked:
            self.block_log.start()
        else:
            self.block_log.stop()

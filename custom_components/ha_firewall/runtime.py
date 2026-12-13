"""Shared runtime state for HA Firewall (read by the request middleware)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import asyncio

    from .blocklog import BlockLog
    from .frontdoor import FrontDoor
    from .geoip import GeoIPDatabase
    from .rules import AsnInfo

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.util import dt as dt_util

from .const import (
    BLOCK_EMIT_LIMIT,
    BLOCK_EMIT_WINDOW,
    BLOCK_LOG_INTERVAL,
    CONF_ALLOWED_ASNS,
    CONF_ALLOWED_COUNTRIES,
    CONF_FRONT_DOOR_COUNTRY,
    CONF_IPSUM_MIN_SCORE,
    CONF_JAIL_DAYS,
    CONF_THREAT_LISTS,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_MINUTES,
    DEFAULT_ALLOWED_ASNS,
    DEFAULT_ALLOWED_COUNTRIES,
    DEFAULT_IPSUM_MIN_SCORE,
    DEFAULT_JAIL_DAYS,
    DEFAULT_TRUSTED_NETWORKS,
    DEFAULT_UNLOCK_MINUTES,
    DOMAIN,
)
from .jail import Jail
from .rules import (
    IPNetwork,
    clamp_jail_days,
    clamp_minutes,
    parse_asns,
    parse_networks,
)
from .threatlists import ThreatLists, clamp_ipsum_score, clean_selection

_LOGGER = logging.getLogger(__name__)

MAX_TRACKED_BLOCKS = 10_000


@dataclass(frozen=True, slots=True)
class FirewallSettings:
    """Immutable settings; replaced as a whole on options changes."""

    allowed_countries: frozenset[str]
    trusted: tuple[IPNetwork, ...]
    unlock_minutes: int
    allowed_asns: frozenset[int] = frozenset()
    jail_days: int = DEFAULT_JAIL_DAYS
    threat_lists: frozenset[str] = frozenset()
    ipsum_min_score: int = DEFAULT_IPSUM_MIN_SCORE
    front_door_country: bool = False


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

    def roll_over(self, today: date) -> None:
        """Reset the daily counter when `today` is a later local day.

        Like `reset()`, including the listener notification, but the stored
        day is `today` rather than the wall clock. A block that already
        rolled the day is left as it is.
        """
        if self.day is None or self.day == today:
            return
        self.day = today
        self.count = 0
        self.last_ip = None
        self.last_country = None
        self.last_rule = None
        self.last_path = None
        self.last_blocked_at = None
        for listener in list(self.listeners):
            listener()

    def record(
        self, ip: str, country: str | None, rule: str, path: str, now: datetime
    ) -> bool:
        """Record a block; return True if an event/log line should be emitted.

        `path` and `country` must already be sanitized by the caller
        (`rules.sanitize`; escaping twice would double the backslashes).
        """
        self.roll_over(dt_util.as_local(now).date())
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
            emit = self.take_emit_budget(now)
        if emit:
            last_logged[key] = now
            while len(last_logged) > MAX_TRACKED_BLOCKS:
                del last_logged[next(iter(last_logged))]

        for listener in list(self.listeners):
            listener()
        return emit

    def take_emit_budget(self, now: datetime) -> bool:
        """Consume one unit of the global emission budget (fixed window); also used for jail announcements."""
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


def _str_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{name} must be a list")  # noqa: TRY004
    return [str(item) for item in value]


def build_settings(options: Mapping[str, Any]) -> FirewallSettings:
    """Build immutable settings from entry options (raises ValueError)."""
    countries = _str_list(
        options.get(CONF_ALLOWED_COUNTRIES, DEFAULT_ALLOWED_COUNTRIES),
        CONF_ALLOWED_COUNTRIES,
    )
    networks = _str_list(
        options.get(CONF_TRUSTED_NETWORKS, DEFAULT_TRUSTED_NETWORKS),
        CONF_TRUSTED_NETWORKS,
    )
    return FirewallSettings(
        allowed_countries=frozenset(c.upper() for c in countries),
        trusted=tuple(parse_networks(networks)),
        unlock_minutes=clamp_minutes(
            options.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES)
        ),
        allowed_asns=frozenset(
            parse_asns(options.get(CONF_ALLOWED_ASNS, DEFAULT_ALLOWED_ASNS))
        ),
        jail_days=clamp_jail_days(options.get(CONF_JAIL_DAYS, DEFAULT_JAIL_DAYS)),
        threat_lists=clean_selection(options.get(CONF_THREAT_LISTS, [])),
        ipsum_min_score=clamp_ipsum_score(
            options.get(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE)
        ),
        front_door_country=options.get(CONF_FRONT_DOOR_COUNTRY) is True,
    )


def build_safe_settings(options: Mapping[str, Any]) -> FirewallSettings:
    """Best-effort settings from invalid options, erring on the strict side.

    Used at setup so invalid stored options never leave Home Assistant without
    a firewall: unusable trusted networks are dropped (they would only have
    allowed more), an unusable country list falls back to the default and an
    unusable duration to the default duration. Any exception (not only
    ValueError) takes the same fallback, so a stored value such as an
    overflowing unlock duration cannot stop the firewall from starting.
    """
    try:
        getter = options.get
    except Exception:  # noqa: BLE001 - the container itself may be unusable
        options = {}
        getter = options.get
    try:
        countries = frozenset(
            c.upper()
            for c in _str_list(
                getter(CONF_ALLOWED_COUNTRIES, DEFAULT_ALLOWED_COUNTRIES),
                CONF_ALLOWED_COUNTRIES,
            )
        )
    except Exception:  # noqa: BLE001 - strict fallback
        countries = frozenset(DEFAULT_ALLOWED_COUNTRIES)
    trusted: list[IPNetwork] = []
    try:
        networks = _str_list(
            getter(CONF_TRUSTED_NETWORKS, DEFAULT_TRUSTED_NETWORKS),
            CONF_TRUSTED_NETWORKS,
        )
    except Exception:  # noqa: BLE001 - strict fallback
        networks = []
    for network in networks:
        try:
            trusted.extend(parse_networks([network]))
        except Exception:  # noqa: BLE001 - drop one unusable network
            continue
    try:
        minutes = clamp_minutes(getter(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES))
    except Exception:  # noqa: BLE001 - OverflowError included; strict fallback
        minutes = DEFAULT_UNLOCK_MINUTES
    # Dropping an AS only removes an exemption (strict); a bad container
    # yields no exemptions at all and is never iterated.
    asns: set[int] = set()
    try:
        raw_asns = getter(CONF_ALLOWED_ASNS, DEFAULT_ALLOWED_ASNS)
    except Exception:  # noqa: BLE001 - strict fallback
        raw_asns = ()
    if isinstance(raw_asns, (list, tuple)):
        for value in raw_asns:
            try:
                asns.update(parse_asns([value]))
            except Exception:  # noqa: BLE001 - drop one unusable AS
                continue
    try:
        jail_days = clamp_jail_days(getter(CONF_JAIL_DAYS, DEFAULT_JAIL_DAYS))
    except Exception:  # noqa: BLE001 - fallback: the default duration
        jail_days = DEFAULT_JAIL_DAYS
    try:
        threat_lists = clean_selection(getter(CONF_THREAT_LISTS, []))
    except Exception:  # noqa: BLE001 - fallback: no lists
        threat_lists = frozenset()
    try:
        ipsum_min_score = clamp_ipsum_score(
            getter(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE)
        )
    except Exception:  # noqa: BLE001 - fallback: the default score
        ipsum_min_score = DEFAULT_IPSUM_MIN_SCORE
    try:
        front_door_country = getter(CONF_FRONT_DOOR_COUNTRY) is True
    except Exception:  # noqa: BLE001 - fallback: country rules stay off at the door
        front_door_country = False
    return FirewallSettings(
        countries,
        tuple(trusted),
        minutes,
        frozenset(asns),
        jail_days=jail_days,
        threat_lists=threat_lists,
        ipsum_min_score=ipsum_min_score,
        front_door_country=front_door_country,
    )


def _settings_from(options: Mapping[str, Any]) -> FirewallSettings:
    try:
        return build_settings(options)
    except Exception as err:  # noqa: BLE001 - never leave HA unprotected
        _LOGGER.error(
            "HA Firewall: invalid options (%s); enforcing with safe fallbacks", err
        )
        return build_safe_settings(options)


@dataclass
class FirewallRuntime:
    """Process-wide firewall state; created once, never replaced or removed."""

    settings: FirewallSettings
    geoip: GeoIPDatabase[str]
    asn_db: GeoIPDatabase[AsnInfo]
    block_log: BlockLog
    login_lock: bool = True
    country_filter: bool = True
    method_filter: bool = True
    # Known callback routes bypass the country filter (and only that filter).
    callback_exemption: bool = True
    # Gates the jail and tripwire rows (adding and blocking). Off by default.
    tripwire: bool = False
    # Gates the threat-list row. On by default; it only matters once a list is selected.
    threat_lists: bool = True
    # Opt-in (switch): write every blocked request to the block log file.
    log_blocked: bool = False
    # Opt-in (switch): path-independent rules on the Nabu Casa connector.
    front_door: bool = False
    stats: BlockStats = field(default_factory=BlockStats)
    # Process-wide jail; `_create_state` passes one backed by a Store.
    jail: Jail = field(default_factory=Jail)
    # Process-wide threat-list manager; `_create_state` passes one.
    threat: ThreatLists | None = None
    # Front-door controller; `_create_state` passes one. None until then.
    door: FrontDoor | None = None
    hook_installed: bool = False
    # The sensor restored the persisted count in this lifetime.
    stats_restored: bool = False
    # Retirement of the last popped UnlockManager.
    retiring: asyncio.Task[None] | None = None
    # Identity of the options `settings` was last derived from.
    options_seen: Mapping[str, Any] | None = None

    def sync_block_log(self) -> None:
        """Run the block log writer exactly while `log_blocked` is on."""
        if self.block_log is None:
            return
        if self.log_blocked:
            self.block_log.start()
        else:
            self.block_log.stop()

    def reset_flags(self) -> None:
        """Rule switches on, tripwire and block log off (a new lifetime's defaults)."""
        self.login_lock = True
        self.country_filter = True
        self.method_filter = True
        self.callback_exemption = True
        self.tripwire = False
        self.threat_lists = True
        self.log_blocked = False
        self.front_door = False


@callback
def active(hass: HomeAssistant) -> tuple[FirewallRuntime, ConfigEntry] | None:
    """The state and the enabled firewall entry, or None when nothing is enforced."""
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is None:
        return None
    for entry in hass.config_entries.async_entries(
        DOMAIN, include_ignore=False, include_disabled=False
    ):
        return rt, entry
    return None

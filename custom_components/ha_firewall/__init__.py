"""HA Firewall: login lock, country filter and emergency unlock for Home Assistant."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import contextlib
from dataclasses import dataclass
from datetime import timedelta
import logging
from pathlib import Path
import time
from typing import Any

from homeassistant.components.http.ban import KEY_BAN_MANAGER, KEY_LOGIN_THRESHOLD
from homeassistant.config_entries import (
    SIGNAL_CONFIG_ENTRY_CHANGED,
    ConfigEntry,
    ConfigEntryChange,
    ConfigEntryState,
)
from homeassistant.const import EVENT_HOMEASSISTANT_CLOSE, Platform
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import (
    device_registry as dr,
    entity_registry as er,
    issue_registry as ir,
)
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.event import async_track_time_change, async_track_time_interval
from homeassistant.util import dt as dt_util

from .const import (
    CONF_ALLOWED_ASNS,
    BLOCK_LOG_FILE,
    CONF_ALLOWED_COUNTRIES,
    CONF_ENROLLED_COUNTER,
    CONF_LOG_BLOCKED,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DEFAULT_ALLOWED_ASNS,
    DEFAULT_ALLOWED_COUNTRIES,
    DEFAULT_LOG_BLOCKED,
    DEFAULT_TRUSTED_NETWORKS,
    DEFAULT_UNLOCK_MINUTES,
    DOMAIN,
    GEOIP_DIR,
    HOSTING_ASNS,
    ISSUE_ASN,
    ISSUE_GEOIP,
    ISSUE_HOSTING_ASN,
    ISSUE_HOOK,
    ISSUE_THRESHOLD,
)
from .blocklog import BlockLog
from .geoip import ASN, COUNTRY, DatabaseKind, GeoIPDatabase
from .hook import hook_order_ok, install_hook
from .rules import IPNetwork, clamp_minutes, format_asn, parse_asns, parse_networks
from .runtime import FirewallRuntime, FirewallSettings
from .unlock import (
    RECORD_FILE,
    TOTP_STEP,
    UNLOCK_MANAGER_KEY,
    UnlockManager,
    UnlockView,
    secret_id,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SWITCH, Platform.SENSOR]
VIEW_REGISTERED_KEY = "ha_firewall_view_registered"
GEOIP_UPDATE_INTERVAL = timedelta(hours=24)
# Process-wide: one GeoIPDatabase per kind (keyed by kind.label), kept across
# reloads and teardown so database work always serialises on one lock.
GEOIP_REGISTRY_KEY = "ha_firewall_geoip_databases"
# Process-wide: the one BlockLog (writer thread only while opted in), kept
# across reloads and teardown like the databases.
BLOCK_LOG_KEY = "ha_firewall_block_log"
# Seconds the shutdown waits for the writer thread to finish its queue.
BLOCK_LOG_FLUSH_TIMEOUT = 5
# Process-wide: remover of the options update listener. Registered once and
# kept across reloads so options changes always reach the enforcing runtime.
OPTIONS_LISTENER_KEY = "ha_firewall_options_listener"
# Process-wide: remover of the ASN swap observer on the registry object. Kept
# across reloads so a swap in the reload gap still re-evaluates the issues.
ASN_LISTENER_KEY = "ha_firewall_asn_listener"
# Process-wide: remover of the owner watch that routes a disable/removal of a
# not-LOADED entry to the teardown. Pinned HA skips async_unload_entry for a
# SETUP_ERROR entry and, for an entry already NOT_LOADED (unloaded while
# enabled), disables it without any config-entry signal. The watch therefore
# re-checks the owner on config-entry changes, on the device/entity registry
# `disabled_by` updates the disable performs, and periodically as a fallback.
ENTRY_CHANGED_KEY = "ha_firewall_entry_changed"
OWNER_CHECK_INTERVAL = timedelta(minutes=1)


@dataclass
class FirewallEntryData:
    """Per-entry data shared with the platforms."""

    runtime: FirewallRuntime
    # True when the runtime has no carried-over stats, so the sensor may
    # restore the count from the restore-state cache.
    restore_stats: bool


type FirewallConfigEntry = ConfigEntry[FirewallEntryData]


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
    log_blocked = options.get(CONF_LOG_BLOCKED, DEFAULT_LOG_BLOCKED)
    if not isinstance(log_blocked, bool):
        raise ValueError(f"{CONF_LOG_BLOCKED} must be a boolean")  # noqa: TRY004
    return FirewallSettings(
        log_blocked=log_blocked,
        allowed_countries=frozenset(c.upper() for c in countries),
        trusted=tuple(parse_networks(networks)),
        unlock_minutes=clamp_minutes(
            options.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES)
        ),
        allowed_asns=frozenset(
            parse_asns(options.get(CONF_ALLOWED_ASNS, DEFAULT_ALLOWED_ASNS))
        ),
    )


def build_safe_settings(options: Mapping[str, Any]) -> FirewallSettings:
    """Best-effort settings from invalid options, erring on the strict side.

    Used at setup so invalid stored options never leave Home Assistant without
    a firewall: unusable trusted networks are dropped (they would only have
    allowed more), an unusable country list falls back to the default and an
    unusable duration to the default duration.
    """
    try:
        countries = frozenset(
            c.upper()
            for c in _str_list(
                options.get(CONF_ALLOWED_COUNTRIES, DEFAULT_ALLOWED_COUNTRIES),
                CONF_ALLOWED_COUNTRIES,
            )
        )
    except ValueError:
        countries = frozenset(DEFAULT_ALLOWED_COUNTRIES)
    trusted: list[IPNetwork] = []
    try:
        networks = _str_list(
            options.get(CONF_TRUSTED_NETWORKS, DEFAULT_TRUSTED_NETWORKS),
            CONF_TRUSTED_NETWORKS,
        )
    except ValueError:
        networks = []
    for network in networks:
        try:
            trusted.extend(parse_networks([network]))
        except ValueError:
            continue
    try:
        minutes = clamp_minutes(options.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES))
    except ValueError:
        minutes = DEFAULT_UNLOCK_MINUTES
    # Dropping an AS only removes an exemption (strict); a bad container
    # yields no exemptions at all and is never iterated.
    asns: set[int] = set()
    raw_asns = options.get(CONF_ALLOWED_ASNS, DEFAULT_ALLOWED_ASNS)
    if isinstance(raw_asns, (list, tuple)):
        for value in raw_asns:
            try:
                asns.update(parse_asns([value]))
            except ValueError:
                continue
    return FirewallSettings(
        countries,
        tuple(trusted),
        minutes,
        frozenset(asns),
        log_blocked=options.get(CONF_LOG_BLOCKED) is True,
    )


def _settings_from(options: Mapping[str, Any]) -> FirewallSettings:
    try:
        return build_settings(options)
    except ValueError as err:
        # Never leave HA unprotected because of bad stored options.
        _LOGGER.error(
            "HA Firewall: invalid options (%s); enforcing with safe fallbacks", err
        )
        return build_safe_settings(options)


def device_info(entry: ConfigEntry) -> DeviceInfo:
    """Return the single service device."""
    return DeviceInfo(
        identifiers={(DOMAIN, entry.entry_id)},
        name="HA Firewall",
        entry_type=DeviceEntryType.SERVICE,
    )


@callback
def _set_issue(
    hass: HomeAssistant,
    issue_id: str,
    active: bool,
    severity: ir.IssueSeverity,
    placeholders: dict[str, str] | None = None,
) -> None:
    if active:
        ir.async_create_issue(
            hass,
            DOMAIN,
            issue_id,
            is_fixable=False,
            severity=severity,
            translation_key=issue_id,
            translation_placeholders=placeholders,
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, issue_id)


@callback
def _update_asn_issues(hass: HomeAssistant, rt: FirewallRuntime) -> None:
    """Re-evaluate the ASN database and hosting-ASN Repairs issues."""
    asns = rt.settings.allowed_asns
    db = rt.asn_db
    _set_issue(
        hass,
        ISSUE_ASN,
        bool(asns) and not (db is not None and db.loaded),
        ir.IssueSeverity.WARNING,
    )
    hosting = sorted(n for n in asns if n in HOSTING_ASNS)
    _set_issue(
        hass,
        ISSUE_HOSTING_ASN,
        bool(hosting),
        ir.IssueSeverity.WARNING,
        {"asns": ", ".join(f"{format_asn(n)} ({HOSTING_ASNS[n]})" for n in hosting)}
        if hosting
        else None,
    )


def _registry_db[T](hass: HomeAssistant, kind: DatabaseKind[T]) -> GeoIPDatabase[T]:
    """Get or create (no I/O) the process-wide database object of a kind."""
    registry: dict[str, GeoIPDatabase[Any]] = hass.data.setdefault(
        GEOIP_REGISTRY_KEY, {}
    )
    db = registry.get(kind.label)
    if db is None:
        db = GeoIPDatabase(hass, Path(hass.config.path(GEOIP_DIR)), kind)
        registry[kind.label] = db
    return db


def _block_log(hass: HomeAssistant) -> BlockLog:
    """Get or create (no I/O, no thread) the process-wide block log."""
    block_log: BlockLog | None = hass.data.get(BLOCK_LOG_KEY)
    if block_log is None:
        block_log = BlockLog(Path(hass.config.path(GEOIP_DIR, BLOCK_LOG_FILE)))
        hass.data[BLOCK_LOG_KEY] = block_log
    return block_log


@callback
def _sync_block_log(rt: FirewallRuntime) -> None:
    """Run the block log writer exactly while the option is on."""
    if rt.block_log is None:
        return
    if rt.settings.log_blocked:
        rt.block_log.start()
    else:
        rt.block_log.stop()


def _asn_still_wanted(hass: HomeAssistant) -> bool:
    """After an await: False (and closed if revoked) unless the list is non-empty."""
    cur: FirewallRuntime | None = hass.data.get(DOMAIN)
    if cur is None:
        return False  # teardown owns closing
    if not cur.settings.allowed_asns:
        if cur.asn_db is not None:
            cur.asn_db.close()
        _update_asn_issues(hass, cur)
        return False
    return True


async def _async_sync_asn(hass: HomeAssistant) -> None:
    """Load and update the ASN database while the allowlist is non-empty.

    Never closes the database because the runtime object changed: the object
    is shared with any successor runtime (process-wide registry).
    """
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is None or not rt.settings.allowed_asns or rt.asn_db is None:
        return
    try:
        if not rt.asn_db.loaded:
            await rt.asn_db.async_load()
            if not _asn_still_wanted(hass):
                return
            rt = hass.data[DOMAIN]
        if rt.asn_db is not None:
            await rt.asn_db.async_update()
            if not _asn_still_wanted(hass):
                return
    except Exception as err:  # noqa: BLE001 - fail closed, logged once
        _LOGGER.warning("HA Firewall: ASN database sync failed (%s)", type(err).__name__)
    cur: FirewallRuntime | None = hass.data.get(DOMAIN)
    if cur is not None:
        _update_asn_issues(hass, cur)


async def _async_get_manager(
    hass: HomeAssistant, entry: ConfigEntry
) -> UnlockManager:
    """Reuse the live manager for the same secret, else retire it and load a new one."""
    current: UnlockManager | None = hass.data.get(UNLOCK_MANAGER_KEY)
    sid = secret_id(entry.data[CONF_TOTP_SECRET])
    if current is not None and not current.retired and current.secret_id == sid:
        return current
    if current is not None:
        await current.async_retire()

    def minutes() -> int:
        rt: FirewallRuntime | None = hass.data.get(DOMAIN)
        return rt.settings.unlock_minutes if rt is not None else DEFAULT_UNLOCK_MINUTES

    def country(ip: Any) -> str | None:
        rt: FirewallRuntime | None = hass.data.get(DOMAIN)
        if rt is None or rt.geoip is None or not rt.geoip.loaded:
            return None
        return rt.geoip.lookup(ip)

    enrolled = entry.data.get(CONF_ENROLLED_COUNTER)
    if not isinstance(enrolled, int) or isinstance(enrolled, bool):
        # Unknown enrollment step: only accept codes newer than now.
        enrolled = int(time.time() // TOTP_STEP)
    manager = UnlockManager(
        hass,
        unlock_id=entry.data[CONF_UNLOCK_ID],
        totp_secret=entry.data[CONF_TOTP_SECRET],
        enrolled_counter=enrolled,
        minutes_getter=minutes,
        country_getter=country,
    )
    await manager.async_load()
    hass.data[UNLOCK_MANAGER_KEY] = manager
    return manager


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Migrate an old config entry (only version 1 exists so far)."""
    if entry.version > 1:
        # Downgrade from a newer version of the integration: refuse.
        _LOGGER.error(
            "HA Firewall: config entry version %s is newer than this integration",
            entry.version,
        )
        return False
    return True


@callback
def _register_process_listeners(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Register the process-lifetime listeners (once; removed at teardown).

    Not tied to async_on_unload, so they keep serving the enforcing runtime
    across reloads and failed replacement setups.
    """
    if OPTIONS_LISTENER_KEY not in hass.data:
        hass.data[OPTIONS_LISTENER_KEY] = entry.add_update_listener(
            _async_options_updated
        )

    if ASN_LISTENER_KEY not in hass.data:

        @callback
        def _asn_changed() -> None:
            rt: FirewallRuntime | None = hass.data.get(DOMAIN)
            if rt is not None:
                _update_asn_issues(hass, rt)

        hass.data[ASN_LISTENER_KEY] = _registry_db(hass, ASN).async_add_listener(
            _asn_changed
        )

    if ENTRY_CHANGED_KEY not in hass.data:
        owner = entry.entry_id

        @callback
        def _check_owner(*_args: Any) -> None:
            """Tear down once the owning entry is removed or disabled and unloaded."""
            current = hass.config_entries.async_get_entry(owner)
            if current is not None and not (
                current.disabled_by is not None
                and current.state is ConfigEntryState.NOT_LOADED
            ):
                return
            manager = _teardown_shared_state(hass)
            if manager is not None:
                hass.async_create_task(
                    manager.async_retire(), "ha_firewall retire unlock manager"
                )

        @callback
        def _entry_changed(change: ConfigEntryChange, changed: ConfigEntry) -> None:
            if changed.entry_id == owner:
                _check_owner()

        @callback
        def _disabled_by_changed(data: Mapping[str, Any]) -> bool:
            return data.get("action") == "update" and "disabled_by" in data.get(
                "changes", {}
            )

        @callback
        def _registry_changed(_event: Event[Any]) -> None:
            _check_owner()

        async def _flush_block_log(_event: Event[Any]) -> None:
            """Home Assistant is closing: write out the queued lines."""
            block_log: BlockLog | None = hass.data.get(BLOCK_LOG_KEY)
            if block_log is not None and (thread := block_log.stop()) is not None:
                await hass.async_add_executor_job(thread.join, BLOCK_LOG_FLUSH_TIMEOUT)

        removers = [
            hass.bus.async_listen_once(EVENT_HOMEASSISTANT_CLOSE, _flush_block_log),
            async_dispatcher_connect(hass, SIGNAL_CONFIG_ENTRY_CHANGED, _entry_changed),
            hass.bus.async_listen(
                er.EVENT_ENTITY_REGISTRY_UPDATED,
                _registry_changed,
                event_filter=_disabled_by_changed,
            ),
            hass.bus.async_listen(
                dr.EVENT_DEVICE_REGISTRY_UPDATED,
                _registry_changed,
                event_filter=_disabled_by_changed,
            ),
            async_track_time_interval(
                hass,
                _check_owner,
                OWNER_CHECK_INTERVAL,
                name="ha_firewall owner check",
                cancel_on_shutdown=True,
            ),
        ]

        @callback
        def _remove_watch() -> None:
            for remove in removers:
                with contextlib.suppress(ValueError):
                    remove()

        hass.data[ENTRY_CHANGED_KEY] = _remove_watch


async def async_setup_entry(hass: HomeAssistant, entry: FirewallConfigEntry) -> bool:
    """Set up HA Firewall from a config entry."""
    # Once per process and before any await, so options changes and ASN swaps
    # during a reload still reach the old runtime.
    _register_process_listeners(hass, entry)

    geoip = _registry_db(hass, COUNTRY)
    asn_db = _registry_db(hass, ASN)

    # First setup (process start or after a teardown): enforce before the
    # first await. The login lock needs neither the GeoIP database nor the
    # unlock manager; the country filter applies once the database is loaded.
    # If this setup fails later on, the provisional runtime keeps enforcing.
    if hass.data.get(DOMAIN) is None:
        hass.data[DOMAIN] = FirewallRuntime(
            entry_id=entry.entry_id,
            settings=_settings_from(entry.options),
            geoip=geoip,
            asn_db=asn_db,
            provisional=True,
        )
    hook_installed = install_hook(hass)
    _set_issue(
        hass,
        ISSUE_HOOK,
        not (hook_installed and hook_order_ok(hass)),
        ir.IssueSeverity.ERROR,
    )

    if not geoip.loaded:
        await geoip.async_load()
    entry.async_create_background_task(
        hass, geoip.async_update(), "ha_firewall geoip update"
    )

    await _async_get_manager(hass, entry)

    # Publication turn: no await from here to `hass.data[DOMAIN] = runtime`,
    # so options changed while the awaits above ran are not missed.
    previous: FirewallRuntime | None = hass.data.get(DOMAIN)
    runtime = FirewallRuntime(
        entry_id=entry.entry_id,
        settings=_settings_from(entry.options),
        geoip=geoip,
        asn_db=asn_db,
        block_log=_block_log(hass),
    )
    restore_stats = True
    if previous is not None:
        runtime.login_lock = previous.login_lock
        runtime.country_filter = previous.country_filter
        if previous.provisional:
            # Blocks counted during startup; the sensor still restores (adds)
            # the count persisted before the restart. Stats of an earlier day
            # (failed setup retried after midnight: the midnight listener was
            # never installed) are dropped.
            if previous.stats.day in (None, dt_util.now().date()):
                runtime.stats = previous.stats
        elif previous.stats.day == dt_util.now().date():
            runtime.stats = previous.stats
            restore_stats = False

    # Single assignment: enforcement continues with the old runtime until here.
    hass.data[DOMAIN] = runtime
    _sync_block_log(runtime)
    entry.runtime_data = FirewallEntryData(runtime, restore_stats)

    if not hass.data.get(VIEW_REGISTERED_KEY):
        hass.http.register_view(UnlockView)
        hass.data[VIEW_REGISTERED_KEY] = True

    # Without the hook nothing is enforced: the switches become unavailable.
    # A wrong order is reported too (forwarded requests then fail closed).
    runtime.hook_installed = hook_installed
    hook_ok = runtime.hook_installed and hook_order_ok(hass)
    _set_issue(hass, ISSUE_HOOK, not hook_ok, ir.IssueSeverity.ERROR)

    app = hass.http.app
    threshold_disabled = KEY_BAN_MANAGER not in app or app.get(KEY_LOGIN_THRESHOLD, 0) < 1
    _set_issue(hass, ISSUE_THRESHOLD, threshold_disabled, ir.IssueSeverity.WARNING)

    @callback
    def _geoip_changed() -> None:
        _set_issue(hass, ISSUE_GEOIP, not geoip.loaded, ir.IssueSeverity.WARNING)

    _geoip_changed()
    entry.async_on_unload(geoip.async_add_listener(_geoip_changed))

    _update_asn_issues(hass, runtime)
    if runtime.settings.allowed_asns:
        entry.async_create_background_task(
            hass, _async_sync_asn(hass), "ha_firewall asn sync"
        )
    else:
        asn_db.close()

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    async def _daily_update(_now: Any) -> None:
        await geoip.async_update()
        await _async_sync_asn(hass)

    @callback
    def _midnight(_now: Any) -> None:
        rt: FirewallRuntime | None = hass.data.get(DOMAIN)
        if rt is not None:
            rt.stats.reset()

    entry.async_on_unload(
        async_track_time_interval(hass, _daily_update, GEOIP_UPDATE_INTERVAL)
    )
    entry.async_on_unload(
        async_track_time_change(hass, _midnight, hour=0, minute=0, second=0)
    )
    return True


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Apply changed options in place (no reload) to the enforcing runtime."""
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is None:
        return
    try:
        settings = build_settings(entry.options)
    except ValueError as err:
        _LOGGER.error(
            "HA Firewall: invalid options (%s), keeping the previous settings", err
        )
        return
    # Settings first, synchronously: no await before this assignment.
    rt.settings = settings
    _sync_block_log(rt)
    if not settings.allowed_asns and rt.asn_db is not None:
        rt.asn_db.close()
    _update_asn_issues(hass, rt)
    if settings.allowed_asns:
        entry.async_create_background_task(
            hass, _async_sync_asn(hass), "ha_firewall asn sync"
        )


_OWNED_KEYS = (
    DOMAIN,
    UNLOCK_MANAGER_KEY,
    OPTIONS_LISTENER_KEY,
    ASN_LISTENER_KEY,
    ENTRY_CHANGED_KEY,
)


@callback
def _teardown_shared_state(hass: HomeAssistant) -> UnlockManager | None:
    """Synchronous part of the final teardown; returns the manager to retire.

    Drops every piece of shared state in one event-loop turn, so a successor
    setup can never be affected by a teardown that is still finishing. A
    no-op (None) when nothing is owned any more, so repeated calls are safe.
    """
    if not any(key in hass.data for key in _OWNED_KEYS):
        return None
    for key in (OPTIONS_LISTENER_KEY, ASN_LISTENER_KEY, ENTRY_CHANGED_KEY):
        remove_listener: Callable[[], None] | None = hass.data.pop(key, None)
        if remove_listener is not None:
            with contextlib.suppress(ValueError):
                remove_listener()
    rt: FirewallRuntime | None = hass.data.pop(DOMAIN, None)
    # Close every registered database, also when no runtime was published
    # (failed first setup); the objects stay in the registry for reuse.
    databases: dict[int, Any] = {
        id(db): db for db in hass.data.get(GEOIP_REGISTRY_KEY, {}).values()
    }
    if rt is not None:
        for db in (rt.geoip, rt.asn_db):
            if db is not None:
                databases.setdefault(id(db), db)
    for db in databases.values():
        db.close()
    block_log: BlockLog | None = hass.data.get(BLOCK_LOG_KEY)
    if block_log is not None:
        block_log.stop()
    manager: UnlockManager | None = hass.data.pop(UNLOCK_MANAGER_KEY, None)
    for issue_id in (
        ISSUE_GEOIP,
        ISSUE_HOOK,
        ISSUE_THRESHOLD,
        ISSUE_ASN,
        ISSUE_HOSTING_ASN,
    ):
        ir.async_delete_issue(hass, DOMAIN, issue_id)
    return manager


async def _async_teardown(hass: HomeAssistant) -> None:
    """Stop enforcing: drop the runtime, the unlock manager and the issues."""
    manager = _teardown_shared_state(hass)
    # The only await: retire the manager captured above. Nothing after it
    # touches shared state.
    if manager is not None:
        await manager.async_retire()


async def async_unload_entry(hass: HomeAssistant, entry: FirewallConfigEntry) -> bool:
    """Unload; the runtime keeps enforcing unless the entry is disabled."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok and entry.disabled_by is not None:
        await _async_teardown(hass)
    return unload_ok


def _delete_record(path: str) -> None:
    Path(path).unlink(missing_ok=True)


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Remove runtime, unlock manager and the unlock record."""
    await _async_teardown(hass)
    await hass.async_add_executor_job(
        _delete_record, hass.config.path(".storage", RECORD_FILE)
    )

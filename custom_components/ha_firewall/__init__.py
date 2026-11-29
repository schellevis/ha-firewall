"""HA Firewall: login lock, country filter and emergency unlock for Home Assistant."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
import logging
from pathlib import Path
import time
from typing import Any

from homeassistant.components.http.ban import KEY_BAN_MANAGER, KEY_LOGIN_THRESHOLD
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.event import async_track_time_change, async_track_time_interval
from homeassistant.util import dt as dt_util

from .const import (
    CONF_ALLOWED_COUNTRIES,
    CONF_ENROLLED_COUNTER,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DEFAULT_ALLOWED_COUNTRIES,
    DEFAULT_TRUSTED_NETWORKS,
    DEFAULT_UNLOCK_MINUTES,
    DOMAIN,
    GEOIP_DIR,
    ISSUE_GEOIP,
    ISSUE_HOOK,
    ISSUE_THRESHOLD,
)
from .geoip import GeoIPDatabase
from .hook import hook_order_ok, install_hook
from .rules import IPNetwork, clamp_minutes, parse_networks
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
    return FirewallSettings(
        allowed_countries=frozenset(c.upper() for c in countries),
        trusted=tuple(parse_networks(networks)),
        unlock_minutes=clamp_minutes(
            options.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES)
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
    return FirewallSettings(countries, tuple(trusted), minutes)


def device_info(entry: ConfigEntry) -> DeviceInfo:
    """Return the single service device."""
    return DeviceInfo(
        identifiers={(DOMAIN, entry.entry_id)},
        name="HA Firewall",
        entry_type=DeviceEntryType.SERVICE,
    )


@callback
def _set_issue(
    hass: HomeAssistant, issue_id: str, active: bool, severity: ir.IssueSeverity
) -> None:
    if active:
        ir.async_create_issue(
            hass,
            DOMAIN,
            issue_id,
            is_fixable=False,
            severity=severity,
            translation_key=issue_id,
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, issue_id)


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


async def async_setup_entry(hass: HomeAssistant, entry: FirewallConfigEntry) -> bool:
    """Set up HA Firewall from a config entry."""
    previous: FirewallRuntime | None = hass.data.get(DOMAIN)
    try:
        settings = build_settings(entry.options)
    except ValueError as err:
        # Never leave HA unprotected because of bad stored options.
        _LOGGER.error(
            "HA Firewall: invalid options (%s); enforcing with safe fallbacks", err
        )
        settings = build_safe_settings(entry.options)
    runtime = FirewallRuntime(entry_id=entry.entry_id, settings=settings)
    if previous is not None:
        runtime.login_lock = previous.login_lock
        runtime.country_filter = previous.country_filter

    if previous is not None and previous.geoip is not None and previous.geoip.loaded:
        # Keep the working in-memory reader across a reload; it is only
        # replaced by a downloaded database that passed validation.
        geoip = previous.geoip
    else:
        geoip = GeoIPDatabase(hass, Path(hass.config.path(GEOIP_DIR)))
        await geoip.async_load()
    runtime.geoip = geoip
    entry.async_create_background_task(
        hass, geoip.async_update(), "ha_firewall geoip update"
    )

    await _async_get_manager(hass, entry)

    restore_stats = True
    today = dt_util.now().date()
    if previous is not None and previous.stats.day == today:
        runtime.stats = previous.stats
        restore_stats = False

    # Single assignment: enforcement continues with the old runtime until here.
    hass.data[DOMAIN] = runtime
    if previous is not None and previous.geoip is not None and previous.geoip is not geoip:
        previous.geoip.close()
    entry.runtime_data = FirewallEntryData(runtime, restore_stats)

    if not hass.data.get(VIEW_REGISTERED_KEY):
        hass.http.register_view(UnlockView)
        hass.data[VIEW_REGISTERED_KEY] = True

    # Without the hook nothing is enforced: the switches become unavailable.
    # A wrong order is reported too (forwarded requests then fail closed).
    runtime.hook_installed = install_hook(hass)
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

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    async def _daily_update(_now: Any) -> None:
        await geoip.async_update()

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
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))
    return True


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Apply changed options in place (no reload)."""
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
    rt.settings = settings


async def _async_teardown(hass: HomeAssistant) -> None:
    """Stop enforcing: drop the runtime, the unlock manager and the issues."""
    rt: FirewallRuntime | None = hass.data.pop(DOMAIN, None)
    if rt is not None and rt.geoip is not None:
        rt.geoip.close()
    manager: UnlockManager | None = hass.data.pop(UNLOCK_MANAGER_KEY, None)
    if manager is not None:
        await manager.async_retire()
    for issue_id in (ISSUE_GEOIP, ISSUE_HOOK, ISSUE_THRESHOLD):
        ir.async_delete_issue(hass, DOMAIN, issue_id)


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

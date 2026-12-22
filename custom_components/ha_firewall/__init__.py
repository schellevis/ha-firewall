"""HA Firewall: login lock, country filter and emergency unlock for Home Assistant."""

from __future__ import annotations

from datetime import timedelta
import logging
from pathlib import Path
import time
from typing import Any

from homeassistant.config_entries import (
    SIGNAL_CONFIG_ENTRY_CHANGED,
    SOURCE_IGNORE,
    ConfigEntry,
    ConfigEntryChange,
    ConfigEntryState,
)
from homeassistant.const import EVENT_HOMEASSISTANT_CLOSE, Platform
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import config_validation as cv, issue_registry as ir
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.event import async_track_time_change, async_track_time_interval
from homeassistant.helpers.typing import ConfigType
from homeassistant.util import dt as dt_util

from . import compat
from .const import (
    BLOCK_LOG_FILE,
    CONF_ABUSEIPDB_KEY,
    CONF_ALLOWED_ASNS,
    CONF_ENROLLED_COUNTER,
    CONF_LOG_BLOCKED,
    CONF_TOTP_SECRET,
    CONF_UNLOCK_ID,
    DEFAULT_UNLOCK_MINUTES,
    DOMAIN,
    GEOIP_DIR,
    HOSTING_ASNS,
    ISSUE_ABUSEIPDB_KEY,
    ISSUE_ASN,
    ISSUE_COMPAT,
    ISSUE_FRONT_DOOR_UNAVAILABLE,
    ISSUE_GEOIP,
    ISSUE_HOOK,
    ISSUE_HOSTING_ASN,
    ISSUE_THREAT_LIST_STALE,
    ISSUE_THREAT_LIST_UNAVAILABLE,
    ISSUE_THRESHOLD,
    SIGNAL_CLOUD_REMOTE_UPDATE,
)
from .blocklog import BlockLog
from .frontdoor import FrontDoor, async_reconcile
from .geoip import ASN, COUNTRY, GeoIPDatabase
from .hook import hook_order_ok, install_hook
from .jail import Jail, jail_store
from .rules import format_asn
from .services import async_register_services
from .runtime import (
    BlockStats,
    FirewallRuntime,
    _settings_from,
    active,
    build_safe_settings,
    build_settings,
)
from .threatlists import REFRESH_TICK, ThreatLists, remove_dir, threat_store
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
# Seconds the shutdown waits for the writer thread to finish its queue.
BLOCK_LOG_FLUSH_TIMEOUT = 5

# Re-exported for tests and the options flow (defined in runtime).
__all__ = ["build_safe_settings", "build_settings"]

_LIFETIME_ISSUES = (
    ISSUE_GEOIP,
    ISSUE_HOOK,
    ISSUE_COMPAT,
    ISSUE_THRESHOLD,
    ISSUE_ASN,
    ISSUE_HOSTING_ASN,
    ISSUE_THREAT_LIST_UNAVAILABLE,
    ISSUE_THREAT_LIST_STALE,
    ISSUE_ABUSEIPDB_KEY,
    ISSUE_FRONT_DOOR_UNAVAILABLE,
)
# A disable in these states still has an unload of this lifetime ahead of it
# (or in progress). The listener ends the lifetime only once that cannot happen.
_UNLOAD_FOLLOWS = (
    ConfigEntryState.LOADED,
    ConfigEntryState.SETUP_IN_PROGRESS,
    ConfigEntryState.UNLOAD_IN_PROGRESS,
)

type FirewallConfigEntry = ConfigEntry[FirewallRuntime]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the integration's services."""
    async_register_services(hass)
    return True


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
    present: bool,
    severity: ir.IssueSeverity,
    placeholders: dict[str, str] | None = None,
) -> None:
    if present:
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
        bool(asns) and db is not None and not db.loaded and db.update_attempted,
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


@callback
def _update_list_issues(hass: HomeAssistant, rt: FirewallRuntime) -> None:
    """Re-evaluate the threat-list Repairs issues (no key in any placeholder)."""
    lists = rt.threat
    if lists is None:
        return
    unavailable = lists.unavailable_ids()
    stale = lists.stale_ids()
    _set_issue(hass, ISSUE_THREAT_LIST_UNAVAILABLE, bool(unavailable), ir.IssueSeverity.WARNING,
               {"lists": ", ".join(unavailable)} if unavailable else None)
    _set_issue(hass, ISSUE_THREAT_LIST_STALE, bool(stale), ir.IssueSeverity.WARNING,
               {"lists": ", ".join(stale)} if stale else None)
    _set_issue(hass, ISSUE_ABUSEIPDB_KEY,
               lists.key_invalid and "abuseipdb" in lists.selection, ir.IssueSeverity.WARNING)


async def _async_sync_lists(hass: HomeAssistant, refresh: bool = True) -> None:
    """Apply the stored options to the list manager, then refresh what is due."""
    found = active(hass)
    if found is None:
        return
    rt, entry = found
    if rt.threat is None:
        return
    s = rt.settings
    await rt.threat.async_configure(
        s.threat_lists, str(entry.options.get(CONF_ABUSEIPDB_KEY) or ""), s.ipsum_min_score
    )
    if refresh and active(hass) is not None:
        await rt.threat.async_refresh()


def _asn_still_wanted(hass: HomeAssistant) -> bool:
    """After an await: False unless an enabled entry still wants the ASN reader."""
    if active(hass) is None:
        return False
    cur: FirewallRuntime = hass.data[DOMAIN]
    if not cur.settings.allowed_asns:
        cur.asn_db.close()
        _update_asn_issues(hass, cur)
        return False
    return True


async def _async_sync_asn(hass: HomeAssistant) -> None:
    """Load and update the ASN database while the allowlist is non-empty."""
    if active(hass) is None:
        return
    rt: FirewallRuntime = hass.data[DOMAIN]
    if not rt.settings.allowed_asns:
        return
    try:
        if not rt.asn_db.loaded:
            await rt.asn_db.async_load()
            if not _asn_still_wanted(hass):
                return
            rt = hass.data[DOMAIN]
        await rt.asn_db.async_update()
        if not _asn_still_wanted(hass):
            return
    except Exception as err:  # noqa: BLE001 - fail closed, logged once
        _LOGGER.warning("HA Firewall: ASN database sync failed (%s)", type(err).__name__)
    if active(hass) is None:
        return
    _update_asn_issues(hass, hass.data[DOMAIN])


@callback
def _apply_asn(hass: HomeAssistant, rt: FirewallRuntime) -> None:
    """Close the ASN reader when the list is empty, else schedule a sync."""
    if active(hass) is None:
        return
    if not rt.settings.allowed_asns:
        rt.asn_db.close()
    _update_asn_issues(hass, rt)
    if rt.settings.allowed_asns and (found := active(hass)) is not None:
        # Background task: setup's block_till_done must not wait on the download,
        # and an unload cancels it the way Home Assistant cancels entry work.
        found[1].async_create_background_task(
            hass, _async_sync_asn(hass), "ha_firewall asn sync"
        )


@callback
def end_lifetime(hass: HomeAssistant, rt: FirewallRuntime) -> None:
    """Idempotent end of one entry lifetime. The state object stays put.

    Resets trust, flags and the blocked-today count, detaches the front door,
    stops the block log, closes both readers, deletes this integration's Repairs
    issues and retires the unlock manager (revoking every grant). Every step is
    safe to repeat.
    """
    rt.reset_flags()
    if rt.door is not None:
        rt.door.detach()
    rt.settings = build_safe_settings({})
    rt.options_seen = None
    rt.stats = BlockStats()
    rt.stats_restored = False
    rt.block_log.stop()
    rt.geoip.close()
    rt.asn_db.close()
    for issue_id in _LIFETIME_ISSUES:
        ir.async_delete_issue(hass, DOMAIN, issue_id)
    if (manager := hass.data.pop(UNLOCK_MANAGER_KEY, None)) is not None:
        rt.retiring = hass.async_create_task(
            manager.async_retire(), "ha_firewall retire unlock manager"
        )


async def _async_get_manager(hass: HomeAssistant, entry: ConfigEntry) -> UnlockManager:
    """Reuse the live manager for the same secret, else retire it and load a new one."""
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is not None and (pending := rt.retiring) is not None and not pending.done():
        await pending
    current: UnlockManager | None = hass.data.get(UNLOCK_MANAGER_KEY)
    sid = secret_id(entry.data[CONF_TOTP_SECRET])
    if current is not None and not current.retired and current.secret_id == sid:
        return current
    if current is not None:
        await current.async_retire()

    def minutes() -> int:
        live: FirewallRuntime | None = hass.data.get(DOMAIN)
        return live.settings.unlock_minutes if live is not None else DEFAULT_UNLOCK_MINUTES

    def release(ip: Any) -> None:
        live: FirewallRuntime | None = hass.data.get(DOMAIN)
        if live is not None:
            live.jail.release(ip)

    def country(ip: Any) -> str | None:
        live: FirewallRuntime | None = hass.data.get(DOMAIN)
        if live is None or not live.geoip.loaded:
            return None
        return live.geoip.lookup(ip)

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
        on_unlock=release,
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


def _create_state(hass: HomeAssistant, entry: ConfigEntry) -> FirewallRuntime:
    """Create the process-wide state and its process-lifetime listeners. No I/O."""
    directory = Path(hass.config.path(GEOIP_DIR))
    rt = FirewallRuntime(
        settings=_settings_from(entry.options),
        geoip=GeoIPDatabase(hass, directory, COUNTRY),
        asn_db=GeoIPDatabase(hass, directory, ASN),
        block_log=BlockLog(directory / BLOCK_LOG_FILE),
        jail=Jail(jail_store(hass)),
        threat=ThreatLists(hass, directory / "threatlists", threat_store(hass)),
        door=FrontDoor(hass),
    )
    hass.data[DOMAIN] = rt

    @callback
    def _entry_changed(change: ConfigEntryChange, changed: ConfigEntry) -> None:
        if (
            changed.domain != DOMAIN
            or changed.source == SOURCE_IGNORE
            or change not in (ConfigEntryChange.ADDED, ConfigEntryChange.UPDATED)
        ):
            return
        state: FirewallRuntime = hass.data[DOMAIN]
        if changed.disabled_by is not None:
            if changed.state not in _UNLOAD_FOLLOWS:
                end_lifetime(hass, state)
            return
        if changed.options is state.options_seen:
            return
        state.options_seen = changed.options
        try:
            state.settings = build_settings(changed.options)
        except Exception as err:  # noqa: BLE001 - keep the previous settings
            _LOGGER.error(
                "HA Firewall: invalid options (%s), keeping the previous settings", err
            )
            return
        _apply_asn(hass, state)
        if state.threat is not None:
            state.threat.set_selection(
                state.settings.threat_lists,
                str(changed.options.get(CONF_ABUSEIPDB_KEY) or ""),
                state.settings.ipsum_min_score,
            )
        if (found := active(hass)) is not None:
            found[1].async_create_background_task(
                hass, _async_sync_lists(hass), "ha_firewall threat lists sync"
            )
        async_reconcile(hass)

    @callback
    def _cloud_remote_update(_data: Any) -> None:
        async_reconcile(hass)

    @callback
    def _lists_changed() -> None:
        if active(hass) is None:
            return
        _update_list_issues(hass, hass.data[DOMAIN])

    @callback
    def _asn_changed() -> None:
        if active(hass) is None:
            return
        _update_asn_issues(hass, hass.data[DOMAIN])

    async def _flush_block_log(_event: Event[Any]) -> None:
        """Home Assistant is closing: write out the queued lines."""
        block_log: BlockLog = hass.data[DOMAIN].block_log
        if (thread := block_log.stop()) is not None:
            await hass.async_add_executor_job(thread.join, BLOCK_LOG_FLUSH_TIMEOUT)

    async_dispatcher_connect(hass, SIGNAL_CONFIG_ENTRY_CHANGED, _entry_changed)
    async_dispatcher_connect(hass, SIGNAL_CLOUD_REMOTE_UPDATE, _cloud_remote_update)
    rt.asn_db.async_add_listener(_asn_changed)
    if rt.threat is not None:
        rt.threat.async_add_listener(_lists_changed)
    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_CLOSE, _flush_block_log)
    return rt


async def async_setup_entry(hass: HomeAssistant, entry: FirewallConfigEntry) -> bool:
    """Set up HA Firewall from a config entry. No await before step 4."""
    if hass.data.get(DOMAIN) is None:
        rt = _create_state(hass, entry)
    else:
        rt = hass.data[DOMAIN]
        rt.settings = _settings_from(entry.options)
    rt.options_seen = entry.options
    rt.stats.roll_over(dt_util.now().date())
    rt.hook_installed = install_hook(hass)
    _set_issue(
        hass,
        ISSUE_HOOK,
        not (rt.hook_installed and hook_order_ok(hass)),
        ir.IssueSeverity.ERROR,
    )
    missing = compat.missing_surfaces(hass)
    _set_issue(
        hass,
        ISSUE_COMPAT,
        bool(missing),
        ir.IssueSeverity.ERROR,
        {"surfaces": ", ".join(missing)} if missing else None,
    )
    if missing:
        _LOGGER.warning(
            "HA Firewall: Home Assistant internals changed (%s); "
            "see the Repairs issue",
            ", ".join(missing),
        )

    if not rt.geoip.loaded:
        await rt.geoip.async_load()
    if not rt.jail.loaded:
        # The hook already enforces; hits meanwhile are merged on load.
        await rt.jail.async_load()
    if rt.threat is not None:
        await rt.threat.async_load()
    entry.async_create_background_task(
        hass, _async_sync_lists(hass), "ha_firewall threat lists sync"
    )
    entry.async_create_background_task(
        hass, rt.geoip.async_update(), "ha_firewall geoip update"
    )
    await _async_get_manager(hass, entry)

    # Midnight may have passed while the awaits above ran.
    rt.stats.roll_over(dt_util.now().date())
    if CONF_LOG_BLOCKED in entry.options:
        # Earlier builds had the block log as an option; it is now a switch.
        # Seed the new switch (no restore state yet) once and drop the option.
        rt.log_blocked = entry.options[CONF_LOG_BLOCKED] is True
        hass.config_entries.async_update_entry(
            entry,
            options={k: v for k, v in entry.options.items() if k != CONF_LOG_BLOCKED},
        )
    rt.sync_block_log()
    entry.runtime_data = rt
    async_reconcile(hass)

    if not hass.data.get(VIEW_REGISTERED_KEY):
        hass.http.register_view(UnlockView(hass))
        hass.data[VIEW_REGISTERED_KEY] = True

    app = hass.http.app
    threshold = app.get(compat.KEY_LOGIN_THRESHOLD)
    threshold_disabled = (
        compat.KEY_BAN_MANAGER is None
        or compat.KEY_LOGIN_THRESHOLD is None
        or compat.KEY_BAN_MANAGER not in app
        or type(threshold) is not int
        or threshold < 1
    )
    _set_issue(hass, ISSUE_THRESHOLD, threshold_disabled, ir.IssueSeverity.WARNING)

    @callback
    def _geoip_changed() -> None:
        if active(hass) is None:
            return
        _set_issue(
            hass,
            ISSUE_GEOIP,
            not rt.geoip.loaded and rt.geoip.update_attempted,
            ir.IssueSeverity.WARNING,
        )

    _geoip_changed()
    entry.async_on_unload(rt.geoip.async_add_listener(_geoip_changed))
    _apply_asn(hass, rt)

    async def _daily_update(_now: Any) -> None:
        if active(hass) is None:
            return
        rt.jail.purge(dt_util.utcnow())
        await rt.geoip.async_update()
        await _async_sync_asn(hass)

    async def _refresh_lists(_now: Any) -> None:
        if active(hass) is None or rt.threat is None:
            return
        await rt.threat.async_refresh()

    @callback
    def _midnight(now: Any) -> None:
        if active(hass) is None:
            return
        rt.stats.roll_over(dt_util.as_local(now).date())

    entry.async_on_unload(
        async_track_time_interval(hass, _daily_update, GEOIP_UPDATE_INTERVAL)
    )
    entry.async_on_unload(async_track_time_interval(hass, _refresh_lists, REFRESH_TICK))
    entry.async_on_unload(
        async_track_time_change(hass, _midnight, hour=0, minute=0, second=0)
    )
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: FirewallConfigEntry) -> bool:
    """Unload platforms. End the lifetime only when the entry is disabled."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if unload_ok and entry.disabled_by is not None and rt is not None:
        end_lifetime(hass, rt)
        if (pending := rt.retiring) is not None and not pending.done():
            await pending
    return unload_ok


def _delete_record(path: str) -> None:
    Path(path).unlink(missing_ok=True)


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """End the lifetime, if this process has one, and delete the unlock record."""
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is not None:
        end_lifetime(hass, rt)
        if (pending := rt.retiring) is not None and not pending.done():
            await pending
    if rt is not None:
        await rt.jail.async_remove()
    else:
        await jail_store(hass).async_remove()
    if rt is not None and rt.threat is not None:
        await rt.threat.async_remove()
    else:
        await threat_store(hass).async_remove()
        await hass.async_add_executor_job(
            remove_dir, Path(hass.config.path(GEOIP_DIR, "threatlists"))
        )
    await hass.async_add_executor_job(
        _delete_record, hass.config.path(".storage", RECORD_FILE)
    )

"""Blocked-requests-today sensor for HA Firewall."""

from __future__ import annotations

from datetime import date
import logging
from typing import Any

from homeassistant.components.sensor import RestoreSensor, SensorStateClass
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers.debounce import Debouncer
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import ExtraStoredData
from homeassistant.util import dt as dt_util

from . import FirewallConfigEntry, device_info
from .rules import sanitize
from .runtime import FirewallRuntime

_LOGGER = logging.getLogger(__name__)

DEBOUNCE_SECONDS = 10.0


class _BlockedExtraData(ExtraStoredData):
    """Live counters stored next to the state (the state itself can be stale at stop)."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def as_dict(self) -> dict[str, Any]:
        """Return the stored representation."""
        return self._data


async def async_setup_entry(
    hass: HomeAssistant,
    entry: FirewallConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the sensor."""
    data = entry.runtime_data
    async_add_entities([BlockedTodaySensor(entry, data.runtime, data.restore_stats)])


class BlockedTodaySensor(RestoreSensor):
    """Number of blocked requests since local midnight."""

    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_translation_key = "blocked_today"
    _attr_icon = "mdi:shield-alert"
    _attr_state_class = SensorStateClass.TOTAL
    _attr_native_unit_of_measurement = "requests"

    def __init__(
        self, entry: FirewallConfigEntry, runtime: FirewallRuntime, restore: bool
    ) -> None:
        """Initialize the sensor."""
        self._runtime = runtime
        self._restore = restore
        self._attr_unique_id = f"{entry.entry_id}_blocked_today"
        self._attr_device_info = device_info(entry)
        self._debouncer: Debouncer[None] | None = None

    @property
    def native_value(self) -> int:
        """Return the count."""
        return self._runtime.stats.count

    def _attributes(self) -> dict[str, Any]:
        stats = self._runtime.stats
        day = stats.day or dt_util.now().date()
        return {
            "last_ip": stats.last_ip,
            "last_country": stats.last_country,
            "last_rule": stats.last_rule,
            "last_path": stats.last_path,
            "last_blocked_at": (
                stats.last_blocked_at.isoformat() if stats.last_blocked_at else None
            ),
            "last_reset_date": day.isoformat(),
        }

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return the last block and the date the count belongs to."""
        return self._attributes()

    @property
    def extra_restore_state_data(self) -> ExtraStoredData:  # type: ignore[override]
        """Store the live counters (read at dump time, not from the state)."""
        return _BlockedExtraData(
            {"count": self._runtime.stats.count, **self._attributes()}
        )

    async def async_added_to_hass(self) -> None:
        """Restore the count (only at startup) and start the debounced updates."""
        await super().async_added_to_hass()
        if self._restore:
            await self._async_restore()

        self._debouncer = Debouncer(
            self.hass,
            _LOGGER,
            cooldown=DEBOUNCE_SECONDS,
            immediate=False,
            function=self.async_write_ha_state,
        )
        stats = self._runtime.stats
        stats.listeners.append(self._schedule_write)
        self.async_on_remove(self._remove_listener)
        self.async_on_remove(
            self.hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, self._async_flush)
        )

    async def _async_restore(self) -> None:
        """Restore the count if it belongs to today."""
        today = dt_util.now().date()
        values: dict[str, Any] | None = None
        extra = await self.async_get_last_extra_data()
        if extra is not None:
            candidate = extra.as_dict()
            if "count" in candidate:
                values = candidate
        if values is None:
            last = await self.async_get_last_state()
            if last is None:
                return
            values = {"count": last.state, **last.attributes}

        try:
            restored_day = date.fromisoformat(str(values.get("last_reset_date")))
            count = int(values["count"])
        except (TypeError, ValueError, KeyError):
            return
        if restored_day != today or count < 0:
            return

        stats = self._runtime.stats
        stats.day = today
        stats.count += count
        if stats.last_ip is None:
            # Restored values may predate sanitizing: sanitize them again.
            stats.last_ip = sanitize(values.get("last_ip"), 64)
            stats.last_country = sanitize(values.get("last_country"), 8)
            stats.last_rule = sanitize(values.get("last_rule"), 16)
            stats.last_path = sanitize(values.get("last_path"))
            blocked_at = values.get("last_blocked_at")
            stats.last_blocked_at = (
                dt_util.parse_datetime(blocked_at) if isinstance(blocked_at, str) else None
            )

    def _remove_listener(self) -> None:
        listeners = self._runtime.stats.listeners
        if self._schedule_write in listeners:
            listeners.remove(self._schedule_write)

    @callback
    def _schedule_write(self) -> None:
        """Called on every counter change; the state is written at most every 10 s."""
        if self._debouncer is not None:
            self._debouncer.async_schedule_call()

    @callback
    def _async_flush(self, _event: Event | None = None) -> None:
        """Cancel the pending debounced call and write the latest state now."""
        if self._debouncer is not None:
            self._debouncer.async_cancel()
        self.async_write_ha_state()

    async def async_will_remove_from_hass(self) -> None:
        """Flush the last count on unload."""
        self._async_flush()
        if self._debouncer is not None:
            self._debouncer.async_shutdown()
        await super().async_will_remove_from_hass()

"""Switches to turn the HA Firewall rules on and off."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from . import FirewallConfigEntry, device_info
from .runtime import FirewallRuntime


async def async_setup_entry(
    hass: HomeAssistant,
    entry: FirewallConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the switches."""
    runtime = entry.runtime_data.runtime
    async_add_entities(
        [
            FirewallSwitch(entry, runtime, "login_lock", "login_lock", "mdi:lock"),
            FirewallSwitch(
                entry, runtime, "country_filter", "country_filter", "mdi:earth"
            ),
        ]
    )


class FirewallSwitch(SwitchEntity, RestoreEntity):
    """A switch writing one rule flag of the runtime."""

    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(
        self,
        entry: FirewallConfigEntry,
        runtime: FirewallRuntime,
        key: str,
        attribute: str,
        icon: str,
    ) -> None:
        """Initialize the switch."""
        self._runtime = runtime
        self._attribute = attribute
        self._attr_translation_key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_icon = icon
        self._attr_device_info = device_info(entry)

    @property
    def is_on(self) -> bool:
        """Return True if the rule is active."""
        return bool(getattr(self._runtime, self._attribute))

    async def async_added_to_hass(self) -> None:
        """Restore the previous on/off state."""
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state in (STATE_ON, STATE_OFF):
            setattr(self._runtime, self._attribute, last.state == STATE_ON)

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Turn the rule on."""
        setattr(self._runtime, self._attribute, True)
        self.async_write_ha_state()

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn the rule off."""
        setattr(self._runtime, self._attribute, False)
        self.async_write_ha_state()

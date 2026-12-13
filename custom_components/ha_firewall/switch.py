"""Switches to turn the HA Firewall rules on and off."""

from __future__ import annotations

from typing import Any

from homeassistant.auth.permissions.const import POLICY_CONTROL
from homeassistant.components.switch import SwitchEntity
from homeassistant.const import STATE_OFF, STATE_ON, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import Unauthorized, UnknownUser
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from . import FirewallConfigEntry, device_info
from .const import DOMAIN
from .frontdoor import async_reconcile
from .runtime import FirewallRuntime, active


async def async_setup_entry(
    hass: HomeAssistant,
    entry: FirewallConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the switches."""
    runtime = entry.runtime_data
    async_add_entities(
        [
            FirewallSwitch(entry, runtime, "login_lock", "login_lock", "mdi:lock"),
            FirewallSwitch(
                entry, runtime, "country_filter", "country_filter", "mdi:earth"
            ),
            FirewallSwitch(
                entry, runtime, "method_filter", "method_filter", "mdi:filter-remove"
            ),
            FirewallSwitch(
                entry,
                runtime,
                "callback_exemption",
                "callback_exemption",
                "mdi:webhook",
                object_id="callbacks_bypass_country_filter",
            ),
            FirewallSwitch(
                entry, runtime, "tripwire", "tripwire", "mdi:alarm-light-outline"
            ),
            FirewallSwitch(
                entry, runtime, "threat_lists", "threat_lists", "mdi:shield-search"
            ),
            FrontDoorSwitch(
                entry,
                runtime,
                "front_door",
                "front_door",
                "mdi:door-closed-lock",
                object_id="front_door",
            ),
            BlockLogSwitch(
                entry, runtime, "log_blocked", "log_blocked", "mdi:text-box-outline"
            ),
        ]
    )


class FirewallSwitch(SwitchEntity, RestoreEntity):
    """A switch writing one rule flag of the runtime.

    Turning a rule on or off is an administrative action: Home Assistant only
    checks entity-control permission for switch services (which ordinary
    users have), so the switch itself rejects calls by non-admin users.
    Calls without a user (automations, scripts, internal) are allowed.
    """

    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(
        self,
        entry: FirewallConfigEntry,
        runtime: FirewallRuntime,
        key: str,
        attribute: str,
        icon: str,
        *,
        object_id: str | None = None,
    ) -> None:
        """Initialize the switch.

        `object_id` pins the entity id of a new install to
        `switch.ha_firewall_<object_id>`, so renaming the switch never changes
        the id that automations use (an existing install keeps its registry id).
        """
        if object_id is not None:
            self.entity_id = f"switch.{DOMAIN}_{object_id}"
        self._runtime = runtime
        self._attribute = attribute
        self._attr_translation_key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_icon = icon
        self._attr_device_info = device_info(entry)
        # False until async_added_to_hass finishes, and again once removed,
        # so a retired entity cannot write the process-wide state.
        self._attached = False

    @property
    def available(self) -> bool:
        """Unavailable when the request hook is not installed (nothing enforced)."""
        return self._runtime.hook_installed

    @property
    def is_on(self) -> bool:
        """Return True if the rule is active."""
        return bool(getattr(self._runtime, self._attribute))

    def _set(self, value: bool) -> None:
        """Write the flag to the runtime, once this entity is the live one."""
        if not self._attached or active(self.hass) is None:
            return
        setattr(self._runtime, self._attribute, value)

    async def async_added_to_hass(self) -> None:
        """Restore the previous on/off state after this entity is attached."""
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        self._attached = True
        if last is not None and last.state in (STATE_ON, STATE_OFF):
            self._set(last.state == STATE_ON)

    async def async_will_remove_from_hass(self) -> None:
        """Detach before removal so a late service call cannot write."""
        self._attached = False
        await super().async_will_remove_from_hass()

    async def _async_require_admin(self) -> None:
        """Raise Unauthorized unless the calling user (if any) is an admin."""
        context = self._context
        if context is None or context.user_id is None:
            return
        user = await self.hass.auth.async_get_user(context.user_id)
        if user is None:
            raise UnknownUser(context=context, entity_id=self.entity_id)
        if not user.is_admin:
            raise Unauthorized(
                context=context, entity_id=self.entity_id, permission=POLICY_CONTROL
            )

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Turn the rule on (admin only)."""
        await self._async_require_admin()
        self._set(True)
        self.async_write_ha_state()

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn the rule off (admin only)."""
        await self._async_require_admin()
        self._set(False)
        self.async_write_ha_state()


class BlockLogSwitch(FirewallSwitch):
    """Switch for the opt-in blocked-requests log file (off by default).

    Starts or stops the writer thread together with the flag.
    """

    def _set(self, value: bool) -> None:
        """Write the flag and run the writer exactly while it is on.

        The writer is process-wide: a detached entity must not start or stop it.
        """
        if not self._attached or active(self.hass) is None:
            return
        super()._set(value)
        self._runtime.sync_block_log()


class FrontDoorSwitch(FirewallSwitch):
    """Switch for the Nabu Casa front door (off by default).

    Reconciles the connector when the flag changes. A detached entity must not.
    """

    def _set(self, value: bool) -> None:
        """Write the flag and reconcile while this entity is the live one."""
        if not self._attached or active(self.hass) is None:
            return
        super()._set(value)
        async_reconcile(self.hass)

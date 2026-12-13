"""Admin services for the HA Firewall jail."""

from __future__ import annotations

import logging

import probatio

from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.util import dt as dt_util

from .const import DOMAIN, SERVICE_JAIL_LIST, SERVICE_JAIL_RELEASE
from .jail import Jail
from .rules import parse_ip, sanitize
from .runtime import active

_LOGGER = logging.getLogger(__name__)

ATTR_IP = "ip"
ATTR_ALL = "all"

RELEASE_SCHEMA = probatio.Schema(
    {
        probatio.Exclusive(ATTR_IP, "target"): cv.string,
        probatio.Exclusive(ATTR_ALL, "target"): cv.boolean,
    }
)


def _jail(hass: HomeAssistant) -> Jail:
    found = active(hass)
    if found is None:
        raise ServiceValidationError(translation_domain=DOMAIN, translation_key="not_active")
    return found[0].jail


async def _async_release(call: ServiceCall) -> None:
    jail = _jail(call.hass)
    if call.data.get(ATTR_ALL):
        count = jail.release_all()
        _LOGGER.warning("HA Firewall: released all %d jailed addresses", count)
        return
    raw = call.data.get(ATTR_IP)
    ip = parse_ip(raw.strip()) if isinstance(raw, str) else None
    if ip is None:
        raise ServiceValidationError(translation_domain=DOMAIN, translation_key="invalid_ip")
    if jail.release(ip):
        _LOGGER.warning("HA Firewall: released %s from the jail", sanitize(ip, 64))


async def _async_list(call: ServiceCall) -> ServiceResponse:
    jail = _jail(call.hass)
    return {
        "entries": [
            {
                "address": key,
                "since": entry.since.isoformat(),
                "until": entry.until.isoformat() if entry.until else None,
                "category": entry.category,
                "country": entry.country,
            }
            for key, entry in jail.entries(dt_util.utcnow())
        ]
    }


def async_register_services(hass: HomeAssistant) -> None:
    """Register the jail services (once, from async_setup)."""
    async_register_admin_service(
        hass, DOMAIN, SERVICE_JAIL_RELEASE, _async_release, RELEASE_SCHEMA
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_JAIL_LIST,
        _async_list,
        supports_response=SupportsResponse.ONLY,
    )

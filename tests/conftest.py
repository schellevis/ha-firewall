"""Test configuration for HA Firewall."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from pytest_homeassistant.common import MockConfigEntry

from custom_components.ha_firewall.const import CONF_ALLOWED_COUNTRIES, DOMAIN
from custom_components.ha_firewall.jail import Jail
from custom_components.ha_firewall.runtime import FirewallRuntime, build_settings


@pytest.fixture
def hass_config_dir(hass_tmp_config_dir: str) -> str:
    """Use a per-test temporary config dir instead of the package testing_config."""
    return hass_tmp_config_dir


@pytest.fixture
def runtime(hass) -> FirewallRuntime:
    """A real FirewallRuntime with no Home Assistant setup, registered on hass."""
    rt = FirewallRuntime(
        settings=build_settings({CONF_ALLOWED_COUNTRIES: ["NL"]}),
        geoip=MagicMock(loaded=True, lookup=MagicMock(return_value="US")),
        asn_db=MagicMock(loaded=False),
        block_log=MagicMock(),
        jail=Jail(),
        threat=MagicMock(door_id=MagicMock(return_value=None)),
    )
    hass.data[DOMAIN] = rt
    return rt


@pytest.fixture
def entry(hass) -> MockConfigEntry:
    """An enabled firewall entry, so runtime.active(hass) finds one."""
    e = MockConfigEntry(domain=DOMAIN, data={}, options={})
    e.add_to_hass(hass)
    return e


def _fake_cloud(hass, connector) -> None:
    """Point hass.data['cloud'] at a connector (a real TransportConnector in tests)."""
    hass.data["cloud"] = SimpleNamespace(
        remote=SimpleNamespace(_snitun=SimpleNamespace(_connector=connector))
    )

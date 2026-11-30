"""Test configuration for HA Firewall."""

import pytest


@pytest.fixture
def hass_config_dir(hass_tmp_config_dir: str) -> str:
    """Use a per-test temporary config dir instead of the package testing_config."""
    return hass_tmp_config_dir

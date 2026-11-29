"""Tests for the HA Firewall config flow and options flow."""

from __future__ import annotations

from datetime import timedelta
from ipaddress import ip_address
import time
from unittest.mock import AsyncMock, patch

from homeassistant.config_entries import SOURCE_USER
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.util import dt as dt_util
import pyotp
from pytest_homeassistant_custom_component.common import MockConfigEntry
import pytest

from custom_components.ha_firewall.const import (
    CONF_ALLOWED_COUNTRIES,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DOMAIN,
)
from custom_components.ha_firewall.unlock import UNLOCK_MANAGER_KEY, verify_totp

SECRET = pyotp.random_base32()
UID = "unlock-id-for-tests-0123456789abcdefghijklmnop"
USER_INPUT = {
    CONF_ALLOWED_COUNTRIES: ["NL", "DE"],
    CONF_TRUSTED_NETWORKS: ["192.0.2.0/24"],
    CONF_UNLOCK_MINUTES: 30,
}


@pytest.fixture(autouse=True)
def _no_network():
    """The GeoIP download never touches the network."""
    with patch(
        "custom_components.ha_firewall.geoip.GeoIPDatabase.async_update",
        AsyncMock(return_value=False),
    ):
        yield


def _code(secret: str) -> str:
    return pyotp.TOTP(secret).generate_otp(int(time.time() // 30))


async def _to_totp(hass: HomeAssistant, user_input=None):
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    return result, await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input or USER_INPUT
    )


async def test_user_step_defaults(hass: HomeAssistant) -> None:
    """The user form defaults to NL, no networks and 60 minutes."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults == {
        CONF_ALLOWED_COUNTRIES: ["NL"],
        CONF_TRUSTED_NETWORKS: [],
        CONF_UNLOCK_MINUTES: 60,
    }


async def test_invalid_network(hass: HomeAssistant) -> None:
    """An invalid network is rejected in the form."""
    first, result = await _to_totp(
        hass, {**USER_INPUT, CONF_TRUSTED_NETWORKS: ["not-a-network"]}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "invalid_network"}


async def test_no_countries(hass: HomeAssistant) -> None:
    """An empty country list is rejected."""
    first, result = await _to_totp(hass, {**USER_INPUT, CONF_ALLOWED_COUNTRIES: []})
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "no_countries"}


async def test_totp_step_placeholders_and_wrong_code(hass: HomeAssistant) -> None:
    """The totp step shows the secret; a wrong code is rejected."""
    first, result = await _to_totp(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "totp"
    ph = result["description_placeholders"]
    assert ph["unlock_path"].startswith("/api/ha_firewall/unlock/")
    assert ph["unlock_url"]
    assert "<svg" in ph["qr_code"]
    secret = ph["secret"]
    assert pyotp.TOTP(secret).secret == secret  # valid base32

    wrong = "000000" if _code(secret) != "000000" else "111111"
    result = await hass.config_entries.flow.async_configure(
        first["flow_id"], {"code": wrong}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_code"}
    # The same secret is kept for the retry.
    assert result["description_placeholders"]["secret"] == secret
    assert result["description_placeholders"]["unlock_path"] == ph["unlock_path"]


async def test_full_flow_creates_entry(hass: HomeAssistant) -> None:
    """A correct code creates the entry with data and options."""
    first, result = await _to_totp(hass)
    secret = result["description_placeholders"]["secret"]
    unlock_path = result["description_placeholders"]["unlock_path"]
    code = pyotp.TOTP(secret).now()
    counter = verify_totp(secret, code, time.time(), -1)
    assert counter is not None

    result = await hass.config_entries.flow.async_configure(
        first["flow_id"], {"code": code}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "HA Firewall"
    assert result["data"] == {
        CONF_UNLOCK_ID: unlock_path.rsplit("/", 1)[1],
        CONF_TOTP_SECRET: secret,
        "enrolled_counter": counter,
    }
    assert result["options"] == {
        CONF_ALLOWED_COUNTRIES: ["NL", "DE"],
        CONF_TRUSTED_NETWORKS: ["192.0.2.0/24"],
        CONF_UNLOCK_MINUTES: 30,
    }
    await hass.async_block_till_done()
    rt = hass.data[DOMAIN]
    assert rt.settings.allowed_countries == frozenset({"NL", "DE"})
    assert hass.data[UNLOCK_MANAGER_KEY].id_matches(result["data"][CONF_UNLOCK_ID])


async def test_single_instance(hass: HomeAssistant) -> None:
    """A second flow aborts."""
    first, result = await _to_totp(hass)
    result = await hass.config_entries.flow.async_configure(
        first["flow_id"], {"code": pyotp.TOTP(result["description_placeholders"]["secret"]).now()}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    again = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert again["type"] is FlowResultType.ABORT
    assert again["reason"] == "single_instance_allowed"


# --- options flow ---------------------------------------------------------


async def _entry(hass: HomeAssistant) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="HA Firewall",
        data={CONF_UNLOCK_ID: UID, CONF_TOTP_SECRET: SECRET, "enrolled_counter": 0},
        options={
            CONF_ALLOWED_COUNTRIES: ["NL"],
            CONF_TRUSTED_NETWORKS: [],
            CONF_UNLOCK_MINUTES: 60,
        },
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def test_options_menu(hass: HomeAssistant) -> None:
    """The options flow starts with a menu."""
    entry = await _entry(hass)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["settings", "reset_unlock"]


async def test_options_settings_in_place(hass: HomeAssistant) -> None:
    """Saving settings updates the runtime in place without a reload."""
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "settings"
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults[CONF_ALLOWED_COUNTRIES] == ["NL"]

    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], USER_INPUT
        )
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    reload.assert_not_called()
    assert entry.options == {
        CONF_ALLOWED_COUNTRIES: ["NL", "DE"],
        CONF_TRUSTED_NETWORKS: ["192.0.2.0/24"],
        CONF_UNLOCK_MINUTES: 30,
    }
    assert hass.data[DOMAIN] is rt
    assert rt.settings.allowed_countries == frozenset({"NL", "DE"})
    assert rt.settings.unlock_minutes == 30
    assert len(rt.settings.trusted) == 1
    assert hass.data[UNLOCK_MANAGER_KEY] is mgr


async def test_options_settings_errors(hass: HomeAssistant) -> None:
    """Invalid settings show errors and keep the options."""
    entry = await _entry(hass)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**USER_INPUT, CONF_TRUSTED_NETWORKS: ["x"]}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_network"}
    assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]


async def test_options_reset_unlock(hass: HomeAssistant) -> None:
    """Rotation changes the data, reloads, revokes grants, keeps options."""
    entry = await _entry(hass)
    old_options = dict(entry.options)
    old_mgr = hass.data[UNLOCK_MANAGER_KEY]
    old_mgr._grants[ip_address("203.0.113.5")] = dt_util.utcnow() + timedelta(hours=1)
    assert old_mgr.is_unlocked(ip_address("203.0.113.5"))

    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "reset_unlock"}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reset_unlock"
    new_secret = result["description_placeholders"]["secret"]
    new_path = result["description_placeholders"]["unlock_path"]
    assert new_secret != SECRET

    wrong = "000000" if _code(new_secret) != "000000" else "111111"
    bad = await hass.config_entries.options.async_configure(
        result["flow_id"], {"code": wrong}
    )
    assert bad["errors"] == {"base": "invalid_code"}
    assert entry.data[CONF_TOTP_SECRET] == SECRET

    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"code": pyotp.TOTP(new_secret).now()}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()

    assert entry.data[CONF_TOTP_SECRET] == new_secret
    assert entry.data[CONF_UNLOCK_ID] == new_path.rsplit("/", 1)[1] != UID
    assert entry.data["enrolled_counter"] > 0
    assert dict(entry.options) == old_options
    new_mgr = hass.data[UNLOCK_MANAGER_KEY]
    assert new_mgr is not old_mgr
    assert old_mgr.retired
    assert not old_mgr.is_unlocked(ip_address("203.0.113.5"))
    assert new_mgr.id_matches(entry.data[CONF_UNLOCK_ID])


"""Tests for the HA Firewall config flow and options flow."""

from __future__ import annotations

from collections.abc import Callable
import dataclasses
from datetime import timedelta
from ipaddress import ip_address
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from homeassistant.config_entries import SOURCE_USER, ConfigEntryDisabler
from multidict import CIMultiDict
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers.http import current_request
from homeassistant.util import dt as dt_util
import pyotp
from pytest_homeassistant.common import MockConfigEntry
import pytest

from custom_components.ha_firewall.const import (
    CONF_ALLOWED_ASNS,
    CONF_ABUSEIPDB_KEY,
    CONF_ALLOWED_COUNTRIES,
    CONF_FRONT_DOOR_COUNTRY,
    CONF_IPSUM_MIN_SCORE,
    CONF_JAIL_DAYS,
    CONF_LOG_BLOCKED,
    CONF_THREAT_LISTS,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DOMAIN,
)
from custom_components.ha_firewall import hook as hook_module
from custom_components.ha_firewall.rules import AsnInfo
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
    with (
        patch(
            "custom_components.ha_firewall.geoip.GeoIPDatabase.async_update",
            AsyncMock(return_value=False),
        ),
        patch(
            "custom_components.ha_firewall.threatlists.ThreatLists.async_refresh",
            AsyncMock(),
        ),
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
        CONF_JAIL_DAYS: 30,
        CONF_ALLOWED_ASNS: [],
        CONF_FRONT_DOOR_COUNTRY: False,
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


async def test_no_countries_with_asns_accepted(hass: HomeAssistant) -> None:
    """An AS allowlist alone is enough: no countries is accepted then."""
    first, result = await _to_totp(
        hass, {**USER_INPUT, CONF_ALLOWED_COUNTRIES: [], CONF_ALLOWED_ASNS: ["AS1136"]}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "totp"


async def test_no_countries_with_invalid_asn(hass: HomeAssistant) -> None:
    """With no countries and an unparsable AS, the AS error is shown."""
    first, result = await _to_totp(
        hass, {**USER_INPUT, CONF_ALLOWED_COUNTRIES: [], CONF_ALLOWED_ASNS: ["1_136"]}
    )
    assert result["step_id"] == "user"
    assert result["errors"] == {"base": "invalid_asn"}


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
        CONF_JAIL_DAYS: 30,
        CONF_ALLOWED_ASNS: [],
        CONF_FRONT_DOOR_COUNTRY: False,
    }
    await hass.async_block_till_done()
    rt = hass.data[DOMAIN]
    assert rt.settings.allowed_countries == frozenset({"NL", "DE"})
    assert hass.data[UNLOCK_MANAGER_KEY].id_matches(result["data"][CONF_UNLOCK_ID])


async def test_user_step_stores_allowed_asns(hass: HomeAssistant) -> None:
    """The initial user step accepts and stores AS numbers too."""
    first, result = await _to_totp(
        hass, {**USER_INPUT, CONF_ALLOWED_ASNS: ["AS1136", "33915"]}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "totp"
    secret = result["description_placeholders"]["secret"]
    result = await hass.config_entries.flow.async_configure(
        first["flow_id"], {"code": pyotp.TOTP(secret).now()}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["options"][CONF_ALLOWED_ASNS] == [1136, 33915]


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


async def _entry(
    hass: HomeAssistant, extra_options: dict[str, object] | None = None
) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="HA Firewall",
        data={CONF_UNLOCK_ID: UID, CONF_TOTP_SECRET: SECRET, "enrolled_counter": 0},
        options={
            CONF_ALLOWED_COUNTRIES: ["NL"],
            CONF_TRUSTED_NETWORKS: [],
            CONF_UNLOCK_MINUTES: 60,
            **(extra_options or {}),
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
    assert result["menu_options"] == [
        "settings",
        "threat_lists",
        "check_connection",
        "reset_unlock",
    ]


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
        CONF_JAIL_DAYS: 30,
        CONF_ALLOWED_ASNS: [],
        CONF_FRONT_DOOR_COUNTRY: False,
    }
    assert hass.data[DOMAIN] is rt
    assert rt.settings.allowed_countries == frozenset({"NL", "DE"})
    assert rt.settings.unlock_minutes == 30
    assert len(rt.settings.trusted) == 1
    assert hass.data[UNLOCK_MANAGER_KEY] is mgr


async def test_settings_shows_and_saves_front_door_country(hass: HomeAssistant) -> None:
    """The settings step offers the front-door country option, default off."""
    entry = await _entry(hass)
    result = await _open_settings(hass, entry)
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults[CONF_FRONT_DOOR_COUNTRY] is False
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**USER_INPUT, CONF_FRONT_DOOR_COUNTRY: True}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_FRONT_DOOR_COUNTRY] is True
    assert hass.data[DOMAIN].settings.front_door_country is True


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


async def _open_settings(hass: HomeAssistant, entry: MockConfigEntry):
    result = await hass.config_entries.options.async_init(entry.entry_id)
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )


async def test_settings_saves_allowed_asns(hass: HomeAssistant) -> None:
    """Valid AS numbers (with duplicates and blanks) are saved as ints."""
    entry = await _entry(hass)
    result = await _open_settings(hass, entry)
    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            result["flow_id"],
            {**USER_INPUT, CONF_ALLOWED_ASNS: ["AS1136", "33915", "", "as1136"]},
        )
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    reload.assert_not_called()
    assert entry.options[CONF_ALLOWED_ASNS] == [1136, 33915]


async def test_settings_saves_asns_without_countries(hass: HomeAssistant) -> None:
    """Options: an empty country list is saved when AS numbers are given."""
    entry = await _entry(hass)
    result = await _open_settings(hass, entry)
    with patch.object(hass.config_entries, "async_reload", AsyncMock()):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"],
            {**USER_INPUT, CONF_ALLOWED_COUNTRIES: [], CONF_ALLOWED_ASNS: ["AS1136"]},
        )
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_ALLOWED_COUNTRIES] == []
    assert entry.options[CONF_ALLOWED_ASNS] == [1136]
    assert hass.data[DOMAIN].settings.allowed_countries == frozenset()
    assert hass.data[DOMAIN].settings.allowed_asns == frozenset({1136})


async def test_settings_no_countries_no_asns_rejected(hass: HomeAssistant) -> None:
    """Options: no countries and no AS numbers is still rejected."""
    entry = await _entry(hass)
    result = await _open_settings(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {**USER_INPUT, CONF_ALLOWED_COUNTRIES: [], CONF_ALLOWED_ASNS: []},
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "no_countries"}
    assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]


async def test_settings_drops_former_log_blocked_option(hass: HomeAssistant) -> None:
    """The block log is a switch now: the settings form neither shows nor saves it."""
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    result = await _open_settings(hass, entry)
    assert CONF_LOG_BLOCKED not in {str(k) for k in result["data_schema"].schema}
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], USER_INPUT
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert CONF_LOG_BLOCKED not in entry.options
    assert rt.log_blocked is False
    assert rt.block_log.active is False


async def test_settings_invalid_asn(hass: HomeAssistant) -> None:
    """An invalid AS number shows invalid_asn and saves nothing."""
    entry = await _entry(hass)
    result = await _open_settings(hass, entry)
    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {**USER_INPUT, CONF_ALLOWED_ASNS: ["1_136"]}
        )
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "settings"
    assert result["errors"] == {"base": "invalid_asn"}
    reload.assert_not_called()
    assert CONF_ALLOWED_ASNS not in entry.options
    assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]


async def test_settings_defaults_render_stored_asns(hass: HomeAssistant) -> None:
    """A stored int AS number renders in the form as AS… text."""
    entry = await _entry(hass, {CONF_ALLOWED_ASNS: [1136]})
    result = await _open_settings(hass, entry)
    assert result["type"] is FlowResultType.FORM
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults[CONF_ALLOWED_ASNS] == ["AS1136"]


async def test_settings_defaults_tolerate_non_int_stored(hass: HomeAssistant) -> None:
    """A non-int stored entry is shown as-is instead of raising."""
    entry = await _entry(hass, {CONF_ALLOWED_ASNS: ["junk"]})
    result = await _open_settings(hass, entry)
    assert result["type"] is FlowResultType.FORM
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults[CONF_ALLOWED_ASNS] == ["junk"]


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



# --- options: check connection --------------------------------------------


class _FakeGeoIP:
    loaded = True
    month = "2026-11"

    def __init__(self, mapping: dict[str, str]) -> None:
        self.mapping = mapping

    def lookup(self, ip):
        return self.mapping.get(str(ip))


class _FakeAsnDB:
    """Duck-typed ASN database (same surface as GeoIPDatabase[AsnInfo])."""

    def __init__(
        self,
        mapping: dict[str, AsnInfo],
        loaded: bool = True,
        month: str | None = "2026-11",
    ) -> None:
        self.loaded = loaded
        self.month = month
        self.mapping = mapping

    def lookup(self, ip):
        return self.mapping.get(str(ip))

    def close(self) -> None:
        self.loaded = False

    def async_add_listener(self, _cb: Callable[[], None]) -> Callable[[], None]:
        return lambda: None

    async def async_load(self) -> bool:
        self.loaded = True
        return True

    async def async_update(self, _now: object = None) -> bool:
        return False


def _allow_asns(hass: HomeAssistant, asns: frozenset[int]) -> None:
    rt = hass.data[DOMAIN]
    rt.settings = dataclasses.replace(rt.settings, allowed_asns=asns)


async def _check_placeholders(
    hass: HomeAssistant, entry: MockConfigEntry, remote: str
) -> dict[str, str]:
    """Open the dry run for a client with the given remote address."""
    token = current_request.set(SimpleNamespace(remote=remote, headers=CIMultiDict()))
    try:
        result = await _open_check(hass, entry)
    finally:
        current_request.reset(token)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "check_connection"
    return result["description_placeholders"]


async def _open_check(hass: HomeAssistant, entry: MockConfigEntry):
    result = await hass.config_entries.options.async_init(entry.entry_id)
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "check_connection"}
    )


async def test_options_menu_has_check(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert "check_connection" in result["menu_options"]


@pytest.mark.parametrize(
    ("remote", "expected"),
    [
        (
            "203.0.113.5",
            {"ip": "203.0.113.5", "country": "US", "local": "❌", "trusted": "❌",
             "unlocked": "❌", "login_result": "⛔", "access_result": "⛔"},
        ),
        (
            "100.64.1.2",
            {"ip": "100.64.1.2", "country": "—", "login_result": "⛔",
             "access_result": "⛔"},
        ),
        (
            "172.17.0.1",
            {"ip": "172.17.0.1", "local": "✅", "login_result": "✅",
             "access_result": "✅"},
        ),
        (
            "::ffff:203.0.113.7",
            {"ip": "203.0.113.7", "country": "NL", "login_result": "⛔",
             "access_result": "✅"},
        ),
    ],
)
async def test_check_connection_verdicts(
    hass: HomeAssistant, remote: str, expected: dict[str, str]
) -> None:
    """The dry run reports the real decision for the requesting client."""
    from types import SimpleNamespace

    from homeassistant.helpers.http import current_request

    entry = await _entry(hass)
    hass.data[DOMAIN].geoip = _FakeGeoIP({"203.0.113.5": "US", "203.0.113.7": "NL"})
    token = current_request.set(SimpleNamespace(remote=remote, headers=CIMultiDict()))
    try:
        result = await _open_check(hass, entry)
    finally:
        current_request.reset(token)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "check_connection"
    ph = result["description_placeholders"]
    assert ph["geoip"] == "2026-11"
    assert ph["allowed"] == "NL"
    assert ph["login_lock"] == "✅" and ph["country_filter"] == "✅"
    for key, value in expected.items():
        assert ph[key] == value, key


async def test_check_connection_trusted_and_switches(hass: HomeAssistant) -> None:
    from types import SimpleNamespace

    from homeassistant.helpers.http import current_request

    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({})
    rt.login_lock = False
    rt.country_filter = False
    token = current_request.set(SimpleNamespace(remote="100.64.1.2", headers=CIMultiDict()))
    try:
        ph = (await _open_check(hass, entry))["description_placeholders"]
    finally:
        current_request.reset(token)
    assert ph["login_lock"] == "❌" and ph["country_filter"] == "❌"
    assert ph["login_result"] == "✅" and ph["access_result"] == "✅"


async def test_check_connection_no_request_no_db(hass: HomeAssistant) -> None:
    """Without a request (or database) the page still renders."""
    entry = await _entry(hass)
    ph = (await _open_check(hass, entry))["description_placeholders"]
    assert ph["ip"] == "—"
    assert ph["country"] == "—"
    assert ph["geoip"] == "—"
    assert ph["login_result"] == "⛔"
    assert ph["access_result"] == "✅"  # no database: country filter fails open


async def test_check_connection_submit_returns_to_menu(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await _open_check(hass, entry)
    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {}
        )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "init"
    reload.assert_not_called()
    assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]


async def test_check_connection_over_http(
    hass: HomeAssistant, hass_client, caplog: pytest.LogCaptureFixture
) -> None:
    """Through the real REST options flow, the forwarded client IP is used."""
    from homeassistant.setup import async_setup_component

    assert await async_setup_component(
        hass,
        "http",
        {"http": {"use_x_forwarded_for": True, "trusted_proxies": ["127.0.0.1"]}},
    )
    assert await async_setup_component(hass, "config", {})
    entry = await _entry(hass)
    hass.data[DOMAIN].geoip = _FakeGeoIP({"203.0.113.7": "NL"})
    client = await hass_client()
    headers = {"X-Forwarded-For": "203.0.113.7"}

    resp = await client.post(
        "/api/config/config_entries/options/flow",
        json={"handler": entry.entry_id},
        headers=headers,
    )
    assert resp.status == 200
    flow_id = (await resp.json())["flow_id"]
    resp = await client.post(
        f"/api/config/config_entries/options/flow/{flow_id}",
        json={"next_step_id": "check_connection"},
        headers=headers,
    )
    assert resp.status == 200
    ph = (await resp.json())["description_placeholders"]
    assert ph["ip"] == "203.0.113.7"
    assert ph["country"] == "NL"
    assert ph["login_result"] == "⛔"
    assert ph["access_result"] == "✅"
    # The check itself logs nothing (HA core's own debug lines are out of scope).
    assert not [
        r for r in caplog.records
        if r.name.startswith("custom_components.ha_firewall")
        and "203.0.113.7" in r.getMessage()
    ]


@pytest.mark.parametrize(
    ("minutes", "expected"), [(0, 5), (-10, 5), (2000, 1440), ("45", 45), ("x", 60)]
)
def test_validate_settings_clamps_minutes(minutes, expected) -> None:
    """API writes cannot store an out-of-range unlock duration (#15)."""
    from custom_components.ha_firewall.config_flow import _validate_settings

    cleaned, errors = _validate_settings(
        {CONF_ALLOWED_COUNTRIES: ["NL"], CONF_TRUSTED_NETWORKS: [], CONF_UNLOCK_MINUTES: minutes}
    )
    assert errors == {}
    assert cleaned[CONF_UNLOCK_MINUTES] == expected


async def test_check_connection_private_hop(hass: HomeAssistant) -> None:
    """The dry run shows a spoofed private hop as unidentified and blocked."""
    from types import SimpleNamespace

    from homeassistant.helpers.http import current_request

    entry = await _entry(hass)
    hass.data[DOMAIN].geoip = _FakeGeoIP({"8.8.8.8": "NL"})
    request = SimpleNamespace(
        remote="10.0.0.1",
        headers=CIMultiDict({"X-Forwarded-For": "8.8.8.8, 10.0.0.1"}),
    )
    token = current_request.set(request)
    try:
        ph = (await _open_check(hass, entry))["description_placeholders"]
    finally:
        current_request.reset(token)
    assert ph["ip"] == "—"
    assert ph["local"] == "❌"
    assert ph["login_result"] == "⛔"
    assert ph["access_result"] == "⛔"


# --- options: check connection, AS allowlist ------------------------------


async def test_check_connection_asn_allowed(hass: HomeAssistant) -> None:
    """A loaded ASN db fills the network placeholders; markdown is removed."""
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"203.0.113.5": "US"})
    rt.asn_db = _FakeAsnDB({"203.0.113.5": AsnInfo(1136, "KPN [B.V.](x)*")})
    _allow_asns(hass, frozenset({1136}))
    ph = await _check_placeholders(hass, entry, "203.0.113.5")
    assert ph["asn"] == "AS1136 KPN B.V.x"
    assert ph["asn_db"] == "2026-11"
    assert ph["asn_allowed"] == "✅"
    # The AS exemption applies to the access check, never to the login lock.
    assert ph["login_result"] == "⛔"
    assert ph["access_result"] == "✅"


async def test_check_connection_asn_not_allowed(hass: HomeAssistant) -> None:
    """A known AS that is not allowlisted shows ❌ and no exemption."""
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"203.0.113.5": "US"})
    rt.asn_db = _FakeAsnDB({"203.0.113.5": AsnInfo(1136, "KPN B.V.")})
    ph = await _check_placeholders(hass, entry, "203.0.113.5")
    assert ph["asn"] == "AS1136 KPN B.V."
    assert ph["asn_db"] == "2026-11"
    assert ph["asn_allowed"] == "❌"
    assert ph["login_result"] == "⛔"
    assert ph["access_result"] == "⛔"


@pytest.mark.parametrize("loaded", [None, False])
async def test_check_connection_without_asn_db(
    hass: HomeAssistant, loaded: None | bool
) -> None:
    """Without a loaded ASN db all three network placeholders are —."""
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"203.0.113.5": "US"})
    rt.asn_db = None if loaded is None else _FakeAsnDB({}, loaded=False)
    _allow_asns(hass, frozenset({1136}))
    ph = await _check_placeholders(hass, entry, "203.0.113.5")
    assert ph["asn"] == "—"
    assert ph["asn_db"] == "—"
    assert ph["asn_allowed"] == "—"
    assert ph["access_result"] == "⛔"


async def test_check_connection_asn_address_unknown(hass: HomeAssistant) -> None:
    """An address missing from the ASN db shows — but the month is shown."""
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"203.0.113.5": "US"})
    rt.asn_db = _FakeAsnDB({})
    _allow_asns(hass, frozenset({1136}))
    ph = await _check_placeholders(hass, entry, "203.0.113.5")
    assert ph["asn"] == "—"
    assert ph["asn_db"] == "2026-11"
    assert ph["asn_allowed"] == "—"
    assert ph["access_result"] == "⛔"


@pytest.mark.parametrize(("marker", "mark"), [(True, "✅"), (False, "❌")])
async def test_check_connection_remote_ui(
    hass: HomeAssistant, marker: bool, mark: str
) -> None:
    """The Remote UI line follows the request-context marker."""
    entry = await _entry(hass)

    class _Marker:
        def get(self) -> bool:
            return marker

    with patch.object(hook_module, "_is_cloud_request", _Marker()):
        ph = (await _open_check(hass, entry))["description_placeholders"]
    assert ph["remote_ui"] == mark


async def test_check_connection_remote_ui_no_entry(hass: HomeAssistant) -> None:
    """Without an active entry every placeholder, remote_ui included, is a dash."""
    entry = await _entry(hass)
    with patch("custom_components.ha_firewall.config_flow.active", return_value=None):
        ph = (await _open_check(hass, entry))["description_placeholders"]
    assert ph["remote_ui"] == "—"


async def test_settings_jail_days(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults[CONF_JAIL_DAYS] == 30
    # The selector caps the UI at 3650 (HA rejects larger values before the
    # step runs); submit a valid non-default boundary.
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {**USER_INPUT, CONF_JAIL_DAYS: 3650}
    )
    await hass.async_block_till_done()
    assert entry.options[CONF_JAIL_DAYS] == 3650
    assert hass.data[DOMAIN].settings.jail_days == 3650


@pytest.mark.parametrize(
    ("days", "expected"), [(99999, 3650), (-3, 0), (0, 0), ("12", 12), ("x", 30)]
)
def test_validate_settings_clamps_jail_days(days, expected) -> None:
    """API writes cannot store an out-of-range jail duration."""
    from custom_components.ha_firewall.config_flow import _validate_settings

    cleaned, errors = _validate_settings(
        {
            CONF_ALLOWED_COUNTRIES: ["NL"],
            CONF_TRUSTED_NETWORKS: [],
            CONF_UNLOCK_MINUTES: 60,
            CONF_JAIL_DAYS: days,
        }
    )
    assert errors == {}
    assert cleaned[CONF_JAIL_DAYS] == expected


async def test_check_connection_reports_the_jail(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"34.77.83.204": "NL"})
    ph = await _check_placeholders(hass, entry, "34.77.83.204")
    assert ph["tripwire"] == "❌" and ph["jailed"] == "❌"
    assert ph["jail_category"] == ph["jail_since"] == ph["jail_until"] == "—"

    rt.tripwire = True
    now = dt_util.utcnow()
    # Expired entry: reported as not jailed, and peek leaves it in place.
    past = now - timedelta(days=2)
    for _ in range(2):
        rt.jail.hit(ip_address("34.77.83.204"), category="vcs", country="NL", days=1, now=past)
    ph = await _check_placeholders(hass, entry, "34.77.83.204")
    assert ph["jailed"] == "❌" and ph["jail_until"] == "—"
    assert len(rt.jail._entries) == 1

    # Permanent entry.
    rt.jail.release_all()
    for _ in range(2):
        rt.jail.hit(ip_address("34.77.83.204"), category="env", country="NL", days=0, now=now)
    ph = await _check_placeholders(hass, entry, "34.77.83.204")
    assert ph["tripwire"] == "✅" and ph["jailed"] == "✅" and ph["jail_until"] == "∞"
    assert ph["jail_category"] == "env"
    assert ph["jail_since"] == dt_util.as_local(now).strftime("%Y-%m-%d %H:%M")
    assert ph["access_result"] == "⛔" and ph["login_result"] == "⛔"

    # Finite entry.
    rt.jail.release_all()
    for _ in range(2):
        rt.jail.hit(ip_address("34.77.83.204"), category="php", country="NL", days=7, now=now)
    ph = await _check_placeholders(hass, entry, "34.77.83.204")
    assert ph["jail_until"] == dt_util.as_local(now + timedelta(days=7)).strftime(
        "%Y-%m-%d %H:%M"
    )


async def test_check_connection_jail_keys_without_runtime(hass: HomeAssistant) -> None:
    """Without an enabled entry every jail placeholder is the dash."""
    entry = await _entry(hass)
    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    # A disabled entry cannot open its options flow; call the helper directly.
    from custom_components.ha_firewall.config_flow import FirewallOptionsFlow

    flow = FirewallOptionsFlow()
    flow.hass = hass
    ph = flow._connection_placeholders()
    for key in ("tripwire", "jailed", "jail_category", "jail_since", "jail_until"):
        assert ph[key] == "—"


# --- threat lists options --------------------------------------------------------

KEY = "test-key-0123456789"
CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


async def _open_lists(hass: HomeAssistant, entry):
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert "threat_lists" in result["menu_options"]
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "threat_lists"}
    )


async def test_threat_lists_step_defaults_and_save(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await _open_lists(hass, entry)
    defaults = {str(k): k.default() for k in result["data_schema"].schema if callable(getattr(k, "default", None))}
    assert defaults[CONF_THREAT_LISTS] == []
    assert defaults[CONF_IPSUM_MIN_SCORE] == 2
    assert CONF_ABUSEIPDB_KEY not in defaults or defaults[CONF_ABUSEIPDB_KEY] == ""
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["ipsum", "blocklist_de"], CONF_IPSUM_MIN_SCORE: 1}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_THREAT_LISTS] == ["blocklist_de", "ipsum"]
    assert entry.options[CONF_IPSUM_MIN_SCORE] == 1
    assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]  # settings kept


async def test_abuseipdb_requires_a_key(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await _open_lists(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: ""}
    )
    assert result["errors"] == {"base": "abuseipdb_key_required"}


@pytest.mark.parametrize(
    ("status", "error"), [(401, "invalid_api_key"), (403, "invalid_api_key"), (500, "abuseipdb_unreachable")]
)
async def test_abuseipdb_key_checked(hass, aioclient_mock, status, error) -> None:
    entry = await _entry(hass)
    aioclient_mock.get(CHECK_URL, status=status)
    result = await _open_lists(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: KEY}
    )
    assert result["errors"] == {"base": error}
    assert KEY not in str(result)


async def test_valid_key_saved_and_never_prefilled(hass, aioclient_mock) -> None:
    entry = await _entry(hass)
    aioclient_mock.get(CHECK_URL, json={"data": {"ipAddress": "8.8.8.8"}})
    result = await _open_lists(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: KEY}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_ABUSEIPDB_KEY] == KEY
    _m, url, _d, headers = aioclient_mock.mock_calls[0]
    assert headers["Key"] == KEY and str(url).startswith(CHECK_URL)
    # Reopen: the key is not shown; submitting empty keeps it without a new check.
    result = await _open_lists(hass, entry)
    assert KEY not in str(result)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: ""}
    )
    await hass.async_block_till_done()
    assert entry.options[CONF_ABUSEIPDB_KEY] == KEY
    assert aioclient_mock.call_count == 1


async def test_settings_step_keeps_threat_list_options(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, CONF_THREAT_LISTS: ["ipsum"], CONF_ABUSEIPDB_KEY: KEY}
    )
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )
    result = await hass.config_entries.options.async_configure(result["flow_id"], USER_INPUT)
    await hass.async_block_till_done()
    assert entry.options[CONF_THREAT_LISTS] == ["ipsum"]
    assert entry.options[CONF_ABUSEIPDB_KEY] == KEY


async def test_check_connection_reports_lists(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"45.155.205.233": "NL"})

    class _Lists:
        def lookup_id(self, ip):
            return "ipsum" if str(ip) == "45.155.205.233" else None

        def listed_ids(self, ip):
            return ("blocklist_de", "ipsum") if str(ip) == "45.155.205.233" else ()

    rt.threat = _Lists()
    ph = await _check_placeholders(hass, entry, "45.155.205.233")
    assert ph["threat_lists"] == "✅" and ph["listed"] == "blocklist_de, ipsum"
    assert ph["access_result"] == "⛔"
    ph = await _check_placeholders(hass, entry, "34.77.83.205")
    assert ph["listed"] == "—"

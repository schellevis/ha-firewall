"""Integration-level tests for HA Firewall (setup, entities, repairs, lifecycle)."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import timedelta
from ipaddress import ip_address
import json
import logging
from pathlib import Path
import threading
import time
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.auth.const import GROUP_ID_USER
from homeassistant.config_entries import (
    SOURCE_IGNORE,
    ConfigEntryDisabler,
    ConfigEntryState,
)
from homeassistant.const import (
    EVENT_HOMEASSISTANT_CLOSE,
    EVENT_HOMEASSISTANT_FINAL_WRITE,
    EVENT_HOMEASSISTANT_STOP,
    STATE_OFF,
    STATE_ON,
    STATE_UNAVAILABLE,
    EntityCategory,
)
from homeassistant.core import Context, HomeAssistant, State
from homeassistant.exceptions import ServiceValidationError, Unauthorized
from homeassistant.helpers import entity_registry as er
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.dispatcher import DATA_DISPATCHER, async_dispatcher_send
from homeassistant.helpers.restore_state import async_get as async_get_restore
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
import probatio
import pyotp
from pytest_homeassistant.common import (
    MockConfigEntry,
    MockUser,
    async_capture_events,
    async_fire_time_changed,
    async_mock_service,
    mock_restore_cache,
    mock_restore_cache_with_extra_data,
)
import pytest
from snitun.client.access_list import AccessList, AccessListAction
from snitun.client.connector import TransportConnector

from custom_components import ha_firewall as module
from custom_components.ha_firewall import build_safe_settings, build_settings
from custom_components.ha_firewall.blocklog import THREAD_NAME
from custom_components.ha_firewall.const import (
    CONF_ABUSEIPDB_KEY,
    CONF_ALLOWED_ASNS,
    CONF_ALLOWED_COUNTRIES,
    CONF_IPSUM_MIN_SCORE,
    CONF_JAIL_DAYS,
    CONF_LOG_BLOCKED,
    CONF_THREAT_LISTS,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DOMAIN,
    EVENT_BLOCKED,
    GEOIP_URL,
    ISSUE_ABUSEIPDB_KEY,
    ISSUE_ASN,
    ISSUE_FRONT_DOOR_UNAVAILABLE,
    ISSUE_GEOIP,
    ISSUE_HOOK,
    ISSUE_HOSTING_ASN,
    ISSUE_THREAT_LIST_STALE,
    ISSUE_THREAT_LIST_UNAVAILABLE,
    ISSUE_THRESHOLD,
)
from custom_components.ha_firewall.frontdoor import FrontDoor
from custom_components.ha_firewall.geoip import ASN, COUNTRY, GeoIPDatabase
from custom_components.ha_firewall.jail import STORE_KEY
from custom_components.ha_firewall.runtime import active
from custom_components.ha_firewall.threatlists import (
    STORE_KEY as LISTS_STORE_KEY,
    ThreatLists,
)
from custom_components.ha_firewall.unlock import (
    RECORD_FILE,
    UNLOCK_MANAGER_KEY,
    UnlockManager,
    UnlockResult,
    secret_id,
)
from tests.conftest import _fake_cloud

# Captured at import time, before the autouse fixture patches the class.
_REAL_ASYNC_UPDATE = GeoIPDatabase.async_update
_REAL_ASYNC_LOAD = GeoIPDatabase.async_load

SECRET = pyotp.random_base32()
UID = "unlock-id-for-tests-0123456789abcdefghijklmnop"
UNLOCK_URL = f"/api/ha_firewall/unlock/{UID}"
FOREIGN = "203.0.113.5"  # US in the fake database
FOREIGN_NL = "203.0.113.7"  # NL in the fake database
START = "2026-11-29T12:00:10+00:00"
LOGIN_LOCK = "switch.ha_firewall_login_lock"
COUNTRY_FILTER = "switch.ha_firewall_country_filter"
METHOD_FILTER = "switch.ha_firewall_method_filter"
CALLBACK_EXEMPTION = "switch.ha_firewall_callbacks_bypass_country_filter"
LOG_BLOCKED = "switch.ha_firewall_log_blocked_requests"
TRIPWIRE = "switch.ha_firewall_tripwire"
THREAT_LISTS = "switch.ha_firewall_threat_lists"
FRONT_DOOR = "switch.ha_firewall_front_door"
BLOCKED = "sensor.ha_firewall_blocked_today"
# Literal, not the production constant: aiohttp's own 405 uses a different value.
ALLOW_LITERAL = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
METHOD_MSG = {"message": "Method not allowed."}


class FakeGeoIP:
    """Duck-typed GeoIPDatabase for the middleware."""

    def __init__(self, mapping: dict[str, str | None]) -> None:
        self.mapping = mapping
        self.loaded = True
        self.update_attempted = True

    def lookup(self, ip):
        return self.mapping.get(str(ip))

    def close(self) -> None:
        self.closed = True
        self.loaded = False

    async def async_load(self) -> bool:
        return False

    def async_add_listener(self, cb):
        return lambda: None

    async def async_update(self, now=None) -> bool:
        return False


class _TestView(HomeAssistantView):
    url = "/api/hafw_test"
    name = "api:hafw_test"
    requires_auth = False

    async def get(self, request):
        return web.Response(text="ok")


@pytest.fixture(autouse=True)
def _no_network():
    """The GeoIP and threat-list downloads never touch the network."""
    with patch(
        "custom_components.ha_firewall.geoip.GeoIPDatabase.async_update",
        AsyncMock(return_value=False),
    ), patch(
        "custom_components.ha_firewall.threatlists.ThreatLists.async_refresh",
        AsyncMock(return_value=None),
    ):
        yield


@pytest.fixture(autouse=True)
def _fixed_time(freezer) -> None:
    freezer.move_to(START)


def _code(secret: str, offset: int = 0) -> str:
    return pyotp.TOTP(secret).generate_otp(int(time.time() // 30) + offset)


def _xff(ip: str) -> dict[str, str]:
    return {"X-Forwarded-For": ip}


async def _setup_http(hass: HomeAssistant, threshold: int | None = 5) -> None:
    conf: dict = {"use_x_forwarded_for": True, "trusted_proxies": ["127.0.0.1"]}
    if threshold is not None:
        conf["login_attempts_threshold"] = threshold
    assert await async_setup_component(hass, "http", {"http": conf})
    assert await async_setup_component(hass, "auth", {})
    await hass.async_block_till_done()
    hass.http.register_view(_TestView)


def _make_entry(**options) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        title="HA Firewall",
        data={CONF_UNLOCK_ID: UID, CONF_TOTP_SECRET: SECRET, "enrolled_counter": 0},
        options={
            CONF_ALLOWED_COUNTRIES: ["NL"],
            CONF_TRUSTED_NETWORKS: [],
            CONF_UNLOCK_MINUTES: 60,
            **options,
        },
    )


async def _setup(
    hass: HomeAssistant, *, threshold: int | None = 5, **options
) -> MockConfigEntry:
    await _setup_http(hass, threshold)
    entry = _make_entry(**options)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


def _fake_geoip(hass: HomeAssistant) -> FakeGeoIP:
    fake = FakeGeoIP({FOREIGN: "US", FOREIGN_NL: "NL"})
    hass.data[DOMAIN].geoip = fake
    return fake


def _attempted(db: GeoIPDatabase) -> None:
    """Simulate a completed download attempt (the autouse fixture mocks it)."""
    db._update_attempted = True
    db._notify()


def _issue(hass: HomeAssistant, issue_id: str):
    return ir.async_get(hass).async_get_issue(DOMAIN, issue_id)


def _firewall_middlewares(hass: HomeAssistant) -> list:
    app = hass.http.app
    if app.frozen:
        return [m for m, _ in app._middlewares_handlers if m.__name__ == "firewall_middleware"]
    return [m for m in app.middlewares if m.__name__ == "firewall_middleware"]


async def _fire_debounce(hass: HomeAssistant, seconds: int = 11) -> None:
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds))
    await hass.async_block_till_done()


# --- setup, switches ---------------------------------------------------------


async def test_setup_runtime_switches_sensor(hass: HomeAssistant) -> None:
    """The runtime, the rule switches (on) and one sensor exist; no geoip sensor."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    assert entry.runtime_data is rt
    assert rt.settings.allowed_countries == frozenset({"NL"})
    assert rt.login_lock and rt.country_filter and rt.method_filter
    assert rt.log_blocked is False
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON
    assert hass.states.get(COUNTRY_FILTER).state == STATE_ON
    assert hass.states.get(METHOD_FILTER).state == STATE_ON
    assert hass.states.get(LOG_BLOCKED).state == STATE_OFF
    assert rt.log_blocked is False and rt.block_log.active is False
    assert hass.states.get(BLOCKED).state == "0"
    assert hass.states.async_entity_ids("sensor") == [BLOCKED]
    attrs = hass.states.get(BLOCKED).attributes
    assert attrs["unit_of_measurement"] == "requests"
    assert attrs["last_reset_date"] == dt_util.now().date().isoformat()


async def test_switches_toggle_runtime(hass: HomeAssistant) -> None:
    """Turning a switch off writes the runtime flag."""
    await _setup(hass)
    rt = hass.data[DOMAIN]
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": LOGIN_LOCK}, blocking=True
    )
    assert rt.login_lock is False and rt.country_filter is True
    assert hass.states.get(LOGIN_LOCK).state == STATE_OFF
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": COUNTRY_FILTER}, blocking=True
    )
    assert rt.country_filter is False
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": LOGIN_LOCK}, blocking=True
    )
    assert rt.login_lock is True


async def test_switches_admin_only(
    hass: HomeAssistant, hass_admin_user: MockUser
) -> None:
    """Ordinary users cannot turn the firewall off; admins and automations can (#2)."""
    await _setup(hass)
    rt = hass.data[DOMAIN]
    user_group = await hass.auth.async_get_group(GROUP_ID_USER)
    user = MockUser(groups=[user_group]).add_to_hass(hass)
    assert not user.is_admin
    for service in ("turn_off", "toggle"):
        with pytest.raises(Unauthorized):
            await hass.services.async_call(
                "switch",
                service,
                {"entity_id": LOGIN_LOCK},
                blocking=True,
                context=Context(user_id=user.id),
            )
    assert rt.login_lock is True
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON

    await hass.services.async_call(
        "switch",
        "turn_off",
        {"entity_id": COUNTRY_FILTER},
        blocking=True,
        context=Context(user_id=hass_admin_user.id),
    )
    assert rt.country_filter is False
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            "switch",
            "turn_on",
            {"entity_id": COUNTRY_FILTER},
            blocking=True,
            context=Context(user_id=user.id),
        )
    assert rt.country_filter is False
    # No user (automation, script, internal call).
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": COUNTRY_FILTER}, blocking=True
    )
    assert rt.country_filter is True

    registry = er.async_get(hass)
    for entity_id in (
        LOGIN_LOCK,
        COUNTRY_FILTER,
        METHOD_FILTER,
        LOG_BLOCKED,
        TRIPWIRE,
        THREAT_LISTS,
        FRONT_DOOR,
    ):
        assert registry.async_get(entity_id).entity_category is EntityCategory.CONFIG


async def test_switch_restore_off(hass: HomeAssistant) -> None:
    """An off state is restored into the runtime."""
    mock_restore_cache(hass, [State(COUNTRY_FILTER, STATE_OFF)])
    await _setup(hass)
    assert hass.states.get(COUNTRY_FILTER).state == STATE_OFF
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON
    rt = hass.data[DOMAIN]
    assert rt.country_filter is False
    assert rt.login_lock is True


# --- sensor ------------------------------------------------------------------


async def test_blocked_today_debounced(hass: HomeAssistant, hass_client_no_auth) -> None:
    """A blocked request is counted at once and shown after the debounce."""
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    resp = await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 403
    assert hass.data[DOMAIN].stats.count == 1
    assert hass.states.get(BLOCKED).state == "0"
    await _fire_debounce(hass)
    state = hass.states.get(BLOCKED)
    assert state.state == "1"
    assert state.attributes["last_ip"] == FOREIGN
    assert state.attributes["last_country"] == "US"
    assert state.attributes["last_rule"] == "country"
    assert state.attributes["last_path"] == "/api/hafw_test"


async def test_midnight_reset(
    hass: HomeAssistant, hass_client_no_auth, freezer
) -> None:
    """The counter resets at local midnight."""
    # Local time 23:59:30 (the test timezone is US/Pacific, UTC-8).
    freezer.move_to("2026-11-30T07:59:30+00:00")
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    base = dt_util.utcnow()
    async_fire_time_changed(hass, base + timedelta(seconds=11))
    await hass.async_block_till_done()
    assert hass.states.get(BLOCKED).state == "1"
    assert hass.data[DOMAIN].stats.count == 1

    async_fire_time_changed(hass, base + timedelta(seconds=31))  # 00:00:01 local
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].stats.count == 0
    async_fire_time_changed(hass, base + timedelta(seconds=45))
    await hass.async_block_till_done()
    assert hass.states.get(BLOCKED).state == "0"
    assert hass.states.get(BLOCKED).attributes["last_ip"] is None


async def _restored_sensor(hass: HomeAssistant, date_offset: int, count: str = "5") -> str:
    day = dt_util.now().date() + timedelta(days=date_offset)
    mock_restore_cache(
        hass,
        [
            State(
                BLOCKED,
                count,
                {
                    "last_reset_date": day.isoformat(),
                    "last_ip": FOREIGN,
                    "last_country": "US",
                    "last_rule": "country",
                    "last_path": "/api/",
                    "last_blocked_at": dt_util.utcnow().isoformat(),
                },
            )
        ],
    )
    await _setup(hass)
    return hass.states.get(BLOCKED).state


async def test_sensor_restore_same_day(hass: HomeAssistant) -> None:
    """The count of today is restored from the entity state."""
    assert await _restored_sensor(hass, 0) == "5"
    assert hass.data[DOMAIN].stats.count == 5
    assert hass.states.get(BLOCKED).attributes["last_ip"] == FOREIGN


async def test_sensor_restore_old_day(hass: HomeAssistant) -> None:
    """A count of yesterday is not restored."""
    assert await _restored_sensor(hass, -1) == "0"
    assert hass.data[DOMAIN].stats.count == 0


async def test_sensor_restore_live_extra_data(hass: HomeAssistant) -> None:
    """Extra data written at dump time wins over a stale state."""
    today = dt_util.now().date().isoformat()
    mock_restore_cache_with_extra_data(
        hass,
        [
            (
                State(BLOCKED, "0", {"last_reset_date": today}),
                {"count": 3, "last_reset_date": today, "last_ip": FOREIGN},
            )
        ],
    )
    await _setup(hass)
    assert hass.states.get(BLOCKED).state == "3"
    assert hass.states.get(BLOCKED).attributes["last_ip"] == FOREIGN


async def test_sensor_restore_garbage(hass: HomeAssistant) -> None:
    """An unusable restored state starts at 0."""
    assert await _restored_sensor(hass, 0, "unavailable") == "0"


async def test_stop_flushes_debounce_and_persists(
    hass: HomeAssistant, hass_client_no_auth, hass_storage
) -> None:
    """STOP inside the debounce window writes the state; the dump restores."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert hass.states.get(BLOCKED).state == "0"  # still debounced

    hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    await hass.async_block_till_done()
    assert hass.states.get(BLOCKED).state == "1"
    await async_get_restore(hass).async_dump_states()
    await hass.async_block_till_done()

    stored = [
        item["state"]
        for item in hass_storage["core.restore_state"]["data"]
        if item["state"]["entity_id"] == BLOCKED
    ]
    assert len(stored) == 1
    assert stored[0]["state"] == "1"
    assert stored[0]["attributes"]["last_reset_date"] == dt_util.now().date().isoformat()

    # A fresh setup seeded with the persisted state restores the count.
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert DOMAIN in hass.data and active(hass) is None
    mock_restore_cache(hass, [State.from_dict(stored[0])])
    entry2 = _make_entry()
    entry2.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry2.entry_id)
    await hass.async_block_till_done()
    assert hass.states.get(BLOCKED).state == "1"
    assert hass.data[DOMAIN].stats.count == 1


async def test_block_during_reload_gap(hass: HomeAssistant, hass_client_no_auth) -> None:
    """The old runtime keeps enforcing during a reload; its count is kept."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    old_rt = hass.data[DOMAIN]

    started = asyncio.Event()
    release = asyncio.Event()
    from custom_components import ha_firewall as module

    original = module._async_get_manager

    async def slow_get_manager(hass_, entry_):
        started.set()
        await release.wait()
        return await original(hass_, entry_)

    with patch.object(module, "_async_get_manager", slow_get_manager):
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await started.wait()
        assert hass.data[DOMAIN] is old_rt
        resp = await client.get("/api/hafw_test", headers=_xff(FOREIGN))
        assert resp.status == 403  # still blocked while setup is paused
        release.set()
        await task
    await hass.async_block_till_done()

    new_rt = hass.data[DOMAIN]
    assert new_rt is old_rt
    assert new_rt.geoip is old_rt.geoip  # the working reader is kept
    assert new_rt.stats is old_rt.stats
    assert new_rt.stats.count == 2
    assert hass.states.get(BLOCKED).state == "2"
    assert len(_firewall_middlewares(hass)) == 1


async def test_reload_keeps_flags_and_single_middleware(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Switch flags survive a reload; there is still one middleware."""
    entry = await _setup(hass)
    await hass_client_no_auth()
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": LOGIN_LOCK}, blocking=True
    )
    assert len(_firewall_middlewares(hass)) == 1
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert len(_firewall_middlewares(hass)) == 1
    assert hass.data[DOMAIN].login_lock is False
    assert hass.states.get(LOGIN_LOCK).state == STATE_OFF


# --- repairs -----------------------------------------------------------------


async def test_threshold_issue_present(hass: HomeAssistant) -> None:
    """Without a login attempts threshold the issue is created."""
    await _setup(hass, threshold=None)
    issue = _issue(hass, ISSUE_THRESHOLD)
    assert issue is not None
    assert issue.is_fixable is False
    assert issue.severity is ir.IssueSeverity.WARNING


async def test_threshold_issue_absent(hass: HomeAssistant) -> None:
    """With threshold 5 there is no issue."""
    await _setup(hass, threshold=5)
    assert _issue(hass, ISSUE_THRESHOLD) is None


async def test_geoip_issue_lifecycle(hass: HomeAssistant) -> None:
    """Issue after a completed attempt while unloaded; removed when a listener fires loaded."""
    await _setup(hass)
    # No download attempt has completed yet: no issue (Repairs grace).
    assert _issue(hass, ISSUE_GEOIP) is None
    geoip = hass.data[DOMAIN].geoip
    assert geoip.loaded is False
    _attempted(geoip)
    issue = _issue(hass, ISSUE_GEOIP)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    geoip._reader = object()  # pretend a database was swapped in
    try:
        geoip._notify()
        assert _issue(hass, ISSUE_GEOIP) is None
    finally:
        geoip._reader = None


async def test_hook_failed_issue(hass: HomeAssistant) -> None:
    """A failing hook install creates the error issue; setup still succeeds."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with patch("custom_components.ha_firewall.install_hook", return_value=False):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    issue = _issue(hass, ISSUE_HOOK)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.ERROR
    # Nothing is enforced: the switches must not look healthy (#11).
    assert hass.states.get(LOGIN_LOCK).state == STATE_UNAVAILABLE
    assert hass.states.get(COUNTRY_FILTER).state == STATE_UNAVAILABLE
    assert hass.states.get(METHOD_FILTER).state == STATE_UNAVAILABLE
    assert hass.states.get(CALLBACK_EXEMPTION).state == STATE_UNAVAILABLE
    assert hass.states.get(FRONT_DOOR).state == STATE_UNAVAILABLE

    # A later reload that succeeds clears the issue and the switches recover.
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOOK) is None
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON


async def test_hook_order_issue(hass: HomeAssistant) -> None:
    """A failed order self-check raises the hook issue (#8)."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with patch("custom_components.ha_firewall.hook_order_ok", return_value=False):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOOK) is not None
    # The hook is installed and still enforces (forwarded requests fail closed).
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON


async def test_hook_order_ok_no_issue(hass: HomeAssistant) -> None:
    """The real setup passes the order self-check."""
    await _setup(hass)
    assert _issue(hass, ISSUE_HOOK) is None


async def test_setup_invalid_options_fails_safe(
    hass: HomeAssistant, hass_client_no_auth, caplog: pytest.LogCaptureFixture
) -> None:
    """Invalid stored options still install the firewall with safe fallbacks (#14)."""
    entry = await _setup(
        hass,
        **{
            CONF_TRUSTED_NETWORKS: ["not-a-network", "198.51.100.0/24"],
            CONF_UNLOCK_MINUTES: "abc",
            CONF_ALLOWED_COUNTRIES: "NL",
        },
    )
    assert entry.state is ConfigEntryState.LOADED
    assert "invalid options" in caplog.text
    s = hass.data[DOMAIN].settings
    assert s.allowed_countries == frozenset({"NL"})
    assert [str(n) for n in s.trusted] == ["198.51.100.0/24"]
    assert s.unlock_minutes == 60
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    assert (await client.get("/api/hafw_test", headers=_xff("198.51.100.9"))).status == 200


@pytest.mark.parametrize(("minutes", "expected"), [(0, 5), (2000, 1440), ("30", 30)])
async def test_setup_clamps_minutes(hass: HomeAssistant, minutes, expected) -> None:
    """unlock_minutes from storage is clamped server-side (#15)."""
    await _setup(hass, **{CONF_UNLOCK_MINUTES: minutes})
    assert hass.data[DOMAIN].settings.unlock_minutes == expected


async def test_options_update_type_error_keeps_settings(hass: HomeAssistant) -> None:
    """Malformed options written via the API keep the previous settings."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    before = rt.settings
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, CONF_ALLOWED_COUNTRIES: 5}
    )
    await hass.async_block_till_done()
    assert rt.settings is before


async def test_migrate_future_version_refused(hass: HomeAssistant) -> None:
    """An entry from a newer version is not set up (#23)."""
    await _setup_http(hass)
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=2,
        data={CONF_UNLOCK_ID: UID, CONF_TOTP_SECRET: SECRET, "enrolled_counter": 0},
        options={},
    )
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.MIGRATION_ERROR


async def test_missing_enrolled_counter(hass: HomeAssistant) -> None:
    """Without a stored enrollment step, only codes newer than now are accepted."""
    await _setup_http(hass)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={CONF_UNLOCK_ID: UID, CONF_TOTP_SECRET: SECRET},
        options={},
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    ip = ip_address("198.51.100.1")
    assert (await mgr.async_try_unlock(ip, _code(SECRET)))[0] is UnlockResult.INVALID
    assert (await mgr.async_try_unlock(ip, _code(SECRET, 1)))[0] is UnlockResult.OK


# --- end to end --------------------------------------------------------------


async def test_end_to_end_rules_and_unlock(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Country filter, login lock, token endpoint and the unlock flow together."""
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()

    resp = await client.get("/api/", headers=_xff(FOREIGN))
    assert resp.status == 403
    assert await resp.json() == {"message": "Access from your location is not allowed."}

    resp = await client.post("/auth/login_flow", json={}, headers=_xff(FOREIGN_NL))
    assert resp.status == 403
    assert await resp.json() == {
        "message": "Login is only possible from your home network."
    }
    resp = await client.post(
        "/auth/token",
        data={"grant_type": "refresh_token", "refresh_token": "x", "client_id": "http://x/"},
        headers=_xff(FOREIGN_NL),
    )
    assert resp.status != 403
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN_NL))).status == 200

    # Unlock the NL address through the secret view; the login path opens up.
    resp = await client.post(UNLOCK_URL, data={"code": _code(SECRET)}, headers=_xff(FOREIGN_NL))
    assert resp.status == 200
    resp = await client.post("/auth/login_flow", json={}, headers=_xff(FOREIGN_NL))
    assert resp.status != 403
    # A different foreign address stays locked out.
    resp = await client.post("/auth/login_flow", json={}, headers=_xff("203.0.113.9"))
    assert resp.status == 403


async def test_switches_disable_rules(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Both switches turn their rule off for the next request."""
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": COUNTRY_FILTER}, blocking=True
    )
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200
    assert (await client.post("/auth/login_flow", json={}, headers=_xff(FOREIGN))).status == 403
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": LOGIN_LOCK}, blocking=True
    )
    assert (await client.post("/auth/login_flow", json={}, headers=_xff(FOREIGN))).status != 403


# --- options and lifecycle ----------------------------------------------------


async def _open_options(hass: HomeAssistant, entry: MockConfigEntry, step: str):
    result = await hass.config_entries.options.async_init(entry.entry_id)
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": step}
    )


async def test_options_in_place_next_request(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A newly allowed country passes at once; no reload; grant preserved."""
    entry = await _setup(hass)
    fake = _fake_geoip(hass)
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    ip = ip_address("198.51.100.1")
    result, _ = await mgr.async_try_unlock(ip, _code(SECRET))
    assert result is UnlockResult.OK

    form = await _open_options(hass, entry, "settings")
    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            form["flow_id"],
            {
                CONF_ALLOWED_COUNTRIES: ["NL", "US"],
                CONF_TRUSTED_NETWORKS: [],
                CONF_UNLOCK_MINUTES: 10,
            },
        )
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    reload.assert_not_called()
    assert hass.data[DOMAIN].geoip is fake
    assert hass.data[DOMAIN].settings.allowed_countries == frozenset({"NL", "US"})
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200
    assert hass.data[UNLOCK_MANAGER_KEY] is mgr
    assert mgr.is_unlocked(ip)


async def test_options_minutes_next_grant(hass: HomeAssistant, freezer) -> None:
    """New minutes apply to the next grant; an existing grant keeps its expiry."""
    entry = await _setup(hass)
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    first_ip, second_ip = ip_address("198.51.100.1"), ip_address("198.51.100.2")
    result, first_expiry = await mgr.async_try_unlock(first_ip, _code(SECRET))
    assert result is UnlockResult.OK
    assert first_expiry - dt_util.utcnow() == timedelta(minutes=60)

    form = await _open_options(hass, entry, "settings")
    await hass.config_entries.options.async_configure(
        form["flow_id"],
        {CONF_ALLOWED_COUNTRIES: ["NL"], CONF_TRUSTED_NETWORKS: [], CONF_UNLOCK_MINUTES: 10},
    )
    await hass.async_block_till_done()

    freezer.tick(30)  # the next TOTP step
    result, second_expiry = await mgr.async_try_unlock(second_ip, _code(SECRET))
    assert result is UnlockResult.OK
    assert second_expiry - dt_util.utcnow() == timedelta(minutes=10)
    assert mgr._grants[first_ip] == first_expiry


def _pause_write():
    """Pause the first record write; returns (started, release, patch)."""
    started = asyncio.Event()
    release = asyncio.Event()
    from custom_components.ha_firewall import unlock as module

    original = module._async_write_record

    async def paused(hass, path, envelope):
        started.set()
        await release.wait()
        await original(hass, path, envelope)

    return started, release, patch.object(module, "_async_write_record", paused)


async def test_same_secret_reload_during_write(hass: HomeAssistant) -> None:
    """A reload with a write in flight reuses the manager; the code is used once."""
    entry = await _setup(hass)
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    ip = ip_address("198.51.100.1")
    limited_ip = ip_address("198.51.100.77")
    for _ in range(5):
        mgr.record_code_failure(limited_ip)
    assert mgr.limited(limited_ip)
    code = _code(SECRET)

    started, release, ctx = _pause_write()
    with ctx:
        unlock = asyncio.ensure_future(mgr.async_try_unlock(ip, code))
        await started.wait()
        # (block_till_done would wait for the paused unlock task)
        assert await hass.config_entries.async_reload(entry.entry_id)
        assert hass.data[UNLOCK_MANAGER_KEY] is mgr  # same object, not retired
        assert not mgr.retired
        retry = asyncio.ensure_future(mgr.async_try_unlock(ip, code))
        for _ in range(20):
            await asyncio.sleep(0)
        assert not retry.done()  # serialized behind the in-flight write
        release.set()
        results = [(await unlock)[0], (await retry)[0]]
    assert results == [UnlockResult.OK, UnlockResult.INVALID]
    assert mgr.is_unlocked(ip)
    assert mgr.limited(limited_ip)  # limiter state preserved
    assert hass.data[DOMAIN] is not None


async def test_rotation_during_write(hass: HomeAssistant, freezer) -> None:
    """Rotation waits for an in-flight write, revokes the grant and rebinds the record."""
    entry = await _setup(hass)
    old_mgr = hass.data[UNLOCK_MANAGER_KEY]
    ip = ip_address("198.51.100.1")
    old_code = _code(SECRET)

    started, release, ctx = _pause_write()
    with ctx:
        unlock = asyncio.ensure_future(old_mgr.async_try_unlock(ip, old_code))
        await started.wait()

        form = await _open_options(hass, entry, "reset_unlock")
        new_secret = form["description_placeholders"]["secret"]
        configure = asyncio.ensure_future(
            hass.config_entries.options.async_configure(
                form["flow_id"],
                {"code": pyotp.TOTP(new_secret).generate_otp(int(time.time() // 30))},
            )
        )
        for _ in range(20):  # the reset waits for the old manager's lock
            await asyncio.sleep(0)
        assert not configure.done()  # not acknowledged before revocation
        assert hass.data[UNLOCK_MANAGER_KEY] is old_mgr
        release.set()
        assert (await unlock)[0] is UnlockResult.OK
        result = await configure
        assert result["type"] is FlowResultType.CREATE_ENTRY
        # Acknowledged only after the old manager is retired and its grants revoked.
        assert old_mgr.retired
        assert not old_mgr.is_unlocked(ip)
        await hass.async_block_till_done()

    new_mgr = hass.data[UNLOCK_MANAGER_KEY]
    assert new_mgr is not old_mgr
    assert old_mgr.retired
    assert not old_mgr.is_unlocked(ip)
    assert not new_mgr.is_unlocked(ip)
    assert entry.data[CONF_TOTP_SECRET] == new_secret
    assert new_mgr.secret_id == secret_id(new_secret)

    # A code for the old secret is rejected, the enrollment code is spent.
    freezer.tick(30)
    other = ip_address("198.51.100.2")
    assert (await new_mgr.async_try_unlock(other, _code(SECRET)))[0] is UnlockResult.INVALID
    fresh = _code(new_secret)
    assert (await new_mgr.async_try_unlock(other, fresh))[0] is UnlockResult.OK
    assert (await new_mgr.async_try_unlock(other, fresh))[0] is UnlockResult.INVALID

    record = json.loads(Path(hass.config.path(".storage", "ha_firewall.unlock")).read_text())
    assert record["data"] == {
        "secret_id": secret_id(new_secret),
        "last_used_counter": int(time.time() // 30),
    }


async def test_reset_recovers_corrupt_record(hass: HomeAssistant) -> None:
    """A verified reset starts a fresh record generation (#10)."""
    record = Path(hass.config.path(".storage", "ha_firewall.unlock"))
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text("null")
    entry = await _setup(hass)
    assert hass.data[UNLOCK_MANAGER_KEY].unavailable

    form = await _open_options(hass, entry, "reset_unlock")
    new_secret = form["description_placeholders"]["secret"]
    counter = int(time.time() // 30)
    result = await hass.config_entries.options.async_configure(
        form["flow_id"], {"code": pyotp.TOTP(new_secret).generate_otp(counter)}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    assert not mgr.unavailable
    assert json.loads(record.read_text())["data"] == {
        "secret_id": secret_id(new_secret),
        "last_used_counter": counter,
    }
    ip = ip_address("198.51.100.1")
    assert (await mgr.async_try_unlock(ip, _code(new_secret, 1)))[0] is UnlockResult.OK


async def test_reset_revokes_before_ack(hass: HomeAssistant, hass_client_no_auth) -> None:
    """When the reset flow returns, old grants and the old URL are already dead (#12)."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    resp = await client.post(UNLOCK_URL, data={"code": _code(SECRET)}, headers=_xff(FOREIGN))
    assert resp.status == 200
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200

    form = await _open_options(hass, entry, "reset_unlock")
    new_secret = form["description_placeholders"]["secret"]
    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            form["flow_id"], {"code": _code(new_secret)}
        )
        assert result["type"] is FlowResultType.CREATE_ENTRY
        # Even if the reload never happens (or fails), revocation is done.
        assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
        assert (await client.get(UNLOCK_URL, headers=_xff(FOREIGN))).status == 404
    reload.assert_called()


# --- disable and remove --------------------------------------------------------


async def test_disable_stops_enforcement(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Disabling the entry removes the runtime and the request passes."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    mgr = hass.data[UNLOCK_MANAGER_KEY]

    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    assert DOMAIN in hass.data and active(hass) is None
    assert UNLOCK_MANAGER_KEY not in hass.data
    assert mgr.retired
    assert _issue(hass, ISSUE_GEOIP) is None
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200

    # Enabling again restores enforcement with a fresh manager.
    await hass.config_entries.async_set_disabled_by(entry.entry_id, None)
    await hass.async_block_till_done()
    _fake_geoip(hass)
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    assert not hass.data[UNLOCK_MANAGER_KEY].retired


async def test_enforces_while_setup_awaits(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """The login lock holds from the first event-loop turn of a first setup."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_load(self) -> bool:
        started.set()
        await release.wait()
        return await _REAL_ASYNC_LOAD(self)

    client = await hass_client_no_auth()
    with patch.object(GeoIPDatabase, "async_load", slow_load):
        task = hass.async_create_task(hass.config_entries.async_setup(entry.entry_id))
        try:
            await started.wait()
            rt = hass.data[DOMAIN]
            assert rt.login_lock
            resp = await client.get("/auth/providers", headers=_xff(FOREIGN))
            assert resp.status == 403
        finally:
            release.set()  # never leave the setup task waiting, also in RED
            setup_ok = await task
    assert setup_ok
    await hass.async_block_till_done()
    assert hass.data[DOMAIN] is rt
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_failed_first_setup_keeps_enforcing(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A first setup that fails after the hook keeps the login lock active."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert active(hass) is not None
    client = await hass_client_no_auth()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403
    assert (await client.get("/auth/providers")).status == 200  # local still works


async def test_missing_secret_keeps_enforcing(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A config entry without the TOTP secret fails setup but not enforcement."""
    await _setup_http(hass)
    entry = _make_entry()
    data = dict(entry.data)
    del data[CONF_TOTP_SECRET]
    entry = MockConfigEntry(
        domain=DOMAIN, title="HA Firewall", data=data, options=dict(entry.options)
    )
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    client = await hass_client_no_auth()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_reenable_enforces_while_setup_awaits(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Disable → enable: no allow-all window while the new setup awaits."""
    entry = await _setup(hass)
    client = await hass_client_no_auth()
    await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER
    )
    await hass.async_block_till_done()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 200

    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_load(self) -> bool:
        started.set()
        await release.wait()
        return await _REAL_ASYNC_LOAD(self)

    with patch.object(GeoIPDatabase, "async_load", slow_load):
        task = hass.async_create_task(
            hass.config_entries.async_set_disabled_by(entry.entry_id, None)
        )
        try:
            await started.wait()
            resp = await client.get("/auth/providers", headers=_xff(FOREIGN))
            assert resp.status == 403
            # Platforms have not restored switches yet: lifetime defaults.
            assert hass.data[DOMAIN].login_lock
            assert hass.data[DOMAIN].country_filter
            assert hass.data[DOMAIN].method_filter
            assert not hass.data[DOMAIN].log_blocked
        finally:
            release.set()  # never leave the setup task waiting, also in RED
            await task
    await hass.async_block_till_done()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_reenable_resets_switched_flags_until_restore(
    hass: HomeAssistant, hass_client_no_auth, hass_admin_user: MockUser
) -> None:
    """Switches changed before a disable are defaults again until they restore."""
    entry = await _setup(hass)
    client = await hass_client_no_auth()
    rt = hass.data[DOMAIN]
    admin = Context(user_id=hass_admin_user.id)
    for entity_id in (LOGIN_LOCK, COUNTRY_FILTER, METHOD_FILTER):
        await hass.services.async_call(
            "switch",
            "turn_off",
            {"entity_id": entity_id},
            blocking=True,
            context=admin,
        )
    await hass.services.async_call(
        "switch",
        "turn_on",
        {"entity_id": LOG_BLOCKED},
        blocking=True,
        context=admin,
    )
    assert rt.login_lock is False
    assert rt.country_filter is False
    assert rt.method_filter is False
    assert rt.log_blocked is True
    started_thread = rt.block_log._thread
    try:
        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
        await hass.async_block_till_done()
        assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 200

        started = asyncio.Event()
        release = asyncio.Event()

        async def slow_load(self) -> bool:
            started.set()
            await release.wait()
            return await _REAL_ASYNC_LOAD(self)

        with patch.object(GeoIPDatabase, "async_load", slow_load):
            task = hass.async_create_task(
                hass.config_entries.async_set_disabled_by(entry.entry_id, None)
            )
            try:
                await started.wait()
                resp = await client.get("/auth/providers", headers=_xff(FOREIGN))
                assert resp.status == 403
                # Platforms have not restored switches yet: lifetime defaults.
                assert hass.data[DOMAIN].login_lock
                assert hass.data[DOMAIN].country_filter
                assert hass.data[DOMAIN].method_filter
                assert not hass.data[DOMAIN].log_blocked
            finally:
                release.set()  # never leave the setup task waiting, also in RED
                await task
        await hass.async_block_till_done()
        assert hass.states.get(LOGIN_LOCK).state == STATE_OFF
        assert hass.states.get(COUNTRY_FILTER).state == STATE_OFF
        assert hass.states.get(METHOD_FILTER).state == STATE_OFF
        assert hass.states.get(LOG_BLOCKED).state == STATE_ON
        assert rt.login_lock is False
        assert rt.country_filter is False
        assert rt.method_filter is False
        assert rt.log_blocked is True
    finally:
        # Restore turned the block log back on; join so no writer thread lingers.
        writers: list = []
        if (live := rt.block_log.stop()) is not None:
            writers.append(live)
        if started_thread is not None and started_thread not in writers:
            writers.append(started_thread)
        for writer in writers:
            await hass.async_add_executor_job(writer.join, 5)
            assert not writer.is_alive()


async def test_remove_then_new_entry_enforces_login_lock(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A fresh entry has no switch restore state, so the login lock is on."""
    entry = await _setup(hass)
    client = await hass_client_no_auth()
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": LOGIN_LOCK}, blocking=True
    )
    assert hass.data[DOMAIN].login_lock is False
    assert await hass.config_entries.async_remove(entry.entry_id) == {
        "require_restart": False
    }
    await hass.async_block_till_done()
    new_entry = _make_entry()
    await hass.config_entries.async_add(new_entry)
    await hass.async_block_till_done()
    assert new_entry.state is ConfigEntryState.LOADED
    assert hass.data[DOMAIN].login_lock is True
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_startup_blocks_survive_setup(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Blocks counted while setup awaits survive the final publication."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_load(self) -> bool:
        started.set()
        await release.wait()
        return await _REAL_ASYNC_LOAD(self)

    client = await hass_client_no_auth()
    with patch.object(GeoIPDatabase, "async_load", slow_load):
        task = hass.async_create_task(hass.config_entries.async_setup(entry.entry_id))
        try:
            await started.wait()
            resp = await client.get("/auth/providers", headers=_xff(FOREIGN))
            assert resp.status == 403
            startup_stats = hass.data[DOMAIN].stats
        finally:
            release.set()
            setup_ok = await task
    assert setup_ok
    await hass.async_block_till_done()
    rt = hass.data[DOMAIN]
    assert rt.stats is startup_stats
    assert rt.stats.count >= 1
    assert rt.stats_restored


async def test_failed_setup_drops_previous_day_count(
    hass: HomeAssistant, freezer
) -> None:
    """A failed setup retried after midnight does not carry yesterday's blocks."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_setup(entry.entry_id)
    held = hass.data[DOMAIN]
    held.stats.day = dt_util.now().date()
    held.stats.count = 7
    # A one-day jump fires HA's 5-minute HTTP config auto-revert (TESTING.md).
    from homeassistant.components.http.config import DATA_STORE

    if (store := hass.data.get(DATA_STORE)) is not None:
        store.async_cancel_revert()
    freezer.tick(timedelta(days=1))
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    rt = hass.data[DOMAIN]
    assert rt is held
    assert rt.stats.day == dt_util.now().date()
    assert rt.stats.count == 0


async def test_failure_after_publication_keeps_final_runtime(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Regression guard (passes before and after): a failure after the final
    publication leaves the final runtime enforcing."""
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with patch.object(
        hass.config_entries,
        "async_forward_entry_setups",
        side_effect=RuntimeError("boom"),
    ):
        assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    client = await hass_client_no_auth()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_remove_entry_cleans_up(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Removing the entry removes the runtime and the unlock record."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    resp = await client.post(UNLOCK_URL, data={"code": _code(SECRET)}, headers=_xff(FOREIGN_NL))
    assert resp.status == 200
    record = Path(hass.config.path(".storage", "ha_firewall.unlock"))
    assert record.exists()

    assert await hass.config_entries.async_remove(entry.entry_id) == {
        "require_restart": False
    }
    await hass.async_block_till_done()
    assert DOMAIN in hass.data and active(hass) is None
    assert UNLOCK_MANAGER_KEY not in hass.data
    assert not record.exists()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200


# --- ASN allowlist: lifecycle, registry, issues ---------------------------------

ASN_RECORDS = {
    FOREIGN: {"autonomous_system_number": 1136, "autonomous_system_organization": "KPN B.V."},
}


class FakeReader:
    """Duck-typed maxminddb reader (``get`` by address string, ``close``)."""

    def __init__(self, records: dict[str, dict]) -> None:
        self.records = records
        self.closed = False

    def get(self, ip: str):
        return self.records.get(ip)

    def close(self) -> None:
        self.closed = True


def _patch_disk(readers: list[FakeReader] | None = None, *, country: bool = False):
    """Make ``async_load`` find an ASN (and optionally a country) file on disk."""

    def load_existing(directory, kind):
        if kind is ASN or (country and kind is COUNTRY):
            reader = FakeReader(
                ASN_RECORDS if kind is ASN else {FOREIGN: {"country": {"iso_code": "US"}}}
            )
            if readers is not None:
                readers.append(reader)
            return reader, "2026-11"
        return None, None

    return patch("custom_components.ha_firewall.geoip._load_existing", load_existing)


@contextlib.contextmanager
def _autospec_update():
    """Record ``self`` of every async_update (restores the real one first,
    because autospec cannot wrap the autouse class-level AsyncMock)."""
    with (
        patch.object(GeoIPDatabase, "async_update", _REAL_ASYNC_UPDATE),
        patch.object(
            GeoIPDatabase, "async_update", autospec=True, return_value=False
        ) as update,
    ):
        yield update


async def _fire_daily(hass: HomeAssistant, hours: int = 24) -> None:
    """Fire the 24 h GeoIP interval without tripping HA's HTTP config revert."""
    from homeassistant.components.http.config import DATA_STORE

    if (store := hass.data.get(DATA_STORE)) is not None:
        store.async_cancel_revert()  # unrelated 5-minute trial timer of http
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(hours=hours))
    await _bg(hass)


async def _bg(hass: HomeAssistant) -> None:
    await hass.async_block_till_done(wait_background_tasks=True)


def _set_options(hass: HomeAssistant, entry: MockConfigEntry, **options) -> None:
    hass.config_entries.async_update_entry(entry, options={**entry.options, **options})


async def test_asn_empty_list_never_loaded(hass: HomeAssistant) -> None:
    """With an empty list the ASN db exists but is never loaded or updated."""
    with (
        _autospec_update() as update,
        patch.object(GeoIPDatabase, "async_load", autospec=True) as load,
    ):
        await _setup(hass)
        await _bg(hass)
        rt = hass.data[DOMAIN]
        assert isinstance(rt.asn_db, GeoIPDatabase)
        assert rt.asn_db.loaded is False
        assert all(c.args[0] is not rt.asn_db for c in update.call_args_list)
        assert all(c.args[0] is not rt.asn_db for c in load.call_args_list)
        assert any(c.args[0] is rt.geoip for c in update.call_args_list)
    assert _issue(hass, ISSUE_ASN) is None


async def test_asn_empty_list_no_download(hass: HomeAssistant, aioclient_mock) -> None:
    """With the real update and an empty list no ASN URL is requested."""
    for month in (10, 11):
        aioclient_mock.get(GEOIP_URL.format(year=2026, month=month), status=404)
    with patch.object(GeoIPDatabase, "async_update", _REAL_ASYNC_UPDATE):
        await _setup(hass)
        await _bg(hass)
        await _fire_daily(hass, 24)
    assert not any("asn" in str(url) for _m, url, *_ in aioclient_mock.mock_calls)


async def test_asn_nonempty_at_setup_loads(hass: HomeAssistant) -> None:
    """A non-empty list at setup loads the ASN db in the background."""
    with _patch_disk():
        await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
    rt = hass.data[DOMAIN]
    assert rt.settings.allowed_asns == frozenset({1136})
    assert rt.asn_db.loaded
    assert rt.asn_db.month == "2026-11"
    assert _issue(hass, ISSUE_ASN) is None


async def test_asn_options_enable_and_disable_in_place(hass: HomeAssistant) -> None:
    """Empty→non-empty loads without reload; non-empty→empty closes at once."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    db = rt.asn_db
    with (
        _patch_disk(),
        patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload,
    ):
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
        assert hass.data[DOMAIN] is rt
        assert rt.asn_db is db
        assert db.loaded

        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
        await hass.async_block_till_done()
        assert db.loaded is False
        assert rt.settings.allowed_asns == frozenset()
    reload.assert_not_called()


async def test_asn_single_object_across_changes_and_reload(hass: HomeAssistant) -> None:
    """Exactly one ASN object across quick option changes and a reload."""
    entry = await _setup(hass)
    db = hass.data[DOMAIN].asn_db
    with _patch_disk():
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136]})
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136, 33915]})
        await _bg(hass)
        assert hass.data[DOMAIN].asn_db is db
        assert db.loaded
        assert await hass.config_entries.async_reload(entry.entry_id)
        await _bg(hass)
    assert hass.data[DOMAIN].asn_db is db
    assert db.loaded
    assert hass.data[DOMAIN].settings.allowed_asns == frozenset({1136, 33915})


async def test_asn_race_revocation_wins(hass: HomeAssistant) -> None:
    """A suspended load from an earlier enable never outlives a later revocation."""
    entry = await _setup(hass, **{CONF_TRUSTED_NETWORKS: ["198.51.100.0/24"]})
    rt = hass.data[DOMAIN]
    db = rt.asn_db
    started = asyncio.Event()
    release = asyncio.Event()

    async def gated_load(self):
        if self is db:
            started.set()
            await release.wait()
        return await _REAL_ASYNC_LOAD(self)

    with _patch_disk(), patch.object(GeoIPDatabase, "async_load", gated_load):
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136]})
        await started.wait()
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [], CONF_TRUSTED_NETWORKS: []})
        assert rt.settings.allowed_asns == frozenset()
        release.set()
        await _bg(hass)

    assert hass.data[DOMAIN] is rt
    assert rt.settings == build_settings(entry.options)
    assert rt.settings.trusted == ()
    assert rt.settings.allowed_asns == frozenset()
    assert db.loaded is False
    assert _issue(hass, ISSUE_ASN) is None


async def test_asn_setup_revocation(hass: HomeAssistant) -> None:
    """Options changed while setup awaits are published; the listener works."""
    await _setup_http(hass)
    entry = _make_entry(**{CONF_ALLOWED_ASNS: [1136]})
    entry.add_to_hass(hass)
    started = asyncio.Event()
    release = asyncio.Event()

    async def gated_load(self):
        if self._kind is COUNTRY:
            started.set()
            await release.wait()
        return await _REAL_ASYNC_LOAD(self)

    with _patch_disk(), patch.object(GeoIPDatabase, "async_load", gated_load):
        task = hass.async_create_task(hass.config_entries.async_setup(entry.entry_id))
        await started.wait()
        assert hass.data[DOMAIN].login_lock
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
        release.set()
        assert await task
        await _bg(hass)

    rt = hass.data[DOMAIN]
    assert rt.settings.allowed_asns == frozenset()
    assert rt.asn_db.loaded is False
    assert _issue(hass, ISSUE_ASN) is None
    _set_options(hass, entry, **{CONF_ALLOWED_COUNTRIES: ["NL", "DE"]})
    await hass.async_block_till_done()
    assert rt.settings.allowed_countries == frozenset({"NL", "DE"})


async def test_asn_reload_revocation(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Revoking during a reload is enforced at once by the old runtime."""
    with _patch_disk():
        entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200
    old_rt = hass.data[DOMAIN]
    db = old_rt.asn_db
    assert db.loaded

    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_get_manager

    async def slow_get_manager(hass_, entry_):
        started.set()
        await release.wait()
        return await original(hass_, entry_)

    with patch.object(module, "_async_get_manager", slow_get_manager):
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await started.wait()
        assert hass.data[DOMAIN] is old_rt
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
        await asyncio.sleep(0)
        # Before the replacement setup continues: revoked and enforced.
        assert hass.data[DOMAIN] is old_rt
        assert old_rt.settings.allowed_asns == frozenset()
        assert db.loaded is False
        assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
        release.set()
        assert await task
    await _bg(hass)
    new_rt = hass.data[DOMAIN]
    assert new_rt is old_rt
    assert new_rt.settings.allowed_asns == frozenset()
    assert new_rt.asn_db is db
    assert db.loaded is False
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403


async def test_failed_reload_keeps_listener(hass: HomeAssistant) -> None:
    """After a failed replacement setup the old runtime still gets options."""
    entry = await _setup(hass)
    old_rt = hass.data[DOMAIN]
    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert hass.data[DOMAIN] is old_rt
    _set_options(hass, entry, **{CONF_ALLOWED_COUNTRIES: ["NL", "US"]})
    await hass.async_block_till_done()
    assert old_rt.settings.allowed_countries == frozenset({"NL", "US"})


ALL_ISSUES = (
    ISSUE_GEOIP,
    ISSUE_HOOK,
    ISSUE_THRESHOLD,
    ISSUE_ASN,
    ISSUE_HOSTING_ASN,
    ISSUE_THREAT_LIST_UNAVAILABLE,
    ISSUE_THREAT_LIST_STALE,
    ISSUE_ABUSEIPDB_KEY,
)
BLOCKED_FOREIGN = "203.0.113.8"  # no country in the fake reader, AS not listed


@pytest.mark.parametrize("action", ["disable", "remove"])
async def test_failed_reload_then_disable_or_remove_tears_down(
    hass: HomeAssistant, hass_client_no_auth, action: str
) -> None:
    """Disable/remove after a failed replacement setup still runs the teardown.

    Pinned HA unloads a SETUP_ERROR entry without calling async_unload_entry.
    """
    readers: list[FakeReader] = []
    with _patch_disk(readers, country=True):
        # 1136 is a carrier, 16509 a hosting AS (HOSTING_ASNS).
        entry = await _setup(
            hass, threshold=None, **{CONF_ALLOWED_ASNS: [1136, 16509]}
        )
        await _bg(hass)
    old_rt = hass.data[DOMAIN]
    geoip, asn_db = old_rt.geoip, old_rt.asn_db
    assert geoip.loaded and asn_db.loaded
    assert _issue(hass, ISSUE_HOSTING_ASN) is not None
    assert _issue(hass, ISSUE_THRESHOLD) is not None
    client = await hass_client_no_auth()
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403

    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert hass.data[DOMAIN] is old_rt
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403

    if action == "disable":
        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
        assert entry.state is ConfigEntryState.NOT_LOADED
    else:
        assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()

    assert DOMAIN in hass.data and active(hass) is None
    assert UNLOCK_MANAGER_KEY not in hass.data
    assert not geoip.loaded and not asn_db.loaded
    assert readers and all(r.closed for r in readers)
    assert geoip._listeners == []
    assert len(asn_db._listeners) == 1  # process-lifetime observer stays
    for issue_id in ALL_ISSUES:
        assert _issue(hass, issue_id) is None
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 200


@pytest.mark.parametrize("fail", [False, True])
async def test_asn_swap_during_reload_gap_clears_issue(
    hass: HomeAssistant, aioclient_mock, fail: bool
) -> None:
    """A database-owned ASN swap in the reload gap re-evaluates the issue at once."""
    import threading

    from custom_components.ha_firewall.const import ASN_URL

    aioclient_mock.get(ASN_URL.format(year=2026, month=11), content=b"x")
    install_started = threading.Event()
    install_release = threading.Event()

    def fake_install(directory, data, month, kind):
        assert kind is ASN
        install_started.set()
        assert install_release.wait(10)
        return FakeReader(ASN_RECORDS), True

    async def asn_only_update(self, now=None):
        if self._kind is ASN:
            return await _REAL_ASYNC_UPDATE(self, now)
        return False

    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_get_manager

    async def gated_get_manager(hass_, entry_):
        started.set()
        await release.wait()
        if fail:
            raise RuntimeError("boom")
        return await original(hass_, entry_)

    with (
        patch.object(GeoIPDatabase, "async_update", asn_only_update),
        patch("custom_components.ha_firewall.geoip._install", fake_install),
    ):
        entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        old_rt = hass.data[DOMAIN]
        db = old_rt.asn_db
        assert await hass.async_add_executor_job(install_started.wait, 10)
        assert db.loaded is False
        # The attempt is still running: no issue yet.
        assert db.update_attempted is False
        assert _issue(hass, ISSUE_ASN) is None

        with patch.object(module, "_async_get_manager", gated_get_manager):
            task = hass.async_create_task(
                hass.config_entries.async_reload(entry.entry_id)
            )
            await started.wait()
            assert hass.data[DOMAIN] is old_rt
            install_release.set()
            for _ in range(500):
                if db.loaded:
                    break
                # Real-time wait (the loop clock is frozen by the freezer).
                await hass.async_add_executor_job(time.sleep, 0.01)
            assert db.loaded
            # Replacement not yet published: the old runtime's issue is cleared.
            assert hass.data[DOMAIN] is old_rt
            assert _issue(hass, ISSUE_ASN) is None
            release.set()
            assert await task is (not fail)
        await _bg(hass)

    if fail:
        assert entry.state is ConfigEntryState.SETUP_ERROR
    assert hass.data[DOMAIN] is old_rt
    assert hass.data[DOMAIN].asn_db is db
    assert db.loaded
    assert _issue(hass, ISSUE_ASN) is None
    # One process-lifetime ASN observer, never duplicated by reloads.
    assert len(db._listeners) == 1
    db.close()
    # close() resets the attempt flag: the grace starts over.
    assert db.update_attempted is False
    assert _issue(hass, ISSUE_ASN) is None


async def test_options_listener_once_per_process(hass: HomeAssistant) -> None:
    """Options still apply after reloads; a disabled entry cannot change them."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    for _ in range(3):
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
    assert hass.data[DOMAIN] is rt
    _set_options(hass, entry, **{CONF_ALLOWED_COUNTRIES: ["NL", "DE"]})
    await hass.async_block_till_done()
    assert rt.settings.allowed_countries == frozenset({"NL", "DE"})

    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    assert active(hass) is None
    assert rt.settings.allowed_countries == frozenset({"NL"})
    _set_options(hass, entry, **{CONF_ALLOWED_COUNTRIES: ["US"]})
    await hass.async_block_till_done()
    assert rt.settings.allowed_countries == frozenset({"NL"})

    await hass.config_entries.async_set_disabled_by(entry.entry_id, None)
    await hass.async_block_till_done()
    assert rt.settings.allowed_countries == frozenset({"US"})
    assert hass.data[DOMAIN] is rt


async def test_registry_same_objects(hass: HomeAssistant) -> None:
    """The same country and ASN objects survive a reload and disable→enable."""
    entry = await _setup(hass)
    geoip = hass.data[DOMAIN].geoip
    asn_db = hass.data[DOMAIN].asn_db
    assert isinstance(geoip, GeoIPDatabase)
    assert asn_db is not geoip
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].geoip is geoip
    assert hass.data[DOMAIN].asn_db is asn_db

    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].geoip is geoip and hass.data[DOMAIN].asn_db is asn_db
    assert not geoip.loaded and not asn_db.loaded
    await hass.config_entries.async_set_disabled_by(entry.entry_id, None)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].geoip is geoip
    assert hass.data[DOMAIN].asn_db is asn_db


async def test_registry_country_reload_during_install(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A reload during the first country install: one install, loaded afterwards."""
    import threading

    aioclient_mock.get(GEOIP_URL.format(year=2026, month=11), content=b"x")
    install_started = threading.Event()
    install_release = threading.Event()
    installs: list[str] = []

    def fake_install(directory, data, month, kind):
        installs.append(kind.label)
        install_started.set()
        assert install_release.wait(10)
        return FakeReader({}), True

    with (
        patch.object(GeoIPDatabase, "async_update", _REAL_ASYNC_UPDATE),
        patch("custom_components.ha_firewall.geoip._install", fake_install),
    ):
        entry = await _setup(hass)
        geoip = hass.data[DOMAIN].geoip
        assert await hass.async_add_executor_job(install_started.wait, 10)
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        for _ in range(20):
            await asyncio.sleep(0)
        install_release.set()
        assert await task
        await _bg(hass)
    assert installs == ["GeoIP"]
    assert hass.data[DOMAIN].geoip is geoip
    assert geoip.loaded
    assert geoip.month == "2026-11"


async def test_daily_update_asn_only_when_listed(hass: HomeAssistant) -> None:
    """The 24 h update updates the ASN object only while the list is non-empty."""
    with (
        _patch_disk(),
        _autospec_update() as update,
    ):
        entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
        rt = hass.data[DOMAIN]
        update.reset_mock()
        await _fire_daily(hass, 24)
        selves = [c.args[0] for c in update.call_args_list]
        assert any(s is rt.asn_db for s in selves)
        assert any(s is rt.geoip for s in selves)
        # Awaited, not merely called (a dropped coroutine would not count).
        awaited = [c.args[0] for c in update.await_args_list]
        assert any(s is rt.asn_db for s in awaited)
        assert any(s is rt.geoip for s in awaited)
        assert update.await_count == update.call_count

        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
        await _bg(hass)
        update.reset_mock()
        await _fire_daily(hass, 48)
        selves = [c.args[0] for c in update.call_args_list]
        assert any(s is rt.geoip for s in selves)
        assert all(s is not rt.asn_db for s in selves)
        awaited = [c.args[0] for c in update.await_args_list]
        assert any(s is rt.geoip for s in awaited)
        assert all(s is not rt.asn_db for s in awaited)
        assert update.await_count == update.call_count


async def test_teardown_closes_both(hass: HomeAssistant) -> None:
    """Disable and remove close both database objects (they stay registered)."""
    readers: list[FakeReader] = []
    with _patch_disk(readers, country=True):
        entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
        rt = hass.data[DOMAIN]
        geoip, asn_db = rt.geoip, rt.asn_db
        assert geoip.loaded and asn_db.loaded

        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
        await hass.async_block_till_done()
        assert not geoip.loaded and not asn_db.loaded
        assert all(r.closed for r in readers)

        await hass.config_entries.async_set_disabled_by(entry.entry_id, None)
        await _bg(hass)
        assert geoip.loaded and asn_db.loaded
        assert await hass.config_entries.async_remove(entry.entry_id)
        await hass.async_block_till_done()
    assert not geoip.loaded and not asn_db.loaded
    assert all(r.closed for r in readers)
    assert _issue(hass, ISSUE_ASN) is None
    assert _issue(hass, ISSUE_HOSTING_ASN) is None


async def test_stale_daily_sync_keeps_successor_reader(hass: HomeAssistant) -> None:
    """An old sync suspended across a reload does not close the shared reader."""
    with _patch_disk():
        entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
    old_rt = hass.data[DOMAIN]
    db = old_rt.asn_db
    assert db.loaded
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def gated_update(self, now=None):
        nonlocal calls
        if self is db:
            calls += 1
            if calls == 1:
                started.set()
                await release.wait()
        return False

    with _patch_disk(), patch.object(GeoIPDatabase, "async_update", gated_update):
        stale = hass.async_create_background_task(
            module._async_sync_asn(hass), "stale daily sync"
        )
        await started.wait()
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        new_rt = hass.data[DOMAIN]
        assert new_rt is old_rt
        release.set()
        await stale
        await _bg(hass)
    assert hass.data[DOMAIN] is new_rt
    assert new_rt.asn_db is db
    assert db.loaded


@pytest.mark.parametrize("bad", ["1136", {"1136": 1}])
async def test_build_settings_rejects_asn_container(hass: HomeAssistant, bad) -> None:
    """Scalar/mapping lists raise; setup then enforces with zero exemptions."""
    with pytest.raises(ValueError):
        build_settings({CONF_ALLOWED_ASNS: bad})
    await _setup(hass, **{CONF_ALLOWED_ASNS: bad})
    rt = hass.data[DOMAIN]
    assert rt.settings.allowed_asns == frozenset()
    assert rt.settings.allowed_countries == frozenset({"NL"})


def test_build_safe_settings_drops_invalid_asns() -> None:
    """Invalid entries are dropped individually; a bad container yields none."""
    assert build_safe_settings(
        {CONF_ALLOWED_ASNS: ["AS1136", "1_136"]}
    ).allowed_asns == frozenset({1136})
    assert build_safe_settings({CONF_ALLOWED_ASNS: "1136"}).allowed_asns == frozenset()
    assert build_settings({CONF_ALLOWED_ASNS: ("AS1136", 33915, "")}).allowed_asns == (
        frozenset({1136, 33915})
    )
    assert build_settings({}).allowed_asns == frozenset()


async def test_log_blocked_switch_runs_the_writer(
    hass: HomeAssistant, hass_admin_user: MockUser
) -> None:
    """The switch starts and stops the writer in place; admin only."""
    await _setup(hass)
    rt = hass.data[DOMAIN]
    log = rt.block_log
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": LOG_BLOCKED}, blocking=True
    )
    thread = log._thread
    try:
        assert rt.log_blocked is True and log.active
        assert thread is not None
        assert hass.states.get(LOG_BLOCKED).state == STATE_ON

        user_group = await hass.auth.async_get_group(GROUP_ID_USER)
        user = MockUser(groups=[user_group]).add_to_hass(hass)
        with pytest.raises(Unauthorized):
            await hass.services.async_call(
                "switch",
                "turn_off",
                {"entity_id": LOG_BLOCKED},
                blocking=True,
                context=Context(user_id=user.id),
            )
        assert log.active

        await hass.services.async_call(
            "switch",
            "turn_off",
            {"entity_id": LOG_BLOCKED},
            blocking=True,
            context=Context(user_id=hass_admin_user.id),
        )
        assert rt.log_blocked is False and not log.active
        assert hass.data[DOMAIN] is rt
    finally:
        log.stop()
        thread.join(5)
    assert not thread.is_alive()


async def test_retired_log_blocked_switch_leaves_the_writer_alone(
    hass: HomeAssistant,
) -> None:
    """Entities from before a reload cannot change the live flags or the writer."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    log = rt.block_log
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": LOG_BLOCKED}, blocking=True
    )
    thread = log._thread
    try:
        switches = hass.data["entity_components"]["switch"]
        old_login = switches.get_entity(LOGIN_LOCK)
        old_log = switches.get_entity(LOG_BLOCKED)
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        new_login = switches.get_entity(LOGIN_LOCK)
        new_log = switches.get_entity(LOG_BLOCKED)
        assert old_login is not new_login and old_log is not new_log
        assert rt.login_lock is True
        assert rt.log_blocked is True and log.active
        assert log._thread is thread
        await old_login.async_turn_off()
        await old_log.async_turn_off()
        assert rt.login_lock is True
        assert rt.log_blocked is True and log.active
    finally:
        log.stop()
        thread.join(5)
    assert not thread.is_alive()


async def test_log_blocked_switch_restore_on(hass: HomeAssistant) -> None:
    """An on state is restored and starts the writer."""
    mock_restore_cache(hass, [State(LOG_BLOCKED, STATE_ON)])
    await _setup(hass)
    rt = hass.data[DOMAIN]
    try:
        assert rt.log_blocked is True and rt.block_log.active
        assert hass.states.get(LOG_BLOCKED).state == STATE_ON
    finally:
        if (thread := rt.block_log.stop()) is not None:
            thread.join(5)


@pytest.mark.parametrize("value", [True, False, "yes"])
async def test_former_log_blocked_option_seeds_the_switch(
    hass: HomeAssistant, value: object
) -> None:
    """The former option is dropped once; only a literal True turns logging on."""
    entry = await _setup(hass, **{CONF_LOG_BLOCKED: value})
    rt = hass.data[DOMAIN]
    try:
        assert CONF_LOG_BLOCKED not in entry.options
        assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]
        assert rt.log_blocked is (value is True)
        assert rt.block_log.active is (value is True)
        assert hass.states.get(LOG_BLOCKED).state == (
            STATE_ON if value is True else STATE_OFF
        )
        assert hass.data[DOMAIN] is rt
    finally:
        if (thread := rt.block_log.stop()) is not None:
            thread.join(5)


async def test_block_log_lifecycle(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Opted in: every block lands in <config>/ha_firewall/blocked.log.

    The writer survives a reload and stops when the entry is disabled.
    """
    entry = await _setup(hass, **{CONF_LOG_BLOCKED: True})
    _fake_geoip(hass)
    log = hass.data[DOMAIN].block_log
    thread = log._thread
    try:
        assert log.active
        assert log.path == Path(hass.config.path("ha_firewall", "blocked.log"))
        client = await hass_client_no_auth()
        for _ in range(2):
            assert (
                await client.get("/api/hafw_test", headers=_xff(FOREIGN))
            ).status == 403

        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert hass.data[DOMAIN].block_log is log
        assert log.active
        assert log._thread is thread

        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
        await hass.async_block_till_done()
        assert not log.active
    finally:
        log.stop()
        thread.join(5)
    assert not thread.is_alive()
    lines = log.path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all(line.endswith(f" country direct {FOREIGN} US GET /api/hafw_test") for line in lines)


async def test_block_log_flushed_when_home_assistant_closes(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """At shutdown the queued lines are written and the writer thread ends."""
    await _setup(hass, **{CONF_LOG_BLOCKED: True})
    _fake_geoip(hass)
    log = hass.data[DOMAIN].block_log
    thread = log._thread
    try:
        client = await hass_client_no_auth()
        assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
        hass.bus.async_fire(EVENT_HOMEASSISTANT_CLOSE)
        await hass.async_block_till_done()
        assert not log.active
        assert not thread.is_alive()
    finally:
        log.stop()
        thread.join(5)
    assert log.path.read_text(encoding="utf-8").count("\n") == 1


async def test_block_log_start_failure_keeps_the_firewall(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A writer that cannot start must not stop the hook from being installed."""
    real_start = threading.Thread.start

    def start(thread: threading.Thread) -> None:
        # Only the block-log writer fails; Home Assistant's own threads (http
        # setup when this test runs first) must still start.
        if thread.name == THREAD_NAME:
            raise RuntimeError("no threads")
        real_start(thread)

    with patch.object(threading.Thread, "start", start):
        await _setup(hass, **{CONF_LOG_BLOCKED: True})
    _fake_geoip(hass)
    rt = hass.data[DOMAIN]
    assert rt.hook_installed
    assert rt.log_blocked is True
    assert rt.block_log.active is False
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    assert not rt.block_log.path.exists()


async def test_asn_unavailable_issue_lifecycle(hass: HomeAssistant) -> None:
    """Issue iff list non-empty and db not loaded; cleared on swap and empty list."""
    entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
    await _bg(hass)
    db = hass.data[DOMAIN].asn_db
    assert db.loaded is False
    assert _issue(hass, ISSUE_ASN) is None  # no attempt has completed yet
    _attempted(db)
    issue = _issue(hass, ISSUE_ASN)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    assert issue.is_fixable is False
    db._swap(FakeReader(ASN_RECORDS), "2026-11")  # simulated swap + notify
    assert _issue(hass, ISSUE_ASN) is None
    db.close()
    assert _issue(hass, ISSUE_ASN) is None  # reset by close()
    _attempted(db)
    assert _issue(hass, ISSUE_ASN) is not None
    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_ASN) is None


async def test_hosting_asn_issue(hass: HomeAssistant) -> None:
    """Hosting ASNs warn with a placeholder; removed for a normal list and on teardown."""
    entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [16509]})
    issue = _issue(hass, ISSUE_HOSTING_ASN)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    assert issue.is_fixable is False
    assert issue.translation_placeholders == {"asns": "AS16509 (Amazon AWS)"}

    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [24940, 1136, 16509]})
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOSTING_ASN).translation_placeholders == {
        "asns": "AS16509 (Amazon AWS), AS24940 (Hetzner)"
    }
    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136]})
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOSTING_ASN) is None
    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [16509]})
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOSTING_ASN) is not None
    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOSTING_ASN) is None
    assert _issue(hass, ISSUE_ASN) is None

    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [16509]})
    await _bg(hass)
    assert _issue(hass, ISSUE_HOSTING_ASN) is not None
    assert _issue(hass, ISSUE_ASN) is None  # grace: no completed attempt yet
    _attempted(hass.data[DOMAIN].asn_db)
    assert _issue(hass, ISSUE_ASN) is not None
    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_HOSTING_ASN) is None
    assert _issue(hass, ISSUE_ASN) is None


async def test_hosting_asn_issue_absent_for_normal_list(hass: HomeAssistant) -> None:
    """A carrier AS raises no hosting warning."""
    await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
    assert _issue(hass, ISSUE_HOSTING_ASN) is None


async def test_asn_sync_failure_caught(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """A failing load is caught: db unloaded, issue active, other settings applied."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    with patch.object(GeoIPDatabase, "async_load", AsyncMock(side_effect=OSError("disk"))):
        _set_options(
            hass,
            entry,
            **{CONF_ALLOWED_ASNS: [1136], CONF_ALLOWED_COUNTRIES: ["NL", "BE"]},
        )
        await _bg(hass)
    assert rt.settings.allowed_countries == frozenset({"NL", "BE"})
    assert rt.settings.allowed_asns == frozenset({1136})
    assert rt.asn_db.loaded is False
    # The load failed before any download attempt: the grace still holds.
    assert rt.asn_db.update_attempted is False
    assert _issue(hass, ISSUE_ASN) is None
    _attempted(rt.asn_db)
    assert _issue(hass, ISSUE_ASN) is not None
    assert "ASN database sync failed (OSError)" in caplog.text
    assert "disk" not in caplog.text


async def test_asn_exemption_end_to_end(hass: HomeAssistant, hass_client_no_auth) -> None:
    """An allowlisted foreign AS passes the country filter but not the login lock."""
    with _patch_disk():
        await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
    _fake_geoip(hass)
    assert hass.data[DOMAIN].asn_db.loaded
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200
    resp = await client.post(
        "/auth/login_flow",
        json={"client_id": "http://x/", "handler": ["homeassistant", None], "redirect_uri": "http://x/"},
        headers=_xff(FOREIGN),
    )
    assert resp.status == 403
    # Not on the allowlist: blocked by the country filter as before.
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN_NL.replace(".7", ".8")))).status == 403


# --- final teardown robustness (repair round 2: VB5-VB7) -----------------------


async def _disable_or_remove(
    hass: HomeAssistant, entry: MockConfigEntry, action: str
) -> None:
    if action == "disable":
        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
        assert entry.state is ConfigEntryState.NOT_LOADED
    else:
        assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()


def _assert_torn_down(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """The state object stays; enforcement, the manager and the issues do not."""
    assert DOMAIN in hass.data
    assert active(hass) is None
    assert UNLOCK_MANAGER_KEY not in hass.data
    assert entry.entry_id  # the entry object itself is still the caller's
    for issue_id in ALL_ISSUES:
        assert _issue(hass, issue_id) is None


@pytest.mark.parametrize("action", ["disable", "remove"])
async def test_failed_first_setup_then_disable_or_remove_closes_registry(
    hass: HomeAssistant, action: str
) -> None:
    """A failed first setup keeps enforcing; disable or remove closes its readers."""
    readers: list[FakeReader] = []
    await _setup_http(hass, threshold=None)
    entry = _make_entry(**{CONF_ALLOWED_ASNS: [1136]})
    entry.add_to_hass(hass)
    with (
        _patch_disk(readers, country=True),
        patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")),
    ):
        assert not await hass.config_entries.async_setup(entry.entry_id)
        await _bg(hass)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    rt = hass.data[DOMAIN]
    assert rt.login_lock
    geoip, asn_db = rt.geoip, rt.asn_db
    assert geoip.loaded
    generation = geoip._generation

    await _disable_or_remove(hass, entry, action)

    assert not geoip.loaded and not asn_db.loaded
    assert geoip._generation > generation
    assert readers and all(r.closed for r in readers)
    assert hass.data[DOMAIN].geoip is geoip
    assert hass.data[DOMAIN].asn_db is asn_db
    _assert_torn_down(hass, entry)


@pytest.mark.parametrize("action", ["disable", "remove"])
async def test_failed_first_setup_during_install_then_teardown_no_swap(
    hass: HomeAssistant, aioclient_mock, action: str
) -> None:
    """VB5: an in-flight first country install cannot swap in after teardown."""
    import threading

    aioclient_mock.get(GEOIP_URL.format(year=2026, month=11), content=b"x")
    install_started = threading.Event()
    install_release = threading.Event()
    installed: list[FakeReader] = []

    def fake_install(directory, data, month, kind):
        install_started.set()
        assert install_release.wait(10)
        reader = FakeReader({})
        installed.append(reader)
        return reader, True

    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with (
        patch.object(GeoIPDatabase, "async_update", _REAL_ASYNC_UPDATE),
        patch("custom_components.ha_firewall.geoip._install", fake_install),
    ):
        with patch.object(
            module, "_async_get_manager", side_effect=RuntimeError("boom")
        ):
            assert not await hass.config_entries.async_setup(entry.entry_id)
        assert entry.state is ConfigEntryState.SETUP_ERROR
        geoip = hass.data[DOMAIN].geoip
        assert await hass.async_add_executor_job(install_started.wait, 10)
        generation = geoip._generation

        await _disable_or_remove(hass, entry, action)
        assert geoip._generation > generation

        install_release.set()
        await _bg(hass)
    assert installed and all(r.closed for r in installed)
    assert not geoip.loaded
    assert hass.data[DOMAIN].geoip is geoip
    _assert_torn_down(hass, entry)


async def test_deferred_retire_keeps_successor_state(hass: HomeAssistant) -> None:
    """VB6: retiring the old manager late never touches the successor."""
    with _patch_disk(country=True):
        entry = await _setup(
            hass, threshold=None, **{CONF_ALLOWED_ASNS: [1136, 16509]}
        )
        await _bg(hass)
        with patch.object(
            module, "_async_get_manager", side_effect=RuntimeError("boom")
        ):
            assert not await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.state is ConfigEntryState.SETUP_ERROR
        old_rt = hass.data[DOMAIN]
        old_mgr = hass.data[UNLOCK_MANAGER_KEY]

        gate = asyncio.Event()
        retire_started = asyncio.Event()
        original_retire = old_mgr.async_retire

        async def gated_retire() -> None:
            retire_started.set()
            await gate.wait()
            await original_retire()

        with patch.object(old_mgr, "async_retire", gated_retire):
            await hass.config_entries.async_set_disabled_by(
                entry.entry_id, ConfigEntryDisabler.USER
            )
            await retire_started.wait()
            assert hass.data[DOMAIN] is old_rt
            assert active(hass) is None
            assert _issue(hass, ISSUE_HOSTING_ASN) is None

            # Setup awaits the pending retirement, so do not block_till_done yet.
            enable = hass.async_create_task(
                hass.config_entries.async_set_disabled_by(entry.entry_id, None)
            )
            for _ in range(20):
                await asyncio.sleep(0)
            assert entry.state is ConfigEntryState.SETUP_IN_PROGRESS
            assert not old_mgr.retired
            assert hass.data[DOMAIN] is old_rt
            gate.set()
            await enable
            await _bg(hass)

    assert old_mgr.retired
    assert hass.data[DOMAIN] is old_rt
    new_mgr = hass.data[UNLOCK_MANAGER_KEY]
    assert new_mgr is not old_mgr and not new_mgr.retired
    assert old_rt.geoip.loaded and old_rt.asn_db.loaded
    assert _issue(hass, ISSUE_HOSTING_ASN) is not None
    assert _issue(hass, ISSUE_THRESHOLD) is not None


@pytest.mark.parametrize("registry_events", [True, False])
async def test_unload_then_disable_tears_down(
    hass: HomeAssistant, hass_client_no_auth, registry_events: bool
) -> None:
    """VB7: disabling an entry that was unloaded while enabled stops enforcing.

    Pinned HA's unload shortcut for NOT_LOADED sends no UPDATED signal; the
    teardown is reached via the registry updates of the disable, or (when
    those do not fire, e.g. device and entities already disabled) via the
    periodic owner check.
    """
    readers: list[FakeReader] = []
    with _patch_disk(readers, country=True):
        entry = await _setup(
            hass, threshold=None, **{CONF_ALLOWED_ASNS: [1136, 16509]}
        )
        await _bg(hass)
    rt = hass.data[DOMAIN]
    geoip, asn_db = rt.geoip, rt.asn_db
    client = await hass_client_no_auth()
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403

    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.NOT_LOADED
    assert hass.data[DOMAIN] is rt  # retained by design while enabled
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403

    if registry_events:
        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
        await hass.async_block_till_done()
    else:
        with (
            patch(
                "homeassistant.helpers.entity_registry."
                "async_config_entry_disabled_by_changed"
            ),
            patch(
                "homeassistant.helpers.device_registry."
                "async_config_entry_disabled_by_changed"
            ),
        ):
            await hass.config_entries.async_set_disabled_by(
                entry.entry_id, ConfigEntryDisabler.USER
            )
            await hass.async_block_till_done()
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=2))
        await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.NOT_LOADED
    _assert_torn_down(hass, entry)
    assert not geoip.loaded and not asn_db.loaded
    assert readers and all(r.closed for r in readers)
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 200


async def test_enabled_unload_and_reload_keep_enforcing(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """VB7 regression: an enabled entry keeps enforcing over unload and reload."""
    with _patch_disk(country=True):
        entry = await _setup(hass)
        await _bg(hass)
    rt = hass.data[DOMAIN]
    client = await hass_client_no_auth()
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403

    assert await hass.config_entries.async_unload(entry.entry_id)
    # Past the owner-check interval, below HTTP's 5-minute config revert.
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=2))
    await hass.async_block_till_done()
    assert hass.data[DOMAIN] is rt
    assert rt.geoip.loaded
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403

    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_get_manager

    async def slow_get_manager(hass_, entry_):
        started.set()
        await release.wait()
        return await original(hass_, entry_)

    with patch.object(module, "_async_get_manager", slow_get_manager):
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await started.wait()
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=3))
        await asyncio.sleep(0)
        assert hass.data[DOMAIN] is rt
        assert (
            await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
        ).status == 403
        release.set()
        assert await task
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert hass.data[DOMAIN] is rt
    assert (
        await client.get("/api/hafw_test", headers=_xff(BLOCKED_FOREIGN))
    ).status == 403


def _cancel_http_revert(hass: HomeAssistant) -> None:
    """Drop HA's 5-minute HTTP config trial timer before a long clock jump."""
    from homeassistant.components.http.config import DATA_STORE

    if (store := hass.data.get(DATA_STORE)) is not None:
        store.async_cancel_revert()


async def test_reenable_revokes_unlock_grant(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A grant from before a disable is gone after the entry is enabled again."""
    entry = await _setup(hass)
    client = await hass_client_no_auth()
    resp = await client.post(
        UNLOCK_URL, data={"code": _code(SECRET)}, headers=_xff(FOREIGN)
    )
    assert resp.status == 200
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 200

    await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER
    )
    await hass.async_block_till_done()
    await hass.config_entries.async_set_disabled_by(entry.entry_id, None)
    await hass.async_block_till_done()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_remove_add_while_retire_gated(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A new entry enforces while the removed entry's manager is still retiring."""
    entry = await _setup(hass)
    client = await hass_client_no_auth()
    rt = hass.data[DOMAIN]
    geoip, asn_db, block_log = rt.geoip, rt.asn_db, rt.block_log
    started = asyncio.Event()
    release = asyncio.Event()
    original = UnlockManager.async_retire

    async def gated(self) -> None:
        started.set()
        await release.wait()
        await original(self)

    new_entry = _make_entry()
    with patch.object(UnlockManager, "async_retire", gated):
        remove_task = hass.async_create_task(
            hass.config_entries.async_remove(entry.entry_id)
        )
        await started.wait()
        add_task = hass.async_create_task(hass.config_entries.async_add(new_entry))
        for _ in range(30):
            await asyncio.sleep(0)
        try:
            resp = await client.get("/auth/providers", headers=_xff(FOREIGN))
            assert resp.status == 403
        finally:
            release.set()
        await asyncio.wait_for(remove_task, 10)
        await asyncio.wait_for(add_task, 10)
    await hass.async_block_till_done()
    assert new_entry.state is ConfigEntryState.LOADED
    assert hass.data[DOMAIN] is rt
    assert rt.geoip is geoip and rt.asn_db is asn_db and rt.block_log is block_log
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_options_apply_during_reload_gap_and_after_failure(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """An options change reaches the next request in a reload gap and after failure."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_get_manager

    async def slow(hass_: HomeAssistant, entry_: object):
        started.set()
        await release.wait()
        return await original(hass_, entry_)

    with patch.object(module, "_async_get_manager", slow):
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await started.wait()
        _set_options(hass, entry, **{CONF_ALLOWED_COUNTRIES: ["NL", "US"]})
        await asyncio.sleep(0)
        try:
            assert (
                await client.get("/api/hafw_test", headers=_xff(FOREIGN))
            ).status == 200
        finally:
            release.set()
            await task
    await hass.async_block_till_done()

    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_reload(entry.entry_id)
    _set_options(hass, entry, **{CONF_ALLOWED_COUNTRIES: ["NL"]})
    await hass.async_block_till_done()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    before = hass.data[DOMAIN].settings
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, CONF_TRUSTED_NETWORKS: 5}
    )
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].settings is before


async def test_asn_follows_options_after_failed_setup(hass: HomeAssistant) -> None:
    """ASN load, close and issues follow options after a failed setup."""
    entry = await _setup(hass)
    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_reload(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    with _patch_disk():
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136, 16509]})
        await _bg(hass)
    rt = hass.data[DOMAIN]
    assert rt.asn_db.loaded
    assert _issue(hass, ISSUE_HOSTING_ASN) is not None
    _set_options(hass, entry, **{CONF_ALLOWED_ASNS: []})
    await hass.async_block_till_done()
    assert not rt.asn_db.loaded
    assert _issue(hass, ISSUE_ASN) is None
    assert _issue(hass, ISSUE_HOSTING_ASN) is None


async def test_midnight_while_unloaded(
    hass: HomeAssistant, hass_client_no_auth, freezer
) -> None:
    """A count from yesterday is not shown when setup resumes after midnight."""
    freezer.move_to("2026-11-30T07:59:30+00:00")
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    await _fire_debounce(hass)
    assert hass.states.get(BLOCKED).state == "1"
    assert await hass.config_entries.async_unload(entry.entry_id)
    _cancel_http_revert(hass)
    freezer.move_to("2026-11-30T08:00:10+00:00")
    async_fire_time_changed(hass, dt_util.utcnow())
    await hass.async_block_till_done()
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    state = hass.states.get(BLOCKED)
    assert state.state == "0"
    assert state.attributes["last_reset_date"] == dt_util.now().date().isoformat()


async def test_midnight_during_gated_setup(
    hass: HomeAssistant, hass_client_no_auth, freezer
) -> None:
    """Midnight crossed while setup is held in step 4 resets the count."""
    freezer.move_to("2026-11-30T07:59:30+00:00")
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    await _fire_debounce(hass)
    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_get_manager

    async def slow(hass_: HomeAssistant, entry_: object):
        started.set()
        await release.wait()
        return await original(hass_, entry_)

    with patch.object(module, "_async_get_manager", slow):
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await started.wait()
        _cancel_http_revert(hass)
        freezer.move_to("2026-11-30T08:00:05+00:00")
        try:
            assert hass.data[DOMAIN].stats.count == 1
        finally:
            release.set()
            await task
    await hass.async_block_till_done()
    state = hass.states.get(BLOCKED)
    assert state.state == "0"
    assert state.attributes["last_reset_date"] == dt_util.now().date().isoformat()
    assert hass.data[DOMAIN].stats.count == 0


async def test_midnight_request_then_timer(
    hass: HomeAssistant, hass_client_no_auth, freezer
) -> None:
    """A block of the new day survives the midnight timer that fires just after it."""
    freezer.move_to("2026-11-30T07:59:30+00:00")
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    await client.get("/api/hafw_test", headers=_xff("203.0.113.9"))
    assert hass.data[DOMAIN].stats.count == 2
    freezer.move_to("2026-11-30T08:00:00.010+00:00")
    assert (
        await client.get("/api/hafw_test", headers=_xff("203.0.113.10"))
    ).status == 403
    async_fire_time_changed(hass, dt_util.parse_datetime("2026-11-30T08:00:00.300+00:00"))
    await hass.async_block_till_done()
    stats = hass.data[DOMAIN].stats
    assert stats.count == 1
    assert stats.last_ip == "203.0.113.10"


async def test_midnight_timer_then_request(
    hass: HomeAssistant, hass_client_no_auth, freezer
) -> None:
    """The timer resets yesterday's count; the first block of the new day is kept."""
    freezer.move_to("2026-11-30T07:59:30+00:00")
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    await client.get("/api/hafw_test", headers=_xff("203.0.113.9"))
    assert hass.data[DOMAIN].stats.count == 2
    _cancel_http_revert(hass)
    freezer.move_to("2026-11-30T08:00:00.010+00:00")
    async_fire_time_changed(hass, dt_util.utcnow())
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].stats.count == 0
    assert (
        await client.get("/api/hafw_test", headers=_xff("203.0.113.11"))
    ).status == 403
    assert hass.data[DOMAIN].stats.count == 1
    assert hass.data[DOMAIN].stats.last_ip == "203.0.113.11"


async def test_disable_reenable_keeps_todays_count(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """The blocked-today count survives a disable and re-enable on the same day."""
    entry = await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    for _ in range(3):
        assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 403
    await _fire_debounce(hass)
    assert hass.states.get(BLOCKED).state == "3"
    await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER
    )
    await hass.async_block_till_done()
    await hass.config_entries.async_set_disabled_by(entry.entry_id, None)
    await hass.async_block_till_done()
    assert hass.states.get(BLOCKED).state == "3"
    assert hass.data[DOMAIN].stats.count == 3


async def test_disable_during_gated_setup_ends_lifetime(
    hass: HomeAssistant,
) -> None:
    """Disabling while setup is held in step 4 still retires everything afterwards."""
    mock_restore_cache(hass, [State(LOG_BLOCKED, STATE_ON)])
    readers: list[FakeReader] = []
    with _patch_disk(readers, country=True):
        entry = await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
    rt = hass.data[DOMAIN]
    assert rt.block_log.active and rt.geoip.loaded and rt.asn_db.loaded
    thread = rt.block_log._thread
    assert thread is not None
    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_get_manager

    async def slow(hass_: HomeAssistant, entry_: object):
        started.set()
        await release.wait()
        return await original(hass_, entry_)

    try:
        with patch.object(module, "_async_get_manager", slow):
            reload_task = hass.async_create_task(
                hass.config_entries.async_reload(entry.entry_id)
            )
            await started.wait()
            disable_task = hass.async_create_task(
                hass.config_entries.async_set_disabled_by(
                    entry.entry_id, ConfigEntryDisabler.USER
                )
            )
            release.set()
            await reload_task
            await disable_task
        await hass.async_block_till_done()
        assert active(hass) is None
        for issue_id in ALL_ISSUES:
            assert _issue(hass, issue_id) is None
        assert not rt.geoip.loaded and not rt.asn_db.loaded
        assert UNLOCK_MANAGER_KEY not in hass.data
        assert not rt.block_log.active
        await hass.async_add_executor_job(thread.join, 5)
        assert not thread.is_alive()
    finally:
        if thread.is_alive():
            rt.block_log.stop()
            thread.join(5)


async def test_gated_asn_sync_then_disable_leaves_no_issue(hass: HomeAssistant) -> None:
    """A sync still in flight when the entry is disabled does not leave an ASN issue."""
    entry = await _setup(hass)
    with patch.object(module, "_async_get_manager", side_effect=RuntimeError("boom")):
        assert not await hass.config_entries.async_reload(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    started = asyncio.Event()
    release = asyncio.Event()
    original = module._async_sync_asn

    async def gated(hass_: HomeAssistant) -> None:
        started.set()
        await release.wait()
        await original(hass_)

    with _patch_disk(), patch.object(module, "_async_sync_asn", gated):
        _set_options(hass, entry, **{CONF_ALLOWED_ASNS: [1136, 16509]})
        await started.wait()
        disable = hass.async_create_task(
            hass.config_entries.async_set_disabled_by(
                entry.entry_id, ConfigEntryDisabler.USER
            )
        )
        for _ in range(10):
            await asyncio.sleep(0)
        try:
            assert entry.disabled_by is ConfigEntryDisabler.USER
        finally:
            release.set()
        await disable
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_ASN) is None
    assert _issue(hass, ISSUE_HOSTING_ASN) is None
    assert not hass.data[DOMAIN].asn_db.loaded


@pytest.mark.parametrize("expected_lingering_timers", [True])
async def test_failed_platform_unload_allows_all(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A failed platform unload still stops enforcement (D5-1)."""
    entry = await _setup(hass)
    client = await hass_client_no_auth()
    mgr = hass.data[UNLOCK_MANAGER_KEY]
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403
    with patch.object(
        hass.config_entries, "async_unload_platforms", AsyncMock(return_value=False)
    ):
        await hass.config_entries.async_set_disabled_by(
            entry.entry_id, ConfigEntryDisabler.USER
        )
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.FAILED_UNLOAD
    assert mgr.retired
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 200


async def test_remove_without_state_deletes_record(hass: HomeAssistant) -> None:
    """Removing an entry this process never set up still deletes the unlock record."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        disabled_by=ConfigEntryDisabler.USER,
        data={CONF_UNLOCK_ID: UID, CONF_TOTP_SECRET: SECRET, "enrolled_counter": 0},
        options={},
    )
    entry.add_to_hass(hass)
    path = Path(hass.config.path(".storage", RECORD_FILE))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("stale", encoding="utf-8")
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert not path.exists()
    assert DOMAIN not in hass.data


@pytest.mark.parametrize("minutes", [1e400, "x", []])
async def test_bad_unlock_minutes_still_enforces(
    hass: HomeAssistant, hass_client_no_auth, minutes: object
) -> None:
    """A stored unlock duration that cannot be converted still installs the hook."""
    entry = await _setup(hass, **{CONF_UNLOCK_MINUTES: minutes})
    assert entry.state is ConfigEntryState.LOADED
    assert hass.data[DOMAIN].hook_installed
    assert hass.data[DOMAIN].settings.unlock_minutes == 60
    client = await hass_client_no_auth()
    assert (await client.get("/auth/providers", headers=_xff(FOREIGN))).status == 403


async def test_ignored_entry_leaves_the_active_entry_alone(hass: HomeAssistant) -> None:
    """ADDED and UPDATED for an ignored entry do not touch the live firewall."""
    with _patch_disk():
        await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        await _bg(hass)
    rt = hass.data[DOMAIN]
    settings = rt.settings
    assert rt.asn_db.loaded
    assert _issue(hass, ISSUE_ASN) is None
    ignored = MockConfigEntry(domain=DOMAIN, source=SOURCE_IGNORE, options={})
    await hass.config_entries.async_add(ignored)
    await hass.async_block_till_done()
    assert rt.settings is settings
    assert rt.asn_db.loaded
    assert _issue(hass, ISSUE_ASN) is None
    hass.config_entries.async_update_entry(
        ignored, options={CONF_ALLOWED_COUNTRIES: ["DE"]}
    )
    await hass.async_block_till_done()
    assert rt.settings is settings
    assert rt.settings.allowed_countries == frozenset({"NL"})
    assert rt.asn_db.loaded
    assert _issue(hass, ISSUE_ASN) is None
    assert _issue(hass, ISSUE_HOSTING_ASN) is None


# --- method filter -----------------------------------------------------------


def _component_text(name: str) -> dict:
    root = Path(__file__).parents[1] / "custom_components" / "ha_firewall"
    return json.loads((root / name).read_text(encoding="utf-8"))


def test_method_filter_translation() -> None:
    """R6f: the switch name exists in strings, English and Dutch."""
    assert _component_text("strings.json")["entity"]["switch"]["method_filter"]["name"] == (
        "Method filter"
    )
    assert _component_text("translations/en.json")["entity"]["switch"]["method_filter"][
        "name"
    ] == "Method filter"
    assert _component_text("translations/nl.json")["entity"]["switch"]["method_filter"][
        "name"
    ] == "Methodefilter"


async def test_method_filter_switch(
    hass: HomeAssistant, hass_admin_user: MockUser
) -> None:
    """The method-filter switch is on, admin-only, and writes the runtime flag."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    assert hass.states.get(METHOD_FILTER).state == STATE_ON
    assert rt.method_filter is True
    registry = er.async_get(hass)
    registered = registry.async_get(METHOD_FILTER)
    assert registered.entity_category is EntityCategory.CONFIG
    assert registered.unique_id == f"{entry.entry_id}_method_filter"

    user_group = await hass.auth.async_get_group(GROUP_ID_USER)
    user = MockUser(groups=[user_group]).add_to_hass(hass)
    assert not user.is_admin
    for service in ("turn_off", "toggle"):
        with pytest.raises(Unauthorized):
            await hass.services.async_call(
                "switch",
                service,
                {"entity_id": METHOD_FILTER},
                blocking=True,
                context=Context(user_id=user.id),
            )
    assert rt.method_filter is True
    assert hass.states.get(METHOD_FILTER).state == STATE_ON

    await hass.services.async_call(
        "switch",
        "turn_off",
        {"entity_id": METHOD_FILTER},
        blocking=True,
        context=Context(user_id=hass_admin_user.id),
    )
    assert rt.method_filter is False
    assert hass.states.get(METHOD_FILTER).state == STATE_OFF
    # No user (automation, script, internal call).
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": METHOD_FILTER}, blocking=True
    )
    assert rt.method_filter is True
    assert hass.states.get(METHOD_FILTER).state == STATE_ON


async def test_method_filter_switch_restore_off(hass: HomeAssistant) -> None:
    """An off state is restored into the runtime; the login lock stays on."""
    mock_restore_cache(hass, [State(METHOD_FILTER, STATE_OFF)])
    await _setup(hass)
    assert hass.states.get(METHOD_FILTER).state == STATE_OFF
    assert hass.data[DOMAIN].method_filter is False
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON
    assert hass.data[DOMAIN].login_lock is True


def test_callback_exemption_translation() -> None:
    """The switch name exists in strings, English and Dutch."""
    for name, text in (
        ("strings.json", "Country filter ignores webhooks and assistants"),
        ("translations/en.json", "Country filter ignores webhooks and assistants"),
        ("translations/nl.json", "Landenfilter negeert webhooks en assistenten"),
    ):
        assert (
            _component_text(name)["entity"]["switch"]["callback_exemption"]["name"]
            == text
        )


async def test_callback_exemption_switch(
    hass: HomeAssistant, hass_admin_user: MockUser
) -> None:
    """The switch is on by default, admin-only, and writes the runtime flag."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    assert hass.states.get(CALLBACK_EXEMPTION).state == STATE_ON
    assert rt.callback_exemption is True
    registered = er.async_get(hass).async_get(CALLBACK_EXEMPTION)
    assert registered.entity_category is EntityCategory.CONFIG
    assert registered.unique_id == f"{entry.entry_id}_callback_exemption"

    user_group = await hass.auth.async_get_group(GROUP_ID_USER)
    user = MockUser(groups=[user_group]).add_to_hass(hass)
    for service in ("turn_off", "toggle"):
        with pytest.raises(Unauthorized):
            await hass.services.async_call(
                "switch",
                service,
                {"entity_id": CALLBACK_EXEMPTION},
                blocking=True,
                context=Context(user_id=user.id),
            )
    assert rt.callback_exemption is True

    await hass.services.async_call(
        "switch",
        "turn_off",
        {"entity_id": CALLBACK_EXEMPTION},
        blocking=True,
        context=Context(user_id=hass_admin_user.id),
    )
    assert rt.callback_exemption is False
    assert hass.states.get(CALLBACK_EXEMPTION).state == STATE_OFF
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": CALLBACK_EXEMPTION}, blocking=True
    )
    assert rt.callback_exemption is True


async def test_callback_exemption_switch_restore_off(hass: HomeAssistant) -> None:
    mock_restore_cache(hass, [State(CALLBACK_EXEMPTION, STATE_OFF)])
    await _setup(hass)
    assert hass.states.get(CALLBACK_EXEMPTION).state == STATE_OFF
    assert hass.data[DOMAIN].callback_exemption is False
    assert hass.data[DOMAIN].country_filter is True


async def test_retired_callback_exemption_switch_cannot_write(
    hass: HomeAssistant,
) -> None:
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    switches = hass.data["entity_components"]["switch"]
    old = switches.get_entity(CALLBACK_EXEMPTION)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert switches.get_entity(CALLBACK_EXEMPTION) is not old
    await old.async_turn_off()
    assert rt.callback_exemption is True


async def _drain_block_log(hass: HomeAssistant) -> None:
    """Stop the writer and wait until it has flushed."""
    log = hass.data[DOMAIN].block_log
    thread = log.stop()
    if thread is not None:
        await hass.async_add_executor_job(thread.join, 5)
        assert not thread.is_alive()


async def test_method_filter_on_existing_routes(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """TRACE, PROPFIND and MKCOL get the firewall's 405, once each (R6b)."""
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    events = async_capture_events(hass, EVENT_BLOCKED)
    cases = (
        ("TRACE", "/api/hafw_test", "203.0.113.21", True),
        ("PROPFIND", "/api/hafw_test", "203.0.113.22", True),
        ("MKCOL", "/api/hafw_test", "203.0.113.23", True),
        ("TRACE", "/lovelace/0", "203.0.113.24", False),
    )
    for index, (method, path, ip, as_json) in enumerate(cases, start=1):
        resp = await client.request(method, path, headers=_xff(ip))
        assert resp.status == 405
        assert resp.headers["Allow"] == ALLOW_LITERAL
        if as_json:
            assert resp.content_type == "application/json"
            assert await resp.json() == METHOD_MSG
        else:
            assert resp.content_type == "text/html"
            assert "Method not allowed." in await resp.text()
        await hass.async_block_till_done()
        assert hass.data[DOMAIN].stats.count == index
        assert len(events) == index
        assert events[-1].data["rule"] == "method"
    await _fire_debounce(hass)
    assert hass.states.get(BLOCKED).state == str(len(cases))


async def test_method_filter_wildcard_route(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A * route is refused only for a public client while the switch is on (R6c)."""
    await _setup_http(hass)

    async def handler(_request: web.Request) -> web.Response:
        return web.Response(text="any")

    assert hass.http.app.frozen is False
    hass.http.app.router.add_route("*", "/test_any", handler)
    entry = _make_entry(**{CONF_TRUSTED_NETWORKS: ["203.0.113.40/32"]})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    _fake_geoip(hass)
    client = await hass_client_no_auth()

    resp = await client.request("PROPFIND", "/test_any", headers=_xff(FOREIGN_NL))
    assert resp.status == 405
    assert resp.headers["Allow"] == ALLOW_LITERAL
    assert resp.content_type == "text/html"
    assert "Method not allowed." in await resp.text()

    resp = await client.request("PROPFIND", "/test_any")
    assert resp.status == 200
    assert await resp.text() == "any"
    resp = await client.request(
        "PROPFIND", "/test_any", headers=_xff("203.0.113.40")
    )
    assert resp.status == 200
    assert await resp.text() == "any"

    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": METHOD_FILTER}, blocking=True
    )
    assert hass.data[DOMAIN].method_filter is False
    resp = await client.request("PROPFIND", "/test_any", headers=_xff(FOREIGN_NL))
    assert resp.status == 200
    assert await resp.text() == "any"


async def test_method_filter_ignores_unlock_path(
    hass: HomeAssistant,
    hass_client_no_auth,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """PROPFIND on the unlock URL is aiohttp's 405 and is not recorded (R6d)."""
    await _setup(hass)
    _fake_geoip(hass)
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": LOG_BLOCKED}, blocking=True
    )
    rt = hass.data[DOMAIN]
    log = rt.block_log
    events = async_capture_events(hass, EVENT_BLOCKED)
    caplog.set_level(logging.DEBUG, logger="custom_components.ha_firewall")
    try:
        client = await hass_client_no_auth()
        count = rt.stats.count
        seen = len(events)
        before = log.path.read_text(encoding="utf-8") if log.path.exists() else ""
        caplog.clear()
        resp = await client.request("PROPFIND", UNLOCK_URL, headers=_xff(FOREIGN))
        assert resp.status == 405
        body = await resp.text()
        assert "Method not allowed." not in body
        assert resp.headers["Allow"] != ALLOW_LITERAL
        await hass.async_block_till_done()
        await _drain_block_log(hass)
        assert len(events) == seen
        assert rt.stats.count == count
        after = log.path.read_text(encoding="utf-8") if log.path.exists() else ""
        assert after == before
        firewall_logs = [
            record.getMessage()
            for record in caplog.records
            if record.name.startswith("custom_components.ha_firewall")
        ]
        assert all(UID not in message for message in firewall_logs)
    finally:
        thread = log._thread
        if thread is not None and thread.is_alive():
            log.stop()
            thread.join(5)


async def test_method_filter_connect(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """CONNECT (empty path) is an HTML 405; the block-log path column is '-' (R6e)."""
    await _setup(hass)
    _fake_geoip(hass)
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": LOG_BLOCKED}, blocking=True
    )
    log = hass.data[DOMAIN].block_log
    ip = "203.0.113.60"
    try:
        client = await hass_client_no_auth()
        try:
            resp = await client.request("CONNECT", "/", headers=_xff(ip))
        except Exception:
            resp = None
        if resp is None:
            reader, writer = await asyncio.open_connection(client.host, client.port)
            writer.write(
                b"CONNECT example.com:443 HTTP/1.1\r\n"
                b"Host: example.com:443\r\n"
                b"X-Forwarded-For: 203.0.113.60\r\n"
                b"\r\n"
            )
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(4096), 5)
            writer.close()
            head, _, body = raw.partition(b"\r\n\r\n")
            status_line = head.split(b"\r\n", 1)[0].decode()
            assert " 405 " in status_line
            assert b"Method not allowed." in body
        else:
            assert resp.status == 405
            assert resp.content_type == "text/html"
            assert "Method not allowed." in await resp.text()
            assert resp.headers["Allow"] == ALLOW_LITERAL
        await hass.async_block_till_done()
        await _drain_block_log(hass)
        text = log.path.read_text(encoding="utf-8") if log.path.exists() else ""
        assert f"method direct {ip} - CONNECT -" in text
    finally:
        thread = log._thread
        if thread is not None and thread.is_alive():
            log.stop()
            thread.join(5)


# --- Repairs grace: issues only after a completed download attempt -------------


def _mock_downloads(aioclient_mock, status: int) -> None:
    """Both candidate months of both databases answer with ``status``."""
    from custom_components.ha_firewall.const import ASN_URL

    for template in (GEOIP_URL, ASN_URL):
        for month in (10, 11):
            aioclient_mock.get(template.format(year=2026, month=month), status=status)


@contextlib.contextmanager
def _gated_fetch(gate: asyncio.Event):
    """Hold every real download until ``gate`` is set (then run the real fetch)."""
    real_fetch = GeoIPDatabase._fetch

    async def fetch(self, session, url):
        await gate.wait()
        return await real_fetch(self, session, url)

    with (
        patch.object(GeoIPDatabase, "async_update", _REAL_ASYNC_UPDATE),
        patch.object(GeoIPDatabase, "_fetch", fetch),
    ):
        yield


async def test_geoip_issue_after_failed_attempt_only(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """No issue before the first attempt completes; present after it failed."""
    _mock_downloads(aioclient_mock, 500)
    gate = asyncio.Event()
    with _gated_fetch(gate):
        await _setup(hass)
        geoip = hass.data[DOMAIN].geoip
        assert geoip.loaded is False
        assert geoip.update_attempted is False
        assert _issue(hass, ISSUE_GEOIP) is None
        gate.set()
        await _bg(hass)
    assert geoip.update_attempted is True
    assert _issue(hass, ISSUE_GEOIP) is not None


async def test_geoip_issue_never_when_download_succeeds(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A successful first download never shows the issue."""
    aioclient_mock.get(GEOIP_URL.format(year=2026, month=11), content=b"x")
    gate = asyncio.Event()

    def fake_install(directory, data, month, kind):
        return FakeReader({}), True

    with _gated_fetch(gate), patch(
        "custom_components.ha_firewall.geoip._install", fake_install
    ):
        await _setup(hass)
        assert _issue(hass, ISSUE_GEOIP) is None
        gate.set()
        await _bg(hass)
    assert hass.data[DOMAIN].geoip.loaded is True
    assert _issue(hass, ISSUE_GEOIP) is None


async def test_geoip_stale_attempt_after_close_creates_nothing(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """An attempt overtaken by close() neither counts nor recreates the issue."""
    _mock_downloads(aioclient_mock, 500)
    gate = asyncio.Event()
    with _gated_fetch(gate):
        await _setup(hass)
        geoip = hass.data[DOMAIN].geoip
        geoip.close()
        gate.set()
        await _bg(hass)
    assert geoip.update_attempted is False
    assert _issue(hass, ISSUE_GEOIP) is None


async def test_asn_issue_after_failed_attempt_only(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """ASN equivalent: absent before the attempt completes, present after it failed."""
    _mock_downloads(aioclient_mock, 500)
    gate = asyncio.Event()
    with _gated_fetch(gate):
        await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        db = hass.data[DOMAIN].asn_db
        assert db.update_attempted is False
        assert _issue(hass, ISSUE_ASN) is None
        gate.set()
        await _bg(hass)
    assert db.update_attempted is True
    assert db.loaded is False
    assert _issue(hass, ISSUE_ASN) is not None


async def test_asn_stale_attempt_after_close_creates_nothing(
    hass: HomeAssistant, aioclient_mock
) -> None:
    _mock_downloads(aioclient_mock, 500)
    gate = asyncio.Event()
    with _gated_fetch(gate):
        await _setup(hass, **{CONF_ALLOWED_ASNS: [1136]})
        db = hass.data[DOMAIN].asn_db
        db.close()
        gate.set()
        await _bg(hass)
    assert db.update_attempted is False
    assert _issue(hass, ISSUE_ASN) is None


async def test_unspecified_address_cannot_unlock(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """snitun sends IPv6 visitors as 0.0.0.0 on old protocols: never unlockable."""
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    resp = await client.post(
        UNLOCK_URL, data={"code": _code(SECRET)}, headers=_xff("0.0.0.0")
    )
    assert resp.status == 404
    assert not hass.data[UNLOCK_MANAGER_KEY].is_unlocked(ip_address("0.0.0.0"))


def test_build_settings_jail_days() -> None:
    base = {CONF_ALLOWED_COUNTRIES: ["NL"], CONF_TRUSTED_NETWORKS: []}
    assert build_settings(base).jail_days == 30
    assert build_settings({**base, CONF_JAIL_DAYS: 0}).jail_days == 0
    assert build_settings({**base, CONF_JAIL_DAYS: 99999}).jail_days == 3650
    with pytest.raises(ValueError):
        build_settings({**base, CONF_JAIL_DAYS: "x"})
    assert build_safe_settings({**base, CONF_JAIL_DAYS: "x"}).jail_days == 30
    assert build_safe_settings({**base, CONF_JAIL_DAYS: 7}).jail_days == 7


# --- jail wiring --------------------------------------------------------------

SCANNER = "34.77.83.204"  # global; NL in the fake database below


def _scanner_nl(hass: HomeAssistant) -> None:
    hass.data[DOMAIN].geoip = FakeGeoIP({SCANNER: "NL", FOREIGN: "US", FOREIGN_NL: "NL"})


async def _trip_twice(client) -> None:
    for path in ("/.env", "/.git/HEAD"):
        assert (await client.get(path, headers=_xff(SCANNER))).status == 403


async def test_tripwire_switch_default_off_and_gates_the_jail(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    await _setup(hass)
    _scanner_nl(hass)
    rt = hass.data[DOMAIN]
    assert hass.states.get(TRIPWIRE).state == STATE_OFF
    client = await hass_client_no_auth()
    assert (await client.get("/.env", headers=_xff(SCANNER))).status != 403
    await hass.services.async_call("switch", "turn_on", {"entity_id": TRIPWIRE}, blocking=True)
    assert rt.tripwire is True
    await _trip_twice(client)
    assert (await client.get("/api/hafw_test", headers=_xff(SCANNER))).status == 403


async def test_tripwire_switch_restores(hass: HomeAssistant) -> None:
    mock_restore_cache(hass, [State(TRIPWIRE, STATE_ON)])
    await _setup(hass)
    assert hass.data[DOMAIN].tripwire is True


async def test_jail_is_persisted_and_loaded_at_setup(
    hass: HomeAssistant, hass_client_no_auth, hass_storage
) -> None:
    await _setup(hass)
    _scanner_nl(hass)
    hass.data[DOMAIN].tripwire = True
    client = await hass_client_no_auth()
    await _trip_twice(client)
    await _fire_debounce(hass)
    assert SCANNER in hass_storage[STORE_KEY]["data"]["entries"]


async def test_stored_jail_enforces_after_setup(
    hass: HomeAssistant, hass_client_no_auth, hass_storage
) -> None:
    hass_storage[STORE_KEY] = {
        "version": 1,
        "minor_version": 1,
        "key": STORE_KEY,
        "data": {
            "entries": {
                SCANNER: {"since": START, "until": None, "category": "env", "country": "NL"}
            }
        },
    }
    mock_restore_cache(hass, [State(TRIPWIRE, STATE_ON)])
    await _setup(hass)
    _scanner_nl(hass)
    client = await hass_client_no_auth()
    assert (await client.get("/api/hafw_test", headers=_xff(SCANNER))).status == 403


async def test_reload_keeps_the_jail(hass: HomeAssistant, hass_client_no_auth) -> None:
    entry = await _setup(hass)
    _scanner_nl(hass)
    rt = hass.data[DOMAIN]
    await hass.services.async_call("switch", "turn_on", {"entity_id": TRIPWIRE}, blocking=True)
    client = await hass_client_no_auth()
    await _trip_twice(client)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN] is rt
    assert rt.jail.contains(ip_address(SCANNER)) is True


async def test_unlock_releases_the_client(hass: HomeAssistant, hass_client_no_auth) -> None:
    await _setup(hass)
    _scanner_nl(hass)
    rt = hass.data[DOMAIN]
    rt.tripwire = True
    client = await hass_client_no_auth()
    await _trip_twice(client)
    resp = await client.post(UNLOCK_URL, data={"code": _code(SECRET)}, headers=_xff(SCANNER))
    assert resp.status == 200
    assert rt.jail.contains(ip_address(SCANNER)) is False


async def test_daily_update_purges_the_jail(hass: HomeAssistant) -> None:
    await _setup(hass)
    rt = hass.data[DOMAIN]
    with patch.object(rt.jail, "purge") as purge:
        await _fire_daily(hass)
    purge.assert_called()


async def test_remove_deletes_the_jail_store(
    hass: HomeAssistant, hass_client_no_auth, hass_storage
) -> None:
    entry = await _setup(hass)
    _scanner_nl(hass)
    hass.data[DOMAIN].tripwire = True
    client = await hass_client_no_auth()
    await _trip_twice(client)
    await _fire_debounce(hass)
    assert STORE_KEY in hass_storage
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    await _fire_debounce(hass)
    assert STORE_KEY not in hass_storage
    assert hass.data[DOMAIN].jail.entries(dt_util.utcnow()) == []


async def test_disable_resets_the_tripwire_flag(hass: HomeAssistant) -> None:
    entry = await _setup(hass)
    hass.data[DOMAIN].tripwire = True
    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].tripwire is False


# --- jail services -------------------------------------------------------------


async def _jail_scanner(hass: HomeAssistant, hass_client_no_auth) -> None:
    _scanner_nl(hass)
    hass.data[DOMAIN].tripwire = True
    await _trip_twice(await hass_client_no_auth())


async def test_jail_list_and_release(hass: HomeAssistant, hass_client_no_auth) -> None:
    await _setup(hass)
    await _jail_scanner(hass, hass_client_no_auth)
    response = await hass.services.async_call(
        DOMAIN, "jail_list", {}, blocking=True, return_response=True
    )
    assert response == {
        "entries": [
            {
                "address": SCANNER,
                "since": dt_util.utcnow().isoformat(),
                "until": (dt_util.utcnow() + timedelta(days=30)).isoformat(),
                "category": "vcs",
                "country": "NL",
            }
        ]
    }
    await hass.services.async_call(DOMAIN, "jail_release", {"ip": f" {SCANNER} "}, blocking=True)
    assert hass.data[DOMAIN].jail.contains(ip_address(SCANNER)) is False


async def test_jail_release_all(hass: HomeAssistant, hass_client_no_auth) -> None:
    await _setup(hass)
    await _jail_scanner(hass, hass_client_no_auth)
    await hass.services.async_call(DOMAIN, "jail_release", {"all": True}, blocking=True)
    assert hass.data[DOMAIN].jail.entries(dt_util.utcnow()) == []


@pytest.mark.parametrize("data", [{}, {"ip": "nonsense"}, {"ip": "0.0.0.0"}])
async def test_jail_release_invalid(hass: HomeAssistant, data: dict) -> None:
    await _setup(hass)
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(DOMAIN, "jail_release", data, blocking=True)


async def test_jail_release_rejects_ip_and_all(hass: HomeAssistant) -> None:
    await _setup(hass)
    with pytest.raises(probatio.Invalid):  # Exclusive -> MultipleInvalid (an Invalid)
        await hass.services.async_call(
            DOMAIN, "jail_release", {"ip": SCANNER, "all": True}, blocking=True
        )


async def test_jail_services_are_admin_only(hass: HomeAssistant) -> None:
    await _setup(hass)
    user_group = await hass.auth.async_get_group(GROUP_ID_USER)
    user = MockUser(groups=[user_group]).add_to_hass(hass)
    context = Context(user_id=user.id)
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            DOMAIN, "jail_list", {}, blocking=True, return_response=True, context=context
        )
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            DOMAIN, "jail_release", {"all": True}, blocking=True, context=context
        )


async def test_jail_services_without_active_entry(hass: HomeAssistant) -> None:
    entry = await _setup(hass)
    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(
            DOMAIN, "jail_list", {}, blocking=True, return_response=True
        )


# --- threat lists wiring -------------------------------------------------------


async def test_threat_lists_switch_default_on_and_restore(hass: HomeAssistant) -> None:
    await _setup(hass)
    assert hass.states.get(THREAT_LISTS).state == STATE_ON
    assert hass.data[DOMAIN].threat_lists is True
    await hass.services.async_call("switch", "turn_off", {"entity_id": THREAT_LISTS}, blocking=True)
    assert hass.data[DOMAIN].threat_lists is False


async def test_manager_created_and_configured_from_options(hass: HomeAssistant) -> None:
    await _setup(
        hass,
        **{CONF_THREAT_LISTS: ["ipsum", "bogus"], CONF_ABUSEIPDB_KEY: "", CONF_IPSUM_MIN_SCORE: 3},
    )
    rt = hass.data[DOMAIN]
    assert isinstance(rt.threat, ThreatLists)
    assert rt.settings.threat_lists == frozenset({"ipsum"})
    assert rt.settings.ipsum_min_score == 3
    await hass.async_block_till_done(wait_background_tasks=True)
    assert rt.threat.selection == frozenset({"ipsum"})
    assert rt.threat.ipsum_min_score == 3


async def test_options_change_reconfigures_lists(hass: HomeAssistant) -> None:
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, CONF_THREAT_LISTS: ["blocklist_de"]}
    )
    # The selection changes synchronously in the options listener …
    assert rt.threat.selection == frozenset({"blocklist_de"})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert rt.threat.selection == frozenset({"blocklist_de"})


async def test_refresh_timer_runs(hass: HomeAssistant) -> None:
    # A time jump past 5 minutes trips the http component's config auto-revert,
    # which calls homeassistant.restart; stub it so the test host stays alive.
    async_mock_service(hass, "homeassistant", "restart")
    await _setup(hass, **{CONF_THREAT_LISTS: ["ipsum"]})
    await hass.async_block_till_done(wait_background_tasks=True)
    refresh = ThreatLists.async_refresh  # the autouse AsyncMock
    refresh.reset_mock()
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=31))
    await hass.async_block_till_done()
    refresh.assert_called()


async def test_threat_list_repairs(hass: HomeAssistant) -> None:
    await _setup(hass, **{CONF_THREAT_LISTS: ["blocklist_de", "abuseipdb"]})
    await hass.async_block_till_done(wait_background_tasks=True)
    rt = hass.data[DOMAIN]
    lists = rt.threat
    lists._meta["blocklist_de"] = {"last_attempt": dt_util.utcnow().isoformat()}
    lists.key_invalid = True
    lists._notify()
    issue = _issue(hass, ISSUE_THREAT_LIST_UNAVAILABLE)
    assert issue is not None and "blocklist_de" in issue.translation_placeholders["lists"]
    assert _issue(hass, ISSUE_ABUSEIPDB_KEY) is not None
    lists.key_invalid = False
    lists._meta.clear()
    lists._notify()
    assert _issue(hass, ISSUE_THREAT_LIST_UNAVAILABLE) is None
    assert _issue(hass, ISSUE_ABUSEIPDB_KEY) is None


async def test_remove_deletes_threat_list_data(hass: HomeAssistant, hass_storage) -> None:
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    hass_storage[LISTS_STORE_KEY] = {"version": 1, "minor_version": 1, "key": LISTS_STORE_KEY, "data": {"lists": {}}}
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert LISTS_STORE_KEY not in hass_storage
    assert rt.threat.selection == frozenset()


# --- front door wiring ---------------------------------------------------------


def _connector(hass: HomeAssistant, access_list: object | None = None) -> TransportConnector:
    connector = TransportConnector(MagicMock(), MagicMock())
    if access_list is not None:
        connector._access_list = access_list  # noqa: SLF001
    _fake_cloud(hass, connector)
    return connector


def _jail_global(rt) -> None:
    addr = ip_address("8.8.8.8")
    now = dt_util.utcnow()
    rt.tripwire = True
    rt.jail.hit(addr, category="env", country=None, days=30, now=now)
    rt.jail.hit(addr, category="env", country=None, days=30, now=now)


async def test_front_door_off_installs_nothing(hass: HomeAssistant) -> None:
    """After setup the door exists, the switch is off, and nothing is attached."""
    connector = _connector(hass)
    await _setup(hass)
    rt = hass.data[DOMAIN]
    assert isinstance(rt.door, FrontDoor)
    assert rt.front_door is False
    assert hass.states.get(FRONT_DOOR).state == STATE_OFF
    assert connector._access_list is None  # noqa: SLF001


async def test_front_door_switch_installs_and_stays_permissive_when_off(
    hass: HomeAssistant,
) -> None:
    """On attaches the policy; off leaves it installed but every address is allowed."""
    connector = _connector(hass)
    await _setup(hass)
    rt = hass.data[DOMAIN]
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": FRONT_DOOR}, blocking=True
    )
    assert connector._access_list is rt.door.policy  # noqa: SLF001
    _jail_global(rt)
    assert connector._access_list.check_policy(ip_address("8.8.8.8")) is False  # noqa: SLF001
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": FRONT_DOOR}, blocking=True
    )
    assert connector._access_list is rt.door.policy  # noqa: SLF001
    assert connector._access_list.check_policy(ip_address("8.8.8.8")) is True  # noqa: SLF001


async def test_cloud_remote_update_moves_the_policy(hass: HomeAssistant) -> None:
    """A replaced connector receives the policy when the cloud signal fires."""
    _connector(hass)
    await _setup(hass)
    rt = hass.data[DOMAIN]
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": FRONT_DOOR}, blocking=True
    )
    replacement = _connector(hass)
    async_dispatcher_send(hass, "cloud_remote_update", {"x": 1})
    assert replacement._access_list is rt.door.policy  # noqa: SLF001


async def test_reload_keeps_the_front_door_disable_detaches(hass: HomeAssistant) -> None:
    """Reload keeps enforcing; disable restores the foreign list and drops the issue."""
    foreign = AccessList(AccessListAction.BLOCK)
    connector = _connector(hass, foreign)
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": FRONT_DOOR}, blocking=True
    )
    assert connector._access_list is rt.door.policy  # noqa: SLF001
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": TRIPWIRE}, blocking=True
    )
    _jail_global(rt)
    assert connector._access_list.check_policy(ip_address("8.8.8.8")) is False  # noqa: SLF001

    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN] is rt
    assert rt.front_door is True
    assert connector._access_list is rt.door.policy  # noqa: SLF001
    assert connector._access_list.check_policy(ip_address("8.8.8.8")) is False  # noqa: SLF001

    ir.async_create_issue(
        hass,
        DOMAIN,
        ISSUE_FRONT_DOOR_UNAVAILABLE,
        is_fixable=False,
        severity=ir.IssueSeverity.WARNING,
        translation_key=ISSUE_FRONT_DOOR_UNAVAILABLE,
    )
    assert _issue(hass, ISSUE_FRONT_DOOR_UNAVAILABLE) is not None
    await hass.config_entries.async_set_disabled_by(entry.entry_id, ConfigEntryDisabler.USER)
    await hass.async_block_till_done()
    assert connector._access_list is foreign  # noqa: SLF001
    assert rt.front_door is False
    assert _issue(hass, ISSUE_FRONT_DOOR_UNAVAILABLE) is None


async def test_unexpected_connector_shape_repairs_until_the_signal(
    hass: HomeAssistant,
) -> None:
    """A non-list on the connector raises the Repairs issue; a fixed shape clears it."""
    await _setup(hass)
    rt = hass.data[DOMAIN]
    bad = _connector(hass, "x")
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": FRONT_DOOR}, blocking=True
    )
    assert bad._access_list == "x"  # noqa: SLF001
    assert _issue(hass, ISSUE_FRONT_DOOR_UNAVAILABLE) is not None
    good = _connector(hass)
    async_dispatcher_send(hass, "cloud_remote_update", {"x": 1})
    assert good._access_list is rt.door.policy  # noqa: SLF001
    assert _issue(hass, ISSUE_FRONT_DOOR_UNAVAILABLE) is None


async def test_front_door_switch_restores(hass: HomeAssistant) -> None:
    """The front-door switch restores its last on/off state."""
    mock_restore_cache(hass, [State(FRONT_DOOR, STATE_ON)])
    await _setup(hass)
    assert hass.states.get(FRONT_DOOR).state == STATE_ON
    assert hass.data[DOMAIN].front_door is True


async def test_callback_switch_name_and_pinned_entity_id(hass: HomeAssistant) -> None:
    """The renamed callback switch keeps the entity id an earlier release created."""
    await _setup(hass)
    state = hass.states.get(CALLBACK_EXEMPTION)
    assert state is not None
    assert state.attributes["friendly_name"].endswith(
        "Country filter ignores webhooks and assistants"
    )


async def test_front_door_switch_name_and_pinned_entity_id(hass: HomeAssistant) -> None:
    """The renamed switch keeps the entity id an earlier release created."""
    await _setup(hass)
    state = hass.states.get(FRONT_DOOR)
    assert state is not None
    assert state.attributes["friendly_name"].endswith("Nabu Casa gatekeeper")
    assert hass.states.get("switch.ha_firewall_nabu_casa_gatekeeper") is None


async def test_front_door_switch_rejects_non_admin(
    hass: HomeAssistant,
) -> None:
    """Ordinary users cannot toggle the front door; a call with no user can."""
    await _setup(hass)
    rt = hass.data[DOMAIN]
    user_group = await hass.auth.async_get_group(GROUP_ID_USER)
    user = MockUser(groups=[user_group]).add_to_hass(hass)
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            "switch",
            "turn_on",
            {"entity_id": FRONT_DOOR},
            blocking=True,
            context=Context(user_id=user.id),
        )
    assert rt.front_door is False
    await hass.services.async_call(
        "switch", "turn_on", {"entity_id": FRONT_DOOR}, blocking=True
    )
    assert rt.front_door is True


async def test_one_cloud_remote_update_listener(hass: HomeAssistant) -> None:
    """Setup registers the cloud signal once; reloads do not add another."""
    entry = await _setup(hass)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    listeners = hass.data[DATA_DISPATCHER].get("cloud_remote_update", {})
    assert len(listeners) == 1

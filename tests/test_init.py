"""Integration-level tests for HA Firewall (setup, entities, repairs, lifecycle)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from ipaddress import ip_address
import json
from pathlib import Path
import time
from unittest.mock import AsyncMock, patch

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.config_entries import ConfigEntryDisabler, ConfigEntryState
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant, State
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.restore_state import async_get as async_get_restore
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
import pyotp
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
    mock_restore_cache,
    mock_restore_cache_with_extra_data,
)
import pytest

from custom_components.ha_firewall.const import (
    CONF_ALLOWED_COUNTRIES,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DOMAIN,
    ISSUE_GEOIP,
    ISSUE_HOOK,
    ISSUE_THRESHOLD,
)
from custom_components.ha_firewall.unlock import (
    UNLOCK_MANAGER_KEY,
    UnlockResult,
    secret_id,
)

SECRET = pyotp.random_base32()
UID = "unlock-id-for-tests-0123456789abcdefghijklmnop"
UNLOCK_URL = f"/api/ha_firewall/unlock/{UID}"
FOREIGN = "203.0.113.5"  # US in the fake database
FOREIGN_NL = "203.0.113.7"  # NL in the fake database
START = "2026-11-29T12:00:10+00:00"
LOGIN_LOCK = "switch.ha_firewall_login_lock"
COUNTRY_FILTER = "switch.ha_firewall_country_filter"
BLOCKED = "sensor.ha_firewall_blocked_today"


class FakeGeoIP:
    """Duck-typed GeoIPDatabase for the middleware."""

    def __init__(self, mapping: dict[str, str | None]) -> None:
        self.mapping = mapping
        self.loaded = True

    def lookup(self, ip):
        return self.mapping.get(str(ip))

    def close(self) -> None:
        pass

    def async_add_listener(self, cb):
        return lambda: None


class _TestView(HomeAssistantView):
    url = "/api/hafw_test"
    name = "api:hafw_test"
    requires_auth = False

    async def get(self, request):
        return web.Response(text="ok")


@pytest.fixture(autouse=True)
def _no_network():
    """The GeoIP download never touches the network."""
    with patch(
        "custom_components.ha_firewall.geoip.GeoIPDatabase.async_update",
        AsyncMock(return_value=False),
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
    """The runtime, both switches (on) and one sensor exist; no geoip sensor."""
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    assert rt.entry_id == entry.entry_id
    assert rt.settings.allowed_countries == frozenset({"NL"})
    assert rt.login_lock and rt.country_filter
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON
    assert hass.states.get(COUNTRY_FILTER).state == STATE_ON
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
    assert DOMAIN not in hass.data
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

    async def slow_load(self) -> bool:
        started.set()
        await release.wait()
        return False

    with patch("custom_components.ha_firewall.geoip.GeoIPDatabase.async_load", slow_load):
        task = hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))
        await started.wait()
        assert hass.data[DOMAIN] is old_rt
        resp = await client.get("/api/hafw_test", headers=_xff(FOREIGN))
        assert resp.status == 403  # still blocked while setup is paused
        release.set()
        await task
    await hass.async_block_till_done()

    new_rt = hass.data[DOMAIN]
    assert new_rt is not old_rt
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
    """Issue while the database is not loaded; removed when a listener fires loaded."""
    await _setup(hass)
    issue = _issue(hass, ISSUE_GEOIP)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.WARNING
    geoip = hass.data[DOMAIN].geoip
    assert geoip.loaded is False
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
    assert hass.states.get(LOGIN_LOCK) is not None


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
        mgr.record_id_failure(limited_ip)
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
    # The live manager answers through the new runtime's settings.
    assert hass.data[DOMAIN].entry_id == entry.entry_id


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
        result = await hass.config_entries.options.async_configure(
            form["flow_id"], {"code": pyotp.TOTP(new_secret).generate_otp(int(time.time() // 30))}
        )
        assert result["type"] is FlowResultType.CREATE_ENTRY
        for _ in range(20):  # the reload is waiting for the old manager's lock
            await asyncio.sleep(0)
        assert hass.data[UNLOCK_MANAGER_KEY] is old_mgr
        release.set()
        assert (await unlock)[0] is UnlockResult.OK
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
    assert DOMAIN not in hass.data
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
    assert DOMAIN not in hass.data
    assert UNLOCK_MANAGER_KEY not in hass.data
    assert not record.exists()
    assert (await client.get("/api/hafw_test", headers=_xff(FOREIGN))).status == 200

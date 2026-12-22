"""Tests for the runtime compatibility check (compat.py) and its consumers."""

from __future__ import annotations

from collections import defaultdict
import importlib
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from aiohttp import web
from homeassistant.components.http import HomeAssistantView, ban as ha_ban
from homeassistant.components.http import const as http_const
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component
from pytest_homeassistant.common import MockConfigEntry
import pyotp
import pytest

from custom_components.ha_firewall import compat, unlock
from custom_components.ha_firewall.const import (
    CONF_ALLOWED_COUNTRIES,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DOMAIN,
    ISSUE_COMPAT,
    ISSUE_HOOK,
    ISSUE_THRESHOLD,
)

SECRET = pyotp.random_base32()
UID = "unlock-id-for-tests-0123456789abcdefghijklmnop"
URL = f"/api/ha_firewall/unlock/{UID}"
FOREIGN = "203.0.113.5"
START = "2026-11-29T12:00:10+00:00"
ACCOUNTING_WARNING = "ban accounting is not usable"

KEY_NAMES = {
    "KEY_BAN_MANAGER": "http.ban KEY_BAN_MANAGER",
    "KEY_FAILED_LOGIN_ATTEMPTS": "http.ban KEY_FAILED_LOGIN_ATTEMPTS",
    "KEY_LOGIN_THRESHOLD": "http.ban KEY_LOGIN_THRESHOLD",
}


@pytest.fixture(autouse=True)
def _no_network():
    with patch(
        "custom_components.ha_firewall.geoip.GeoIPDatabase.async_update",
        AsyncMock(return_value=False),
    ):
        yield


@pytest.fixture(autouse=True)
def _fixed_time(freezer) -> None:
    freezer.move_to(START)


@pytest.fixture(autouse=True)
def _fresh_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unlock, "_accounting_warned", False)


class _GeoView(HomeAssistantView):
    url = "/api/hafw_compat_test"
    name = "api:hafw_compat_test"
    requires_auth = False

    async def get(self, request):
        return web.Response(text="ok")


class _FakeGeoIP:
    loaded = True
    update_attempted = True

    def lookup(self, ip):
        return {FOREIGN: "US"}.get(str(ip))

    def close(self) -> None:
        self.loaded = False

    async def async_load(self) -> bool:
        return False

    def async_add_listener(self, cb):
        return lambda: None

    async def async_update(self, now=None) -> bool:
        return False


async def _http(hass: HomeAssistant, threshold: int | None = 5) -> None:
    """Set up http; ``threshold=None`` disables Home Assistant's IP ban."""
    conf: dict = {"use_x_forwarded_for": True, "trusted_proxies": ["127.0.0.1"]}
    if threshold is not None:
        conf["login_attempts_threshold"] = threshold
    else:
        conf["ip_ban_enabled"] = False
    assert await async_setup_component(hass, "http", {"http": conf})
    await hass.async_block_till_done()
    hass.http.register_view(_GeoView)


async def _full_setup(hass: HomeAssistant) -> MockConfigEntry:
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
    hass.data[DOMAIN].geoip = _FakeGeoIP()
    return entry


def _issue(hass: HomeAssistant, issue_id: str):
    return ir.async_get(hass).async_get_issue(DOMAIN, issue_id)


def _wrong_code() -> str:
    good = pyotp.TOTP(SECRET).generate_otp(int(time.time() // 30))
    return "000000" if good != "000000" else "111111"


# --- unit: surfaces --------------------------------------------------------------


async def test_compatible_on_this_home_assistant(hass: HomeAssistant) -> None:
    await _http(hass)
    assert compat.missing_surfaces(hass) == []
    assert compat.native_accounting_ok(hass.http.app) is True
    assert compat.body_limit_ok() is True


async def test_ban_disabled_skips_manager_surfaces(hass: HomeAssistant) -> None:
    await _http(hass, threshold=None)
    assert compat.KEY_BAN_MANAGER not in hass.http.app
    assert compat.missing_surfaces(hass) == []
    assert compat.ban_disabled(hass.http.app) is True
    assert compat.native_accounting_ok(hass.http.app) is False


async def test_plain_dict_failed_attempts(hass: HomeAssistant) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_FAILED_LOGIN_ATTEMPTS]
    app[compat.KEY_FAILED_LOGIN_ATTEMPTS] = {}
    assert compat.missing_surfaces(hass) == ["http.ban failed-attempts mapping"]
    assert compat.native_accounting_ok(app) is False


async def test_wrong_default_factory(hass: HomeAssistant) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_FAILED_LOGIN_ATTEMPTS]
    app[compat.KEY_FAILED_LOGIN_ATTEMPTS] = defaultdict(list)
    assert compat.missing_surfaces(hass) == ["http.ban failed-attempts mapping"]


async def test_string_threshold(hass: HomeAssistant) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_LOGIN_THRESHOLD]
    app[compat.KEY_LOGIN_THRESHOLD] = "5"
    assert compat.missing_surfaces(hass) == ["http.ban login threshold value"]
    assert compat.native_accounting_ok(app) is False


async def test_ban_manager_without_add_ban(hass: HomeAssistant) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_BAN_MANAGER]
    app[compat.KEY_BAN_MANAGER] = object()
    assert compat.missing_surfaces(hass) == ["IpBanManager.async_add_ban"]
    assert compat.native_accounting_ok(app) is False


@pytest.mark.parametrize("attr", sorted(KEY_NAMES))
async def test_key_symbol_none(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, attr: str
) -> None:
    await _http(hass)
    monkeypatch.setattr(compat, attr, None)
    assert compat.missing_surfaces(hass) == [KEY_NAMES[attr]]
    assert compat.native_accounting_ok(hass.http.app) is False
    assert compat.ban_disabled(hass.http.app) is False


async def test_body_limit_surface(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _http(hass)
    monkeypatch.setattr(web.BaseRequest, "ATTRS", frozenset({"method"}))
    assert compat.body_limit_ok() is False
    assert compat.missing_surfaces(hass) == ["aiohttp BaseRequest._client_max_size"]
    # An independent capability: native accounting is unaffected.
    assert compat.native_accounting_ok(hass.http.app) is True


class _RaisingApp:
    def __contains__(self, key) -> bool:
        raise RuntimeError("boom")

    def get(self, key, default=None):
        raise RuntimeError("boom")

    def __getitem__(self, key):
        raise RuntimeError("boom")


def test_unexpected_exception_is_reported_not_raised() -> None:
    hass = SimpleNamespace(http=SimpleNamespace(app=_RaisingApp()))
    assert compat.missing_surfaces(hass) == ["http.ban application state"]  # type: ignore[arg-type]
    assert compat.native_accounting_ok(_RaisingApp()) is False  # type: ignore[arg-type]


def test_missing_http_reported_not_raised() -> None:
    assert compat.missing_surfaces(SimpleNamespace()) == [  # type: ignore[arg-type]
        "http.ban application state"
    ]


@pytest.mark.parametrize("attr", sorted(KEY_NAMES))
def test_import_failure_per_symbol(
    monkeypatch: pytest.MonkeyPatch, attr: str
) -> None:
    """Only the removed symbol resolves to None; the module still imports."""
    try:
        monkeypatch.delattr(ha_ban, attr)
        importlib.reload(compat)
        for name in KEY_NAMES:
            assert (getattr(compat, name) is None) == (name == attr)
    finally:
        monkeypatch.undo()
        importlib.reload(compat)
    for name in KEY_NAMES:
        assert getattr(compat, name) is not None


def test_supervisor_helper_import_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """A renamed Supervisor helper resolves to a closed fallback; compat still loads."""
    try:
        monkeypatch.delattr(http_const, "is_supervisor_unix_socket_request")
        importlib.reload(compat)
        assert compat._SUPERVISOR_CHECK is None
        assert compat.is_supervisor_unix_socket_request(object()) is False
    finally:
        monkeypatch.undo()
        importlib.reload(compat)
    assert compat._SUPERVISOR_CHECK is not None


async def test_missing_supervisor_helper_is_a_surface(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _http(hass)
    monkeypatch.setattr(compat, "_SUPERVISOR_CHECK", None)
    assert compat.missing_surfaces(hass) == [
        "http.const is_supervisor_unix_socket_request"
    ]
    assert compat.is_supervisor_unix_socket_request(object()) is False


def test_package_loads_when_private_symbols_are_renamed() -> None:
    """A rename of the private HA symbols must not stop the package from loading."""
    script = """
from homeassistant.components.http import ban, const as http_const
from homeassistant.helpers import http as helpers_http
del ban.KEY_BAN_MANAGER
del http_const.is_supervisor_unix_socket_request
if hasattr(http_const, "KEY_HASS"):
    del http_const.KEY_HASS
if hasattr(helpers_http, "KEY_HASS"):
    del helpers_http.KEY_HASS
import custom_components.ha_firewall as pkg
from custom_components.ha_firewall import compat, frontdoor, hook, unlock
assert compat.KEY_BAN_MANAGER is None
assert compat.is_supervisor_unix_socket_request(object()) is False
assert not hasattr(unlock, "KEY_HASS")
assert "KEY_BAN_MANAGER" not in frontdoor.__dict__
assert "is_supervisor_unix_socket_request" not in hook.__dict__
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        check=False,
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert result.returncode == 0, result.stderr


# --- full setup ----------------------------------------------------------------------


async def test_setup_compatible_has_no_issue(hass: HomeAssistant) -> None:
    await _http(hass)
    await _full_setup(hass)
    assert _issue(hass, ISSUE_COMPAT) is None


async def test_issue_created_and_deleted(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_FAILED_LOGIN_ATTEMPTS]
    app[compat.KEY_FAILED_LOGIN_ATTEMPTS] = {}
    entry = await _full_setup(hass)
    issue = _issue(hass, ISSUE_COMPAT)
    assert issue is not None
    assert issue.severity is ir.IssueSeverity.ERROR
    assert issue.is_fixable is False
    assert issue.translation_placeholders == {
        "surfaces": "http.ban failed-attempts mapping"
    }
    assert "Home Assistant internals changed (http.ban failed-attempts mapping)" in (
        caplog.text
    )
    # Fixed state + reload: the issue goes away.
    del app[compat.KEY_FAILED_LOGIN_ATTEMPTS]
    app[compat.KEY_FAILED_LOGIN_ATTEMPTS] = defaultdict(int)
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert _issue(hass, ISSUE_COMPAT) is None


@pytest.mark.parametrize("attr", sorted(KEY_NAMES))
async def test_full_setup_with_missing_key(
    hass: HomeAssistant,
    hass_client_no_auth,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    attr: str,
) -> None:
    """A renamed symbol never stops the integration, the hook or the unlock."""
    await _http(hass)
    monkeypatch.setattr(compat, attr, None)
    await _full_setup(hass)
    rt = hass.data[DOMAIN]
    assert rt.hook_installed
    assert _issue(hass, ISSUE_HOOK) is None
    issue = _issue(hass, ISSUE_COMPAT)
    assert issue is not None
    assert issue.translation_placeholders == {"surfaces": KEY_NAMES[attr]}
    # Without the ban manager key (or threshold) there is no usable threshold.
    assert _issue(hass, ISSUE_THRESHOLD) is not None or attr == "KEY_FAILED_LOGIN_ATTEMPTS"
    client = await hass_client_no_auth()
    # The firewall still enforces.
    assert (
        await client.get("/api/hafw_compat_test", headers={"X-Forwarded-For": FOREIGN})
    ).status == 403
    # The unlock answers normally and warns once about the accounting.
    for _ in range(2):
        resp = await client.post(URL, data={"code": _wrong_code()})
        assert resp.status == 403
        assert "Invalid code." in await resp.text()
    assert caplog.text.count(ACCOUNTING_WARNING) == 1


async def test_full_setup_with_string_threshold(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_LOGIN_THRESHOLD]
    app[compat.KEY_LOGIN_THRESHOLD] = "5"
    await _full_setup(hass)
    assert hass.data[DOMAIN].hook_installed
    assert _issue(hass, ISSUE_COMPAT) is not None
    assert _issue(hass, ISSUE_COMPAT).translation_placeholders == {
        "surfaces": "http.ban login threshold value"
    }
    assert _issue(hass, ISSUE_THRESHOLD) is not None
    client = await hass_client_no_auth()
    assert (
        await client.get("/api/hafw_compat_test", headers={"X-Forwarded-For": FOREIGN})
    ).status == 403
    resp = await client.post(URL, data={"code": _wrong_code()})
    assert resp.status == 403
    assert "Invalid code." in await resp.text()


async def test_unload_removes_issue(hass: HomeAssistant) -> None:
    await _http(hass)
    app = hass.http.app
    del app[compat.KEY_LOGIN_THRESHOLD]
    app[compat.KEY_LOGIN_THRESHOLD] = "5"
    entry = await _full_setup(hass)
    assert _issue(hass, ISSUE_COMPAT) is not None
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_COMPAT) is None

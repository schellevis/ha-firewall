"""Tests for the HA Firewall request hook and runtime state."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
import logging
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from aiohttp import web, web_app
from homeassistant.components.http import HomeAssistantView
from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.config_entries import ConfigEntryDisabler
from homeassistant.core import HomeAssistant
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
from pytest_homeassistant.common import MockConfigEntry, async_capture_events
import pytest
from yarl import URL

from custom_components.ha_firewall.blocklog import BlockLog
from custom_components.ha_firewall.const import (
    BLOCK_EMIT_LIMIT,
    BLOCK_EMIT_WINDOW,
    DOMAIN,
    EVENT_BLOCKED,
    EVENT_JAILED,
    HOOK_INSTALLED_KEY,
)
from custom_components.ha_firewall import hook as hook_module
from custom_components.ha_firewall.hook import hook_order_ok, install_hook
from custom_components.ha_firewall.runtime import (
    BlockStats,
    FirewallRuntime,
    FirewallSettings,
)
from custom_components.ha_firewall.threatlists import Parsed, ThreatIndex  # noqa: F401
from custom_components.ha_firewall.unlock import UNLOCK_MANAGER_KEY

FOREIGN = "203.0.113.5"
LOGIN_MSG = {"message": "Login is only possible from your home network."}
COUNTRY_MSG = {"message": "Access from your location is not allowed."}


class FakeGeoIP:
    """Duck-typed GeoIPDatabase."""

    def __init__(self, mapping: dict[str, str | None], loaded: bool = True) -> None:
        self.mapping = mapping
        self.loaded = loaded

    def lookup(self, ip):
        return self.mapping.get(str(ip))


class _TestView(HomeAssistantView):
    url = "/api/hafw_test"
    name = "api:hafw_test"
    requires_auth = False

    async def get(self, request):
        return web.Response(text="ok")


def _runtime(**kwargs) -> FirewallRuntime:
    settings = kwargs.pop(
        "settings", FirewallSettings(frozenset({"NL"}), (), 60)
    )
    kwargs.setdefault("geoip", FakeGeoIP({FOREIGN: "US", "203.0.113.7": "NL"}))
    kwargs.setdefault("asn_db", FakeGeoIP({}, loaded=False))
    if "block_log" not in kwargs:
        kwargs["block_log"] = BlockLog(
            Path(tempfile.mkdtemp(prefix="hafw-hook-")) / "blocked.log"
        )
    return FirewallRuntime(settings=settings, **kwargs)


def _enable(hass: HomeAssistant) -> MockConfigEntry:
    """An enabled entry, so `active()` sees the bare runtime these tests publish."""
    entry = MockConfigEntry(domain=DOMAIN)
    entry.add_to_hass(hass)
    return entry


async def _setup_http(hass: HomeAssistant) -> None:
    assert await async_setup_component(
        hass,
        "http",
        {
            "http": {
                "use_x_forwarded_for": True,
                "trusted_proxies": ["127.0.0.1"],
                "login_attempts_threshold": 5,
            }
        },
    )
    await hass.async_block_till_done()
    hass.http.register_view(_TestView)


@pytest.fixture(params=["before", "after"])
async def env(hass: HomeAssistant, hass_client_no_auth, request):
    """HTTP app with runtime and hook installed (timing parameterized)."""
    await _setup_http(hass)
    hass.data[DOMAIN] = _runtime()
    _enable(hass)
    if request.param == "before":
        assert hass.http.app.frozen is False
        assert install_hook(hass) is True
        client = await hass_client_no_auth()
    else:
        client = await hass_client_no_auth()
        resp = await client.get("/api/hafw_test", headers={"X-Forwarded-For": FOREIGN})
        assert resp.status == 200  # not installed yet; warms the route cache
        assert hass.http.app.frozen is True
        assert install_hook(hass) is True
    return client


def _xff(ip: str) -> dict[str, str]:
    return {"X-Forwarded-For": ip}


def test_aiohttp_internals_present() -> None:
    """The private aiohttp attributes the hook relies on exist."""
    app = web.Application()
    assert hasattr(app, "_middlewares_handlers")
    assert hasattr(app, "_run_middlewares")
    assert callable(web_app._cached_build_middleware.cache_clear)


async def test_install_idempotent(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Installing twice adds exactly one middleware, innermost."""
    await _setup_http(hass)
    client = await hass_client_no_auth()
    assert hass.http.app.frozen
    before = hass.http.app._middlewares_handlers
    assert install_hook(hass) is True
    after = hass.http.app._middlewares_handlers
    assert install_hook(hass) is True
    assert hass.http.app._middlewares_handlers is after
    assert len(after) == len(before) + 1
    assert after[0][0].__name__ == "firewall_middleware"
    assert after[1:] == before
    assert client is not None


async def test_install_idempotent_unfrozen(hass: HomeAssistant) -> None:
    """The append path is idempotent too."""
    await _setup_http(hass)
    n = len(hass.http.app.middlewares)
    assert install_hook(hass) is True
    assert install_hook(hass) is True
    assert len(hass.http.app.middlewares) == n + 1


async def test_install_failure_returns_false(
    hass: HomeAssistant, hass_client_no_auth, caplog: pytest.LogCaptureFixture
) -> None:
    """Unsupported internals leave the app unchanged; retry succeeds."""
    await _setup_http(hass)
    await hass_client_no_auth()
    app = hass.http.app
    handlers = app._middlewares_handlers
    run = app._run_middlewares

    app._middlewares_handlers = list(handlers)
    wrong = app._middlewares_handlers
    assert install_hook(hass) is False
    assert app._middlewares_handlers is wrong
    assert app._run_middlewares == run
    assert not hass.data.get(HOOK_INSTALLED_KEY)
    app._middlewares_handlers = handlers

    with patch.object(web_app, "_cached_build_middleware", object()):
        assert install_hook(hass) is False
    assert app._middlewares_handlers is handlers
    assert app._run_middlewares == run
    assert not hass.data.get(HOOK_INSTALLED_KEY)
    assert "Could not install" in caplog.text

    assert install_hook(hass) is True
    assert len(app._middlewares_handlers) == len(handlers) + 1
    assert install_hook(hass) is True
    assert len(app._middlewares_handlers) == len(handlers) + 1


async def test_install_rolls_back_when_cache_clear_fails(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A failing cache_clear restores the original handlers."""
    await _setup_http(hass)
    await hass_client_no_auth()
    app = hass.http.app
    handlers = app._middlewares_handlers
    run = app._run_middlewares

    class Broken:
        def cache_clear(self):
            raise RuntimeError("boom")

    with patch.object(web_app, "_cached_build_middleware", Broken()):
        assert install_hook(hass) is False
    assert app._middlewares_handlers is handlers
    assert app._run_middlewares == run


async def test_cache_regression(hass: HomeAssistant, hass_client_no_auth) -> None:
    """A route served before installation is filtered after installation."""
    await _setup_http(hass)
    hass.data[DOMAIN] = _runtime()
    _enable(hass)
    client = await hass_client_no_auth()
    resp = await client.get("/api/hafw_test", headers=_xff("8.8.8.8"))
    assert resp.status == 200
    assert await resp.text() == "ok"
    assert install_hook(hass) is True
    resp = await client.get("/api/hafw_test", headers=_xff("8.8.8.8"))
    assert resp.status == 403
    assert await resp.json() == COUNTRY_MSG


async def test_foreign_blocked_by_firewall(env, hass: HomeAssistant) -> None:
    """The firewall sees the forwarded IP and blocks with JSON per R2."""
    events = async_capture_events(hass, EVENT_BLOCKED)
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 403
    assert resp.content_type == "application/json"
    assert await resp.json() == COUNTRY_MSG
    await hass.async_block_till_done()
    assert len(events) == 1
    assert set(events[0].data) == {
        "ip", "country", "path", "method", "rule", "source", "via"
    }
    assert events[0].data == {
        "ip": FOREIGN,
        "country": "US",
        "path": "/api/hafw_test",
        "method": "GET",
        "rule": "country",
        "source": None,
        "via": "direct",
    }
    assert FOREIGN not in await resp.text()


async def test_html_for_non_api_path(env) -> None:
    """Non /api/ and /auth/ paths get the HTML page."""
    resp = await env.get("/lovelace/0", headers=_xff(FOREIGN))
    assert resp.status == 403
    assert resp.content_type == "text/html"
    text = await resp.text()
    assert "Access denied" in text
    assert "Access from your location is not allowed." in text
    assert FOREIGN not in text


async def test_local_forwarded_allowed(env) -> None:
    """A forwarded private address is allowed."""
    resp = await env.get("/api/hafw_test", headers=_xff("192.168.1.10"))
    assert resp.status == 200
    assert await resp.text() == "ok"


async def test_native_ban_wins(env, hass: HomeAssistant) -> None:
    """A natively banned address gets HA's 403 and no firewall event."""
    events = async_capture_events(hass, EVENT_BLOCKED)
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("203.0.113.9"))
    resp = await env.get("/api/hafw_test", headers=_xff("203.0.113.9"))
    assert resp.status == 403
    assert "message" not in (await resp.text())
    await hass.async_block_till_done()
    assert events == []


async def test_supervisor_socket_allowed(env) -> None:
    """Supervisor unix socket requests are allowed."""
    with patch(
        "custom_components.ha_firewall.compat.is_supervisor_unix_socket_request",
        return_value=True,
    ):
        resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200


async def test_login_lock_authorize_html(env) -> None:
    """Foreign allowed-country IP is blocked on /auth/authorize (HTML)."""
    resp = await env.get("/auth/authorize", headers=_xff("203.0.113.7"))
    assert resp.status == 403
    assert resp.content_type == "text/html"
    text = await resp.text()
    assert "Access denied" in text
    assert "Login is only possible from your home network." in text


async def test_login_flow_json(env) -> None:
    """Login flow POST is blocked with JSON."""
    resp = await env.post("/auth/login_flow", json={}, headers=_xff("203.0.113.7"))
    assert resp.status == 403
    assert await resp.json() == LOGIN_MSG


async def test_authorize_local_not_blocked(env) -> None:
    """Local clients (no X-Forwarded-For) are not blocked."""
    resp = await env.get("/auth/authorize")
    assert resp.status != 403 or "Access denied" not in await resp.text()


async def test_trusted_network_not_blocked(env, hass: HomeAssistant) -> None:
    """A trusted network passes the login lock and country filter."""
    hass.data[DOMAIN].settings = FirewallSettings(
        frozenset({"NL"}), (ip_network("203.0.113.0/24"),), 60
    )
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200
    resp = await env.get("/auth/authorize", headers=_xff(FOREIGN))
    assert "Access denied" not in await resp.text()


async def test_unlocked_not_blocked(env, hass: HomeAssistant) -> None:
    """An unlocked IP passes."""

    class Mgr:
        def is_unlocked(self, ip):
            return str(ip) == FOREIGN

    hass.data[UNLOCK_MANAGER_KEY] = Mgr()
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200
    resp = await env.get("/api/hafw_test", headers=_xff("203.0.113.6"))
    assert resp.status == 403


async def test_token_not_blocked_by_login_lock(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """/auth/token from an allowed country is answered by HA itself."""
    await _setup_http(hass)
    assert await async_setup_component(hass, "auth", {})
    hass.data[DOMAIN] = _runtime()
    _enable(hass)
    assert install_hook(hass)
    client = await hass_client_no_auth()
    resp = await client.post(
        "/auth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": "http://example/",
            "refresh_token": "invalid",
        },
        headers=_xff("203.0.113.7"),
    )
    assert resp.status == 400
    assert (await resp.json())["error"] == "invalid_grant"
    resp = await client.post(
        "/auth/login_flow", json={}, headers=_xff("203.0.113.7")
    )
    assert resp.status == 403
    assert await resp.json() == LOGIN_MSG


async def test_country_filter_without_geoip(env, hass: HomeAssistant) -> None:
    """An unloaded database means the country rule is skipped."""
    hass.data[DOMAIN].geoip = FakeGeoIP({}, loaded=False)
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200


async def test_switches_off(env, hass: HomeAssistant) -> None:
    """Rules switched off take effect immediately."""
    hass.data[DOMAIN].country_filter = False
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200
    hass.data[DOMAIN].login_lock = False
    resp = await env.get("/auth/login_flow", headers=_xff(FOREIGN))
    assert resp.status != 403 or "message" not in await resp.json()


async def _raw_request(env, raw: str, method: str = "POST"):
    """Send a request whose encoded path reaches the server unchanged."""
    resp = await env.request(method, URL(raw, encoded=True), headers=_xff(FOREIGN))
    return resp


def _is_firewall_block(body: object) -> bool:
    return body == COUNTRY_MSG


async def test_callback_not_blocked_with_exemption(env, hass: HomeAssistant) -> None:
    """A known callback route from a foreign country reaches routing."""
    events = async_capture_events(hass, EVENT_BLOCKED)
    assert hass.data[DOMAIN].callback_exemption is True
    for raw in ("/api/webhook/abc", "/api/telegram_webhooks_123"):
        resp = await _raw_request(env, raw)
        assert resp.status != 403 or not _is_firewall_block(await resp.json())
        assert resp.status == 404  # no such route registered: past the firewall
    await hass.async_block_till_done()
    assert events == []


async def test_callback_blocked_without_exemption(env, hass: HomeAssistant) -> None:
    events = async_capture_events(hass, EVENT_BLOCKED)
    hass.data[DOMAIN].callback_exemption = False
    resp = await _raw_request(env, "/api/webhook/abc")
    assert resp.status == 403
    assert await resp.json() == COUNTRY_MSG
    await hass.async_block_till_done()
    assert len(events) == 1 and events[0].data["rule"] == "country"


@pytest.mark.parametrize(
    "raw",
    [
        "/api/webhook/a%2Fb",
        "/api/webhook/%2E%2E",
        "/api%2Fwebhook/abc",
        "/api/webhook%2Fabc",
        "/api/telegram_webhooks",
    ],
)
async def test_callback_lookalikes_blocked(env, hass: HomeAssistant, raw: str) -> None:
    """Encoded separators and the bare Telegram literal never get the exemption."""
    events = async_capture_events(hass, EVENT_BLOCKED)
    seen: list[str] = []
    real = hook_module._encoded_separator

    def recording(request):
        seen.append(request.raw_path)  # what the server actually received
        return real(request)

    with patch.object(hook_module, "_encoded_separator", recording):
        resp = await _raw_request(env, raw)
    assert resp.status == 403
    assert await resp.json() == COUNTRY_MSG
    await hass.async_block_till_done()
    assert len(events) == 1 and events[0].data["rule"] == "country"
    assert seen == [raw]  # the encoded form reached the server unchanged


async def test_callback_exemption_keeps_method_filter(env, hass: HomeAssistant) -> None:
    resp = await _raw_request(env, "/api/webhook/abc", method="TRACE")
    assert resp.status == 405


def test_encoded_separator() -> None:
    from custom_components.ha_firewall.hook import _encoded_separator

    def req(raw: str) -> SimpleNamespace:
        return SimpleNamespace(raw_path=raw)

    assert _encoded_separator(req("/api/webhook/a%2fb"))
    assert _encoded_separator(req("/api/webhook/a%5Cb"))
    assert _encoded_separator(req("/api/webhook/%2E%2e"))
    assert not _encoded_separator(req("/api/webhook/abc"))
    assert not _encoded_separator(req("/api/webhook/abc?x=%2F"))
    assert not _encoded_separator(req("/api/webhook/a%20b"))


async def test_runtime_absent_passthrough(env, hass: HomeAssistant) -> None:
    """No state, no enabled entry, or a disabled entry: the request passes."""
    hass.data.pop(DOMAIN)
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200

    hass.data[DOMAIN] = _runtime()
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    del hass.config_entries._entries[entry.entry_id]  # noqa: SLF001
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200

    MockConfigEntry(
        domain=DOMAIN, disabled_by=ConfigEntryDisabler.USER
    ).add_to_hass(hass)
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200


async def test_settings_read_per_request(env, hass: HomeAssistant) -> None:
    """Replacing settings applies from the next request."""
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 403
    hass.data[DOMAIN].settings = FirewallSettings(frozenset({"US"}), (), 60)
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200


def test_settings_frozen() -> None:
    """FirewallSettings is immutable."""
    s = FirewallSettings(frozenset({"NL"}), (), 60)
    with pytest.raises(AttributeError):
        s.unlock_minutes = 5  # type: ignore[misc]


async def test_event_throttling(
    env, hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """Event and log once per (ip, rule) per hour; the counter always counts."""
    caplog.set_level(logging.WARNING)
    events = async_capture_events(hass, EVENT_BLOCKED)
    # Local midday, then +1h1s. Both instants stay on the same local day, so
    # the daily counter does not roll over. Patching the hook clock (rather
    # than the freezer fixture) avoids firing HA's http auto-revert timer.
    base = dt_util.as_utc(dt_util.start_of_local_day() + timedelta(hours=12))
    with patch("custom_components.ha_firewall.hook.dt_util.utcnow", return_value=base):
        for _ in range(2):
            resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
            assert resp.status == 403
    await hass.async_block_till_done()
    assert len(events) == 1
    assert hass.data[DOMAIN].stats.count == 2
    assert sum("Blocked country request" in r.message for r in caplog.records) == 1

    later = base + timedelta(hours=1, seconds=1)
    with patch("custom_components.ha_firewall.hook.dt_util.utcnow", return_value=later):
        await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    await hass.async_block_till_done()
    assert len(events) == 2
    assert hass.data[DOMAIN].stats.count == 3


def test_blockstats_record_and_cap() -> None:
    """record() throttles per key and caps the map at 10,000 keys."""
    stats = BlockStats()
    calls = []
    stats.listeners.append(lambda: calls.append(1))
    now = datetime(2026, 1, 1, 12, tzinfo=UTC)
    assert stats.record("1.1.1.1", "US", "country", "/a", now) is True
    assert stats.record("1.1.1.1", "US", "country", "/b", now) is False
    assert stats.record("1.1.1.1", "US", "login", "/b", now) is True
    assert stats.count == 3
    assert stats.last_path == "/b"
    assert stats.last_rule == "login"
    assert len(calls) == 3
    assert stats.record(
        "1.1.1.1", "US", "country", "/a", now + timedelta(hours=1)
    ) is True

    stats = BlockStats()
    with patch("custom_components.ha_firewall.runtime.BLOCK_EMIT_LIMIT", 100_000):
        for i in range(10_001):
            stats.record(
                f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}", None, "login", "/", now
            )
    assert len(stats.last_logged) == 10_000
    assert ("10.0.0.0", "login") not in stats.last_logged


# --- trust model: forwarded chain and middleware order -----------------------


async def test_private_hop_after_public_blocked(env, hass: HomeAssistant) -> None:
    """XFF `<public>, <private>` is not local: both rules apply (review #1)."""
    for chain in ("8.8.8.8, 10.0.0.1", "203.0.113.7, 192.168.1.10", "8.8.8.8, ::ffff:10.0.0.1"):
        resp = await env.get("/api/hafw_test", headers=_xff(chain))
        assert resp.status == 403, chain
        assert await resp.json() == COUNTRY_MSG
        resp = await env.post("/auth/login_flow", json={}, headers=_xff(chain))
        assert resp.status == 403, chain
        assert await resp.json() == LOGIN_MSG


async def test_local_chain_still_local(env) -> None:
    """A chain of only local addresses (LAN client via a local proxy) stays local."""
    resp = await env.get("/api/hafw_test", headers=_xff("192.168.1.10, 10.0.0.2"))
    assert resp.status == 200


def test_hook_order_ok_after_install(env, hass: HomeAssistant) -> None:
    """In both install timings the firewall runs inside forwarded and ban."""
    assert hook_order_ok(hass) is True


async def test_wrong_order_detected_and_fails_closed(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Firewall outside HA's forwarded middleware: reported, and spoofing fails closed."""
    await _setup_http(hass)
    hass.data[DOMAIN] = _runtime()
    _enable(hass)
    client = await hass_client_no_auth()
    assert install_hook(hass) is True
    app = hass.http.app
    ours, *rest = app._middlewares_handlers
    app._middlewares_handlers = (*rest, ours)  # outermost: before forwarded
    web_app._cached_build_middleware.cache_clear()
    assert hook_order_ok(hass) is False

    # request.remote is now the proxy (127.0.0.1); the chain names the client.
    resp = await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 403
    resp = await client.get("/api/hafw_test", headers=_xff("192.168.1.10"))
    assert resp.status == 200


def test_hook_order_without_forwarded_middleware(hass: HomeAssistant) -> None:
    """An unexpected chain (no forwarded middleware) is reported as not ok."""
    app = web.Application()

    @web.middleware
    async def firewall_middleware(request, handler):
        return await handler(request)

    app.middlewares.append(firewall_middleware)
    with patch.object(hass, "http", SimpleNamespace(app=app), create=True):
        assert hook_order_ok(hass) is False


# --- log/event hygiene -------------------------------------------------------


async def test_blocked_path_sanitized(
    env, hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """Control characters are escaped and the path is bounded (review #7).

    HA's security filter already rejects CR/LF/TAB in the path (400); other
    controls such as ESC, VT or U+2028 do reach the firewall.
    """
    caplog.set_level(logging.WARNING)
    events = async_capture_events(hass, EVENT_BLOCKED)
    resp = await env.get("/api/x%0d%0aFAKE", headers=_xff(FOREIGN))
    assert resp.status == 400  # HA's security filter, before the firewall
    resp = await env.get(
        "/api/x%1b[31m%0bFAKE%E2%80%A8LINE" + "a" * 1000, headers=_xff(FOREIGN)
    )
    assert resp.status == 403
    await hass.async_block_till_done()
    assert len(events) == 1
    path = events[0].data["path"]
    for ch in ("\x1b", "\x0b", "\u2028"):
        assert ch not in path
    assert path.startswith("/api/x\\x1b[31m\\x0bFAKE\\u2028LINE")
    assert len(path) <= 200
    assert path.endswith("...")
    assert hass.data[DOMAIN].stats.last_path == path
    blocked = [r for r in caplog.records if "Blocked country request" in r.message]
    assert len(blocked) == 1
    assert "\x1b" not in blocked[0].getMessage()
    assert "\u2028" not in blocked[0].getMessage()


async def test_global_emission_limit(
    env, hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """Rotating source addresses cannot produce unbounded events/logs (review #6)."""
    caplog.set_level(logging.WARNING)
    events = async_capture_events(hass, EVENT_BLOCKED)
    total = BLOCK_EMIT_LIMIT + 20
    for i in range(total):
        resp = await env.get("/api/hafw_test", headers=_xff(f"203.0.113.{i + 10}"))
        assert resp.status == 403
    await hass.async_block_till_done()
    stats = hass.data[DOMAIN].stats
    assert stats.count == total
    assert len(events) == BLOCK_EMIT_LIMIT
    assert sum("Blocked country request" in r.message for r in caplog.records) == (
        BLOCK_EMIT_LIMIT
    )

    # Next window: a suppressed source is logged again, with a summary line.
    later = dt_util.utcnow() + BLOCK_EMIT_WINDOW
    with patch("custom_components.ha_firewall.hook.dt_util.utcnow", return_value=later):
        resp = await env.get("/api/hafw_test", headers=_xff(f"203.0.113.{total + 9}"))
    assert resp.status == 403
    await hass.async_block_till_done()
    assert len(events) == BLOCK_EMIT_LIMIT + 1
    assert any("20 further blocked requests" in r.message for r in caplog.records)


async def test_unidentified_client_block_record(env, hass: HomeAssistant) -> None:
    """A mixed chain is recorded as unidentified, not as the local hop."""
    events = async_capture_events(hass, EVENT_BLOCKED)
    resp = await env.get("/auth/providers", headers=_xff(f"{FOREIGN}, 10.0.0.1"))
    assert resp.status == 403
    await hass.async_block_till_done()
    assert len(events) == 1
    assert events[0].data["ip"] == "unidentified via 10.0.0.1"
    assert hass.data[DOMAIN].stats.last_ip == "unidentified via 10.0.0.1"


class _Marker:
    """Stand-in for hass_nabucasa's `is_cloud_request` ContextVar."""

    def __init__(self, value: bool) -> None:
        self.value = value

    def get(self) -> bool:
        return self.value


@pytest.mark.parametrize(("marker", "via"), [(True, "remote_ui"), (False, "direct")])
async def test_blocked_event_and_log_carry_via(
    env, hass: HomeAssistant, marker: bool, via: str
) -> None:
    """The Remote UI marker is only displayed: event field and log column."""
    events = async_capture_events(hass, EVENT_BLOCKED)
    rt = hass.data[DOMAIN]
    rt.log_blocked = True
    rt.block_log.start()
    try:
        with patch.object(hook_module, "_is_cloud_request", _Marker(marker)):
            resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    finally:
        thread = rt.block_log.stop()
        if thread is not None:
            thread.join(5)
    assert thread is not None and not thread.is_alive()
    assert resp.status == 403
    assert await resp.json() == COUNTRY_MSG
    await hass.async_block_till_done()
    assert len(events) == 1 and events[0].data["via"] == via
    lines = rt.block_log.path.read_text(encoding="utf-8").splitlines()
    assert lines[-1].endswith(f" country {via} {FOREIGN} US GET /api/hafw_test")


def test_is_remote_ui_request_without_nabucasa() -> None:
    with patch.object(hook_module, "_is_cloud_request", None):
        assert hook_module.is_remote_ui_request() is False
    with patch.object(hook_module, "_is_cloud_request", _Marker(True)):
        assert hook_module.is_remote_ui_request() is True


# --- tripwire and jail -------------------------------------------------------

SCANNER = "34.77.83.204"
DENIED = {"message": "Access denied."}


@pytest.fixture
async def jail_env(hass: HomeAssistant, hass_client_no_auth):
    """Tripwire on; the scanner address is in an allowed country (NL)."""
    await _setup_http(hass)
    rt = _runtime(geoip=FakeGeoIP({SCANNER: "NL"}), tripwire=True)
    hass.data[DOMAIN] = rt
    _enable(hass)
    assert install_hook(hass) is True
    return rt, await hass_client_no_auth()


async def test_first_tripwire_hit_blocks_but_does_not_jail(hass: HomeAssistant, jail_env) -> None:
    rt, client = jail_env
    resp = await client.get("/.env", headers=_xff(SCANNER))
    assert resp.status == 403
    assert "Access denied." in await resp.text()
    assert rt.stats.last_rule == "tripwire"
    assert (await client.get("/api/hafw_test", headers=_xff(SCANNER))).status == 200


async def test_second_hit_jails_and_announces(hass: HomeAssistant, jail_env) -> None:
    rt, client = jail_env
    events = async_capture_events(hass, EVENT_JAILED)
    with patch(
        "custom_components.ha_firewall.hook.persistent_notification.async_create"
    ) as notify:
        await client.get("/.env", headers=_xff(SCANNER))
        await client.get("/.git/HEAD", headers=_xff(SCANNER))
        await hass.async_block_till_done()
    assert len(events) == 1
    data = events[0].data
    assert data["ip"] == SCANNER and data["country"] == "NL"
    assert data["category"] == "vcs" and data["until"] is not None
    notify.assert_called_once()
    assert notify.call_args.args[1] == (
        f"{SCANNER} was jailed after repeated tripwire hits (vcs)."
    )

    resp = await client.get("/api/hafw_test", headers=_xff(SCANNER))
    assert resp.status == 403
    assert await resp.json() == DENIED
    assert rt.stats.last_rule == "jailed"
    # The unlock path stays reachable (no unlock view here: aiohttp's 404).
    assert (
        await client.get("/api/ha_firewall/unlock/abc", headers=_xff(SCANNER))
    ).status != 403


async def test_scoped_ipv6_notification_has_no_scope_text(hass: HomeAssistant, jail_env) -> None:
    """An IPv6 scope id is client-chosen free text: never in the Markdown notification."""
    _rt, client = jail_env
    scoped = "2a01:4f8:1:2::1%[x](y)"
    with patch(
        "custom_components.ha_firewall.hook.persistent_notification.async_create"
    ) as notify:
        for _ in range(2):
            assert (await client.get("/.env", headers=_xff(scoped))).status == 403
    notify.assert_called_once()
    assert notify.call_args.args[1] == (
        "2a01:4f8:1:2::/64 was jailed after repeated tripwire hits (env)."
    )


async def test_jail_days_from_settings(hass: HomeAssistant, jail_env) -> None:
    rt, client = jail_env
    rt.settings = FirewallSettings(frozenset({"NL"}), (), 60, jail_days=0)
    await client.get("/.env", headers=_xff(SCANNER))
    await client.get("/.env", headers=_xff(SCANNER))
    entry = rt.jail.get(ip_address(SCANNER))
    assert entry is not None and entry.until is None


async def test_cross_site_hits_block_but_never_jail(hass: HomeAssistant, jail_env) -> None:
    rt, client = jail_env
    for _ in range(3):
        resp = await client.get(
            "/.env", headers={**_xff(SCANNER), "Sec-Fetch-Site": "cross-site"}
        )
        assert resp.status == 403
    assert rt.jail.contains(ip_address(SCANNER)) is False
    for site in ("none", "same-origin"):
        await client.get("/.env", headers={**_xff(SCANNER), "Sec-Fetch-Site": site})
    assert rt.jail.contains(ip_address(SCANNER)) is True


async def test_foreign_referer_or_origin_never_jails(
    hass: HomeAssistant, jail_env
) -> None:
    """A lure that names another host is refused but not counted."""
    rt, client = jail_env
    for headers in (
        {"Referer": "https://evil.example/lure"},
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
    ):
        for _ in range(3):
            resp = await client.get("/.env", headers={**_xff(SCANNER), **headers})
            assert resp.status == 403
        assert rt.jail.contains(ip_address(SCANNER)) is False
    host = client.host
    await client.get("/.env", headers={**_xff(SCANNER), "Referer": f"http://{host}/"})
    await client.get("/.env", headers={**_xff(SCANNER), "Origin": f"http://{host}"})
    assert rt.jail.contains(ip_address(SCANNER)) is True


async def test_tripwire_off_lets_the_path_through(hass: HomeAssistant, jail_env) -> None:
    rt, client = jail_env
    rt.tripwire = False
    assert (await client.get("/.env", headers=_xff(SCANNER))).status != 403
    rt.jail.hit(ip_address(SCANNER), category="env", country=None, days=30, now=dt_util.utcnow())
    rt.jail.hit(ip_address(SCANNER), category="env", country=None, days=30, now=dt_util.utcnow())
    assert (await client.get("/api/hafw_test", headers=_xff(SCANNER))).status == 200


async def test_failing_hit_never_allows(hass: HomeAssistant, jail_env, caplog) -> None:
    rt, client = jail_env
    with patch.object(rt.jail, "hit", side_effect=RuntimeError("boom")):
        resp = await client.get("/.env", headers=_xff(SCANNER))
    assert resp.status == 403
    assert "recording a tripwire hit failed" in caplog.text


async def test_jail_announcement_respects_the_budget(hass: HomeAssistant, jail_env) -> None:
    rt, client = jail_env
    events = async_capture_events(hass, EVENT_JAILED)
    now = dt_util.utcnow()
    rt.stats.emit_window_start = now
    rt.stats.emit_count = BLOCK_EMIT_LIMIT
    await client.get("/.env", headers=_xff(SCANNER))
    await client.get("/.env", headers=_xff(SCANNER))
    await hass.async_block_till_done()
    assert rt.jail.contains(ip_address(SCANNER)) is True
    assert events == []


# --- threat lists --------------------------------------------------------------

LISTED = "45.155.205.233"


class FakeLists:
    """Duck-typed ThreatLists for the middleware."""

    def __init__(self, listed: dict[str, str]) -> None:
        self.listed = listed

    def lookup_id(self, ip):
        return self.listed.get(str(ip))

    def listed_ids(self, ip):
        found = self.listed.get(str(ip))
        return (found,) if found else ()


@pytest.fixture
async def list_env(hass: HomeAssistant, hass_client_no_auth):
    await _setup_http(hass)
    rt = _runtime(geoip=FakeGeoIP({LISTED: "NL"}), threat=FakeLists({LISTED: "ipsum"}))
    hass.data[DOMAIN] = rt
    _enable(hass)
    assert install_hook(hass) is True
    return rt, await hass_client_no_auth()


async def test_listed_client_gets_generic_403_with_source_event(hass, list_env) -> None:
    rt, client = list_env
    events = async_capture_events(hass, EVENT_BLOCKED)
    resp = await client.get("/api/hafw_test", headers=_xff(LISTED))
    assert resp.status == 403
    assert await resp.json() == {"message": "Access denied."}
    await hass.async_block_till_done()
    assert events[0].data["rule"] == "threat_list"
    assert events[0].data["source"] == "ipsum"
    assert rt.stats.last_rule == "threat_list"


async def test_threat_list_switch_off_allows(hass, list_env) -> None:
    rt, client = list_env
    rt.threat_lists = False
    assert (await client.get("/api/hafw_test", headers=_xff(LISTED))).status == 200


async def test_no_manager_means_no_list_row(hass, list_env) -> None:
    rt, client = list_env
    rt.threat = None
    assert (await client.get("/api/hafw_test", headers=_xff(LISTED))).status == 200


async def test_other_blocks_carry_source_none(hass, list_env) -> None:
    _rt, client = list_env
    events = async_capture_events(hass, EVENT_BLOCKED)
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    await hass.async_block_till_done()
    assert events[0].data["source"] is None

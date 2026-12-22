"""Tests for the HA Firewall TOTP unlock (manager, limiter and view)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from ipaddress import ip_address
import json
import logging
from pathlib import Path
import shutil
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant.components.http.ban import (
    KEY_BAN_MANAGER,
    KEY_FAILED_LOGIN_ATTEMPTS,
)
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
from homeassistant.util.file import WriteError
from pytest_homeassistant.common import MockConfigEntry, async_capture_events
import pyotp
import pytest

from custom_components.ha_firewall.blocklog import BlockLog
from custom_components.ha_firewall.const import (
    DOMAIN,
    EVENT_UNLOCKED,
    LIMIT_ALERT_DAY,
    LIMIT_GLOBAL,
    LIMIT_GLOBAL_DAY,
    LIMIT_GLOBAL_HARD,
    LIMIT_LOCKOUT,
    LIMIT_LOCKOUT_MAX,
    LIMIT_PER_IP,
    LIMIT_PER_IP_DAY,
)
from custom_components.ha_firewall.hook import install_hook
from custom_components.ha_firewall.runtime import FirewallRuntime, FirewallSettings
from custom_components.ha_firewall.unlock import (
    UNLOCK_MAX_BODY_SIZE,
    UNLOCK_MANAGER_KEY,
    UnlockManager,
    UnlockResult,
    UnlockView,
    secret_id,
    verify_totp,
)

SECRET = pyotp.random_base32()
OTHER_SECRET = pyotp.random_base32()
UID = "unlock-id-for-tests-0123456789abcdefghijklmnop"
NOW = 1_795_000_000.0  # fixed time for pure tests
START = "2026-11-29T12:00:10+00:00"
URL = f"/api/ha_firewall/unlock/{UID}"
FOREIGN = "203.0.113.5"


def _code(secret: str, now: float) -> str:
    # pyotp's at(int) goes through naive local time; use the counter directly
    return pyotp.TOTP(secret).generate_otp(int(now // 30))


def _wrong(code: str) -> str:
    return "000000" if code != "000000" else "111111"


def _ip(n: int):
    return ip_address(n + 0x0B000000)


# --- verify_totp / secret_id -------------------------------------------------


def test_verify_totp_window() -> None:
    """Current, -30 s and +30 s accepted; -60 s rejected."""
    counter = int(NOW // 30)
    assert verify_totp(SECRET, _code(SECRET, NOW), NOW, -1) == counter
    assert verify_totp(SECRET, _code(SECRET, NOW - 30), NOW, -1) == counter - 1
    assert verify_totp(SECRET, _code(SECRET, NOW + 30), NOW, -1) == counter + 1
    assert verify_totp(SECRET, _code(SECRET, NOW - 60), NOW, -1) is None
    assert verify_totp(SECRET, _code(SECRET, NOW + 60), NOW, -1) is None


@pytest.mark.parametrize("code", ["12345", "1234567", "12345a", "١٢٣٤٥٦", "", " 12345"])
def test_verify_totp_bad_format(code: str) -> None:
    """Non-digit or wrong-length codes are rejected."""
    assert verify_totp(SECRET, code, NOW, -1) is None


def test_verify_totp_replay() -> None:
    """Counters at or below last_used are rejected."""
    counter = int(NOW // 30)
    code = _code(SECRET, NOW)
    assert verify_totp(SECRET, code, NOW, counter - 1) == counter
    assert verify_totp(SECRET, code, NOW, counter) is None
    assert verify_totp(SECRET, code, NOW, counter + 5) is None


def test_secret_id() -> None:
    """secret_id is 16 hex chars and differs per secret."""
    sid = secret_id(SECRET)
    assert len(sid) == 16
    int(sid, 16)
    assert sid != secret_id(OTHER_SECRET)
    import hashlib

    assert sid == hashlib.sha256(SECRET.encode()).hexdigest()[:16]


# --- manager / limiter -------------------------------------------------------


def _manager(hass: HomeAssistant, secret: str = SECRET, enrolled: int = 0, **kw):
    return UnlockManager(
        hass,
        unlock_id=UID,
        totp_secret=secret,
        enrolled_counter=enrolled,
        minutes_getter=kw.get("minutes_getter", lambda: 60),
        country_getter=lambda _ip: None,
    )


async def test_limiter_per_ip(hass: HomeAssistant) -> None:
    """5 code failures limit one IP only."""
    mgr = _manager(hass)
    ip = ip_address("198.51.100.1")
    for _ in range(LIMIT_PER_IP):
        assert not mgr.limited(ip)
        mgr.record_code_failure(ip)
    assert mgr.limited(ip)
    assert not mgr.limited(ip_address("198.51.100.2"))
    assert not mgr.limited(None)


async def test_limiter_ipv6_per_64(hass: HomeAssistant) -> None:
    """IPv6 sources are bucketed per /64: rotating the interface id does not help."""
    mgr = _manager(hass)
    for n in range(LIMIT_PER_IP):
        mgr.record_code_failure(ip_address(f"2001:db8:1:2::{n + 1:x}"))
    assert mgr.limited(ip_address("2001:db8:1:2::ffff"))
    assert not mgr.limited(ip_address("2001:db8:1:3::1"))


async def test_limiter_soft_global_spares_fresh_sources(hass: HomeAssistant) -> None:
    """After the soft global limit only sources without failures may still try.

    Wrong codes from a few sources must not lock a legitimate user (a fresh
    source with a valid code) out of the emergency unlock.
    """
    mgr = _manager(hass)
    for n in range(LIMIT_GLOBAL):
        mgr.record_code_failure(ip_address(f"198.51.100.{n % 4 + 1}"))
    assert mgr.limited(ip_address("198.51.100.1"))  # dirty source
    fresh = ip_address("192.0.2.99")
    assert not mgr.limited(fresh)
    assert mgr.limited(None)
    now = time.time()
    result, _ = await mgr.async_try_unlock(fresh, _code(SECRET, now))
    assert result is UnlockResult.OK
    # A fresh source that fails becomes dirty: exactly one attempt each.
    other = ip_address("192.0.2.100")
    assert (await mgr.async_try_unlock(other, "000000"))[0] is UnlockResult.INVALID
    assert mgr.limited(other)


async def test_limiter_hard_global(hass: HomeAssistant) -> None:
    """The hard global limit caps the total number of guesses for everyone."""
    mgr = _manager(hass)
    for n in range(LIMIT_GLOBAL_HARD):
        mgr.record_code_failure(_ip(n))
    fresh = ip_address("192.0.2.99")
    assert mgr.limited(fresh)
    result, _ = await mgr.async_try_unlock(fresh, _code(SECRET, time.time()))
    assert result is UnlockResult.LIMITED
    assert not mgr.is_unlocked(fresh)


async def test_soft_limit_alerts_once(hass: HomeAssistant) -> None:
    """Reaching the soft limit creates one notification (no id, no code)."""
    mgr = _manager(hass)
    with patch(
        "custom_components.ha_firewall.unlock.persistent_notification.async_create"
    ) as create:
        for n in range(LIMIT_GLOBAL):
            mgr.record_code_failure(_ip(n))
    create.assert_called_once()
    assert UID not in create.call_args.args[1]
    assert create.call_args.args[3] == "ha_firewall_unlock_attack"


async def test_alert_repeats_on_doubling(hass: HomeAssistant) -> None:
    """The leak notification repeats when the hourly or daily count doubles."""
    mgr = _manager(hass)
    with patch(
        "custom_components.ha_firewall.unlock.persistent_notification.async_create"
    ) as create:
        for n in range(LIMIT_GLOBAL_HARD):
            mgr.record_code_failure(_ip(n))
    assert create.call_count == 2
    assert all(UID not in call.args[1] for call in create.call_args_list)


async def test_limiter_daily_per_source(hass: HomeAssistant, freezer) -> None:
    """Ten failures from one source in a day limit that source after the hour."""
    mgr = _manager(hass)
    ip = ip_address("198.51.100.1")
    for _ in range(LIMIT_PER_IP):
        mgr.record_code_failure(ip)
    assert mgr.limited(ip)
    freezer.tick(timedelta(hours=1, seconds=1))
    assert not mgr.limited(ip)
    for _ in range(LIMIT_PER_IP_DAY - LIMIT_PER_IP):
        mgr.record_code_failure(ip)
        freezer.tick(timedelta(hours=1, seconds=1))
    assert mgr.limited(ip)
    assert not mgr.limited(ip_address("198.51.100.2"))
    freezer.tick(timedelta(hours=24))
    assert not mgr.limited(ip)


async def test_limiter_daily_per_source_ignores_expired(hass: HomeAssistant, freezer) -> None:
    """Failures older than a day do not count, even if another source is older in the map."""
    mgr = _manager(hass)
    owner = ip_address("198.51.100.7")
    for _ in range(LIMIT_PER_IP):
        mgr.record_code_failure(owner)
    freezer.tick(timedelta(hours=23))
    mgr.record_code_failure(ip_address("203.0.113.9"))  # keeps the purge from reaching owner
    freezer.tick(timedelta(minutes=30))
    mgr.record_code_failure(owner)
    freezer.tick(timedelta(hours=6, minutes=30))  # the first five are over a day old
    for _ in range(LIMIT_PER_IP_DAY - LIMIT_PER_IP - 1):
        mgr.record_code_failure(owner)
        freezer.tick(timedelta(hours=1, seconds=1))
    assert not mgr.limited(owner)


async def test_limiter_global_daily_cap(hass: HomeAssistant, freezer) -> None:
    """A steady rate under the hourly hard cap is stopped by the daily cap."""
    mgr = _manager(hass)
    accepted = 0
    for n in range(24 * 18 * 3):  # 18 an hour for three days, a fresh source each
        if not mgr.limited(_ip(n)):
            mgr.record_code_failure(_ip(n))
            accepted += 1
        freezer.tick(timedelta(hours=1) / 18)
    assert accepted <= LIMIT_GLOBAL_DAY * 3 + LIMIT_GLOBAL_DAY


async def test_alert_repeats_daily_under_steady_guessing(hass: HomeAssistant, freezer) -> None:
    """A steady rate keeps raising the leak notification, at least once a day."""
    mgr = _manager(hass)
    days_alerted: set[int] = set()
    start = dt_util.utcnow()
    with patch(
        "custom_components.ha_firewall.unlock.persistent_notification.async_create"
    ) as create:
        for n in range(24 * 4):  # one an hour for four days
            before = create.call_count
            if not mgr.limited(_ip(n)):
                mgr.record_code_failure(_ip(n))
            if create.call_count > before:
                days_alerted.add((dt_util.utcnow() - start).days)
            freezer.tick(timedelta(hours=1))
    assert days_alerted == {0, 1, 2, 3}


async def test_daily_alert(hass: HomeAssistant, freezer) -> None:
    """Ten global failures spread over a day still raise the leak notification."""
    mgr = _manager(hass)
    with patch(
        "custom_components.ha_firewall.unlock.persistent_notification.async_create"
    ) as create:
        for n in range(LIMIT_ALERT_DAY):
            mgr.record_code_failure(_ip(n))
            freezer.tick(timedelta(hours=2))
    create.assert_called()
    assert UID not in create.call_args.args[1]


async def test_lockout_escalates_and_resets(hass: HomeAssistant, freezer) -> None:
    """Hitting the hard cap locks everyone out; repeats double up to 24 h."""
    mgr = _manager(hass)
    for n in range(LIMIT_GLOBAL_HARD):
        mgr.record_code_failure(_ip(n))
    fresh = ip_address("192.0.2.99")
    assert mgr.limited(fresh)
    assert mgr._lockout_span == LIMIT_LOCKOUT
    freezer.tick(LIMIT_LOCKOUT + timedelta(seconds=1))
    assert not mgr.limited(fresh)
    for n in range(LIMIT_GLOBAL_HARD):
        mgr.record_code_failure(_ip(n + 100))
    assert mgr._lockout_span == LIMIT_LOCKOUT * 2
    freezer.tick(LIMIT_LOCKOUT * 2 + timedelta(seconds=1))
    # The lockout is over, but two hard-cap rounds filled the daily cap.
    assert not mgr._locked_out(dt_util.utcnow())
    assert len(mgr._global_day) == LIMIT_GLOBAL_DAY
    assert mgr.limited(fresh)
    freezer.tick(timedelta(hours=24))
    assert not mgr.limited(fresh)
    for n in range(LIMIT_GLOBAL_HARD):
        mgr.record_code_failure(_ip(n + 200))
    assert mgr._lockout_span == LIMIT_LOCKOUT
    # Cap at 24 hours.
    mgr._lockout_span = LIMIT_LOCKOUT_MAX
    mgr._lockout_ended_at = mgr._lockout_until
    mgr._lockout_until = None
    mgr._begin_lockout(dt_util.utcnow())
    assert mgr._lockout_span == LIMIT_LOCKOUT_MAX


async def test_limiter_expiry(hass: HomeAssistant, freezer) -> None:
    """Hourly entries expire after one hour; daily source failures last a day."""
    mgr = _manager(hass)
    ip = ip_address("198.51.100.1")
    for _ in range(LIMIT_GLOBAL_HARD):
        mgr.record_code_failure(ip)
    assert mgr.limited(ip)
    freezer.tick(timedelta(hours=1, seconds=1))
    assert mgr.limited(ip)  # daily per-source cap
    assert mgr._ip_failures
    assert not mgr._global_failures
    freezer.tick(timedelta(hours=24))
    assert not mgr.limited(ip)
    assert not mgr._ip_failures
    assert not mgr._global_day


async def test_limiter_bounded(hass: HomeAssistant) -> None:
    """More than 10,000 tracked IPs evicts the oldest."""
    mgr = _manager(hass)
    for n in range(10_001):
        mgr._record_ip(_ip(n), dt_util.utcnow())
    assert len(mgr._ip_failures) == 10_000
    assert _ip(0) not in mgr._ip_failures
    assert _ip(10_000) in mgr._ip_failures


async def test_enrolled_counter_rejected(hass: HomeAssistant, freezer) -> None:
    """The code that confirmed enrollment cannot be replayed."""
    freezer.move_to(START)
    now = _now()
    counter = int(now // 30)
    mgr = _manager(hass, enrolled=counter)
    await mgr.async_load()
    ip = ip_address("198.51.100.1")
    result, _ = await mgr.async_try_unlock(ip, _code(SECRET, now))
    assert result is UnlockResult.INVALID
    result, _ = await mgr.async_try_unlock(ip, _code(SECRET, now + 30))
    assert result is UnlockResult.OK


async def test_secret_id_property(hass: HomeAssistant) -> None:
    """The manager exposes the secret id."""
    assert _manager(hass).secret_id == secret_id(SECRET)


# --- view tests --------------------------------------------------------------


async def _setup(
    hass: HomeAssistant, *, threshold: int | None = 3, forwarded: bool = True
) -> tuple[FirewallRuntime, UnlockManager]:
    conf: dict = {}
    if threshold is not None:
        conf["login_attempts_threshold"] = threshold
    if forwarded:
        conf.update(use_x_forwarded_for=True, trusted_proxies=["127.0.0.1"])
    assert await async_setup_component(hass, "http", {"http": conf})
    await hass.async_block_till_done()
    rt = FirewallRuntime(
        settings=FirewallSettings(frozenset({"NL"}), (), 60),
        geoip=SimpleNamespace(loaded=False, lookup=lambda _ip: None, close=lambda: None),
        asn_db=SimpleNamespace(loaded=False, lookup=lambda _ip: None, close=lambda: None),
        block_log=BlockLog(Path(hass.config.path("ha_firewall", "blocked.log"))),
    )
    MockConfigEntry(domain=DOMAIN).add_to_hass(hass)
    mgr = UnlockManager(
        hass,
        unlock_id=UID,
        totp_secret=SECRET,
        enrolled_counter=0,
        minutes_getter=lambda: rt.settings.unlock_minutes,
        country_getter=lambda _ip: None,
    )
    await mgr.async_load()
    hass.data[DOMAIN] = rt
    hass.data[UNLOCK_MANAGER_KEY] = mgr
    hass.http.register_view(UnlockView(hass))
    return rt, mgr


def _now() -> float:
    return time.time()


def _failed(hass: HomeAssistant, ip: str = "127.0.0.1") -> int:
    return hass.http.app[KEY_FAILED_LOGIN_ATTEMPTS].get(ip_address(ip), 0)


@pytest.fixture(autouse=True)
def _fixed_time(freezer) -> None:
    freezer.move_to(START)


async def test_wrong_id_404(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Wrong id → 404 like any unknown URL: no native or limiter accounting.

    Counting wrong ids would let anyone without the secret id get a (spoofed)
    address banned or rate-limited.
    """
    rt, mgr = await _setup(hass, threshold=1)
    client = await hass_client_no_auth()
    for _ in range(10):
        resp = await client.get("/api/ha_firewall/unlock/nope")
        assert resp.status == 404
        assert await resp.text() == "404: Not Found"
        resp = await client.post("/api/ha_firewall/unlock/nope", data={"code": "1"})
        assert resp.status == 404
    assert _failed(hass) == 0
    assert not hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
    assert not mgr._ip_failures
    assert (await client.get(URL)).status == 200


async def test_wrong_id_cannot_ban_spoofed_victim(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """Ban poisoning: wrong-id requests with a victim's forwarded IP ban nobody."""
    await _setup(hass, threshold=3)
    client = await hass_client_no_auth()
    victim = {"X-Forwarded-For": "198.51.100.200"}
    for _ in range(10):
        resp = await client.post(
            "/api/ha_firewall/unlock/guess", data={"code": "123456"}, headers=victim
        )
        assert resp.status == 404
    assert not hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
    resp = await client.get(URL, headers=victim)
    assert resp.status == 200


async def test_get_form(hass: HomeAssistant, hass_client_no_auth) -> None:
    """GET with the right id shows the form with hardening headers."""
    await _setup(hass)
    client = await hass_client_no_auth()
    resp = await client.get(URL)
    assert resp.status == 200
    assert resp.content_type == "text/html"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["X-Robots-Tag"] == "noindex"
    text = await resp.text()
    assert 'name="code"' in text
    assert 'inputmode="numeric"' in text
    assert 'autocomplete="one-time-code"' in text
    assert 'pattern="[0-9]{6}"' in text
    assert _failed(hass) == 0


async def test_post_valid_unlocks(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Valid code: grant, notification, event, native counter reset, record."""
    rt, mgr = await _setup(hass)
    storage = Path(hass.config.path(".storage"))
    shutil.rmtree(storage, ignore_errors=True)
    client = await hass_client_no_auth()
    events = async_capture_events(hass, EVENT_UNLOCKED)
    now = _now()
    code = _code(SECRET, now)

    resp = await client.post(URL, data={"code": _wrong(code)})
    assert resp.status == 403
    assert _failed(hass) == 1

    with patch(
        "custom_components.ha_firewall.unlock.persistent_notification.async_create"
    ) as create:
        resp = await client.post(URL, data={"code": code})
    assert resp.status == 200
    assert "Unlocked until" in await resp.text()
    assert mgr.is_unlocked(ip_address("127.0.0.1"))
    assert _failed(hass) == 0
    create.assert_called_once()
    assert create.call_args.args[3] == "ha_firewall_unlock_127_0_0_1"
    assert "127.0.0.1" in create.call_args.args[1]
    await hass.async_block_till_done()
    assert len(events) == 1
    assert events[0].data["ip"] == "127.0.0.1"
    assert events[0].data["country"] is None
    assert "expires_at" in events[0].data

    record = json.loads(Path(storage, "ha_firewall.unlock").read_text())
    assert record == {
        "version": 1,
        "minor_version": 1,
        "key": "ha_firewall.unlock",
        "data": {
            "secret_id": secret_id(SECRET),
            "last_used_counter": int(now // 30),
        },
    }

    # A fresh manager (restart) rejects the used code but accepts the next one.
    fresh = _manager(hass)
    await fresh.async_load()
    ip = ip_address("198.51.100.1")
    assert (await fresh.async_try_unlock(ip, code))[0] is UnlockResult.INVALID
    assert (await fresh.async_try_unlock(ip, _code(SECRET, now + 30)))[0] is (
        UnlockResult.OK
    )

    # A manager with another secret ignores the stored counter.
    other = _manager(hass, secret=OTHER_SECRET)
    await other.async_load()
    assert (await other.async_try_unlock(ip, _code(OTHER_SECRET, now)))[0] is (
        UnlockResult.OK
    )


async def test_replay_403_and_counter(hass: HomeAssistant, hass_client_no_auth) -> None:
    """The same code twice: second is a 403 and counts natively."""
    await _setup(hass)
    client = await hass_client_no_auth()
    code = _code(SECRET, _now())
    assert (await client.post(URL, data={"code": code})).status == 200
    assert _failed(hass) == 0
    resp = await client.post(URL, data={"code": code})
    assert resp.status == 403
    assert "Invalid code." in await resp.text()
    assert _failed(hass) == 1


async def test_ban_at_threshold(hass: HomeAssistant, hass_client_no_auth) -> None:
    """3 native failures add a ban."""
    await _setup(hass, threshold=3)
    client = await hass_client_no_auth()
    code = _wrong(_code(SECRET, _now()))
    with patch(
        "homeassistant.components.http.ban.IpBanManager.async_add_ban",
        new_callable=AsyncMock,
    ) as add_ban:
        for _ in range(2):
            assert (await client.post(URL, data={"code": code})).status == 403
        add_ban.assert_not_called()
        assert (await client.post(URL, data={"code": code})).status == 403
        # Both spellings, so the IPv4-mapped form cannot evade the ban.
        assert [c.args[0] for c in add_ban.await_args_list] == [
            ip_address("127.0.0.1"),
            ip_address("::ffff:127.0.0.1"),
        ]


async def test_limiter_429(hass: HomeAssistant, hass_client_no_auth) -> None:
    """The 6th failure from one client gets 429 (native ban not pre-empting)."""
    await _setup(hass, threshold=10)
    client = await hass_client_no_auth()
    code = _code(SECRET, _now())
    for _ in range(5):
        assert (await client.post(URL, data={"code": _wrong(code)})).status == 403
    resp = await client.post(URL, data={"code": code})
    assert resp.status == 429
    assert "Too many attempts. Try again later." in await resp.text()
    assert not _manager_unlocked(hass)
    # The form is rate-limited as well.
    resp = await client.get(URL)
    assert resp.status == 429
    assert "<form" not in await resp.text()


async def test_concurrent_burst_respects_limit(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A parallel burst of wrong codes gets exactly LIMIT_PER_IP verifications (TOCTOU)."""
    rt, mgr = await _setup(hass, threshold=None)
    client = await hass_client_no_auth()
    code = _wrong(_code(SECRET, _now()))
    # Hold the manager lock so all 50 requests pass the early check and
    # queue up concurrently before the first one is verified.
    await mgr._lock.acquire()
    tasks = [
        asyncio.ensure_future(client.post(URL, data={"code": code}))
        for _ in range(50)
    ]
    for _ in range(10_000):  # the frozen clock makes timed sleeps hang
        await asyncio.sleep(0)
        if len(mgr._lock._waiters or ()) == 50:
            break
    assert len(mgr._lock._waiters) == 50
    mgr._lock.release()
    responses = await asyncio.gather(*tasks)
    statuses = sorted(r.status for r in responses)
    assert statuses.count(403) == LIMIT_PER_IP
    assert statuses.count(429) == 50 - LIMIT_PER_IP
    assert len(mgr._global_failures) == LIMIT_PER_IP


def _manager_unlocked(hass: HomeAssistant) -> bool:
    return hass.data[UNLOCK_MANAGER_KEY].is_unlocked(ip_address("127.0.0.1"))


async def test_grant_expires(hass: HomeAssistant, hass_client_no_auth) -> None:
    """The grant expires after unlock_minutes."""
    rt, mgr = await _setup(hass)
    client = await hass_client_no_auth()
    assert (await client.post(URL, data={"code": _code(SECRET, _now())})).status == 200
    assert _manager_unlocked(hass)
    now = dt_util.utcnow()
    with patch("homeassistant.util.dt.utcnow", return_value=now + timedelta(minutes=59)):
        assert _manager_unlocked(hass)
    with patch("homeassistant.util.dt.utcnow", return_value=now + timedelta(minutes=61)):
        assert not _manager_unlocked(hass)


async def test_minutes_read_at_grant_time(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Changed settings apply to the next grant."""
    rt, mgr = await _setup(hass)
    rt.settings = FirewallSettings(frozenset({"NL"}), (), 5)
    client = await hass_client_no_auth()
    await client.post(URL, data={"code": _code(SECRET, _now())})
    assert mgr._grants[ip_address("127.0.0.1")] == dt_util.utcnow() + timedelta(minutes=5)


@pytest.mark.parametrize(("minutes", "expected"), [(0, 5), (-3, 5), (100_000, 1440)])
async def test_minutes_clamped_at_grant_time(
    hass: HomeAssistant, minutes: int, expected: int
) -> None:
    """Out-of-range durations are clamped when a grant is made."""
    mgr = _manager(hass, minutes_getter=lambda: minutes)
    ip = ip_address("198.51.100.1")
    result, expiry = await mgr.async_try_unlock(ip, _code(SECRET, _now()))
    assert result is UnlockResult.OK
    assert expiry == dt_util.utcnow() + timedelta(minutes=expected)


async def test_clock_set_back_does_not_extend_grant(hass: HomeAssistant) -> None:
    """The grant also ends at its monotonic deadline (wall clock moved back)."""
    mgr = _manager(hass)
    ip = ip_address("198.51.100.1")
    assert (await mgr.async_try_unlock(ip, _code(SECRET, _now())))[0] is UnlockResult.OK
    deadline = mgr._deadlines[ip]
    earlier = dt_util.utcnow() - timedelta(hours=5)
    with patch("homeassistant.util.dt.utcnow", return_value=earlier):
        assert mgr.is_unlocked(ip)
        with patch(
            "custom_components.ha_firewall.unlock.time.monotonic",
            return_value=deadline + 1,
        ):
            assert not mgr.is_unlocked(ip)
    assert ip not in mgr._grants


async def test_notification_failure_keeps_grant(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A failing notification after the committed grant still returns 200."""
    rt, mgr = await _setup(hass)
    client = await hass_client_no_auth()
    with patch(
        "custom_components.ha_firewall.unlock.persistent_notification.async_create",
        side_effect=RuntimeError("boom"),
    ):
        resp = await client.post(URL, data={"code": _code(SECRET, _now())})
    assert resp.status == 200
    assert _manager_unlocked(hass)


async def test_no_logging_of_secrets_and_no_rdns(
    hass: HomeAssistant, hass_client_no_auth, caplog: pytest.LogCaptureFixture
) -> None:
    """No log has the unlock id/path and no reverse DNS lookup happens."""
    await _setup(hass, threshold=3)
    client = await hass_client_no_auth()
    # HA's own request handler logs "Serving <path>" at DEBUG for every view
    # (see report); at INFO and above nothing may contain the id or the path.
    caplog.set_level(logging.INFO)
    code = _code(SECRET, _now())
    with (
        patch("homeassistant.components.http.ban.gethostbyaddr") as ban_rdns,
        patch("socket.gethostbyaddr") as rdns,
        patch(
            "homeassistant.components.http.ban.IpBanManager.async_add_ban",
            new_callable=AsyncMock,
        ),
    ):
        await client.get("/api/ha_firewall/unlock/wrong-id")
        await client.post("/api/ha_firewall/unlock/wrong-id", data={"code": "1"})
        await client.get(URL)
        for _ in range(3):
            await client.post(URL, data={"code": _wrong(code)})
        await client.post(URL, data={"code": code})
    ban_rdns.assert_not_called()
    rdns.assert_not_called()
    for record in caplog.records:
        if record.name == "aiohttp.access":  # aiohttp's own access log, HA-wide
            continue
        message = record.getMessage()
        assert UID not in message
        assert "/api/ha_firewall/unlock" not in message
        assert code not in message
        assert "wrong-id" not in message


async def test_concurrent_same_code(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Two simultaneous POSTs with the same code: exactly one succeeds."""
    await _setup(hass, threshold=10)
    client = await hass_client_no_auth()
    code = _code(SECRET, _now())
    responses = await asyncio.gather(
        client.post(URL, data={"code": code}), client.post(URL, data={"code": code})
    )
    assert sorted(r.status for r in responses) == [200, 403]


async def test_write_failure_503(hass: HomeAssistant, hass_client_no_auth) -> None:
    """A failing record write: 503, no grant, code not consumed."""
    await _setup(hass)
    client = await hass_client_no_auth()
    code = _code(SECRET, _now())
    with patch(
        "custom_components.ha_firewall.unlock.save_json", side_effect=WriteError("x")
    ):
        resp = await client.post(URL, data={"code": code})
    assert resp.status == 503
    assert "Temporarily unavailable." in await resp.text()
    assert not _manager_unlocked(hass)
    assert _failed(hass) == 0
    assert (await client.post(URL, data={"code": code})).status == 200


async def test_stopping_503(hass: HomeAssistant, hass_client_no_auth) -> None:
    """While stopping no grants are issued."""
    await _setup(hass)
    client = await hass_client_no_auth()
    hass.set_state(CoreState.stopping)
    resp = await client.post(URL, data={"code": _code(SECRET, _now())})
    assert resp.status == 503
    assert not _manager_unlocked(hass)


def _pause_write():
    """Patch the write helper so it waits on an event; returns (started, release, ctx)."""
    started = asyncio.Event()
    release = asyncio.Event()
    from custom_components.ha_firewall import unlock as module

    original = module._async_write_record

    async def paused(hass, path, envelope):
        started.set()
        await release.wait()
        await original(hass, path, envelope)

    return started, release, patch.object(module, "_async_write_record", paused)


async def test_stopping_during_write(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Stopping set while the write is paused: 503 and no grant."""
    await _setup(hass)
    client = await hass_client_no_auth()
    started, release, ctx = _pause_write()
    with ctx:
        task = asyncio.ensure_future(
            client.post(URL, data={"code": _code(SECRET, _now())})
        )
        await started.wait()
        hass.set_state(CoreState.stopping)
        release.set()
        resp = await task
    assert resp.status == 503
    assert not _manager_unlocked(hass)


async def test_cancel_during_write_keeps_lock(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A cancelled request cannot release the lock mid-write."""
    rt, mgr = await _setup(hass)
    client = await hass_client_no_auth()
    code = _code(SECRET, _now())
    started, release, ctx = _pause_write()
    with ctx:
        task = asyncio.ensure_future(client.post(URL, data={"code": code}))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        second = asyncio.ensure_future(
            mgr.async_try_unlock(ip_address("198.51.100.1"), code)
        )
        retire = asyncio.ensure_future(mgr.async_retire())
        for _ in range(20):  # the frozen clock makes timed sleeps hang
            await asyncio.sleep(0)
        assert not second.done()
        assert not retire.done()
        release.set()
        result, _ = await second
        await retire
    assert result is UnlockResult.INVALID  # one consumption only
    assert mgr.retired
    assert not _manager_unlocked(hass)
    record = json.loads(Path(hass.config.path(".storage", "ha_firewall.unlock")).read_text())
    assert record["data"]["last_used_counter"] == int(_now() // 30)
    assert (await mgr.async_try_unlock(ip_address("198.51.100.1"), code))[0] is (
        UnlockResult.RETIRED
    )
    resp = await client.post(URL, data={"code": code})
    assert resp.status == 404


@pytest.mark.parametrize("kind", ["garbage", "wrong_shape", "unreadable"])
async def test_unavailable_record(
    hass: HomeAssistant,
    hass_client_no_auth,
    caplog: pytest.LogCaptureFixture,
    kind: str,
) -> None:
    """An unusable record disables unlocking; the firewall keeps blocking."""
    path = Path(hass.config.path(".storage", "ha_firewall.unlock"))
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "garbage":
        path.write_text("{not json")
    elif kind == "wrong_shape":
        path.write_text(json.dumps({"version": 1, "data": []}))
    else:
        path.write_text("{}")
    rt, mgr = await _setup(hass, forwarded=True)
    # _setup already loaded; reload with the condition under test
    mgr2 = UnlockManager(
        hass,
        unlock_id=UID,
        totp_secret=SECRET,
        enrolled_counter=0,
        minutes_getter=lambda: 60,
        country_getter=lambda _ip: None,
    )
    if kind == "unreadable":
        with patch(
            "custom_components.ha_firewall.unlock.load_json",
            side_effect=HomeAssistantError("nope"),
        ):
            await mgr2.async_load()
    else:
        await mgr2.async_load()
    assert mgr2.unavailable
    assert "unlocking is disabled" in caplog.text
    hass.data[UNLOCK_MANAGER_KEY] = mgr2
    install_hook(hass)
    client = await hass_client_no_auth()
    resp = await client.post(
        URL, data={"code": _code(SECRET, _now())}, headers={"X-Forwarded-For": FOREIGN}
    )
    assert resp.status == 503
    resp = await client.post(
        "/auth/login_flow", json={}, headers={"X-Forwarded-For": FOREIGN}
    )
    assert resp.status == 403
    assert (await resp.json())["message"].startswith("Login is only possible")


async def test_missing_record_is_fresh(hass: HomeAssistant) -> None:
    """A missing record file is a fresh start."""
    shutil.rmtree(hass.config.path(".storage"), ignore_errors=True)
    mgr = _manager(hass)
    await mgr.async_load()
    assert not mgr.unavailable


def _envelope(**overrides) -> dict:
    data = {"secret_id": secret_id(SECRET), "last_used_counter": 5}
    data.update(overrides.pop("data", {}))
    return {
        "version": 1,
        "minor_version": 1,
        "key": "ha_firewall.unlock",
        "data": data,
        **overrides,
    }


@pytest.mark.parametrize(
    "content",
    [
        None,  # JSON null is malformed, not "missing"
        _envelope(version=77),
        _envelope(minor_version=-1),
        _envelope(key="something.else"),
        _envelope(data={"last_used_counter": -1}),
        _envelope(data={"last_used_counter": True}),
        _envelope(data={"secret_id": "not-a-secret-id"}),
        [],
    ],
)
async def test_malformed_record_fails_closed(hass: HomeAssistant, content) -> None:
    """Records with a wrong identity, version or counter disable unlocking."""
    path = Path(hass.config.path(".storage", "ha_firewall.unlock"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content))
    mgr = _manager(hass)
    await mgr.async_load()
    assert mgr.unavailable


async def test_valid_record_applies_counter(hass: HomeAssistant) -> None:
    """A valid record of this secret raises the replay floor."""
    path = Path(hass.config.path(".storage", "ha_firewall.unlock"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_envelope(data={"last_used_counter": 10**9})))
    mgr = _manager(hass)
    await mgr.async_load()
    assert not mgr.unavailable
    assert mgr._last_counter == 10**9


async def test_banning_disabled(hass: HomeAssistant, hass_client_no_auth) -> None:
    """Without banning the view works and nothing is counted."""
    await _setup(hass, threshold=None)
    client = await hass_client_no_auth()
    code = _code(SECRET, _now())
    resp = await client.post(URL, data={"code": _wrong(code)})
    assert resp.status == 403
    resp = await client.post(URL, data={"code": code})
    assert resp.status == 200
    assert _manager_unlocked(hass)


async def test_supervisor_not_banned(hass: HomeAssistant, hass_client_no_auth) -> None:
    """The Supervisor IP is never banned."""
    await _setup(hass, threshold=3)
    client = await hass_client_no_auth()
    code = _wrong(_code(SECRET, _now()))
    with (
        patch("custom_components.ha_firewall.unlock.is_hassio", return_value=True),
        patch(
            "custom_components.ha_firewall.unlock.get_supervisor_ip",
            return_value="127.0.0.1",
        ),
        patch(
            "homeassistant.components.http.ban.IpBanManager.async_add_ban",
            new_callable=AsyncMock,
        ) as add_ban,
    ):
        for _ in range(4):
            await client.post(URL, data={"code": code})
        add_ban.assert_not_called()


async def test_mapped_ipv6_banned_natively(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A forwarded IPv4-mapped IPv6 peer is banned and then rejected by HA."""
    await _setup(hass, threshold=3)
    await async_setup_component(hass, "auth", {})
    client = await hass_client_no_auth()
    headers = {"X-Forwarded-For": f"::ffff:{FOREIGN}"}
    code = _wrong(_code(SECRET, _now()))
    for _ in range(3):
        resp = await client.post(URL, data={"code": code}, headers=headers)
        assert resp.status == 403
    assert hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
    resp = await client.get(URL, headers=headers)
    assert resp.status == 403
    assert "Invalid code" not in await resp.text()
    assert "<form" not in await resp.text()
    # the plain IPv4 spelling is banned as well (no evasion by unwrapping)
    resp = await client.get(URL, headers={"X-Forwarded-For": FOREIGN})
    assert resp.status == 403
    # a different client is unaffected
    resp = await client.get(URL, headers={"X-Forwarded-For": "203.0.113.6"})
    assert resp.status == 200


async def test_unidentified_client_404(hass: HomeAssistant) -> None:
    """A request without a usable remote address gets 404 immediately."""
    rt, mgr = await _setup(hass)
    request = MagicMock(remote=None)
    request.post = AsyncMock()
    view = UnlockView(hass)
    for method in (view.get, view.post):
        resp = await method(request, UID)
        assert resp.status == 404
    request.post.assert_not_called()
    assert not mgr._ip_failures
    assert not mgr._global_failures
    assert _failed(hass) == 0


async def test_mixed_chain_unlock_404_no_accounting(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A client the firewall cannot identify cannot unlock (or ban) a local hop."""
    rt, mgr = await _setup(hass, threshold=1)
    client = await hass_client_no_auth()
    mixed = {"X-Forwarded-For": f"{FOREIGN}, 10.0.0.1"}
    assert (await client.get(URL, headers=mixed)).status == 404
    resp = await client.post(
        URL, data={"code": _code(SECRET, _now())}, headers=mixed
    )
    assert resp.status == 404
    assert not mgr._ip_failures
    assert _failed(hass, "10.0.0.1") == 0
    assert not hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
    assert not mgr.is_unlocked(ip_address("10.0.0.1"))


async def test_wrong_id_looks_like_unknown_url(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """A wrong id is indistinguishable from a route that does not exist."""
    await _setup(hass)
    client = await hass_client_no_auth()
    wrong = await client.get("/api/ha_firewall/unlock/nope")
    unknown = await client.get("/api/hafw_does_not_exist")
    assert wrong.status == unknown.status == 404
    assert await wrong.text() == await unknown.text()
    assert wrong.content_type == unknown.content_type


async def test_unlock_body_limit(hass: HomeAssistant, hass_client_no_auth) -> None:
    """The unauthenticated unlock view reads at most 64 KiB."""
    _rt, mgr = await _setup(hass, threshold=1)
    client = await hass_client_no_auth()
    resp = await client.post(URL, data={"code": "1" * (70 * 1024)})
    assert resp.status == 413
    assert not mgr._ip_failures
    assert _failed(hass) == 0


async def test_unlock_body_limit_without_ha_view_support(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """The 64 KiB limit holds even where HA ignores `max_body_size` (2026.10.x).

    `HomeAssistantView.max_body_size` only exists from HA 2026.11; on older
    releases the view must still cap the body itself before parsing it.
    """
    _rt, mgr = await _setup(hass, threshold=1)
    client = await hass_client_no_auth()
    with patch.object(UnlockView, "max_body_size", None):
        resp = await client.post(URL, data={"code": "1" * (70 * 1024)})
    assert resp.status == 413
    assert not mgr._ip_failures
    assert _failed(hass) == 0


# --- compatibility degradation ------------------------------------------------

ACCOUNTING_WARNING = "ban accounting is not usable"


async def test_degraded_failed_attempts_mapping_no_500(
    hass: HomeAssistant, hass_client_no_auth, caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A plain-dict failed-attempts mapping: normal 403, no ban, one log line."""
    from custom_components.ha_firewall import unlock

    monkeypatch.setattr(unlock, "_accounting_warned", False)
    await _setup(hass, threshold=1)
    app = hass.http.app
    del app[KEY_FAILED_LOGIN_ATTEMPTS]
    app[KEY_FAILED_LOGIN_ATTEMPTS] = {}
    client = await hass_client_no_auth()
    code = _wrong(_code(SECRET, _now()))
    for _ in range(2):
        resp = await client.post(URL, data={"code": code})
        assert resp.status == 403
        assert "Invalid code." in await resp.text()
    assert app[KEY_FAILED_LOGIN_ATTEMPTS] == {}
    assert not app[KEY_BAN_MANAGER].ip_bans_lookup
    assert caplog.text.count(ACCOUNTING_WARNING) == 1


async def test_disabled_ban_is_silent(
    hass: HomeAssistant, hass_client_no_auth, caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IP ban disabled (keys resolved) is not a compatibility problem."""
    from custom_components.ha_firewall import unlock

    monkeypatch.setattr(unlock, "_accounting_warned", False)
    await _setup(hass, threshold=None)
    client = await hass_client_no_auth()
    resp = await client.post(URL, data={"code": _wrong(_code(SECRET, _now()))})
    assert resp.status == 403
    assert ACCOUNTING_WARNING not in caplog.text


async def test_degraded_missing_key_no_500(
    hass: HomeAssistant, hass_client_no_auth, caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A renamed key symbol: normal 403, the success path resets nothing, no crash."""
    from custom_components.ha_firewall import compat, unlock

    monkeypatch.setattr(unlock, "_accounting_warned", False)
    await _setup(hass, threshold=1)
    monkeypatch.setattr(compat, "KEY_LOGIN_THRESHOLD", None)
    client = await hass_client_no_auth()
    now = _now()
    resp = await client.post(URL, data={"code": _wrong(_code(SECRET, now))})
    assert resp.status == 403
    assert _failed(hass) == 0
    assert caplog.text.count(ACCOUNTING_WARNING) == 1
    resp = await client.post(URL, data={"code": _code(SECRET, now)})
    assert resp.status == 200


async def test_body_limit_fallback(
    hass: HomeAssistant, hass_client_no_auth, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a usable _client_max_size only known, small, undecoded bodies pass."""
    from custom_components.ha_firewall import compat

    rt, mgr = await _setup(hass)
    monkeypatch.setattr(compat, "body_limit_ok", lambda: False)
    client = await hass_client_no_auth()
    code = _wrong(_code(SECRET, _now()))

    async def chunks():
        yield f"code={code}".encode()

    # Chunked: no Content-Length.
    resp = await client.post(
        URL, data=chunks(), headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert resp.status == 413
    assert "Request too large." in await resp.text()
    # Encoded body with a small Content-Length.
    resp = await client.post(
        URL,
        data=b"x",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Encoding": "gzip",
        },
    )
    assert resp.status == 413
    # Declared too large.
    resp = await client.post(
        URL,
        data=b"code=" + b"1" * (UNLOCK_MAX_BODY_SIZE + 1),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert resp.status == 413
    # None of the rejections counted anything.
    assert not mgr._ip_failures
    assert not mgr._global_failures
    assert _failed(hass) == 0
    # A plain small POST is handled normally (and a wrong code is counted).
    resp = await client.post(URL, data={"code": code})
    assert resp.status == 403
    assert "Invalid code." in await resp.text()
    assert _failed(hass) == 1
    # Identity encoding is accepted too.
    resp = await client.post(
        URL,
        data=b"code=" + code.encode(),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Encoding": " Identity ",
        },
    )
    assert resp.status == 403
    assert "Invalid code." in await resp.text()

"""Tests for the HA Firewall jail."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from unittest.mock import patch

from homeassistant.const import EVENT_HOMEASSISTANT_FINAL_WRITE
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util
import pytest
from pytest_homeassistant.common import async_fire_time_changed

from custom_components.ha_firewall import jail as jail_module
from custom_components.ha_firewall.jail import STORE_KEY, Jail, JailEntry, jail_store

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
V4 = ip_address("34.77.83.204")
V4_OTHER = ip_address("34.140.28.27")
V6 = ip_address("2a01:4f8:1:2::1")
V6_SAME_64 = ip_address("2a01:4f8:1:2::ffff")
V6_OTHER_64 = ip_address("2a01:4f8:1:3::1")


def _jail_it(jail: Jail, ip, *, now: datetime = NOW, days: int = 30, category: str = "env"):
    assert jail.hit(ip, category=category, country="BE", days=days, now=now) is None
    entry = jail.hit(ip, category=category, country="BE", days=days, now=now)
    assert entry is not None
    return entry


def test_one_hit_does_not_jail() -> None:
    jail = Jail()
    assert jail.hit(V4, category="env", country="BE", days=30, now=NOW) is None
    assert jail.contains(V4, NOW) is False


def test_second_hit_within_window_jails() -> None:
    jail = Jail()
    jail.hit(V4, category="env", country="BE", days=30, now=NOW)
    later = NOW + timedelta(minutes=9)
    entry = jail.hit(V4, category="vcs", country="BE", days=30, now=later)
    assert entry == JailEntry(
        since=later, until=later + timedelta(days=30), category="vcs", country="BE"
    )
    assert jail.contains(V4, later) is True
    assert jail.get(V4, later) == entry
    assert jail.contains(V4_OTHER, later) is False


def test_hits_a_window_apart_do_not_jail() -> None:
    jail = Jail()
    jail.hit(V4, category="env", country=None, days=30, now=NOW)
    later = NOW + jail_module.HIT_WINDOW
    assert jail.hit(V4, category="env", country=None, days=30, now=later) is None
    assert jail.contains(V4, later) is False


def test_cross_site_hits_are_not_counted() -> None:
    jail = Jail()
    for _ in range(3):
        assert (
            jail.hit(V4, category="env", country=None, days=30, now=NOW, cross_site=True)
            is None
        )
    assert jail.hit(V4, category="env", country=None, days=30, now=NOW) is None
    assert jail.hit(V4, category="env", country=None, days=30, now=NOW) is not None


def test_ipv6_is_keyed_by_64() -> None:
    jail = Jail()
    jail.hit(V6, category="env", country=None, days=30, now=NOW)
    assert jail.hit(V6_SAME_64, category="env", country=None, days=30, now=NOW)
    assert jail.contains(ip_address("2a01:4f8:1:2::abcd"), NOW) is True
    assert jail.contains(V6_OTHER_64, NOW) is False
    assert [key for key, _ in jail.entries(NOW)] == ["2a01:4f8:1:2::/64"]


def test_scoped_ipv6_addresses_share_one_jail_entry() -> None:
    jail = Jail()
    jail.hit(ip_address("2a01:4f8:1:2::%x"), category="env", country=None, days=30, now=NOW)
    assert jail.hit(ip_address("2a01:4f8:1:2::7%y"), category="env", country=None, days=30, now=NOW)
    assert [key for key, _ in jail.entries(NOW)] == ["2a01:4f8:1:2::/64"]
    assert jail.release(ip_address("2a01:4f8:1:2::%z")) is True
    assert jail.entries(NOW) == []


def test_zero_days_is_permanent() -> None:
    jail = Jail()
    entry = _jail_it(jail, V4, days=0)
    assert entry.until is None
    assert jail.contains(V4, NOW + timedelta(days=4000)) is True


def test_expiry_is_lazy() -> None:
    jail = Jail()
    _jail_it(jail, V4, days=1)
    assert jail.contains(V4, NOW + timedelta(hours=23)) is True
    assert jail.contains(V4, NOW + timedelta(days=1)) is False
    assert jail.entries(NOW + timedelta(days=1)) == []


def test_already_jailed_hit_returns_none() -> None:
    jail = Jail()
    _jail_it(jail, V4)
    assert jail.hit(V4, category="php", country=None, days=30, now=NOW) is None
    assert jail.hit(V4, category="php", country=None, days=30, now=NOW) is None
    assert jail.get(V4, NOW).category == "env"


def test_entry_cap_evicts_oldest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jail_module, "MAX_ENTRIES", 3)
    jail = Jail()
    ips = [ip_address(f"34.77.83.{n}") for n in range(1, 5)]
    for ip in ips:
        _jail_it(jail, ip)
    assert jail.contains(ips[0], NOW) is False
    assert all(jail.contains(ip, NOW) for ip in ips[1:])


def test_counter_cap_evicts_oldest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jail_module, "MAX_COUNTERS", 2)
    jail = Jail()
    a, b, c = (ip_address(f"34.77.83.{n}") for n in (1, 2, 3))
    for ip in (a, b, c):
        jail.hit(ip, category="env", country=None, days=30, now=NOW)
    # a's first hit was evicted: its next hit counts as the first again.
    assert jail.hit(a, category="env", country=None, days=30, now=NOW) is None
    assert jail.hit(c, category="env", country=None, days=30, now=NOW) is not None


def test_peek_is_read_only() -> None:
    jail = Jail()
    entry = _jail_it(jail, V4, days=1)
    assert jail.peek(V4, NOW) == entry
    later = NOW + timedelta(days=2)
    with patch.object(jail, "_changed") as changed:
        assert jail.peek(V4, later) is None
    changed.assert_not_called()
    assert len(jail._entries) == 1  # the expired entry was not removed by peek
    assert jail.peek(V4_OTHER, NOW) is None


def test_release_and_release_all() -> None:
    jail = Jail()
    _jail_it(jail, V4)
    _jail_it(jail, V6)
    assert jail.release(V4) is True
    assert jail.release(V4) is False
    assert jail.contains(V4, NOW) is False
    assert jail.release_all() == 1
    assert jail.entries(NOW) == []


def test_release_also_clears_the_counter() -> None:
    jail = Jail()
    jail.hit(V4, category="env", country=None, days=30, now=NOW)
    jail.release(V4)
    assert jail.hit(V4, category="env", country=None, days=30, now=NOW) is None


def test_purge_drops_expired_entries_and_stale_counters() -> None:
    jail = Jail()
    _jail_it(jail, V4, days=1)
    _jail_it(jail, V6, days=0)
    jail.hit(V4_OTHER, category="env", country=None, days=30, now=NOW)
    later = NOW + timedelta(days=2)
    jail.purge(later)
    assert [key for key, _ in jail.entries(later)] == ["2a01:4f8:1:2::/64"]
    # The stale counter is gone: one more hit does not jail.
    assert jail.hit(V4_OTHER, category="env", country=None, days=30, now=later) is None


# --- persistence -------------------------------------------------------------


def _raw(since: datetime, until: datetime | None, category: str) -> dict:
    return {
        "since": since.isoformat(),
        "until": until.isoformat() if until else None,
        "category": category,
        "country": "BE",
    }


def _seed(hass_storage: dict, entries: dict) -> None:
    hass_storage[STORE_KEY] = {
        "version": 1,
        "minor_version": 1,
        "key": STORE_KEY,
        "data": {"entries": entries},
    }


@pytest.fixture
def after_delay(hass: HomeAssistant, freezer):
    """Advance the (frozen) clock past the 10 s save delay and run the timers.

    Store's delayed write re-checks the loop clock when its timer fires, so
    the clock itself must move; firing timers alone can run the callback
    early and reschedule it.
    """

    async def _run() -> None:
        freezer.tick(timedelta(seconds=11))
        async_fire_time_changed(hass)
        await hass.async_block_till_done()

    return _run


async def test_saves_after_the_delay_and_reloads(
    hass: HomeAssistant, hass_storage, after_delay
) -> None:
    jail = Jail(jail_store(hass))
    await jail.async_load()
    now = dt_util.utcnow()
    _jail_it(jail, V4, now=now)
    _jail_it(jail, V6, now=now, days=0)
    assert STORE_KEY not in hass_storage
    await after_delay()
    saved = hass_storage[STORE_KEY]["data"]["entries"]
    assert saved["34.77.83.204"] == _raw(now, now + timedelta(days=30), "env")
    assert saved["2a01:4f8:1:2::/64"]["until"] is None

    again = Jail(jail_store(hass))
    await again.async_load()
    assert again.get(V4, now) == jail.get(V4, now)
    assert again.contains(V6_SAME_64, now) is True


async def test_no_save_before_load_and_merge_on_load(
    hass: HomeAssistant, hass_storage, after_delay
) -> None:
    now = dt_util.utcnow()
    _seed(
        hass_storage,
        {
            "34.77.83.204": _raw(now, now + timedelta(days=1), "env"),
            "34.140.28.27": _raw(now, now + timedelta(days=30), "vcs"),
            "2a01:4f8:1:2::/64": _raw(now, None, "php"),
        },
    )
    jail = Jail(jail_store(hass))
    _jail_it(jail, V4, now=now, days=30)  # longer than the stored entry
    jail.release(V4_OTHER)  # only stored, released before load
    await after_delay()
    assert "34.140.28.27" in hass_storage[STORE_KEY]["data"]["entries"]  # untouched

    await jail.async_load()
    assert jail.loaded is True
    assert jail.get(V4, now).until == now + timedelta(days=30)  # later until wins
    assert jail.contains(V4_OTHER, now) is False
    assert jail.contains(V6, now) is True
    await after_delay()
    assert set(hass_storage[STORE_KEY]["data"]["entries"]) == {
        "34.77.83.204",
        "2a01:4f8:1:2::/64",
    }


async def test_permanent_stored_entry_wins_the_merge(hass: HomeAssistant, hass_storage) -> None:
    now = dt_util.utcnow()
    _seed(hass_storage, {"34.77.83.204": _raw(now, None, "env")})
    jail = Jail(jail_store(hass))
    _jail_it(jail, V4, now=now, days=30)
    await jail.async_load()
    assert jail.get(V4, now).until is None


async def test_release_all_before_load_drops_stored_entries(hass: HomeAssistant, hass_storage) -> None:
    now = dt_util.utcnow()
    _seed(hass_storage, {"34.140.28.27": _raw(now, None, "vcs")})
    jail = Jail(jail_store(hass))
    jail.release_all()
    _jail_it(jail, V4, now=now)  # added after the release: kept
    await jail.async_load()
    assert [key for key, _ in jail.entries(now)] == ["34.77.83.204"]


async def test_rejailed_after_release_before_load_is_kept(
    hass: HomeAssistant, hass_storage, after_delay
) -> None:
    """A released permanent record never comes back through the merge."""
    now = dt_util.utcnow()
    _seed(hass_storage, {"34.77.83.204": _raw(now, None, "env")})
    jail = Jail(jail_store(hass))
    jail.release(V4)
    _jail_it(jail, V4, now=now, days=5)
    await jail.async_load()
    assert jail.get(V4, now).until == now + timedelta(days=5)
    await after_delay()
    assert hass_storage[STORE_KEY]["data"]["entries"]["34.77.83.204"]["until"] == (
        now + timedelta(days=5)
    ).isoformat()


async def test_invalid_records_are_skipped(hass: HomeAssistant, hass_storage) -> None:
    now = dt_util.utcnow()
    good = _raw(now, None, "env")
    _seed(
        hass_storage,
        {
            "not-an-ip": good,
            "10.0.0.1": good,  # not global
            "2a01:4f8::/48": good,  # not a /64
            "2a01:4f8:1:2::1": good,  # IPv6 keys are /64 networks
            "2a01:4f8:1:3::%x/64": good,  # scoped key (client text)
            "34.140.28.30": {**good, "category": "x[y](z)"},  # not a known category
            "34.140.28.27": {"since": "garbage", "until": None, "category": "env"},
            "34.140.28.28": {**good, "until": "garbage"},
            "34.140.28.29": {**good, "category": 5},
            "34.77.83.204": good,
        },
    )
    jail = Jail(jail_store(hass))
    await jail.async_load()
    assert [key for key, _ in jail.entries(now)] == ["34.77.83.204"]


async def test_bad_envelope_loads_empty(hass: HomeAssistant, hass_storage) -> None:
    hass_storage[STORE_KEY] = {
        "version": 1, "minor_version": 1, "key": STORE_KEY, "data": ["x"],
    }
    jail = Jail(jail_store(hass))
    await jail.async_load()
    assert jail.loaded is True
    assert jail.entries(dt_util.utcnow()) == []


async def test_load_error_keeps_memory_only(
    hass: HomeAssistant, hass_storage, caplog, after_delay
) -> None:
    store = jail_store(hass)
    jail = Jail(store)
    with patch.object(store, "async_load", side_effect=OSError("disk")):
        await jail.async_load()
    assert jail.loaded is True
    _jail_it(jail, V4, now=dt_util.utcnow())
    await after_delay()
    assert STORE_KEY not in hass_storage  # the unreadable file is never overwritten
    assert "could not load the jail (OSError)" in caplog.text


async def test_final_write_flushes_a_pending_save(hass: HomeAssistant, hass_storage) -> None:
    jail = Jail(jail_store(hass))
    await jail.async_load()
    _jail_it(jail, V4, now=dt_util.utcnow())
    hass.bus.async_fire(EVENT_HOMEASSISTANT_FINAL_WRITE)
    await hass.async_block_till_done()
    assert "34.77.83.204" in hass_storage[STORE_KEY]["data"]["entries"]


async def test_async_remove_deletes_the_file_and_memory(
    hass: HomeAssistant, hass_storage, after_delay
) -> None:
    jail = Jail(jail_store(hass))
    await jail.async_load()
    _jail_it(jail, V4, now=dt_util.utcnow())
    await after_delay()
    assert STORE_KEY in hass_storage
    _jail_it(jail, V6, now=dt_util.utcnow())  # pending save
    await jail.async_remove()
    await after_delay()
    assert STORE_KEY not in hass_storage
    assert jail.entries(dt_util.utcnow()) == []

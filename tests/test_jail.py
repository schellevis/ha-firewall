"""Tests for the HA Firewall jail."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from custom_components.ha_firewall import jail as jail_module
from custom_components.ha_firewall.jail import Jail, JailEntry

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

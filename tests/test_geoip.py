"""Tests for the GeoIP database module."""

from __future__ import annotations

import gzip
from ipaddress import ip_address
import json
from pathlib import Path
from unittest.mock import patch

from mmdb_writer import MMDBWriter
import netaddr
import pytest

from custom_components.ha_firewall import geoip
from custom_components.ha_firewall.const import GEOIP_FILE, GEOIP_META, GEOIP_URL
from custom_components.ha_firewall.geoip import GeoIPDatabase

DEFAULT_MAP = {"1.1.1.1/32": "AU", "8.8.8.8/32": "US", "145.97.0.0/16": "NL"}
NEW_MAP = {"1.1.1.1/32": "AU", "8.8.8.8/32": "US", "145.97.0.0/16": "DE"}
URL_NOV = GEOIP_URL.format(year=2026, month=11)
URL_OCT = GEOIP_URL.format(year=2026, month=10)


def build_mmdb(
    path: Path,
    mapping: dict[str, str] | None = None,
    db_type: str = "DBIP-Country-Lite",
) -> bytes:
    """Write an IPv4 MMDB (verified: MMDBWriter(ip_version=4, ...)) and return bytes."""
    writer = MMDBWriter(ip_version=4, database_type=db_type)
    for cidr, code in (mapping or DEFAULT_MAP).items():
        writer.insert_network(netaddr.IPSet([cidr]), {"country": {"iso_code": code}})
    writer.to_db_file(str(path))
    return path.read_bytes()


def make_gz(tmp_path: Path, mapping=None, db_type="DBIP-Country-Lite") -> bytes:
    return gzip.compress(build_mmdb(tmp_path / "_src.mmdb", mapping, db_type))


@pytest.fixture
def gdir(tmp_path: Path) -> Path:
    return tmp_path / "geo"


@pytest.fixture
def db(hass, gdir):
    database = GeoIPDatabase(hass, gdir)
    yield database
    database.close()


def install_old(gdir: Path, month: str = "2026-10") -> bytes:
    gdir.mkdir(parents=True, exist_ok=True)
    data = build_mmdb(gdir / GEOIP_FILE)
    (gdir / GEOIP_META).write_text(json.dumps({"month": month}))
    return data


async def loaded_old(db, gdir, month="2026-10") -> bytes:
    data = install_old(gdir, month)
    assert await db.async_load()
    return data


def assert_old_intact(db, gdir, old_bytes, month="2026-10"):
    assert db.month == month
    assert db.lookup(ip_address("145.97.1.1")) == "NL"
    assert (gdir / GEOIP_FILE).read_bytes() == old_bytes
    assert not list(gdir.glob("*.tmp"))


async def test_load_missing(db):
    assert await db.async_load() is False
    assert db.loaded is False
    assert db.lookup(ip_address("8.8.8.8")) is None


async def test_load_valid(db, gdir):
    install_old(gdir, "2026-11")
    assert await db.async_load() is True
    assert db.loaded
    assert db.lookup(ip_address("8.8.8.8")) == "US"
    assert db.lookup(ip_address("145.97.1.1")) == "NL"
    assert db.lookup(ip_address("203.0.113.1")) is None
    assert db.lookup(ip_address("2001:db8::1")) is None
    assert db.month == "2026-11"


async def test_update_falls_back_to_previous_month(
    hass, db, gdir, tmp_path, aioclient_mock, freezer
):
    freezer.move_to("2026-11-29 12:00:00")
    aioclient_mock.get(URL_NOV, status=404)
    aioclient_mock.get(URL_OCT, content=make_gz(tmp_path))
    assert await db.async_update() is True
    assert db.loaded
    assert db.month == "2026-10"
    assert db.lookup(ip_address("145.97.1.1")) == "NL"
    assert aioclient_mock.call_count == 2
    for call in aioclient_mock.mock_calls:
        assert call[3] == {"User-Agent": "Mozilla/5.0"}
    assert json.loads((gdir / GEOIP_META).read_text())["month"] == "2026-10"


async def test_update_january_previous_month(db, tmp_path, aioclient_mock):
    from datetime import datetime, UTC

    aioclient_mock.get(GEOIP_URL.format(year=2027, month=1), status=404)
    aioclient_mock.get(GEOIP_URL.format(year=2026, month=12), content=make_gz(tmp_path))
    assert await db.async_update(datetime(2027, 1, 5, tzinfo=UTC))
    assert db.month == "2026-12"


async def test_update_same_month_no_http(db, gdir, aioclient_mock, freezer):
    freezer.move_to("2026-11-29 12:00:00")
    await loaded_old(db, gdir, "2026-11")
    assert await db.async_update() is False
    assert aioclient_mock.call_count == 0


@pytest.mark.parametrize(
    "case",
    ["notgzip", "wrongtype", "nosentinel", "compressed", "decompressed", "http500", "truncated", "trailing"],
)
async def test_rejections(hass, db, gdir, tmp_path, aioclient_mock, freezer, case):
    freezer.move_to("2026-11-29 12:00:00")
    old = await loaded_old(db, gdir)
    calls = []
    if case == "notgzip":
        aioclient_mock.get(URL_NOV, content=b"not gzip")
    elif case == "wrongtype":
        aioclient_mock.get(URL_NOV, content=make_gz(tmp_path, db_type="GeoLite2-City"))
    elif case == "nosentinel":
        aioclient_mock.get(
            URL_NOV, content=make_gz(tmp_path, {"8.8.8.8/32": "US", "145.97.0.0/16": "DE"})
        )
    elif case == "compressed":
        aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
        calls.append(patch.object(geoip, "MAX_COMPRESSED_BYTES", 100))
    elif case == "decompressed":
        aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
        calls.append(patch.object(geoip, "MAX_DECOMPRESSED_BYTES", 100))
    elif case == "http500":
        aioclient_mock.get(URL_NOV, status=500)
    elif case == "truncated":
        aioclient_mock.get(URL_NOV, content=make_gz(tmp_path)[:-8])
    elif case == "trailing":
        aioclient_mock.get(URL_NOV, content=make_gz(tmp_path) + b"junk")
    called = []
    db.async_add_listener(lambda: called.append(1))
    for p in calls:
        p.start()
    try:
        assert await db.async_update() is False
    finally:
        for p in calls:
            p.stop()
    assert_old_intact(db, gdir, old)
    assert db.lookup(ip_address("8.8.8.8")) == "US"
    assert called == []


async def test_limit_boundaries_accepted(db, tmp_path, aioclient_mock, freezer):
    freezer.move_to("2026-11-29 12:00:00")
    raw = build_mmdb(tmp_path / "_s.mmdb")
    gz = gzip.compress(raw)
    aioclient_mock.get(URL_NOV, content=gz)
    with (
        patch.object(geoip, "MAX_COMPRESSED_BYTES", len(gz)),
        patch.object(geoip, "MAX_DECOMPRESSED_BYTES", len(raw)),
    ):
        assert await db.async_update() is True
    assert db.month == "2026-11"


async def test_cache_cleared_and_listener_on_swap(
    hass, db, gdir, tmp_path, aioclient_mock, freezer
):
    freezer.move_to("2026-11-29 12:00:00")
    called = []
    db.async_add_listener(lambda: called.append(1))
    await loaded_old(db, gdir)
    assert called == [1]
    assert db.lookup(ip_address("145.97.1.1")) == "NL"
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path, NEW_MAP))
    assert await db.async_update() is True
    assert called == [1, 1]
    assert db.lookup(ip_address("145.97.1.1")) == "DE"
    assert db.month == "2026-11"


async def test_meta_write_failure_retried(
    db, gdir, tmp_path, aioclient_mock, freezer
):
    freezer.move_to("2026-11-29 12:00:00")
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    with patch.object(geoip, "_write_meta", side_effect=OSError("disk")):
        assert await db.async_update() is True
    assert db.loaded
    assert db.month == "2026-11"
    assert not (gdir / GEOIP_META).exists()
    assert aioclient_mock.call_count == 1
    assert await db.async_update() is False
    assert aioclient_mock.call_count == 1
    assert json.loads((gdir / GEOIP_META).read_text())["month"] == "2026-11"


async def test_lru_bounded(db, gdir):
    await loaded_old(db, gdir)
    with patch.object(geoip, "CACHE_SIZE", 3):
        for i in range(10):
            db.lookup(ip_address(f"10.0.0.{i}"))
    assert len(db._cache) == 3


async def test_update_fallback_month_installed_no_redownload(
    db, gdir, aioclient_mock, freezer
):
    """Current month not published and the previous month installed: no download."""
    freezer.move_to("2026-11-29 12:00:00")
    old = await loaded_old(db, gdir, "2026-10")
    aioclient_mock.get(URL_NOV, status=404)
    aioclient_mock.get(URL_OCT, status=500)  # would fail the test if fetched
    assert await db.async_update() is False
    assert aioclient_mock.call_count == 1
    assert_old_intact(db, gdir, old)

"""Tests for the GeoIP database module."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
import gzip
from ipaddress import ip_address
import json
import logging
from pathlib import Path
import threading
import time
from unittest.mock import PropertyMock, patch

from mmdb_writer import MMDBWriter
import maxminddb
import netaddr
import pytest
from pytest_homeassistant.test_util.aiohttp import (
    AiohttpClientMockResponse,
)
from yarl import URL

from custom_components.ha_firewall import geoip
from custom_components.ha_firewall.const import (
    ASN_FILE,
    ASN_META,
    ASN_URL,
    GEOIP_FILE,
    GEOIP_META,
    GEOIP_URL,
)
from custom_components.ha_firewall.geoip import ASN, COUNTRY, GeoIPDatabase
from custom_components.ha_firewall.rules import AsnInfo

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
    assert called == [1]  # the completed attempt notifies; no swap
    assert db.update_attempted is True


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
    assert called == [1, 1, 1]  # swap + completed attempt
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


# --- ASN kind --------------------------------------------------------------

ASN_MAP = {
    "1.1.1.1/32": (13335, "Cloudflare, Inc."),
    "8.8.8.8/32": (15169, "Google LLC"),
    "145.53.0.0/16": (1136, "KPN B.V."),
}
ASN_NOV = ASN_URL.format(year=2026, month=11)
ASN_DEC = ASN_URL.format(year=2026, month=12)
URL_DEC = GEOIP_URL.format(year=2026, month=12)
NOV = datetime(2026, 11, 29, 12, tzinfo=UTC)
DEC = datetime(2026, 12, 2, 12, tzinfo=UTC)
WAIT = 10  # seconds; upper bound for thread synchronisation in tests


def build_asn_mmdb(
    path: Path,
    mapping: dict[str, tuple[object, str]] | None = None,
    db_type: str = "DBIP-ASN-Lite (compat=GeoLite2-ASN)",
) -> bytes:
    writer = MMDBWriter(ip_version=4, database_type=db_type)
    for cidr, (number, org) in (mapping or ASN_MAP).items():
        writer.insert_network(
            netaddr.IPSet([cidr]),
            {
                "autonomous_system_number": number,
                "autonomous_system_organization": org,
            },
        )
    writer.to_db_file(str(path))
    return path.read_bytes()


def make_asn_gz(tmp_path: Path, mapping=None, db_type=None) -> bytes:
    kwargs = {} if db_type is None else {"db_type": db_type}
    return gzip.compress(build_asn_mmdb(tmp_path / "_asn.mmdb", mapping, **kwargs))


@pytest.fixture
def asn_db(hass, gdir):
    database = GeoIPDatabase(hass, gdir, ASN)
    yield database
    database.close()


def is_closed(reader) -> bool:
    return reader.closed


async def test_asn_install_and_lookup(asn_db, gdir, tmp_path, aioclient_mock):
    aioclient_mock.get(ASN_NOV, content=make_asn_gz(tmp_path))
    assert await asn_db.async_update(NOV) is True
    assert asn_db.loaded
    assert asn_db.month == "2026-11"
    assert asn_db.lookup(ip_address("145.53.1.1")) == AsnInfo(1136, "KPN B.V.")
    assert asn_db.lookup(ip_address("1.1.1.1")) == AsnInfo(13335, "Cloudflare, Inc.")
    assert asn_db.lookup(ip_address("203.0.113.1")) is None
    assert asn_db.lookup(ip_address("2001:db8::1")) is None
    assert aioclient_mock.call_count == 1
    assert aioclient_mock.mock_calls[0][3] == {"User-Agent": "Mozilla/5.0"}
    assert (gdir / ASN_FILE).is_file()
    assert json.loads((gdir / ASN_META).read_text())["month"] == "2026-11"
    assert not (gdir / GEOIP_FILE).exists()
    assert not (gdir / GEOIP_META).exists()


async def test_asn_org_not_str_kept_as_none(asn_db, tmp_path, aioclient_mock):
    mapping = dict(ASN_MAP)
    aioclient_mock.get(ASN_NOV, content=make_asn_gz(tmp_path, mapping))
    assert await asn_db.async_update(NOV)
    assert geoip._extract_asn({"autonomous_system_number": 5}) == AsnInfo(5, None)
    assert geoip._extract_asn(
        {"autonomous_system_number": 5, "autonomous_system_organization": 7}
    ) == AsnInfo(5, None)
    for bad in (None, [], "x", {"autonomous_system_number": 5.0}):
        assert geoip._extract_asn(bad) is None


async def test_asn_kind_rejects_country_file(asn_db, gdir, tmp_path, aioclient_mock):
    aioclient_mock.get(ASN_NOV, content=make_gz(tmp_path))
    assert await asn_db.async_update(NOV) is False
    assert asn_db.loaded is False
    assert not (gdir / ASN_FILE).exists()
    assert not list(gdir.glob("*.tmp"))


async def test_country_kind_rejects_asn_file(db, gdir, tmp_path, aioclient_mock):
    aioclient_mock.get(URL_NOV, content=make_asn_gz(tmp_path))
    assert await db.async_update(NOV) is False
    assert db.loaded is False
    assert not (gdir / GEOIP_FILE).exists()


@pytest.mark.parametrize("bad", ["13335", True])
async def test_asn_sentinel_number_must_be_int(
    asn_db, gdir, tmp_path, aioclient_mock, bad
):
    mapping = dict(ASN_MAP)
    mapping["1.1.1.1/32"] = (bad, "Cloudflare, Inc.")
    aioclient_mock.get(ASN_NOV, content=make_asn_gz(tmp_path, mapping))
    assert await asn_db.async_update(NOV) is False
    assert asn_db.loaded is False
    assert not (gdir / ASN_FILE).exists()


async def test_asn_sentinel_number_missing_rejected(
    asn_db, gdir, tmp_path, aioclient_mock
):
    """A sentinel record with only an organization (no number key) is rejected."""
    path = tmp_path / "_asn_missing.mmdb"
    writer = MMDBWriter(
        ip_version=4, database_type="DBIP-ASN-Lite (compat=GeoLite2-ASN)"
    )
    for cidr, (number, org) in ASN_MAP.items():
        record: dict[str, object] = {"autonomous_system_organization": org}
        if cidr != "1.1.1.1/32":
            record["autonomous_system_number"] = number
        writer.insert_network(netaddr.IPSet([cidr]), record)
    writer.to_db_file(str(path))
    aioclient_mock.get(ASN_NOV, content=gzip.compress(path.read_bytes()))
    assert await asn_db.async_update(NOV) is False
    assert aioclient_mock.call_count == 1
    assert asn_db.loaded is False
    assert asn_db.month is None
    assert not (gdir / ASN_FILE).exists()
    assert not (gdir / ASN_META).exists()
    assert not list(gdir.glob("*.tmp"))


async def test_asn_wrong_type_marker_rejected(asn_db, tmp_path, aioclient_mock):
    aioclient_mock.get(ASN_NOV, content=make_asn_gz(tmp_path, db_type="GeoLite2-City"))
    assert await asn_db.async_update(NOV) is False


async def test_country_and_asn_share_directory(
    hass, db, asn_db, gdir, tmp_path, aioclient_mock
):
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    aioclient_mock.get(ASN_NOV, content=make_asn_gz(tmp_path))
    assert await db.async_update(NOV) is True
    assert await asn_db.async_update(NOV) is True
    assert db.loaded and asn_db.loaded
    assert db.lookup(ip_address("145.97.1.1")) == "NL"
    assert asn_db.lookup(ip_address("145.53.1.1")) == AsnInfo(1136, "KPN B.V.")
    names = sorted(p.name for p in gdir.iterdir())
    assert names == sorted([GEOIP_FILE, GEOIP_META, ASN_FILE, ASN_META])
    assert GEOIP_FILE == "dbip-country-lite.mmdb" and GEOIP_META == "meta.json"
    assert ASN_FILE == "dbip-asn-lite.mmdb" and ASN_META == "asn-meta.json"
    # Fresh objects load their own files from disk.
    db2 = GeoIPDatabase(hass, gdir)
    asn2 = GeoIPDatabase(hass, gdir, ASN)
    try:
        assert await db2.async_load() and await asn2.async_load()
        assert db2.lookup(ip_address("8.8.8.8")) == "US"
        assert asn2.lookup(ip_address("8.8.8.8")) == AsnInfo(15169, "Google LLC")
        assert db2.month == asn2.month == "2026-11"
    finally:
        db2.close()
        asn2.close()


def test_kinds():
    assert COUNTRY.file == GEOIP_FILE and COUNTRY.url == GEOIP_URL
    assert ASN.file == ASN_FILE and ASN.meta == ASN_META and ASN.url == ASN_URL
    assert COUNTRY.label == "GeoIP" and ASN.label == "ASN"


# --- lifecycle: lock, generation, ownership ---------------------------------


class Gate:
    """Wrap a module-level executor function so it blocks until released."""

    def __init__(self, func):
        self.func = func
        self.started = threading.Event()
        self.release = threading.Event()
        self.results: list = []
        self.spans: list[tuple[float, float]] = []
        self.block = True

    def __call__(self, *args):
        start = time.monotonic()
        self.started.set()
        if self.block:
            assert self.release.wait(WAIT)
        try:
            result = self.func(*args)
            self.results.append(result)
            return result
        finally:
            self.spans.append((start, time.monotonic()))


async def wait_started(hass, gate: Gate) -> None:
    assert await hass.async_add_executor_job(gate.started.wait, WAIT)


async def test_concurrent_updates_download_once(db, tmp_path, aioclient_mock):
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    results = await asyncio.gather(db.async_update(NOV), db.async_update(NOV))
    assert sorted(results) == [False, True]
    assert aioclient_mock.call_count == 1
    assert db.month == "2026-11"


async def test_close_during_install(hass, db, gdir, tmp_path, aioclient_mock):
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    called = []
    db.async_add_listener(lambda: called.append(1))
    gate = Gate(geoip._install)
    with patch.object(geoip, "_install", gate):
        task = asyncio.create_task(db.async_update(NOV))
        await wait_started(hass, gate)
        db.close()
        assert called == [1]
        gate.release.set()
        assert await task is False
    assert db.loaded is False
    assert len(gate.results) == 1
    assert is_closed(gate.results[0][0])
    assert called == [1]  # no swap notification
    # A call made after close() works normally again.
    assert await db.async_load() is True
    assert db.loaded is True
    assert db.lookup(ip_address("145.97.1.1")) == "NL"


async def test_close_during_load(hass, db, gdir):
    install_old(gdir)
    gate = Gate(geoip._load_existing)
    with patch.object(geoip, "_load_existing", gate):
        task = asyncio.create_task(db.async_load())
        await wait_started(hass, gate)
        db.close()
        gate.release.set()
        assert await task is False
    assert db.loaded is False
    assert is_closed(gate.results[0][0])
    assert await db.async_load() is True
    assert db.loaded is True


async def test_queued_update_skipped_after_close(
    hass, db, tmp_path, aioclient_mock
):
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    gate = Gate(geoip._install)
    with patch.object(geoip, "_install", gate):
        first = asyncio.create_task(db.async_update(NOV))
        await wait_started(hass, gate)
        second = asyncio.create_task(db.async_update(DEC))
        await asyncio.sleep(0)
        db.close()
        gate.release.set()
        assert await first is False
        assert await second is False
    assert aioclient_mock.call_count == 1
    assert db.loaded is False
    assert len(gate.results) == 1


async def test_no_fallback_request_after_close(hass, db, aioclient_mock):
    gate = asyncio.Event()
    entered = asyncio.Event()

    async def slow_404(method, url, data):
        entered.set()
        await gate.wait()
        return AiohttpClientMockResponse(method, url, status=404)

    aioclient_mock.get(URL_NOV, side_effect=slow_404)
    aioclient_mock.get(URL_OCT, status=500)  # must never be requested
    task = asyncio.create_task(db.async_update(NOV))
    await entered.wait()
    db.close()
    gate.set()
    assert await task is False
    assert aioclient_mock.call_count == 1
    assert all(str(call[1]) == URL_NOV for call in aioclient_mock.mock_calls)


async def test_caller_cancellation_does_not_cancel_work(
    hass, db, tmp_path, aioclient_mock
):
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    aioclient_mock.get(URL_DEC, content=make_gz(tmp_path, NEW_MAP))
    gate = Gate(geoip._install)
    with patch.object(geoip, "_install", gate):
        nov = asyncio.create_task(db.async_update(NOV))
        await wait_started(hass, gate)
        nov.cancel()
        dec = asyncio.create_task(db.async_update(DEC))
        with pytest.raises(asyncio.CancelledError):
            await nov
        gate.release.set()
        assert await dec is True
        await hass.async_block_till_done()
    assert len(gate.spans) == 2
    (nov_start, nov_end), (dec_start, _dec_end) = gate.spans
    assert dec_start >= nov_end
    assert db.month == "2026-12"
    assert db.lookup(ip_address("145.97.1.1")) == "DE"
    readers = [result[0] for result in gate.results]
    assert len(readers) == 2
    assert readers[1] is db._reader
    assert is_closed(readers[0])
    assert not is_closed(readers[1])


async def test_lookup_corrupt_record_is_unknown(db, gdir, caplog):
    """A record that fails to decode is 'unknown', never an exception."""
    await loaded_old(db, gdir)
    reader = db._reader

    class Broken:
        def get(self, _key):
            raise maxminddb.InvalidDatabaseError("corrupt")

        def close(self):
            reader.close()

    db._reader = Broken()
    with caplog.at_level(logging.WARNING):
        assert db.lookup(ip_address("145.97.1.1")) is None
        assert db.lookup(ip_address("145.97.1.2")) is None
    assert sum("corrupt" in r.getMessage() for r in caplog.records) == 1


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        # preservation cases (already correct before the change)
        ("nl", "NL"), ("US", "US"),
        # RED cases (returned unvalidated before the change)
        ("**x**", None), ("NLD", None), ("N", None), ("", None), ("ÄÖ", None),
    ],
)
def test_extract_country_validates_code(code, expected):
    assert geoip._extract_country({"country": {"iso_code": code}}) == expected


async def test_download_rejects_non_https_final_url(
    db, tmp_path, aioclient_mock, freezer
):
    """A redirect that ends on plain HTTP is rejected; nothing is installed."""
    freezer.move_to("2026-11-29 12:00:00")
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    with patch(
        "pytest_homeassistant.test_util.aiohttp.AiohttpClientMockResponse.url",
        new_callable=PropertyMock,
        return_value=URL("http://download.db-ip.com/free/x.mmdb.gz"),
    ):
        assert await db.async_update() is False
    assert not db.loaded


# --- update_attempted (Repairs grace) -----------------------------------------


async def test_update_attempted_after_completed_attempts(
    db, tmp_path, aioclient_mock, freezer
):
    freezer.move_to("2026-11-29 12:00:00")
    called = []
    db.async_add_listener(lambda: called.append(db.update_attempted))
    assert db.update_attempted is False
    aioclient_mock.get(URL_NOV, status=500)
    assert await db.async_update() is False
    assert db.update_attempted is True
    assert called == [True]  # listeners re-evaluate after a failed attempt
    # A later successful update keeps the flag.
    aioclient_mock.clear_requests()
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    assert await db.async_update() is True
    assert db.update_attempted is True


async def test_update_attempted_when_attempt_raises(db, freezer):
    freezer.move_to("2026-11-29 12:00:00")
    with patch.object(db, "_update_locked", side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError):
            await db.async_update()
    assert db.update_attempted is True


async def test_update_attempted_not_set_when_stale(
    hass, db, tmp_path, aioclient_mock, freezer
):
    freezer.move_to("2026-11-29 12:00:00")
    aioclient_mock.get(URL_NOV, content=make_gz(tmp_path))
    called = []
    db.async_add_listener(lambda: called.append(1))
    gate = Gate(geoip._install)
    with patch.object(geoip, "_install", gate):
        task = asyncio.create_task(db.async_update(NOV))
        await wait_started(hass, gate)
        db.close()
        called.clear()
        gate.release.set()
        assert await task is False
    assert db.update_attempted is False
    assert called == []


async def test_close_resets_update_attempted(db, aioclient_mock, freezer):
    freezer.move_to("2026-11-29 12:00:00")
    aioclient_mock.get(URL_NOV, status=500)
    await db.async_update()
    assert db.update_attempted is True
    db.close()
    assert db.update_attempted is False

"""Tests for the HA Firewall threat-intel lists."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path
import time
from unittest.mock import AsyncMock, PropertyMock, patch

import pytest
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMockResponse

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.util import dt as dt_util

from custom_components.ha_firewall import threatlists as tl
from custom_components.ha_firewall.threatlists import (
    CATALOGUE,
    EMPTY_INDEX,
    STORE_KEY,
    Fetch,
    FetchError,
    Parsed,
    ThreatLists,
    ThreatIndex,
    change_share,
    check_parsed,
    clamp_ipsum_score,
    clean_selection,
    digest,
    fetch,
    ids_in,
    looks_like_html,
    parse_list,
    threat_store,
)


def _hosts(n: int, start: str = "45.0.0.0") -> list[str]:
    base = int(ip_address(start))
    return [str(ip_address(base + i)) for i in range(n)]


def test_catalogue() -> None:
    assert list(CATALOGUE) == ["abuseipdb", "blocklist_de", "ipsum"]
    bits = [spec.bit for spec in CATALOGUE.values()]
    assert len(set(bits)) == 3 and all(b & (b - 1) == 0 for b in bits)
    assert CATALOGUE["abuseipdb"].keyed and CATALOGUE["abuseipdb"].door_safe
    assert not CATALOGUE["blocklist_de"].keyed and not CATALOGUE["ipsum"].door_safe
    for spec in CATALOGUE.values():
        assert spec.url.startswith("https://")


def test_parse_hosts_counts_distinct_global_and_rejects_networks() -> None:
    text = "\n".join(
        [
            "# comment",
            "",
            "45.155.205.233",
            "45.155.205.233",  # duplicate
            "2a01:4f8:1:2::1",
            "::ffff:45.155.205.234",  # mapped -> IPv4
            "10.0.0.1",  # not global: dropped, not invalid
            "203.0.113.5",  # documentation range: dropped
            "45.155.205.0/24",  # network: invalid
            "not-an-ip",  # invalid
            "2a01:4f8::1%eth0",  # scope id: invalid
        ]
    )
    parsed = parse_list("blocklist_de", text)
    assert parsed.v4 == frozenset(
        {int(ip_address("45.155.205.233")), int(ip_address("45.155.205.234"))}
    )
    assert parsed.v6 == frozenset({int(ip_address("2a01:4f8:1:2::1"))})
    assert parsed.total == 3
    assert parsed.invalid == 3
    assert parsed.lines == 9  # non-empty, non-comment lines
    assert parsed.size == 3


def test_parse_ipsum_filters_by_score_but_counts_all() -> None:
    text = "# IPsum\n45.0.0.1\t1\n45.0.0.2\t2\n45.0.0.3\t5\n45.0.0.4\tx\n45.0.0.5\n"
    parsed = parse_list("ipsum", text, ipsum_min_score=2)
    assert parsed.v4 == frozenset({int(ip_address("45.0.0.2")), int(ip_address("45.0.0.3"))})
    assert parsed.total == 3  # all valid scored lines, before the filter
    assert parsed.invalid == 2  # bad score, missing score
    assert parse_list("ipsum", text, ipsum_min_score=1).size == 3


def test_looks_like_html() -> None:
    assert looks_like_html("  <!DOCTYPE html><html>…")
    assert looks_like_html("<HTML><body>blocked</body>")
    assert not looks_like_html("45.0.0.1\n45.0.0.2\n")


def test_check_parsed() -> None:
    spec = CATALOGUE["blocklist_de"]
    ok = parse_list("blocklist_de", "\n".join(_hosts(1500)))
    assert check_parsed(ok, spec) is None
    few = parse_list("blocklist_de", "\n".join(_hosts(999)))
    assert check_parsed(few, spec) == "too few entries"
    bad = parse_list("blocklist_de", "\n".join(_hosts(1500) + ["x"] * 20))
    assert check_parsed(bad, spec) == "too many invalid lines"
    assert check_parsed(Parsed(frozenset(), frozenset(), 500_001, 0, 500_001), spec) == (
        "too many entries"
    )


def test_change_share_and_digest() -> None:
    a = parse_list("blocklist_de", "\n".join(_hosts(1000)))
    b = parse_list("blocklist_de", "\n".join(_hosts(1000, "45.0.1.244")))  # 500 shared
    assert change_share(None, a) == 0.0
    assert change_share(a, a) == 0.0
    assert change_share(a, b) == pytest.approx(1.0)  # 1000 changed / 1000 previous
    assert digest(a) == digest(parse_list("blocklist_de", "\n".join(reversed(_hosts(1000)))))
    assert digest(a) != digest(b)


def test_index_masks_and_ids() -> None:
    v4 = int(ip_address("45.155.205.233"))
    parsed = {
        "blocklist_de": Parsed(frozenset({v4}), frozenset(), 1, 0, 1),
        "ipsum": Parsed(
            frozenset({v4}), frozenset({int(ip_address("2a01:4f8:1:2::1"))}), 2, 0, 2
        ),
    }
    index = ThreatIndex.build(parsed)
    mask = index.lookup(ip_address("45.155.205.233"))
    assert ids_in(mask) == ("blocklist_de", "ipsum")
    assert ids_in(index.lookup(ip_address("2a01:4f8:1:2::1"))) == ("ipsum",)
    assert index.lookup(ip_address("45.155.205.234")) == 0
    assert EMPTY_INDEX.lookup(ip_address("45.155.205.233")) == 0
    assert ids_in(0) == ()


def test_clean_selection_and_score() -> None:
    assert clean_selection(["ipsum", "nope", "abuseipdb", "ipsum"]) == frozenset(
        {"ipsum", "abuseipdb"}
    )
    assert clean_selection("ipsum") == frozenset()
    assert clean_selection(None) == frozenset()
    assert clamp_ipsum_score(0) == 1 and clamp_ipsum_score(9) == 8
    assert clamp_ipsum_score(3.0) == 3 and clamp_ipsum_score("2") == 2
    for bad in (True, None, "x"):
        with pytest.raises(ValueError):
            clamp_ipsum_score(bad)


# --- downloads -----------------------------------------------------------------

KEY = "test-key-0123456789"
BL_URL = CATALOGUE["blocklist_de"].url
IPSUM_URL = CATALOGUE["ipsum"].url
ABUSE_URL = CATALOGUE["abuseipdb"].url
LISTED = "45.0.0.7"


def _body(n: int = 1500, start: str = "45.0.0.0") -> str:
    return "\n".join(_hosts(n, start)) + "\n"


def _ipsum_body(n: int = 1500) -> str:
    return "".join(f"{h}\t{2 if i % 2 else 1}\n" for i, h in enumerate(_hosts(n)))


async def test_fetch_sends_generic_agent_and_conditional_headers(hass, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": 'W/"1"', "Last-Modified": "x"})
    result = await fetch(
        async_get_clientsession(hass), CATALOGUE["blocklist_de"], etag='W/"0"', last_modified="y"
    )
    assert result.status == 200 and result.etag == 'W/"1"' and result.last_modified == "x"
    _method, _url, _data, headers = aioclient_mock.mock_calls[0]
    assert headers["User-Agent"] == "Mozilla/5.0"
    assert headers["If-None-Match"] == 'W/"0"' and headers["If-Modified-Since"] == "y"
    assert "Key" not in headers


async def test_fetch_redirects_only_within_the_source_host(hass, aioclient_mock) -> None:
    session = async_get_clientsession(hass)
    same = "https://lists.blocklist.de/lists/all-new.txt"
    aioclient_mock.get(BL_URL, status=302, headers={"Location": same})
    aioclient_mock.get(same, text=_body())
    paced = []

    async def pace() -> None:
        paced.append(1)

    assert (await fetch(session, CATALOGUE["blocklist_de"], pace=pace)).status == 200
    assert len(paced) == 2  # every hop is paced
    for target in ("https://mirror.example/all.txt", "http://lists.blocklist.de/lists/all.txt"):
        aioclient_mock.clear_requests()
        aioclient_mock.get(BL_URL, status=302, headers={"Location": target})
        aioclient_mock.get(target, text=_body())
        with pytest.raises(FetchError):
            await fetch(session, CATALOGUE["blocklist_de"])
        assert [str(url) for _m, url, _d, _h in aioclient_mock.mock_calls] == [BL_URL]


async def test_fetch_too_many_redirects(hass, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=301, headers={"Location": BL_URL})
    with pytest.raises(FetchError, match="redirects"):
        await fetch(async_get_clientsession(hass), CATALOGUE["blocklist_de"])


async def test_fetch_abuseipdb_key_header_and_no_redirect(hass, aioclient_mock) -> None:
    session = async_get_clientsession(hass)
    aioclient_mock.get(ABUSE_URL, status=302, headers={"Location": ABUSE_URL + "?x=1"})
    with pytest.raises(FetchError) as err:
        await fetch(session, CATALOGUE["abuseipdb"], key=KEY)
    assert KEY not in str(err.value)
    assert len(aioclient_mock.mock_calls) == 1
    _m, _u, _d, headers = aioclient_mock.mock_calls[0]
    assert headers["Key"] == KEY and headers["Accept"] == "text/plain"


async def test_fetch_statuses(hass, aioclient_mock) -> None:
    session = async_get_clientsession(hass)
    aioclient_mock.get(ABUSE_URL, status=429, headers={"Retry-After": "120"})
    assert await fetch(session, CATALOGUE["abuseipdb"], key=KEY) == Fetch(429, None, None, None, 120)
    aioclient_mock.clear_requests()
    aioclient_mock.get(ABUSE_URL, status=401)
    assert (await fetch(session, CATALOGUE["abuseipdb"], key=KEY)).status == 401
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=403)  # a public feed's refusal is a plain failure
    with pytest.raises(FetchError, match="HTTP 403"):
        await fetch(session, CATALOGUE["blocklist_de"])
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=304)
    assert (await fetch(session, CATALOGUE["blocklist_de"], etag="e")).status == 304
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=500)
    with pytest.raises(FetchError, match="HTTP 500"):
        await fetch(session, CATALOGUE["blocklist_de"])


async def test_fetch_size_cap(hass, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, content=b"1" * 200)
    with patch.object(tl, "MAX_BYTES", 100), pytest.raises(FetchError, match="size"):
        await fetch(async_get_clientsession(hass), CATALOGUE["blocklist_de"])


# --- manager -------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_gap():
    with patch.object(tl, "REQUEST_GAP", 0):
        yield


@pytest.fixture
def lists(hass: HomeAssistant, tmp_path: Path) -> ThreatLists:
    return ThreatLists(hass, tmp_path / "threatlists", threat_store(hass))


def _fresh(hass: HomeAssistant, tmp_path: Path) -> ThreatLists:
    return ThreatLists(hass, tmp_path / "threatlists", threat_store(hass))


async def _configure(lists: ThreatLists, *ids: str, key: str = "", score: int = 2) -> None:
    await lists.async_configure(frozenset(ids), key, score)


async def test_nothing_selected_downloads_nothing(lists, aioclient_mock) -> None:
    await lists.async_load()
    await lists.async_refresh()
    assert aioclient_mock.call_count == 0
    assert lists.lookup_id(ip_address(LISTED)) is None


async def test_refresh_downloads_validates_and_indexes(lists, aioclient_mock, hass_storage) -> None:
    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": 'W/"1"'})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    await lists.async_refresh()
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    assert lists.listed_ids(ip_address(LISTED)) == ("blocklist_de",)
    assert lists.loaded_ids == frozenset({"blocklist_de"})
    assert (lists._directory / "blocklist_de.txt").read_text() == _body()
    meta = hass_storage[STORE_KEY]["data"]["lists"]["blocklist_de"]
    assert meta["etag"] == 'W/"1"' and meta["last_success"] is not None


async def test_refresh_respects_interval_and_restart(lists, hass, tmp_path, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    await lists.async_refresh(t + timedelta(hours=1))  # not due yet
    assert aioclient_mock.call_count == 1
    again = _fresh(hass, tmp_path)
    await again.async_load()
    await again.async_configure(frozenset({"blocklist_de"}), "", 2)
    assert again.lookup_id(ip_address(LISTED)) == "blocklist_de"  # from the raw file
    await again.async_refresh(t + timedelta(hours=2))
    assert aioclient_mock.call_count == 1  # a restart spends no extra download
    await again.async_refresh(t + timedelta(hours=6, seconds=1))
    assert aioclient_mock.call_count == 2


async def test_rejected_download_keeps_previous(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, text="<html>maintenance</html>")
    await lists.async_refresh(t + timedelta(hours=7))
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"


async def test_large_change_needs_two_consecutive_large_downloads(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    other = _body(1500, "46.0.0.0")  # 100 % changed

    async def serve(hours: int, **kw) -> None:
        aioclient_mock.clear_requests()
        aioclient_mock.get(BL_URL, **kw)
        await lists.async_refresh(t + timedelta(hours=hours))

    await serve(7, text=other)  # candidate recorded, not accepted
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    await serve(14, status=304)  # the accepted version again: candidate reset
    await serve(21, text=other)  # first sighting again, not accepted
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    await serve(28, text="<html>x</html>")  # invalid in between: candidate reset
    await serve(35, text=other)
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    await serve(42, text=other)  # second consecutive large change: accepted
    assert lists.lookup_id(ip_address(LISTED)) is None
    assert lists.lookup_id(ip_address("46.0.0.7")) == "blocklist_de"


async def test_large_change_confirmed_by_different_next_download(lists, aioclient_mock) -> None:
    """A volatile list (AbuseIPDB's top 10 000) never repeats itself exactly: the next
    consecutive download that also differs by more than half confirms the change."""
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)

    async def serve(hours: int, text: str) -> None:
        aioclient_mock.clear_requests()
        aioclient_mock.get(BL_URL, text=text)
        await lists.async_refresh(t + timedelta(hours=hours))

    await serve(7, _body(1500, "46.0.0.0"))  # first large change: held
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    await serve(14, _body(1500, "47.0.0.0"))  # different, but again a large change: accepted
    assert lists.lookup_id(ip_address(LISTED)) is None
    assert lists.lookup_id(ip_address("47.0.0.7")) == "blocklist_de"
    await serve(21, _body(1500, "48.0.0.0"))  # a new large change starts a new hold
    assert lists.lookup_id(ip_address("47.0.0.7")) == "blocklist_de"


async def test_public_failure_backoff_and_short_retry_after(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=500)
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    await lists.async_refresh(t + timedelta(minutes=30))
    assert aioclient_mock.call_count == 1
    await lists.async_refresh(t + timedelta(hours=1, seconds=1))
    assert aioclient_mock.call_count == 2
    assert lists.unavailable_ids() == ("blocklist_de",)
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=429, headers={"Retry-After": "60"})
    t2 = t + timedelta(hours=3)
    await lists.async_refresh(t2)
    await lists.async_refresh(t2 + timedelta(minutes=2))  # short Retry-After, but 1 h backoff
    assert aioclient_mock.call_count == 1
    await lists.async_refresh(t2 + timedelta(hours=1, seconds=1))
    assert aioclient_mock.call_count == 2


async def test_304_counts_as_success(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": "e1"})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=304)
    await lists.async_refresh(t + timedelta(hours=7))
    assert lists.last_success("blocklist_de") == t + timedelta(hours=7)
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"


async def test_abuseipdb_six_hour_floor_survives_failure_and_restart(lists, hass, tmp_path, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, status=500)
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    await lists.async_refresh(t + timedelta(hours=1, seconds=1))  # failure, but 6 h floor
    assert aioclient_mock.call_count == 1
    again = _fresh(hass, tmp_path)
    await again.async_load()
    await again.async_configure(frozenset({"abuseipdb"}), KEY, 2)
    await again.async_refresh(t + timedelta(hours=5))
    assert aioclient_mock.call_count == 1
    await again.async_refresh(t + timedelta(hours=6, seconds=1))
    assert aioclient_mock.call_count == 2


async def test_abuseipdb_attempt_is_persisted_before_the_request(lists, aioclient_mock, hass_storage) -> None:
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    seen = {}

    async def record(method, url, data):
        seen["meta"] = dict(hass_storage[STORE_KEY]["data"]["lists"]["abuseipdb"])
        return AiohttpClientMockResponse(method, url, status=500)

    aioclient_mock.get(ABUSE_URL, side_effect=record)
    await lists.async_refresh()
    assert seen["meta"]["next_allowed"] is not None  # saved before sending


async def test_abuseipdb_long_retry_after_extends_the_floor(lists, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, status=429, headers={"Retry-After": "30000"})
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    await lists.async_refresh(t + timedelta(hours=6, seconds=1))
    assert aioclient_mock.call_count == 1
    await lists.async_refresh(t + timedelta(seconds=30001))
    assert aioclient_mock.call_count == 2


async def test_invalid_key_only_for_keyed_source_and_persisted(lists, hass, tmp_path, aioclient_mock, caplog) -> None:
    aioclient_mock.get(ABUSE_URL, status=401)
    aioclient_mock.get(BL_URL, status=401)
    await lists.async_load()
    await _configure(lists, "abuseipdb", "blocklist_de", key=KEY)
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    assert lists.key_invalid is True
    assert lists.unavailable_ids() == ("abuseipdb", "blocklist_de")
    await lists.async_refresh(t + timedelta(days=2))
    assert [str(u) for _m, u, _d, _h in aioclient_mock.mock_calls].count(ABUSE_URL) == 1
    again = _fresh(hass, tmp_path)
    await again.async_load()
    await again.async_configure(frozenset({"abuseipdb"}), KEY, 2)
    assert again.key_invalid is True  # same key still refused after a restart
    await again.async_configure(frozenset({"abuseipdb"}), KEY + "x", 2)
    assert again.key_invalid is False
    assert KEY not in caplog.text and KEY not in repr(lists)
    assert KEY not in str(again._meta)


async def test_abuseipdb_without_key_is_not_called(lists, aioclient_mock) -> None:
    await lists.async_load()
    await _configure(lists, "abuseipdb", key="")
    await lists.async_refresh()
    assert aioclient_mock.call_count == 0


async def test_ipsum_score_change_refilters_from_disk(lists, aioclient_mock) -> None:
    aioclient_mock.get(IPSUM_URL, text=_ipsum_body())
    await lists.async_load()
    await _configure(lists, "ipsum", score=2)
    await lists.async_refresh()
    score1 = ip_address(_hosts(1500)[0])  # index 0 has score 1
    assert lists.lookup_id(score1) is None
    await _configure(lists, "ipsum", score=1)
    assert lists.lookup_id(score1) == "ipsum"
    assert aioclient_mock.call_count == 1


def _mostly_same(marker: str = "47.0.0.1") -> str:
    """A valid download under the 50 % change cap that adds one distinctive address."""
    hosts = _hosts(1500)
    hosts[0] = marker
    return "\n".join(hosts) + "\n"


async def test_deselect_takes_effect_at_once_during_a_stalled_download(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    aioclient_mock.get(IPSUM_URL, text=_ipsum_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de", "ipsum")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    entered, gate = asyncio.Event(), asyncio.Event()

    async def stalled(method, url, data):
        entered.set()
        await gate.wait()
        return AiohttpClientMockResponse(method, url, text=_mostly_same())

    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, side_effect=stalled)
    task = asyncio.create_task(lists.async_refresh(t + timedelta(hours=7)))
    await entered.wait()  # the request is really out
    lists.set_selection(frozenset({"ipsum"}), "", 2)
    assert "blocklist_de" not in lists.listed_ids(ip_address(LISTED))
    gate.set()
    await task
    assert lists.lookup_id(ip_address("47.0.0.1")) is None  # late result discarded
    assert (lists._directory / "blocklist_de.txt").read_text() == _body()  # not overwritten


async def test_options_change_during_the_file_write_keeps_disk_and_meta_consistent(
    lists, hass, tmp_path, aioclient_mock
) -> None:
    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": "v1"})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, text=_mostly_same(), headers={"ETag": "v2"})
    real_write = tl._write
    writing = asyncio.Event()

    def slow_write(path, data):
        hass.loop.call_soon_threadsafe(writing.set)
        time.sleep(0.2)
        real_write(path, data)

    with patch.object(tl, "_write", slow_write):
        task = asyncio.create_task(lists.async_refresh(t + timedelta(hours=7)))
        await writing.wait()
        lists.set_selection(frozenset({"blocklist_de"}), "", 3)  # new generation mid-write
        await task
    again = _fresh(hass, tmp_path)
    await again.async_load()
    await again.async_configure(frozenset({"blocklist_de"}), "", 2)
    assert again._meta["blocklist_de"]["etag"] == "v2"
    assert again.lookup_id(ip_address("47.0.0.1")) == "blocklist_de"  # file matches meta


async def test_remove_during_a_stalled_download(lists, aioclient_mock, hass_storage) -> None:
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    entered, gate = asyncio.Event(), asyncio.Event()

    async def stalled(method, url, data):
        entered.set()
        await gate.wait()
        return AiohttpClientMockResponse(method, url, text=_body())

    aioclient_mock.get(BL_URL, side_effect=stalled)
    task = asyncio.create_task(lists.async_refresh())
    await entered.wait()
    remove = asyncio.create_task(lists.async_remove())
    await asyncio.sleep(0)
    assert lists.lookup_id(ip_address(LISTED)) is None
    gate.set()
    await task
    await remove
    assert not (lists._directory / "blocklist_de.txt").exists()
    assert STORE_KEY not in hass_storage


async def test_abuseipdb_reservation_write_failure_sends_nothing(lists, hass, tmp_path, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    real_write = tl._write

    def failing(path, data):
        if path.name == "abuseipdb.reserved":
            raise OSError("disk full")
        real_write(path, data)

    with patch.object(tl, "_write", failing):
        await lists.async_refresh()
    assert aioclient_mock.call_count == 0


async def test_abuseipdb_reservation_survives_a_lost_store_write(lists, hass, tmp_path, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, status=500)
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    t = dt_util.utcnow()
    with patch.object(lists._store, "async_save", new=AsyncMock()):
        await lists.async_refresh(t)  # Store "saves" nothing
    assert aioclient_mock.call_count == 1
    again = _fresh(hass, tmp_path)
    await again.async_load()
    await again.async_configure(frozenset({"abuseipdb"}), KEY, 2)
    await again.async_refresh(t + timedelta(hours=5))
    assert aioclient_mock.call_count == 1  # the reservation file held the floor
    await again.async_refresh(t + timedelta(hours=6, seconds=1))
    assert aioclient_mock.call_count == 2


async def test_abuseipdb_not_called_while_stopping(lists, hass, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    with patch.object(type(hass), "is_stopping", new_callable=PropertyMock, return_value=True):
        await lists.async_refresh()
    assert aioclient_mock.call_count == 0


async def test_refusal_of_a_replaced_key_does_not_disable_the_new_key(lists, hass, tmp_path, aioclient_mock) -> None:
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    entered, gate = asyncio.Event(), asyncio.Event()

    async def refused(method, url, data):
        entered.set()
        await gate.wait()
        return AiohttpClientMockResponse(method, url, status=401)

    aioclient_mock.get(ABUSE_URL, side_effect=refused)
    t = dt_util.utcnow()
    task = asyncio.create_task(lists.async_refresh(t))
    await entered.wait()
    lists.set_selection(frozenset({"abuseipdb"}), KEY + "B", 2)  # key replaced mid-request
    gate.set()
    await task
    assert lists.key_invalid is False
    again = _fresh(hass, tmp_path)
    await again.async_load()
    await again.async_configure(frozenset({"abuseipdb"}), KEY + "B", 2)
    assert again.key_invalid is False
    aioclient_mock.clear_requests()
    aioclient_mock.get(ABUSE_URL, text=_body())
    await again.async_refresh(t + timedelta(hours=6, seconds=1))  # eligible after the floor
    assert aioclient_mock.call_count == 1


async def test_cold_304_is_a_failure(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=304)
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    assert lists.last_success("blocklist_de") is None
    assert lists.unavailable_ids() == ("blocklist_de",)
    await lists.async_refresh(t + timedelta(minutes=30))
    assert aioclient_mock.call_count == 1  # failure backoff, not the 6 h interval
    await lists.async_refresh(t + timedelta(hours=1, seconds=1))
    assert aioclient_mock.call_count == 2


async def test_stale_ids(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    assert lists.stale_ids(t + timedelta(days=2)) == ()
    assert lists.stale_ids(t + timedelta(days=3, seconds=1)) == ("blocklist_de",)


async def test_huge_retry_after_is_capped_at_seven_days(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=429, headers={"Retry-After": "9" * 30})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)  # must not raise OverflowError
    assert aioclient_mock.call_count == 1
    nxt = dt_util.parse_datetime(lists._meta["blocklist_de"]["next_allowed"])
    assert nxt == t + tl.MAX_RETRY_AFTER
    await lists.async_refresh(t + tl.MAX_RETRY_AFTER - timedelta(seconds=1))
    assert aioclient_mock.call_count == 1
    await lists.async_refresh(t + tl.MAX_RETRY_AFTER + timedelta(seconds=1))
    assert aioclient_mock.call_count == 2


async def test_negative_retry_after_falls_back_to_the_backoff(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=429, headers={"Retry-After": "-5"})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    nxt = dt_util.parse_datetime(lists._meta["blocklist_de"]["next_allowed"])
    assert nxt == t + tl.FAILURE_BACKOFF


async def test_list_file_write_error_skips_only_that_list(lists, aioclient_mock, caplog) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    aioclient_mock.get(IPSUM_URL, text=_ipsum_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de", "ipsum")
    real_write = tl._write

    def failing(path, data):
        if path.name == "blocklist_de.txt":
            raise PermissionError("denied")
        real_write(path, data)

    with patch.object(tl, "_write", side_effect=failing):
        await lists.async_refresh()  # must not raise
    assert lists.loaded_ids == frozenset({"ipsum"})
    assert lists._meta["blocklist_de"]["last_ok"] is False
    assert "list blocklist_de not stored (PermissionError)" in caplog.text
    assert not (lists._directory / "blocklist_de.txt").exists()


async def test_door_id_only_door_safe_selected_loaded_fresh(lists, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, text=_body())
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "abuseipdb", "blocklist_de", key=KEY)
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    ip = ip_address(LISTED)
    assert lists.lookup_id(ip) == "abuseipdb"
    assert lists.door_id(ip, t) == "abuseipdb"  # door-safe, fresh
    assert lists.door_id(ip, t + tl.STALE_AFTER + timedelta(seconds=1)) is None  # stale at the door
    lists.set_selection(frozenset({"blocklist_de"}), KEY, 2)
    assert lists.door_id(ip, t) is None  # blocklist_de is not door-safe
    assert lists.door_id(ip_address("8.8.8.8"), t) is None

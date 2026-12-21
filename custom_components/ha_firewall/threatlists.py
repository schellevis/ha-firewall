"""Opt-in threat-intel IP lists: catalogue, parsing, validation, index, downloads.

The request middleware only calls `ThreatLists.lookup_id`/`listed_ids` (dict
lookups). Parsing, validation, file writes and index builds run in the
executor; downloads run from a timer task. The AbuseIPDB key never appears in
logs, exceptions, events or attributes.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
from ipaddress import IPv4Address
import logging
import os
from pathlib import Path
import time
from typing import Any

import aiohttp
from yarl import URL

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import GEOIP_USER_AGENT, MAX_IPSUM_SCORE, MIN_IPSUM_SCORE
from .rules import IPAddress, parse_ip

MAX_ENTRIES = 500_000
MAX_INVALID_SHARE = 0.01
MAX_CHANGE_SHARE = 0.5
MAX_BYTES = 16 * 1024 * 1024
STALE_AFTER = timedelta(days=3)


@dataclass(frozen=True, slots=True)
class ListSpec:
    """One downloadable list (fixed in code)."""

    id: str
    bit: int
    url: str
    refresh: timedelta
    minimum: int
    door_safe: bool
    keyed: bool


CATALOGUE: dict[str, ListSpec] = {
    "abuseipdb": ListSpec(
        "abuseipdb",
        1,
        "https://api.abuseipdb.com/api/v2/blacklist",
        timedelta(hours=6),
        1_000,
        door_safe=True,
        keyed=True,
    ),
    "blocklist_de": ListSpec(
        "blocklist_de",
        2,
        "https://lists.blocklist.de/lists/all.txt",
        timedelta(hours=6),
        1_000,
        door_safe=False,
        keyed=False,
    ),
    "ipsum": ListSpec(
        "ipsum",
        4,
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        timedelta(hours=24),
        1_000,
        door_safe=False,
        keyed=False,
    ),
}
_BY_BIT = {spec.bit: spec.id for spec in CATALOGUE.values()}


@dataclass(frozen=True, slots=True)
class Parsed:
    """Distinct global host addresses of one list, as integers per IP version."""

    v4: frozenset[int]
    v6: frozenset[int]
    total: int  # distinct valid global hosts in the file (IPsum: before the score filter)
    invalid: int
    lines: int  # non-empty, non-comment lines

    @property
    def size(self) -> int:
        """Number of addresses kept."""
        return len(self.v4) + len(self.v6)


def _host(token: str) -> IPAddress | None | bool:
    """Parse one host token: address, None (not global), or False (invalid)."""
    if "/" in token or "%" in token:
        return False
    ip = parse_ip(token)
    if ip is None:
        return False
    return ip if ip.is_global else None


def parse_list(list_id: str, text: str, *, ipsum_min_score: int = 2) -> Parsed:
    """Parse a downloaded list (host lines; IPsum: `address<TAB>score`)."""
    v4: set[int] = set()
    v6: set[int] = set()
    seen: set[int | tuple[int, int]] = set()
    invalid = lines = 0
    scored = list_id == "ipsum"
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines += 1
        score = None
        token = line
        if scored:
            parts = line.split()
            if len(parts) != 2 or not parts[1].isdigit():
                invalid += 1
                continue
            token, score = parts[0], int(parts[1])
        ip = _host(token)
        if ip is False:
            invalid += 1
            continue
        if ip is None:
            continue
        key = int(ip) if isinstance(ip, IPv4Address) else (6, int(ip))
        seen.add(key)
        if score is not None and score < ipsum_min_score:
            continue
        (v4 if isinstance(ip, IPv4Address) else v6).add(int(ip))
    return Parsed(frozenset(v4), frozenset(v6), len(seen), invalid, lines)


def looks_like_html(text: str) -> bool:
    """True when the body is an HTML page (error or captive page), not a list."""
    head = text[:1024].lstrip().lower()
    return head.startswith("<") or "<html" in head


def check_parsed(parsed: Parsed, spec: ListSpec) -> str | None:
    """Rejection reason for a parsed download, or None when it is acceptable."""
    if parsed.lines and parsed.invalid / parsed.lines > MAX_INVALID_SHARE:
        return "too many invalid lines"
    if parsed.total < spec.minimum:
        return "too few entries"
    if parsed.total > MAX_ENTRIES:
        return "too many entries"
    return None


def change_share(old: Parsed | None, new: Parsed) -> float:
    """Changed addresses relative to the previous accepted version (0 without one)."""
    if old is None:
        return 0.0
    changed = len(old.v4 ^ new.v4) + len(old.v6 ^ new.v6)
    return changed / max(old.size, 1)


def digest(parsed: Parsed) -> str:
    """Order-independent digest of the kept addresses."""
    h = hashlib.sha256()
    for value in sorted(parsed.v4):
        h.update(b"4" + value.to_bytes(4, "big"))
    for value in sorted(parsed.v6):
        h.update(b"6" + value.to_bytes(16, "big"))
    return h.hexdigest()


class ThreatIndex:
    """Address → bitmask of list ids, per IP version (hosts only)."""

    __slots__ = ("v4", "v6")

    def __init__(self, v4: dict[int, int], v6: dict[int, int]) -> None:
        """Wrap prebuilt dictionaries (built in the executor)."""
        self.v4 = v4
        self.v6 = v6

    @classmethod
    def build(cls, parsed: Mapping[str, Parsed]) -> ThreatIndex:
        """Build the index from the parsed lists (run in the executor)."""
        v4: dict[int, int] = {}
        v6: dict[int, int] = {}
        for list_id, entry in parsed.items():
            bit = CATALOGUE[list_id].bit
            for value in entry.v4:
                v4[value] = v4.get(value, 0) | bit
            for value in entry.v6:
                v6[value] = v6.get(value, 0) | bit
        return cls(v4, v6)

    def lookup(self, ip: IPAddress) -> int:
        """Bitmask of the lists holding this address (0 when none)."""
        table = self.v4 if isinstance(ip, IPv4Address) else self.v6
        return table.get(int(ip), 0)


EMPTY_INDEX = ThreatIndex({}, {})


def ids_in(mask: int) -> tuple[str, ...]:
    """List ids of a bitmask, in catalogue order."""
    return tuple(spec.id for spec in CATALOGUE.values() if mask & spec.bit)


def clean_selection(value: object) -> frozenset[str]:
    """Known list ids from a stored option (anything else → empty)."""
    if not isinstance(value, (list, tuple)):
        return frozenset()
    return frozenset(v for v in value if isinstance(v, str) and v in CATALOGUE)


def clamp_ipsum_score(value: object) -> int:
    """Whole IPsum minimum score within MIN..MAX (raises ValueError)."""
    if isinstance(value, bool):
        raise ValueError(f"invalid IPsum score {value!r}")
    try:
        score = int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError) as err:
        raise ValueError(f"invalid IPsum score {value!r}") from err
    return max(MIN_IPSUM_SCORE, min(MAX_IPSUM_SCORE, score))


_LOGGER = logging.getLogger(__name__)

STORE_KEY = "ha_firewall.threatlists"
STORE_VERSION = 1
REFRESH_TICK = timedelta(minutes=30)
FAILURE_BACKOFF = timedelta(hours=1)
MAX_RETRY_AFTER = timedelta(days=7)  # cap: a huge Retry-After must not overflow timedelta
REQUEST_GAP = 1.0  # seconds between outbound requests (shared, incl. redirect hops)
_MAX_REDIRECTS = 3
_REDIRECTS = (301, 302, 303, 307, 308)
_CHUNK = 64 * 1024


class FetchError(Exception):
    """A failed download (the message never contains a credential)."""


@dataclass(frozen=True, slots=True)
class Fetch:
    """Outcome of one download attempt."""

    status: int
    body: bytes | None
    etag: str | None
    last_modified: str | None
    retry_after: int | None


def _int_or_none(value: str | None) -> int | None:
    try:
        return max(0, int(value)) if value is not None else None
    except ValueError:
        return None


async def fetch(
    session: aiohttp.ClientSession,
    spec: ListSpec,
    *,
    key: str = "",
    etag: str | None = None,
    last_modified: str | None = None,
    pace: Callable[[], Awaitable[None]] | None = None,
) -> Fetch:
    """Download one list.

    https on every hop; redirects only within the source's own host (at most
    three); the keyed source follows no redirect, so its key never reaches
    another URL.
    """
    headers = {"User-Agent": GEOIP_USER_AGENT}
    if spec.keyed:
        headers["Key"] = key
        headers["Accept"] = "text/plain"
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    origin = URL(spec.url)
    url = origin
    for _hop in range(_MAX_REDIRECTS + 1):
        if url.scheme != "https" or url.host != origin.host:
            raise FetchError("redirect outside the source host refused")
        if pace is not None:
            await pace()
        async with session.get(
            url,
            headers=headers,
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=60),
        ) as resp:
            if resp.status in _REDIRECTS:
                if spec.keyed:
                    raise FetchError(f"redirect {resp.status} refused")
                location = resp.headers.get("Location")
                if not location:
                    raise FetchError(f"redirect {resp.status} without location")
                url = url.join(URL(location))
                continue
            if resp.status == 304:
                return Fetch(304, None, etag, last_modified, None)
            if resp.status == 429:
                return Fetch(429, None, None, None, _int_or_none(resp.headers.get("Retry-After")))
            if resp.status in (401, 403) and spec.keyed:
                return Fetch(resp.status, None, None, None, None)
            if resp.status != 200:
                raise FetchError(f"HTTP {resp.status}")
            buf = bytearray()
            async for chunk in resp.content.iter_chunked(_CHUNK):
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise FetchError("size limit exceeded")
            return Fetch(
                200, bytes(buf), resp.headers.get("ETag"), resp.headers.get("Last-Modified"), None
            )
    raise FetchError("too many redirects")


def threat_store(hass: HomeAssistant) -> Store[dict[str, Any]]:
    """Metadata store (`.storage/ha_firewall.threatlists`)."""
    return Store(hass, STORE_VERSION, STORE_KEY, private=True, atomic_writes=True)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _dt(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return dt_util.parse_datetime(value)
    except ValueError:
        return None


def _key_mark(key: str) -> str:
    """Short, non-reversible marker of a refused key (the key is never stored)."""
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


_RESERVATION = "abuseipdb.reserved"  # own atomic file: a failed write raises, unlike Store


def remove_dir(directory: Path) -> None:
    """Delete the raw list files and their directory (entry removal)."""
    if not directory.is_dir():
        return
    for child in directory.iterdir():
        child.unlink(missing_ok=True)
    directory.rmdir()


def _parse_checked(list_id: str, text: str, score: int) -> tuple[Parsed | None, str | None]:
    """Executor: parse and validate a stored list."""
    if looks_like_html(text):
        return None, "looks like HTML"
    parsed = parse_list(list_id, text, ipsum_min_score=score)
    reason = check_parsed(parsed, CATALOGUE[list_id])
    return (None, reason) if reason else (parsed, None)


def _prepare(
    list_id: str, body: bytes, score: int, previous: Parsed | None
) -> tuple[Parsed | None, str | None, float, str | None]:
    """Executor: decode, parse, validate, compare and fingerprint a download."""
    parsed, reason = _parse_checked(list_id, body.decode("utf-8", errors="replace"), score)
    if parsed is None:
        return None, reason, 0.0, None
    share = change_share(previous, parsed)
    return parsed, None, share, digest(parsed) if share > MAX_CHANGE_SHARE else None


class ThreatLists:
    """Selected lists, their parsed contents, the index and the refresh logic."""

    def __init__(
        self, hass: HomeAssistant, directory: Path, store: Store[dict[str, Any]] | None
    ) -> None:
        """Initialize; nothing is read or downloaded until asked."""
        self._hass = hass
        self._directory = directory
        self._store = store
        self._key = ""
        self.index: ThreatIndex = EMPTY_INDEX
        self.selection: frozenset[str] = frozenset()
        self.ipsum_min_score = 2
        self.key_invalid = False
        self._parsed: dict[str, Parsed] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self._generation = 0
        self._listeners: list[Callable[[], None]] = []
        self._lock = asyncio.Lock()
        self._next_request = 0.0  # time.monotonic() deadline shared by all requests

    def __repr__(self) -> str:
        """Never show the key."""
        return "<ThreatLists>"

    # --- lookups (request path: dict operations only) ------------------------

    @property
    def loaded_ids(self) -> frozenset[str]:
        """Selected lists whose contents are in the index."""
        return frozenset(self._parsed) & self.selection

    def _mask(self) -> int:
        mask = 0
        for list_id in self.loaded_ids:
            mask |= CATALOGUE[list_id].bit
        return mask

    def lookup_id(self, ip: IPAddress) -> str | None:
        """First currently selected, loaded list holding the address, or None."""
        found = ids_in(self.index.lookup(ip) & self._mask())
        return found[0] if found else None

    def door_id(self, ip: IPAddress, now: datetime) -> str | None:
        """First selected, loaded, door-safe list holding ip whose last success is fresh (front door)."""
        found = self.index.lookup(ip) & self._mask()
        if not found:
            return None
        for list_id in ids_in(found):
            if not CATALOGUE[list_id].door_safe:
                continue
            ok = self.last_success(list_id)
            if ok is not None and now - ok <= STALE_AFTER:
                return list_id
        return None

    def listed_ids(self, ip: IPAddress) -> tuple[str, ...]:
        """Every currently selected, loaded list holding the address (dry run)."""
        return ids_in(self.index.lookup(ip) & self._mask())

    # --- state for Repairs ----------------------------------------------------

    def last_success(self, list_id: str) -> datetime | None:
        """Time of the last accepted download or 304."""
        return _dt(self._meta.get(list_id, {}).get("last_success"))

    def stale_ids(self, now: datetime | None = None) -> tuple[str, ...]:
        """Loaded lists whose last success is older than STALE_AFTER."""
        now = now or dt_util.utcnow()
        return tuple(
            list_id
            for list_id in CATALOGUE
            if list_id in self.loaded_ids
            and (ok := self.last_success(list_id)) is not None
            and now - ok > STALE_AFTER
        )

    def unavailable_ids(self) -> tuple[str, ...]:
        """Selected lists that were attempted but are not loaded."""
        return tuple(
            list_id
            for list_id in CATALOGUE
            if list_id in self.selection
            and list_id not in self._parsed
            and self._meta.get(list_id, {}).get("last_attempt") is not None
        )

    @callback
    def async_add_listener(self, cb: Callable[[], None]) -> Callable[[], None]:
        """Call cb after every load, configure and refresh."""
        self._listeners.append(cb)

        def remove() -> None:
            if cb in self._listeners:
                self._listeners.remove(cb)

        return remove

    def _notify(self) -> None:
        for cb in list(self._listeners):
            cb()

    # --- configuration --------------------------------------------------------

    @callback
    def set_selection(self, selection: frozenset[str], key: str, ipsum_min_score: int) -> None:
        """Apply new options synchronously: lookups follow at once; in-flight work is void."""
        self.selection = frozenset(selection) & frozenset(CATALOGUE)
        if key != self._key:
            self._key = key
        mark = self._meta.get("abuseipdb", {}).get("key_refused")
        self.key_invalid = bool(key) and mark == _key_mark(key)
        if ipsum_min_score != self.ipsum_min_score:
            self.ipsum_min_score = ipsum_min_score
            self._parsed.pop("ipsum", None)
        self._generation += 1

    async def async_configure(
        self, selection: frozenset[str], key: str, ipsum_min_score: int
    ) -> None:
        """Apply options: drop deselected lists, load newly selected ones from disk."""
        self.set_selection(selection, key, ipsum_min_score)
        async with self._lock:
            generation = self._generation
            for list_id in list(self._parsed):
                if list_id not in self.selection:
                    del self._parsed[list_id]
            for list_id in self.selection - set(self._parsed):
                text = await self._hass.async_add_executor_job(
                    _read, self._directory / f"{list_id}.txt"
                )
                if text is None:
                    continue
                parsed, reason = await self._hass.async_add_executor_job(
                    _parse_checked, list_id, text, self.ipsum_min_score
                )
                if generation != self._generation:
                    return  # newer options arrived; that call finishes the job
                if parsed is not None:
                    self._parsed[list_id] = parsed
                else:
                    _LOGGER.warning("HA Firewall: stored list %s rejected (%s)", list_id, reason)
            await self._rebuild(generation)
        self._notify()

    async def _rebuild(self, generation: int) -> None:
        """Build the index in the executor; publish only for the current generation."""
        wanted = {k: v for k, v in self._parsed.items() if k in self.selection}
        index = await self._hass.async_add_executor_job(ThreatIndex.build, wanted)
        if generation == self._generation:
            self.index = index

    # --- lifecycle ------------------------------------------------------------

    async def async_load(self) -> None:
        """Read the metadata (raw files are read by async_configure)."""
        if self._store is not None:
            try:
                data = await self._store.async_load()
            except Exception as err:  # noqa: BLE001 - start without metadata
                _LOGGER.error(
                    "HA Firewall: could not load threat-list metadata (%s)", type(err).__name__
                )
                data = None
            lists = data.get("lists") if isinstance(data, dict) else None
            if isinstance(lists, dict):
                self._meta = {
                    k: dict(v) for k, v in lists.items() if k in CATALOGUE and isinstance(v, dict)
                }
        # The AbuseIPDB reservation file is authoritative for the 6-hour floor.
        reserved = _dt(
            await self._hass.async_add_executor_job(_read, self._directory / _RESERVATION)
        )
        if reserved is not None:
            meta = self._meta.setdefault("abuseipdb", {})
            current = _dt(meta.get("next_allowed"))
            if current is None or reserved > current:
                meta["next_allowed"] = _iso(reserved)
        self._notify()

    def _due(self, list_id: str, now: datetime) -> bool:
        meta = self._meta.get(list_id, {})
        if list_id == "abuseipdb" and (not self._key or self.key_invalid):
            return False
        nxt = _dt(meta.get("next_allowed"))
        if nxt is not None and now < nxt:
            return False
        last = _dt(meta.get("last_attempt"))
        if last is None:
            return True
        wait = CATALOGUE[list_id].refresh if meta.get("last_ok") else FAILURE_BACKOFF
        return now - last >= wait

    async def _pace(self) -> None:
        """At most one outbound request per REQUEST_GAP, across lists, hops and runs."""
        delay = self._next_request - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        self._next_request = time.monotonic() + REQUEST_GAP

    async def async_refresh(self, now: datetime | None = None) -> None:
        """Download every selected list that is due."""
        now = now or dt_util.utcnow()
        async with self._lock:
            for list_id in [k for k in CATALOGUE if k in self.selection]:
                if self._due(list_id, now) and list_id in self.selection:
                    await self._refresh_one(list_id, now)
        self._notify()

    async def _refresh_one(self, list_id: str, now: datetime) -> None:
        spec = CATALOGUE[list_id]
        generation = self._generation
        used_key = self._key
        meta = self._meta.setdefault(list_id, {})
        if spec.keyed:
            # The blacklist budget is spent when the request leaves. Reserve the
            # six-hour floor in an own atomic file first; if that write fails, or
            # Home Assistant is stopping, do not send (Store swallows write errors).
            if self._hass.is_stopping:
                return
            until = now + spec.refresh
            try:
                await self._hass.async_add_executor_job(
                    _write, self._directory / _RESERVATION, _iso(until).encode()
                )
            except OSError as err:
                _LOGGER.warning(
                    "HA Firewall: list %s not refreshed: reservation not saved (%s)",
                    list_id,
                    type(err).__name__,
                )
                return
            meta["next_allowed"] = _iso(until)
        meta["last_attempt"] = _iso(now)
        meta["last_ok"] = False
        await self._save()
        loaded = list_id in self._parsed
        try:
            result = await fetch(
                async_get_clientsession(self._hass),
                spec,
                key=used_key,
                etag=meta.get("etag") if loaded else None,
                last_modified=meta.get("last_modified") if loaded else None,
                pace=self._pace,
            )
        except (FetchError, aiohttp.ClientError, TimeoutError) as err:
            meta.pop("pending_digest", None)
            _LOGGER.warning(
                "HA Firewall: downloading list %s failed (%s)", list_id, type(err).__name__
            )
            await self._save()
            return
        if generation != self._generation:
            # Options changed while the request was out (e.g. a new key): this
            # response belongs to an older configuration. Keep the spent reservation,
            # change nothing else.
            await self._save()
            return
        if result.status == 304 and not loaded:
            meta.pop("pending_digest", None)
            _LOGGER.warning("HA Firewall: list %s answered 304 without a cached copy", list_id)
        elif result.status == 304:
            meta.update(last_ok=True, last_success=_iso(now))
            meta.pop("pending_digest", None)
        elif result.status == 429:
            seconds = result.retry_after if result.retry_after and result.retry_after > 0 else 3600
            wait = max(
                min(timedelta(seconds=min(seconds, int(MAX_RETRY_AFTER.total_seconds()))), MAX_RETRY_AFTER),
                FAILURE_BACKOFF,
            )
            if spec.keyed:
                wait = max(wait, spec.refresh)
            meta["next_allowed"] = _iso(now + wait)
            _LOGGER.warning("HA Firewall: list %s rate-limited (HTTP 429)", list_id)
        elif result.status in (401, 403):  # only the keyed source returns these
            self.key_invalid = True
            meta["key_refused"] = _key_mark(used_key)
            _LOGGER.warning(
                "HA Firewall: list %s refused the API key (HTTP %s)", list_id, result.status
            )
        else:
            await self._accept(list_id, result, now, generation)
        await self._save()

    async def _accept(self, list_id: str, result: Fetch, now: datetime, generation: int) -> None:
        meta = self._meta[list_id]
        assert result.body is not None
        parsed, reason, share, fingerprint = await self._hass.async_add_executor_job(
            _prepare, list_id, result.body, self.ipsum_min_score, self._parsed.get(list_id)
        )
        if parsed is None:
            meta.pop("pending_digest", None)
            _LOGGER.warning("HA Firewall: list %s rejected (%s)", list_id, reason)
            return
        # A large change is held once and accepted when the next consecutive download
        # is again a large change against the accepted version. It need not be
        # identical: a volatile list (AbuseIPDB's top 10 000) never repeats itself,
        # and requiring identity froze it on its old copy indefinitely.
        if share > MAX_CHANGE_SHARE and "pending_digest" not in meta:
            meta["pending_digest"] = fingerprint
            _LOGGER.warning(
                "HA Firewall: list %s changed by more than half; waiting for confirmation",
                list_id,
            )
            return
        if generation != self._generation or list_id not in self.selection:
            return  # options changed or entry removed meanwhile: discard, write nothing
        try:
            await self._hass.async_add_executor_job(
                _write, self._directory / f"{list_id}.txt", result.body
            )
        except OSError as err:
            meta.pop("pending_digest", None)
            _LOGGER.warning(
                "HA Firewall: list %s not stored (%s); keeping the previous version",
                list_id,
                type(err).__name__,
            )
            return
        # The file is on disk now: commit the metadata that describes it, even if
        # the options changed during the write, so disk and metadata never disagree
        # (the bytes are a validated copy of this list; the score filter is applied
        # on load). Publishing to the index still requires the same generation.
        meta.update(
            last_ok=True,
            last_success=_iso(now),
            etag=result.etag,
            last_modified=result.last_modified,
            count=parsed.size,
        )
        meta.pop("pending_digest", None)
        meta.pop("key_refused", None)
        if not CATALOGUE[list_id].keyed:
            meta.pop("next_allowed", None)
        if generation != self._generation or list_id not in self.selection:
            return
        self._parsed[list_id] = parsed
        await self._rebuild(generation)

    async def _save(self) -> None:
        if self._store is not None and self._generation >= 0:
            await self._store.async_save({"lists": self._meta})

    async def async_remove(self) -> None:
        """Forget everything and delete files and metadata (entry removal)."""
        # Synchronous part first: lookups stop and in-flight work is void at once.
        self._generation += 1
        self.selection = frozenset()
        self.index = EMPTY_INDEX
        self._parsed.clear()
        self._key = ""
        async with self._lock:
            self._meta.clear()
            await self._hass.async_add_executor_job(remove_dir, self._directory)
            if self._store is not None:
                await self._store.async_remove()
            self._generation += 1

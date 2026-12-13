"""DB-IP Lite databases (country and ASN, MMDB) with safe download and swap."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import datetime
import json
import logging
import os
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Any
import zlib

import aiohttp
import maxminddb
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.util import dt as dt_util

from .const import (
    ASN_FILE,
    ASN_META,
    ASN_URL,
    GEOIP_FILE,
    GEOIP_META,
    GEOIP_URL,
    GEOIP_USER_AGENT,
)
from .rules import AsnInfo

_LOGGER = logging.getLogger(__name__)

MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
SENTINEL_IPS = ("1.1.1.1", "8.8.8.8")
CACHE_SIZE = 4096
_CHUNK = 65536


class _Rejected(Exception):
    """Candidate database rejected."""


def _extract_country(rec: object) -> str | None:
    """Return the upper-case ISO country code of a record; never raises.

    Anything but two ASCII letters is treated as unknown: the code ends up in
    notifications, events and logs.
    """
    if not isinstance(rec, dict):
        return None
    country = rec.get("country")
    if not isinstance(country, dict):
        return None
    code = country.get("iso_code")
    if (
        not isinstance(code, str)
        or len(code) != 2
        or not code.isascii()
        or not code.isalpha()
    ):
        return None
    return code.upper()


def _extract_asn(rec: object) -> AsnInfo | None:
    """Return the AS number and organisation of a record; never raises."""
    if not isinstance(rec, dict):
        return None
    number = rec.get("autonomous_system_number")
    if type(number) is not int:  # excludes bool
        return None
    org = rec.get("autonomous_system_organization")
    return AsnInfo(number, org if isinstance(org, str) else None)


@dataclass(frozen=True, slots=True)
class DatabaseKind[T]:
    """What distinguishes one DB-IP Lite database from another."""

    label: str  # for log messages: "GeoIP" (country) / "ASN"
    file: str  # GEOIP_FILE / ASN_FILE
    meta: str  # GEOIP_META / ASN_META
    url: str  # GEOIP_URL / ASN_URL (format year=, month=)
    type_marker: str  # must occur in database_type.lower()
    extract: Callable[[object], T | None]  # record -> value; must never raise


COUNTRY = DatabaseKind[str](
    label="GeoIP",
    file=GEOIP_FILE,
    meta=GEOIP_META,
    url=GEOIP_URL,
    type_marker="country",
    extract=_extract_country,
)
ASN = DatabaseKind[AsnInfo](
    label="ASN",
    file=ASN_FILE,
    meta=ASN_META,
    url=ASN_URL,
    type_marker="asn",
    extract=_extract_asn,
)


def _read_meta(path: Path) -> str | None:
    """Return the month from meta.json, or None."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        month = data.get("month")
    except (OSError, ValueError, AttributeError):
        return None
    return month if isinstance(month, str) else None


def _write_meta(path: Path, month: str) -> None:
    """Write meta.json atomically."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps({"month": month, "downloaded_at": dt_util.utcnow().isoformat()}),
        encoding="utf-8",
    )
    os.replace(tmp, path)


def _validate(reader: maxminddb.Reader, kind: DatabaseKind[Any]) -> None:
    """Raise _Rejected unless the reader is a usable database of this kind."""
    try:
        db_type = reader.metadata().database_type
        if kind.type_marker not in db_type.lower():
            raise _Rejected(f"wrong database type {db_type!r}")
        for ip in SENTINEL_IPS:
            if kind.extract(reader.get(ip)) is None:
                raise _Rejected(f"sentinel {ip} missing")
    except _Rejected:
        raise
    except Exception as err:  # noqa: BLE001 - any parse problem is a rejection
        raise _Rejected(f"unreadable database: {err}") from err


def _open_validated(path: Path, kind: DatabaseKind[Any]) -> maxminddb.Reader:
    try:
        reader = maxminddb.open_database(str(path), maxminddb.MODE_MEMORY)
    except Exception as err:  # noqa: BLE001
        raise _Rejected(f"cannot open database: {err}") from err
    try:
        _validate(reader, kind)
    except _Rejected:
        reader.close()
        raise
    return reader


def _load_existing(
    directory: Path, kind: DatabaseKind[Any]
) -> tuple[maxminddb.Reader | None, str | None]:
    path = directory / kind.file
    if not path.is_file():
        return None, None
    try:
        reader = _open_validated(path, kind)
    except _Rejected as err:
        _LOGGER.warning("Existing %s database unusable: %s", kind.label, err)
        return None, None
    return reader, _read_meta(directory / kind.meta)


def _install(
    directory: Path, data: bytes, month: str, kind: DatabaseKind[Any]
) -> tuple[maxminddb.Reader, bool]:
    """Decompress, validate and install a candidate. Returns (reader, meta_ok)."""
    directory.mkdir(parents=True, exist_ok=True)
    final = directory / kind.file
    tmp = directory / (kind.file + ".tmp")
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        total = 0
        pos = 0
        try:
            with tmp.open("wb") as fh:
                while pos < len(data) and not d.eof:
                    chunk = data[pos : pos + _CHUNK]
                    pos += len(chunk)
                    while True:
                        out = d.decompress(chunk, MAX_DECOMPRESSED_BYTES - total + 1)
                        total += len(out)
                        if total > MAX_DECOMPRESSED_BYTES:
                            raise _Rejected("decompressed size limit exceeded")
                        fh.write(out)
                        chunk = d.unconsumed_tail
                        if not chunk or d.eof:
                            break
        except zlib.error as err:
            raise _Rejected(f"invalid gzip: {err}") from err
        if not d.eof:
            raise _Rejected("gzip stream truncated")
        if d.unused_data or pos < len(data):
            raise _Rejected("trailing data after gzip stream")
        reader = _open_validated(tmp, kind)
        try:
            os.replace(tmp, final)
        except BaseException:
            reader.close()
            raise
    finally:
        tmp.unlink(missing_ok=True)
    try:
        _write_meta(directory / kind.meta, month)
    except OSError as err:
        _LOGGER.warning("Could not write %s meta file: %s", kind.label, err)
        return reader, False
    return reader, True


def _close_result(fut: asyncio.Future[tuple[Any, Any]]) -> None:
    """Close the reader of an executor result nobody awaits any more."""
    if fut.cancelled() or fut.exception() is not None:
        return
    reader = fut.result()[0]
    if reader is not None:
        reader.close()


class GeoIPDatabase[T]:
    """Lookup backed by a DB-IP Lite MMDB file of one kind (country or ASN).

    ``async_load`` and ``async_update`` are serialised per instance by a lock
    and run as database-owned tasks: cancelling a caller never cancels the
    work. ``close`` bumps a generation counter; work started before the close
    neither downloads nor swaps in a reader afterwards.
    """

    def __init__(
        self,
        hass: HomeAssistant,
        directory: Path,
        kind: DatabaseKind[T] = COUNTRY,  # type: ignore[assignment]
    ) -> None:
        self._hass = hass
        self._dir = directory
        self._kind = kind
        self._reader: maxminddb.Reader | None = None
        self._month: str | None = None
        self._meta_pending = False
        self._cache: OrderedDict[str, T | None] = OrderedDict()
        self._listeners: list[Callable[[], None]] = []
        self._lock = asyncio.Lock()
        self._generation = 0
        self._corrupt_warned = False
        self._update_attempted = False

    @property
    def loaded(self) -> bool:
        return self._reader is not None

    @property
    def update_attempted(self) -> bool:
        """True once a download attempt completed since the last (re)start."""
        return self._update_attempted

    @property
    def month(self) -> str | None:
        return self._month if self._reader is not None else None

    def async_add_listener(self, cb: Callable[[], None]) -> Callable[[], None]:
        self._listeners.append(cb)

        def remove() -> None:
            if cb in self._listeners:
                self._listeners.remove(cb)

        return remove

    def _notify(self) -> None:
        for cb in list(self._listeners):
            try:
                cb()
            except Exception:  # noqa: BLE001
                _LOGGER.exception("%s listener failed", self._kind.label)

    def _swap(self, reader: maxminddb.Reader, month: str | None) -> None:
        old = self._reader
        self._reader = reader
        self._month = month
        self._cache = OrderedDict()
        self._corrupt_warned = False
        if old is not None:
            old.close()
        self._notify()

    def _stale(self, gen: int) -> bool:
        return gen != self._generation

    async def _owned(self, work: Coroutine[Any, Any, bool]) -> bool:
        """Run work as a database-owned task; the caller only awaits it."""
        task = self._hass.async_create_background_task(
            work, f"ha_firewall {self._kind.label} database"
        )
        return await asyncio.shield(task)

    async def _executor[R: tuple[Any, Any]](
        self, func: Callable[..., R], *args: Any
    ) -> R:
        """Run an executor job whose result starts with a reader.

        If this await is cancelled (Home Assistant shutdown), the reader the
        job eventually returns is closed instead of being stranded.
        """
        fut = self._hass.async_add_executor_job(func, *args)
        try:
            return await asyncio.shield(fut)
        except asyncio.CancelledError:
            fut.add_done_callback(_close_result)
            raise

    async def async_load(self) -> bool:
        return await self._owned(self._run_load(self._generation))

    async def _run_load(self, gen: int) -> bool:
        async with self._lock:
            if self._stale(gen):
                return False
            reader, month = await self._executor(
                _load_existing, self._dir, self._kind
            )
            if reader is None:
                return False
            if self._stale(gen):
                reader.close()
                return False
            self._swap(reader, month)
            return True

    async def async_update(self, now: datetime | None = None) -> bool:
        return await self._owned(self._run_update(self._generation, now))

    async def _run_update(self, gen: int, now: datetime | None) -> bool:
        try:
            async with self._lock:
                if self._stale(gen):
                    return False
                return await self._update_locked(gen, now)
        finally:
            # An attempt that completed (also failed or raised) lets the
            # Repairs issue appear; one overtaken by close() does not count.
            if not self._stale(gen):
                self._update_attempted = True
                self._notify()

    async def _update_locked(self, gen: int, now: datetime | None) -> bool:
        label = self._kind.label
        now = dt_util.as_utc(now) if now is not None else dt_util.utcnow()
        current = f"{now.year:04d}-{now.month:02d}"
        if self._reader is not None and self._month == current:
            if self._meta_pending:
                await self._retry_meta()
            return False

        candidates = [(now.year, now.month)]
        prev = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
        candidates.append(prev)
        session = async_get_clientsession(self._hass)
        data: bytes | None = None
        month = current
        for year, mon in candidates:
            if self._reader is not None and self._month == f"{year:04d}-{mon:02d}":
                # The current month is not published (yet) and the fallback
                # month is already installed: nothing to download.
                return False
            if self._stale(gen):
                return False
            url = self._kind.url.format(year=year, month=mon)
            try:
                data = await self._fetch(session, url)
            except (aiohttp.ClientError, TimeoutError, _Rejected) as err:
                _LOGGER.warning(
                    "%s download failed: %s", label, err or type(err).__name__
                )
                return False
            if data is not None:
                month = f"{year:04d}-{mon:02d}"
                break
        if data is None:
            _LOGGER.warning("%s database not available for %s", label, current)
            return False

        if self._stale(gen):
            return False
        try:
            reader, meta_ok = await self._executor(
                _install, self._dir, data, month, self._kind
            )
        except _Rejected as err:
            _LOGGER.warning("%s database rejected: %s", label, err)
            return False
        except OSError as err:
            _LOGGER.warning("%s database install failed: %s", label, err)
            return False
        if self._stale(gen):
            reader.close()
            return False
        self._meta_pending = not meta_ok
        self._swap(reader, month)
        return True

    async def _fetch(self, session: aiohttp.ClientSession, url: str) -> bytes | None:
        """Download url; None on 404; raise on other failures."""
        async with session.get(
            url,
            headers={"User-Agent": GEOIP_USER_AGENT},
            timeout=aiohttp.ClientTimeout(total=120),
        ) as resp:
            if resp.url.scheme != "https":
                # Redirects are followed; the transport guarantee must hold for
                # the final hop too. (An http intermediate hop followed by an
                # https final hop is not detected: documented limitation.)
                raise _Rejected("download did not end on https")
            if resp.status == 404:
                return None
            if resp.status != 200:
                raise _Rejected(f"HTTP {resp.status}")
            buf = bytearray()
            async for chunk in resp.content.iter_chunked(_CHUNK):
                buf += chunk
                if len(buf) > MAX_COMPRESSED_BYTES:
                    raise _Rejected("compressed size limit exceeded")
            return bytes(buf)

    async def _retry_meta(self) -> None:
        month = self._month
        if month is None:
            return
        try:
            await self._hass.async_add_executor_job(
                _write_meta, self._dir / self._kind.meta, month
            )
        except OSError as err:
            _LOGGER.warning("Could not write %s meta file: %s", self._kind.label, err)
            return
        self._meta_pending = False

    def lookup(self, ip: IPv4Address | IPv6Address) -> T | None:
        reader = self._reader
        if reader is None:
            return None
        key = str(ip)
        cache = self._cache
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
        try:
            result = self._kind.extract(reader.get(key))
        except (ValueError, AttributeError, TypeError):
            result = None
        except (maxminddb.InvalidDatabaseError, RecursionError):
            # A corrupt record must not escape into the request middleware
            # (HTTP 500). Unknown is the strict answer for the country filter.
            result = None
            if not self._corrupt_warned:
                self._corrupt_warned = True
                _LOGGER.warning(
                    "HA Firewall: the %s database contains a corrupt record; "
                    "affected addresses are treated as unknown",
                    self._kind.label,
                )
        cache[key] = result
        if len(cache) > CACHE_SIZE:
            cache.popitem(last=False)
        return result

    def close(self) -> None:
        """Drop the reader; in-flight or queued work started before is void."""
        self._generation += 1
        self._update_attempted = False
        if self._reader is not None:
            self._reader.close()
            self._reader = None
        self._cache = OrderedDict()
        self._notify()

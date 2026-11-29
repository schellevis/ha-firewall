"""GeoIP country database (DB-IP Lite, MMDB) with safe download and swap."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime
import json
import logging
import os
from pathlib import Path
from ipaddress import IPv4Address, IPv6Address
import zlib

import aiohttp
import maxminddb
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.util import dt as dt_util

from .const import GEOIP_FILE, GEOIP_META, GEOIP_URL, GEOIP_USER_AGENT

_LOGGER = logging.getLogger(__name__)

MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
SENTINEL_IPS = ("1.1.1.1", "8.8.8.8")
CACHE_SIZE = 4096
_CHUNK = 65536


class _Rejected(Exception):
    """Candidate database rejected."""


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


def _validate(reader: maxminddb.Reader) -> None:
    """Raise _Rejected unless the reader is a usable country database."""
    try:
        db_type = reader.metadata().database_type
        if "country" not in db_type.lower():
            raise _Rejected(f"wrong database type {db_type!r}")
        for ip in SENTINEL_IPS:
            rec = reader.get(ip)
            if not isinstance(rec, dict) or not isinstance(
                (rec.get("country") or {}).get("iso_code"), str
            ):
                raise _Rejected(f"sentinel {ip} missing")
    except _Rejected:
        raise
    except Exception as err:  # noqa: BLE001 - any parse problem is a rejection
        raise _Rejected(f"unreadable database: {err}") from err


def _open_validated(path: Path) -> maxminddb.Reader:
    try:
        reader = maxminddb.open_database(str(path), maxminddb.MODE_MEMORY)
    except Exception as err:  # noqa: BLE001
        raise _Rejected(f"cannot open database: {err}") from err
    try:
        _validate(reader)
    except _Rejected:
        reader.close()
        raise
    return reader


def _load_existing(directory: Path) -> tuple[maxminddb.Reader | None, str | None]:
    path = directory / GEOIP_FILE
    if not path.is_file():
        return None, None
    try:
        reader = _open_validated(path)
    except _Rejected as err:
        _LOGGER.warning("Existing GeoIP database unusable: %s", err)
        return None, None
    return reader, _read_meta(directory / GEOIP_META)


def _install(
    directory: Path, data: bytes, month: str
) -> tuple[maxminddb.Reader, bool]:
    """Decompress, validate and install a candidate. Returns (reader, meta_ok)."""
    directory.mkdir(parents=True, exist_ok=True)
    final = directory / GEOIP_FILE
    tmp = directory / (GEOIP_FILE + ".tmp")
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
        reader = _open_validated(tmp)
        try:
            os.replace(tmp, final)
        except BaseException:
            reader.close()
            raise
    finally:
        tmp.unlink(missing_ok=True)
    try:
        _write_meta(directory / GEOIP_META, month)
    except OSError as err:
        _LOGGER.warning("Could not write GeoIP meta file: %s", err)
        return reader, False
    return reader, True


class GeoIPDatabase:
    """Country lookup backed by a DB-IP Lite MMDB file."""

    def __init__(self, hass: HomeAssistant, directory: Path) -> None:
        self._hass = hass
        self._dir = directory
        self._reader: maxminddb.Reader | None = None
        self._month: str | None = None
        self._meta_pending = False
        self._cache: OrderedDict[str, str | None] = OrderedDict()
        self._listeners: list[Callable[[], None]] = []

    @property
    def loaded(self) -> bool:
        return self._reader is not None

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
                _LOGGER.exception("GeoIP listener failed")

    def _swap(self, reader: maxminddb.Reader, month: str | None) -> None:
        old = self._reader
        self._reader = reader
        self._month = month
        self._cache = OrderedDict()
        if old is not None:
            old.close()
        self._notify()

    async def async_load(self) -> bool:
        reader, month = await self._hass.async_add_executor_job(
            _load_existing, self._dir
        )
        if reader is None:
            return False
        self._swap(reader, month)
        return True

    async def async_update(self, now: datetime | None = None) -> bool:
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
            url = GEOIP_URL.format(year=year, month=mon)
            try:
                data = await self._fetch(session, url)
            except (aiohttp.ClientError, TimeoutError, _Rejected) as err:
                _LOGGER.warning("GeoIP download failed: %s", err or type(err).__name__)
                return False
            if data is not None:
                month = f"{year:04d}-{mon:02d}"
                break
        if data is None:
            _LOGGER.warning("GeoIP database not available for %s", current)
            return False

        try:
            reader, meta_ok = await self._hass.async_add_executor_job(
                _install, self._dir, data, month
            )
        except _Rejected as err:
            _LOGGER.warning("GeoIP database rejected: %s", err)
            return False
        except OSError as err:
            _LOGGER.warning("GeoIP database install failed: %s", err)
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
                _write_meta, self._dir / GEOIP_META, month
            )
        except OSError as err:
            _LOGGER.warning("Could not write GeoIP meta file: %s", err)
            return
        self._meta_pending = False

    def lookup(self, ip: IPv4Address | IPv6Address) -> str | None:
        reader = self._reader
        if reader is None:
            return None
        key = str(ip)
        cache = self._cache
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
        try:
            rec = reader.get(key)
            code = (rec or {}).get("country", {}).get("iso_code")
            result = code.upper() if isinstance(code, str) else None
        except (ValueError, AttributeError, TypeError):
            result = None
        cache[key] = result
        if len(cache) > CACHE_SIZE:
            cache.popitem(last=False)
        return result

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()
            self._reader = None
        self._cache = OrderedDict()

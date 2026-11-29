"""TOTP-protected unlock view and manager for HA Firewall."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta
from enum import StrEnum
import hashlib
import hmac
from html import escape
from http import HTTPStatus
from ipaddress import ip_address
import logging
import os
from typing import Any

from aiohttp import web
from homeassistant.components import persistent_notification
from homeassistant.components.http import HomeAssistantView
from homeassistant.components.http.ban import (
    KEY_BAN_MANAGER,
    KEY_FAILED_LOGIN_ATTEMPTS,
    KEY_LOGIN_THRESHOLD,
    process_success_login,
)
from homeassistant.components.http.const import KEY_HASS
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.hassio import get_supervisor_ip, is_hassio
from homeassistant.helpers.json import save_json
from homeassistant.util import dt as dt_util
from homeassistant.util.json import load_json
import pyotp

from .const import EVENT_UNLOCKED, LIMIT_GLOBAL, LIMIT_PER_IP, LIMIT_WINDOW
from .rules import IPAddress, parse_ip

_LOGGER = logging.getLogger(__name__)

UNLOCK_MANAGER_KEY = "ha_firewall_unlock_manager"
RECORD_KEY = "ha_firewall.unlock"
RECORD_FILE = "ha_firewall.unlock"
TOTP_STEP = 30
MAX_TRACKED_IPS = 10_000

NOTIFICATION_ID_BAN = "ip-ban"


class UnlockResult(StrEnum):
    """Outcome of an unlock attempt."""

    OK = "ok"
    INVALID = "invalid"
    LIMITED = "limited"
    STORAGE_ERROR = "storage_error"
    RETIRED = "retired"


def secret_id(secret: str) -> str:
    """Return the first 16 hex chars of sha256(secret)."""
    return hashlib.sha256(secret.encode()).hexdigest()[:16]


def verify_totp(
    secret: str, code: str, now: float, last_used_counter: int
) -> int | None:
    """Return the matching time-step counter (window +-1) or None (pure)."""
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current = int(now // TOTP_STEP)
    matched: int | None = None
    for counter in (current - 1, current, current + 1):
        expected = totp.generate_otp(counter)
        if (
            hmac.compare_digest(expected.encode(), code.encode())
            and counter > last_used_counter
        ):
            matched = counter
    return matched


def _save_record(path: str, envelope: dict[str, Any]) -> None:
    """Write the record (executor)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)  # noqa: PTH103, PTH120
    save_json(path, envelope, private=True, atomic_writes=True)


async def _async_write_record(
    hass: HomeAssistant, path: str, envelope: dict[str, Any]
) -> None:
    """Confirmed write of the record (raises on failure)."""
    await hass.async_add_executor_job(_save_record, path, envelope)


def _valid_record(raw: Any) -> bool:
    """Return True if raw has the Store envelope shape and expected data."""
    if not isinstance(raw, dict):
        return False
    if not all(k in raw for k in ("version", "minor_version", "key", "data")):
        return False
    data = raw["data"]
    if not isinstance(data, dict):
        return False
    counter = data.get("last_used_counter")
    return (
        isinstance(data.get("secret_id"), str)
        and isinstance(counter, int)
        and not isinstance(counter, bool)
    )


class UnlockManager:
    """Grants, limiter and the persisted TOTP counter."""

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        unlock_id: str,
        totp_secret: str,
        enrolled_counter: int,
        minutes_getter: Callable[[], int],
        country_getter: Callable[[IPAddress], str | None],
    ) -> None:
        """Initialize the manager."""
        self._hass = hass
        self._unlock_id = unlock_id
        self._secret = totp_secret
        self._secret_id = secret_id(totp_secret)
        self._enrolled_counter = enrolled_counter
        self._minutes_getter = minutes_getter
        self._country_getter = country_getter
        self._path = hass.config.path(".storage", RECORD_FILE)
        self._last_counter = enrolled_counter
        self._lock = asyncio.Lock()
        self._retired = False
        self._unavailable = False
        self._grants: dict[IPAddress, datetime] = {}
        self._ip_failures: dict[IPAddress, deque[datetime]] = {}
        self._global_failures: deque[datetime] = deque()

    @property
    def secret_id(self) -> str:
        """Return the id of the current secret."""
        return self._secret_id

    @property
    def retired(self) -> bool:
        """Return True once retired."""
        return self._retired

    @property
    def unavailable(self) -> bool:
        """Return True if the record could not be loaded."""
        return self._unavailable

    async def async_load(self) -> None:
        """Load the record file and apply the secret_id check."""
        try:
            raw = await self._hass.async_add_executor_job(
                self._load_sync
            )
        except HomeAssistantError as err:
            self._set_unavailable(f"unreadable ({type(err).__name__})")
            return
        if raw is None:
            return
        if not _valid_record(raw):
            self._set_unavailable("unexpected content")
            return
        data = raw["data"]
        if data["secret_id"] == self._secret_id:
            self._last_counter = max(data["last_used_counter"], self._enrolled_counter)

    def _load_sync(self) -> Any:
        return load_json(self._path, default=None)

    def _set_unavailable(self, reason: str) -> None:
        self._unavailable = True
        _LOGGER.warning(
            "HA Firewall: unlock record is %s; unlocking is disabled until it is "
            "repaired (the firewall rules keep enforcing)",
            reason,
        )

    # --- grants -----------------------------------------------------------

    def is_unlocked(self, ip: IPAddress) -> bool:
        """Return True if the IP has an unexpired grant."""
        expiry = self._grants.get(ip)
        if expiry is None:
            return False
        if expiry <= dt_util.utcnow():
            del self._grants[ip]
            return False
        return True

    def id_matches(self, unlock_id: str) -> bool:
        """Constant-time comparison of the unlock id."""
        return hmac.compare_digest(unlock_id.encode(), self._unlock_id.encode())

    # --- limiter ----------------------------------------------------------

    def _purge(self, now: datetime) -> None:
        cutoff = now - LIMIT_WINDOW
        while self._global_failures and self._global_failures[0] <= cutoff:
            self._global_failures.popleft()
        # dict order = order of last activity; stop at the first fresh entry
        while self._ip_failures:
            oldest = next(iter(self._ip_failures))
            failures = self._ip_failures[oldest]
            while failures and failures[0] <= cutoff:
                failures.popleft()
            if failures:
                break
            del self._ip_failures[oldest]

    def limited(self, ip: IPAddress | None) -> bool:
        """Return True if the per-IP or the global limit is reached."""
        self._purge(dt_util.utcnow())
        if len(self._global_failures) >= LIMIT_GLOBAL:
            return True
        if ip is None:
            return False
        failures = self._ip_failures.get(ip)
        return failures is not None and len(failures) >= LIMIT_PER_IP

    def _record_ip(self, ip: IPAddress, now: datetime) -> None:
        failures = self._ip_failures.pop(ip, None) or deque()
        failures.append(now)
        self._ip_failures[ip] = failures
        while len(self._ip_failures) > MAX_TRACKED_IPS:
            del self._ip_failures[next(iter(self._ip_failures))]

    def record_id_failure(self, ip: IPAddress | None) -> None:
        """Record a wrong-id failure (per IP only)."""
        now = dt_util.utcnow()
        self._purge(now)
        if ip is not None:
            self._record_ip(ip, now)

    def record_code_failure(self, ip: IPAddress | None) -> None:
        """Record a wrong-code failure (per IP and global)."""
        now = dt_util.utcnow()
        self._purge(now)
        if ip is not None:
            self._record_ip(ip, now)
        self._global_failures.append(now)

    # --- unlock -----------------------------------------------------------

    async def async_try_unlock(
        self, ip: IPAddress, code: str
    ) -> tuple[UnlockResult, datetime | None]:
        """Verify, persist and grant. Survives cancellation of the caller."""
        task = self._hass.async_create_task(
            self._async_try_unlock(ip, code), "ha_firewall unlock"
        )
        return await asyncio.shield(task)

    async def _async_try_unlock(
        self, ip: IPAddress, code: str
    ) -> tuple[UnlockResult, datetime | None]:
        hass = self._hass
        async with self._lock:
            if self._retired:
                return UnlockResult.RETIRED, None
            if self._unavailable or hass.is_stopping:
                return UnlockResult.STORAGE_ERROR, None
            now = dt_util.utcnow()
            counter = verify_totp(self._secret, code, now.timestamp(), self._last_counter)
            if counter is None:
                return UnlockResult.INVALID, None
            envelope = {
                "version": 1,
                "minor_version": 1,
                "key": RECORD_KEY,
                "data": {"secret_id": self._secret_id, "last_used_counter": counter},
            }
            try:
                await _async_write_record(hass, self._path, envelope)
            except (HomeAssistantError, OSError) as err:
                _LOGGER.error(
                    "HA Firewall: could not persist unlock record (%s)",
                    type(err).__name__,
                )
                return UnlockResult.STORAGE_ERROR, None
            self._last_counter = counter
            if hass.is_stopping:
                return UnlockResult.STORAGE_ERROR, None
            expiry = dt_util.utcnow() + timedelta(minutes=self._minutes_getter())
            self._purge_grants()
            self._grants[ip] = expiry
            self._announce(ip, expiry)
            return UnlockResult.OK, expiry

    def _purge_grants(self) -> None:
        now = dt_util.utcnow()
        for key in [k for k, v in self._grants.items() if v <= now]:
            del self._grants[key]

    def _announce(self, ip: IPAddress, expiry: datetime) -> None:
        hass = self._hass
        country = self._country_getter(ip)
        local_expiry = dt_util.as_local(expiry).strftime("%H:%M")
        suffix = str(ip).replace(".", "_").replace(":", "_")
        persistent_notification.async_create(
            hass,
            f"{ip} ({country or 'unknown'}) was unlocked until {local_expiry}.",
            "HA Firewall: IP unlocked",
            f"ha_firewall_unlock_{suffix}",
        )
        hass.bus.async_fire(
            EVENT_UNLOCKED,
            {"ip": str(ip), "country": country, "expires_at": expiry.isoformat()},
        )

    async def async_retire(self) -> None:
        """Wait for in-flight work, then stop accepting attempts."""
        async with self._lock:
            self._retired = True
            self._grants.clear()


async def async_count_native_failure(hass: HomeAssistant, request: web.Request) -> bool:
    """Count a failed attempt in HA's ban accounting (no URL log, no rDNS).

    Mirrors the accounting tail of HA's wrong-login handler. Returns True if
    the IP was banned.
    """
    try:
        native_ip = ip_address(request.remote)  # type: ignore[arg-type]
    except ValueError:
        return False
    _LOGGER.warning("HA Firewall: failed unlock attempt from %s", native_ip)
    app = request.app
    if KEY_BAN_MANAGER not in app or app[KEY_LOGIN_THRESHOLD] < 1:
        return False
    app[KEY_FAILED_LOGIN_ATTEMPTS][native_ip] += 1
    if is_hassio(hass) and str(native_ip) == get_supervisor_ip():
        return False
    if app[KEY_FAILED_LOGIN_ATTEMPTS][native_ip] >= app[KEY_LOGIN_THRESHOLD]:
        await app[KEY_BAN_MANAGER].async_add_ban(native_ip)
        _LOGGER.warning(
            "HA Firewall: %s banned after too many failed attempts", native_ip
        )
        persistent_notification.async_create(
            hass,
            f"Too many login attempts from {native_ip}",
            "Banning IP address",
            NOTIFICATION_ID_BAN,
        )
        return True
    return False


_PAGE = (
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    "<title>HA Firewall</title></head><body>{body}</body></html>"
)
_FORM = (
    "<form method=\"post\"><input name=\"code\" inputmode=\"numeric\" "
    "autocomplete=\"one-time-code\" pattern=\"[0-9]{6}\" required autofocus>"
    "<button type=\"submit\">Unlock</button></form>"
)
_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex",
}


def _page(body: str, status: int = HTTPStatus.OK) -> web.Response:
    return web.Response(
        status=status,
        text=_PAGE.format(body=body),
        content_type="text/html",
        charset="utf-8",
        headers=_HEADERS,
    )


def _not_found() -> web.Response:
    return web.Response(status=HTTPStatus.NOT_FOUND, text="Not found")


class UnlockView(HomeAssistantView):
    """Secret URL that unlocks the caller's IP after a valid TOTP code."""

    url = "/api/ha_firewall/unlock/{unlock_id}"
    name = "api:ha_firewall:unlock"
    requires_auth = False

    async def _resolve(
        self, request: web.Request, unlock_id: str
    ) -> tuple[HomeAssistant, UnlockManager, IPAddress] | web.Response:
        hass: HomeAssistant = request.app[KEY_HASS]
        ip = parse_ip(request.remote)
        if ip is None:
            return _not_found()
        mgr: UnlockManager | None = hass.data.get(UNLOCK_MANAGER_KEY)
        if mgr is None or mgr.retired:
            return _not_found()
        if not mgr.id_matches(unlock_id):
            mgr.record_id_failure(ip)
            await async_count_native_failure(hass, request)
            return _not_found()
        return hass, mgr, ip

    async def get(self, request: web.Request, unlock_id: str) -> web.Response:
        """Show the code form."""
        resolved = await self._resolve(request, unlock_id)
        if isinstance(resolved, web.Response):
            return resolved
        return _page(_FORM)

    async def post(self, request: web.Request, unlock_id: str) -> web.Response:
        """Verify the code and unlock the caller's IP."""
        resolved = await self._resolve(request, unlock_id)
        if isinstance(resolved, web.Response):
            return resolved
        hass, mgr, ip = resolved
        if mgr.limited(ip):
            return _page(
                "<p>Too many attempts. Try again later.</p>",
                HTTPStatus.TOO_MANY_REQUESTS,
            )
        data = await request.post()
        code = data.get("code")
        if not isinstance(code, str):
            code = ""
        result, expiry = await mgr.async_try_unlock(ip, code)
        match result:
            case UnlockResult.OK:
                process_success_login(request)
                assert expiry is not None
                until = escape(dt_util.as_local(expiry).strftime("%H:%M"))
                return _page(f"<p>Unlocked until {until}.</p>")
            case UnlockResult.INVALID:
                mgr.record_code_failure(ip)
                await async_count_native_failure(hass, request)
                return _page("<p>Invalid code.</p>", HTTPStatus.FORBIDDEN)
            case UnlockResult.LIMITED:
                return _page(
                    "<p>Too many attempts. Try again later.</p>",
                    HTTPStatus.TOO_MANY_REQUESTS,
                )
            case UnlockResult.RETIRED:
                return _not_found()
            case _:
                return _page(
                    "<p>Temporarily unavailable.</p>",
                    HTTPStatus.SERVICE_UNAVAILABLE,
                )

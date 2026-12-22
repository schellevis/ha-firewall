"""TOTP-protected unlock view and manager for HA Firewall."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from enum import StrEnum
import hashlib
import hmac
from html import escape
from http import HTTPStatus
from ipaddress import IPv4Address, IPv6Address, ip_address
import logging
import os
import re
import time
from typing import Any, Final

from aiohttp import hdrs, web
from homeassistant.components import persistent_notification
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.hassio import get_supervisor_ip, is_hassio
from homeassistant.helpers.json import save_json
from homeassistant.util import dt as dt_util
from homeassistant.util.json import load_json
import pyotp

from . import compat
from .const import (
    EVENT_UNLOCKED,
    LIMIT_ALERT_DAY,
    LIMIT_DAY,
    LIMIT_GLOBAL,
    LIMIT_GLOBAL_DAY,
    LIMIT_GLOBAL_HARD,
    LIMIT_LOCKOUT,
    LIMIT_LOCKOUT_MAX,
    LIMIT_PER_IP,
    LIMIT_PER_IP_DAY,
    LIMIT_WINDOW,
    MIN_UNLOCK_MINUTES,
)
from .rules import (
    IPV6_SOURCE_PREFIX,  # noqa: F401 - re-exported
    IPAddress,
    Source,
    clamp_minutes,
    parse_ip,
    resolve_client,
    source_key,
)
from .runtime import active

_LOGGER = logging.getLogger(__name__)

UNLOCK_MANAGER_KEY = "ha_firewall_unlock_manager"
RECORD_KEY = "ha_firewall.unlock"
RECORD_FILE = "ha_firewall.unlock"
RECORD_VERSION = 1
RECORD_MINOR_VERSION = 1
TOTP_STEP = 30
MAX_TRACKED_IPS = 10_000

NOTIFICATION_ID_BAN = "ip-ban"
NOTIFICATION_ID_ATTACK = "ha_firewall_unlock_attack"

# Set once per process when native ban accounting had to be skipped.
_accounting_warned = False

# Same limit HA applies to its own unauthenticated auth views.
UNLOCK_MAX_BODY_SIZE: Final = 64 * 1024


def forwarded_for(request: web.Request) -> list[str]:
    """Return the raw X-Forwarded-For entries of a request (all headers, in order)."""
    headers = request.headers.getall(hdrs.X_FORWARDED_FOR, ())
    return [addr for header in headers for addr in header.split(",")]


_MISSING: Final = object()
_SECRET_ID_RE = re.compile(r"[0-9a-f]{16}")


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


def _record_envelope(sid: str, counter: int) -> dict[str, Any]:
    return {
        "version": RECORD_VERSION,
        "minor_version": RECORD_MINOR_VERSION,
        "key": RECORD_KEY,
        "data": {"secret_id": sid, "last_used_counter": counter},
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_record(raw: Any) -> bool:
    """Return True if raw is a record envelope this version can trust."""
    if not isinstance(raw, dict):
        return False
    if raw.get("key") != RECORD_KEY or raw.get("version") != RECORD_VERSION:
        return False
    minor = raw.get("minor_version")
    if not _is_int(minor) or minor < 1:
        return False
    data = raw.get("data")
    if not isinstance(data, dict):
        return False
    sid = data.get("secret_id")
    counter = data.get("last_used_counter")
    return (
        isinstance(sid, str)
        and _SECRET_ID_RE.fullmatch(sid) is not None
        and _is_int(counter)
        and counter >= 0
    )


async def async_write_fresh_record(
    hass: HomeAssistant, totp_secret: str, counter: int
) -> None:
    """Start a new record generation for a verified (rotated) secret.

    Replaces any previous record, including an unreadable one, so a verified
    reset recovers a corrupt record. Raises on failure.
    """
    await _async_write_record(
        hass,
        hass.config.path(".storage", RECORD_FILE),
        _record_envelope(secret_id(totp_secret), max(counter, 0)),
    )


# Limiter bucket: an IPv4 address, or the /64 of an IPv6 address.
limiter_source = source_key


def _grant_minutes(minutes: Any) -> int:
    try:
        return clamp_minutes(minutes)
    except ValueError:
        return MIN_UNLOCK_MINUTES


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
        on_unlock: Callable[[IPAddress], None] | None = None,
    ) -> None:
        """Initialize the manager."""
        self._on_unlock = on_unlock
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
        # Monotonic deadlines next to the wall-clock expiry: a grant ends at
        # whichever comes first, so setting the clock back cannot extend it.
        self._deadlines: dict[IPAddress, float] = {}
        self._ip_failures: dict[Source, deque[datetime]] = {}
        self._global_failures: deque[datetime] = deque()
        self._global_day: deque[datetime] = deque()
        self._next_hourly_alert = LIMIT_GLOBAL
        self._next_daily_alert = LIMIT_ALERT_DAY
        self._last_alert: datetime | None = None
        self._lockout_until: datetime | None = None
        self._lockout_span = LIMIT_LOCKOUT
        self._lockout_ended_at: datetime | None = None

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
        if raw is _MISSING:
            return
        if not _valid_record(raw):
            self._set_unavailable("unexpected content")
            return
        data = raw["data"]
        if data["secret_id"] == self._secret_id:
            self._last_counter = max(data["last_used_counter"], self._enrolled_counter)

    def _load_sync(self) -> Any:
        """Return the parsed record, or _MISSING if there is no file.

        A file containing JSON `null` is *not* missing: it is malformed.
        """
        if not os.path.isfile(self._path):  # noqa: PTH113
            return _MISSING
        return load_json(self._path, default=_MISSING)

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
        deadline = self._deadlines.get(ip)
        if expiry <= dt_util.utcnow() or (
            deadline is not None and time.monotonic() >= deadline
        ):
            del self._grants[ip]
            self._deadlines.pop(ip, None)
            return False
        return True

    def id_matches(self, unlock_id: str) -> bool:
        """Constant-time comparison of the unlock id."""
        return hmac.compare_digest(unlock_id.encode(), self._unlock_id.encode())

    # --- limiter ----------------------------------------------------------

    def _purge(self, now: datetime) -> None:
        hour = now - LIMIT_WINDOW
        day = now - LIMIT_DAY
        while self._global_failures and self._global_failures[0] <= hour:
            self._global_failures.popleft()
        while self._global_day and self._global_day[0] <= day:
            self._global_day.popleft()
        if len(self._global_failures) < LIMIT_GLOBAL:
            self._next_hourly_alert = LIMIT_GLOBAL
        if len(self._global_day) < LIMIT_ALERT_DAY:
            self._next_daily_alert = LIMIT_ALERT_DAY
        if self._lockout_until is not None and now >= self._lockout_until:
            self._lockout_ended_at = self._lockout_until
            self._lockout_until = None
        # dict order = order of last activity; stop at the first fresh entry
        while self._ip_failures:
            oldest = next(iter(self._ip_failures))
            failures = self._ip_failures[oldest]
            while failures and failures[0] <= day:
                failures.popleft()
            if failures:
                break
            del self._ip_failures[oldest]

    @staticmethod
    def _count_since(failures: deque[datetime] | None, cutoff: datetime) -> int:
        """Failures newer than cutoff.

        Counted by time, not by length: `_purge` only trims the least recently
        active sources, so a deque may still hold stamps older than a day.
        """
        if failures is None:
            return 0
        return sum(1 for stamp in failures if stamp > cutoff)

    def _locked_out(self, now: datetime) -> bool:
        return self._lockout_until is not None and now < self._lockout_until

    def limited(self, ip: IPAddress | None) -> bool:
        """Return True if this client may not try a code right now.

        - escalating lockout after the hard global cap: nobody may try;
        - hard global hourly or daily limit reached: nobody may try (absolute
          guess cap; the daily one also holds a guesser who stays just under
          the hourly cap and so never starts a lockout);
        - per-source hourly or daily limit reached: that source may not try;
        - soft global limit reached: only sources without a failure in the
          hour may try (one attempt each), so wrong codes from a few
          sources cannot lock a legitimate user out of the emergency unlock.
        """
        now = dt_util.utcnow()
        self._purge(now)
        if self._locked_out(now):
            return True
        total = len(self._global_failures)
        if total >= LIMIT_GLOBAL_HARD or len(self._global_day) >= LIMIT_GLOBAL_DAY:
            return True
        if ip is None:
            return total >= LIMIT_GLOBAL
        failures = self._ip_failures.get(limiter_source(ip))
        hourly = self._count_since(failures, now - LIMIT_WINDOW)
        daily = self._count_since(failures, now - LIMIT_DAY)
        if hourly >= LIMIT_PER_IP or daily >= LIMIT_PER_IP_DAY:
            return True
        return total >= LIMIT_GLOBAL and hourly > 0

    def _record_ip(self, ip: IPAddress, now: datetime) -> None:
        source = limiter_source(ip)
        failures = self._ip_failures.pop(source, None) or deque()
        failures.append(now)
        self._ip_failures[source] = failures
        while len(self._ip_failures) > MAX_TRACKED_IPS:
            del self._ip_failures[next(iter(self._ip_failures))]

    def record_code_failure(self, ip: IPAddress | None) -> None:
        """Record a wrong-code failure (per source and global)."""
        now = dt_util.utcnow()
        self._purge(now)
        if ip is not None:
            self._record_ip(ip, now)
        self._global_failures.append(now)
        self._global_day.append(now)
        if (
            len(self._global_failures) >= LIMIT_GLOBAL_HARD
            and not self._locked_out(now)
        ):
            self._begin_lockout(now)
        self._maybe_alert(now)

    def _begin_lockout(self, now: datetime) -> None:
        """Lock everyone out; double the duration on a repeat within a day."""
        if (
            self._lockout_ended_at is not None
            and now - self._lockout_ended_at >= LIMIT_DAY
        ):
            self._lockout_span = LIMIT_LOCKOUT
        elif self._lockout_ended_at is not None:
            doubled = self._lockout_span * 2
            self._lockout_span = (
                doubled if doubled <= LIMIT_LOCKOUT_MAX else LIMIT_LOCKOUT_MAX
            )
        else:
            self._lockout_span = LIMIT_LOCKOUT
        self._lockout_until = now + self._lockout_span

    def _maybe_alert(self, now: datetime) -> None:
        """Alert when a count doubles, and daily while guessing continues.

        The doubling thresholds alone go quiet under a steady rate (the count
        stops growing), so an ongoing day above the threshold alerts again
        once 24 hours have passed since the last notification.
        """
        hourly = len(self._global_failures)
        daily = len(self._global_day)
        alert = daily >= LIMIT_ALERT_DAY and (
            self._last_alert is None or now - self._last_alert >= LIMIT_DAY
        )
        if hourly >= self._next_hourly_alert:
            alert = True
            while hourly >= self._next_hourly_alert:
                self._next_hourly_alert *= 2
        if daily >= self._next_daily_alert:
            alert = True
            while daily >= self._next_daily_alert:
                self._next_daily_alert *= 2
        if alert:
            self._last_alert = now
            self._alert()

    def _alert(self) -> None:
        """Tell the owner the unlock URL is being guessed (no id or code shown)."""
        _LOGGER.warning(
            "HA Firewall: many wrong codes were entered on the emergency unlock "
            "URL; it may have leaked"
        )
        persistent_notification.async_create(
            self._hass,
            "Many wrong codes were entered on your emergency unlock URL. If that "
            "was not you, the URL may have leaked: use \"Reset emergency unlock\" "
            "in the HA Firewall options.",
            "HA Firewall: unlock URL under attack?",
            NOTIFICATION_ID_ATTACK,
        )

    # --- unlock -----------------------------------------------------------

    async def async_try_unlock(
        self,
        ip: IPAddress,
        code: str,
        on_failure: Callable[[], Awaitable[Any]] | None = None,
    ) -> tuple[UnlockResult, datetime | None]:
        """Check the limiter, verify, account, persist and grant.

        Runs as one manager-owned task under the lock (shielded), so the
        limiter check and the failure accounting (including `on_failure`, the
        native ban accounting) cannot be raced by concurrent requests or
        skipped by cancelling the caller.
        """
        task = self._hass.async_create_task(
            self._async_try_unlock(ip, code, on_failure), "ha_firewall unlock"
        )
        return await asyncio.shield(task)

    async def _async_try_unlock(
        self,
        ip: IPAddress,
        code: str,
        on_failure: Callable[[], Awaitable[Any]] | None,
    ) -> tuple[UnlockResult, datetime | None]:
        hass = self._hass
        async with self._lock:
            if self._retired:
                return UnlockResult.RETIRED, None
            if self._unavailable or hass.is_stopping:
                return UnlockResult.STORAGE_ERROR, None
            if self.limited(ip):
                return UnlockResult.LIMITED, None
            now = dt_util.utcnow()
            counter = verify_totp(self._secret, code, now.timestamp(), self._last_counter)
            if counter is None:
                self.record_code_failure(ip)
                if on_failure is not None:
                    try:
                        await on_failure()
                    except Exception:  # noqa: BLE001 - accounting is best effort
                        _LOGGER.exception("HA Firewall: failed-attempt accounting failed")
                return UnlockResult.INVALID, None
            envelope = _record_envelope(self._secret_id, counter)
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
            duration = timedelta(minutes=_grant_minutes(self._minutes_getter()))
            expiry = dt_util.utcnow() + duration
            self._purge_grants()
            self._grants[ip] = expiry
            self._deadlines[ip] = time.monotonic() + duration.total_seconds()
            if self._on_unlock is not None:
                try:
                    self._on_unlock(ip)
                except Exception:  # noqa: BLE001 - the grant stands
                    _LOGGER.exception("HA Firewall: could not release an unlocked client")
            # The grant is committed: a failing notification must not turn it
            # into an error response.
            try:
                self._announce(ip, expiry)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("HA Firewall: could not announce an unlock")
            return UnlockResult.OK, expiry

    def _purge_grants(self) -> None:
        now = dt_util.utcnow()
        mono = time.monotonic()
        for key in [
            k
            for k, v in self._grants.items()
            if v <= now or mono >= self._deadlines.get(k, float("inf"))
        ]:
            del self._grants[key]
            self._deadlines.pop(key, None)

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
            self._deadlines.clear()


def _native_forms(ip: IPAddress) -> tuple[IPAddress, ...]:
    """Both spellings of an IPv4 address as HA's ban lookup may see them."""
    if isinstance(ip, IPv4Address):
        return ip, IPv6Address(f"::ffff:{ip}")
    return (ip,)


def _native_accounting_usable(app: web.Application) -> bool:
    """True when HA's ban accounting can be used; logs once when it cannot.

    An IP ban that is disabled (keys resolved, no ban manager) is a normal
    configuration and stays silent. A renamed symbol or a changed surface is a
    compatibility problem: skip the accounting and say so once per process.
    """
    global _accounting_warned  # noqa: PLW0603
    if compat.ban_disabled(app):
        return False
    if compat.native_accounting_ok(app):
        return True
    if not _accounting_warned:
        _accounting_warned = True
        _LOGGER.warning(
            "HA Firewall: Home Assistant's ban accounting is not usable; failed "
            "unlock attempts are not counted towards its ban"
        )
    return False


async def async_count_native_failure(hass: HomeAssistant, request: web.Request) -> bool:
    """Count a failed attempt in HA's ban accounting (no URL log, no rDNS).

    Mirrors the accounting tail of HA's wrong-login handler. IPv4-mapped IPv6
    is normalised: attempts are counted under the IPv4 address and a ban
    covers both the IPv4 and the `::ffff:` form, because HA's ban middleware
    compares the raw remote and either form could otherwise evade the other.
    Returns True if the IP was banned.
    """
    ip = parse_ip(request.remote)
    if ip is None:
        return False
    _LOGGER.warning("HA Firewall: failed unlock attempt from %s", ip)
    app = request.app
    if not _native_accounting_usable(app):
        return False
    threshold = app[compat.KEY_LOGIN_THRESHOLD]
    if threshold < 1:
        return False
    attempts = app[compat.KEY_FAILED_LOGIN_ATTEMPTS]
    attempts[ip] += 1
    if is_hassio(hass) and str(ip) == get_supervisor_ip():
        return False
    if attempts[ip] >= threshold:
        for form in _native_forms(ip):
            await app[compat.KEY_BAN_MANAGER].async_add_ban(form)
        _LOGGER.warning("HA Firewall: %s banned after too many failed attempts", ip)
        persistent_notification.async_create(
            hass,
            f"Too many login attempts from {ip}",
            "Banning IP address",
            NOTIFICATION_ID_BAN,
        )
        return True
    return False


def _reset_native_failures(request: web.Request, ip: IPAddress) -> None:
    """Reset HA's failed-attempt counter after a success (both spellings)."""
    app = request.app
    if not _native_accounting_usable(app) or app[compat.KEY_LOGIN_THRESHOLD] < 1:
        return
    attempts = app[compat.KEY_FAILED_LOGIN_ATTEMPTS]
    for form in (*_native_forms(ip), ip_address(request.remote)):  # type: ignore[arg-type]
        attempts.pop(form, None)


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
    # Byte-identical to aiohttp's own answer for an unknown route.
    return web.Response(status=HTTPStatus.NOT_FOUND, text="404: Not Found")


def _too_many() -> web.Response:
    return _page(
        "<p>Too many attempts. Try again later.</p>", HTTPStatus.TOO_MANY_REQUESTS
    )


def _declared_small(request: web.Request) -> bool:
    """True for an identity-encoded body with a known length within the limit."""
    encoding = request.headers.get(hdrs.CONTENT_ENCODING, "").strip().lower()
    length = request.content_length
    return (
        encoding in ("", "identity")
        and length is not None
        and length <= UNLOCK_MAX_BODY_SIZE
    )


class UnlockView(HomeAssistantView):
    """Secret URL that unlocks the caller's IP after a valid TOTP code."""

    url = "/api/ha_firewall/unlock/{unlock_id}"
    name = "api:ha_firewall:unlock"
    requires_auth = False
    max_body_size = UNLOCK_MAX_BODY_SIZE

    def __init__(self, hass: HomeAssistant) -> None:
        """Bind the view to this Home Assistant instance."""
        self._hass = hass

    async def _resolve(
        self, request: web.Request, unlock_id: str
    ) -> tuple[HomeAssistant, UnlockManager, IPAddress] | web.Response:
        hass = self._hass
        found = active(hass)
        if found is None:
            return _not_found()
        rt, _entry = found
        trusted = rt.settings.trusted
        # The identity the firewall itself uses: a mixed forwarded chain is
        # unidentified, so a local hop is never unlocked, counted or banned.
        ip = resolve_client(request.remote, forwarded_for(request), trusted)
        if ip is None:
            return _not_found()
        mgr: UnlockManager | None = hass.data.get(UNLOCK_MANAGER_KEY)
        if mgr is None or mgr.retired:
            return _not_found()
        if not mgr.id_matches(unlock_id):
            # Like any unknown URL: no accounting. Counting wrong ids would let
            # anyone without the (256-bit) id fill the limiter or HA's ban
            # counter for an address they can spoof (ban poisoning).
            return _not_found()
        return hass, mgr, ip

    async def get(self, request: web.Request, unlock_id: str) -> web.Response:
        """Show the code form."""
        resolved = await self._resolve(request, unlock_id)
        if isinstance(resolved, web.Response):
            return resolved
        _hass, mgr, ip = resolved
        if mgr.limited(ip):
            return _too_many()
        return _page(_FORM)

    async def post(self, request: web.Request, unlock_id: str) -> web.Response:
        """Verify the code and unlock the caller's IP."""
        resolved = await self._resolve(request, unlock_id)
        if isinstance(resolved, web.Response):
            return resolved
        hass, mgr, ip = resolved
        if mgr.limited(ip):  # cheap early exit; re-checked under the lock
            return _too_many()
        # Cap the body here as well: HA applies `max_body_size` only from
        # 2026.11; on 2026.10.x the general 16 MiB limit would apply. This is
        # the same request attribute HA's own view wrapper sets.
        if compat.body_limit_ok():
            request._client_max_size = UNLOCK_MAX_BODY_SIZE  # noqa: SLF001
        elif not _declared_small(request):
            # aiohttp no longer honours the attribute: accept only an
            # undecoded body of known, small size (before any accounting).
            return _page("<p>Request too large.</p>", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        data = await request.post()
        code = data.get("code")
        if not isinstance(code, str):
            code = ""

        async def _count_native() -> None:
            await async_count_native_failure(hass, request)

        result, expiry = await mgr.async_try_unlock(ip, code, _count_native)
        match result:
            case UnlockResult.OK:
                _reset_native_failures(request, ip)
                assert expiry is not None
                until = escape(dt_util.as_local(expiry).strftime("%H:%M"))
                return _page(f"<p>Unlocked until {until}.</p>")
            case UnlockResult.INVALID:
                return _page("<p>Invalid code.</p>", HTTPStatus.FORBIDDEN)
            case UnlockResult.LIMITED:
                return _too_many()
            case UnlockResult.RETIRED:
                return _not_found()
            case _:
                return _page(
                    "<p>Temporarily unavailable.</p>",
                    HTTPStatus.SERVICE_UNAVAILABLE,
                )

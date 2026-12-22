"""Runtime compatibility check for the private Home Assistant surfaces we use.

This is the only module that imports the private ``http.ban`` symbols and
``is_supervisor_unix_socket_request``, each resolved independently, so a rename
in Home Assistant can never stop the integration (and its request hook) from
loading. Consumers use module-qualified access (``compat.KEY_BAN_MANAGER``,
``compat.is_supervisor_unix_socket_request``) so a patched value reaches every
use site.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
import logging
from typing import Any

from aiohttp import web
from homeassistant.core import HomeAssistant

try:
    from homeassistant.components.http import ban as _ban
except ImportError:  # pragma: no cover - the http component ships with HA
    _ban = None

try:
    from homeassistant.components.http import const as _http_const
except ImportError:  # pragma: no cover - the http component ships with HA
    _http_const = None

KEY_BAN_MANAGER = getattr(_ban, "KEY_BAN_MANAGER", None)
KEY_FAILED_LOGIN_ATTEMPTS = getattr(_ban, "KEY_FAILED_LOGIN_ATTEMPTS", None)
KEY_LOGIN_THRESHOLD = getattr(_ban, "KEY_LOGIN_THRESHOLD", None)
_SUPERVISOR_CHECK: Callable[[Any], bool] | None = getattr(
    _http_const, "is_supervisor_unix_socket_request", None
)
if not callable(_SUPERVISOR_CHECK):
    _SUPERVISOR_CHECK = None

_LOGGER = logging.getLogger(__name__)


def body_limit_ok() -> bool:
    """True when aiohttp still honours BaseRequest._client_max_size."""
    try:
        return "_client_max_size" in web.BaseRequest.ATTRS
    except Exception:  # noqa: BLE001 - never raise from a compatibility check
        return False


def is_supervisor_unix_socket_request(request: Any) -> bool:
    """True for a Supervisor unix-socket request; False if the helper is gone.

    A missing helper fails closed: those requests are then filtered like any
    other unidentified client, instead of preventing the hook from loading.
    """
    check = _SUPERVISOR_CHECK
    if check is None:
        return False
    try:
        return bool(check(request))
    except Exception:  # noqa: BLE001 - never raise from the request path
        return False


def _keys_resolved() -> bool:
    return (
        KEY_BAN_MANAGER is not None
        and KEY_FAILED_LOGIN_ATTEMPTS is not None
        and KEY_LOGIN_THRESHOLD is not None
    )


def ban_disabled(app: Any) -> bool:
    """True when the keys resolved but Home Assistant's IP ban is not enabled."""
    return _keys_resolved() and KEY_BAN_MANAGER not in app


def _manager_surfaces(app: Any) -> list[str]:
    """Missing ban-manager surfaces (only valid when the ban manager exists)."""
    missing: list[str] = []
    checks = (
        (
            "IpBanManager.async_add_ban",
            lambda: callable(getattr(app[KEY_BAN_MANAGER], "async_add_ban", None)),
        ),
        (
            "http.ban failed-attempts mapping",
            lambda: KEY_FAILED_LOGIN_ATTEMPTS in app
            and isinstance(app[KEY_FAILED_LOGIN_ATTEMPTS], defaultdict)
            and app[KEY_FAILED_LOGIN_ATTEMPTS].default_factory is int,
        ),
        (
            "http.ban login threshold value",
            lambda: type(app.get(KEY_LOGIN_THRESHOLD)) is int,
        ),
    )
    for name, check in checks:
        try:
            ok = bool(check())
        except Exception:  # noqa: BLE001
            ok = False
        if not ok:
            missing.append(name)
    return missing


def missing_surfaces(hass: HomeAssistant) -> list[str]:
    """Names of private HA/aiohttp surfaces the unlock needs that are missing.

    Pure attribute checks, no I/O, never raises (an unexpected exception while
    checking a surface reports that surface as missing). An empty list means
    compatible. When Home Assistant's IP ban is disabled (the ban manager key
    resolves but is not in the app), the ban-manager surfaces are not checked:
    that state is reported by the threshold issue instead.
    """
    missing: list[str] = []
    for name, key in (
        ("http.ban KEY_BAN_MANAGER", KEY_BAN_MANAGER),
        ("http.ban KEY_FAILED_LOGIN_ATTEMPTS", KEY_FAILED_LOGIN_ATTEMPTS),
        ("http.ban KEY_LOGIN_THRESHOLD", KEY_LOGIN_THRESHOLD),
    ):
        if key is None:
            missing.append(name)
    if not body_limit_ok():
        missing.append("aiohttp BaseRequest._client_max_size")
    if _SUPERVISOR_CHECK is None:
        missing.append("http.const is_supervisor_unix_socket_request")
    try:
        app = hass.http.app
        if _keys_resolved() and KEY_BAN_MANAGER in app:
            missing.extend(_manager_surfaces(app))
    except Exception:  # noqa: BLE001
        missing.append("http.ban application state")
    return missing


def native_accounting_ok(app: web.Application) -> bool:
    """True when HA's ban accounting can be used as the unlock expects."""
    try:
        return (
            _keys_resolved()
            and KEY_BAN_MANAGER in app
            and not _manager_surfaces(app)
        )
    except Exception:  # noqa: BLE001
        return False

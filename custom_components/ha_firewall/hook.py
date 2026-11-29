"""Request hook (aiohttp middleware) for HA Firewall."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from html import escape
import logging

from aiohttp import web, web_app
from homeassistant.components.http.const import is_supervisor_unix_socket_request
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from .const import DOMAIN, EVENT_BLOCKED, HOOK_INSTALLED_KEY
from .rules import Rule, decide, parse_ip
from .unlock import UNLOCK_MANAGER_KEY

_LOGGER = logging.getLogger(__name__)

MESSAGES = {
    Rule.LOGIN: "Login is only possible from your home network.",
    Rule.COUNTRY: "Access from your location is not allowed.",
}

_HTML = (
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    "<title>Access denied</title></head><body>"
    "<h1>Access denied</h1><p>{message}</p></body></html>"
)


def _wants_html(request: web.Request) -> bool:
    """Return True if the block response should be an HTML page."""
    path = request.path
    if path == "/auth/authorize" and request.method == "GET":
        return True
    return not path.startswith(("/api/", "/auth/"))


def _block_response(request: web.Request, rule: Rule) -> web.Response:
    """Build the 403 response for a blocked request (no IP/config details)."""
    message = MESSAGES[rule]
    if _wants_html(request):
        return web.Response(
            status=403,
            text=_HTML.format(message=escape(message)),
            content_type="text/html",
            charset="utf-8",
        )
    return web.json_response({"message": message}, status=403)


def _never_unlocked(_ip: object) -> bool:
    return False


def _build_middleware(hass: HomeAssistant) -> Callable[..., Awaitable[web.StreamResponse]]:
    """Create the firewall middleware bound to hass."""

    @web.middleware
    async def firewall_middleware(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        rt = hass.data.get(DOMAIN)
        if rt is None or is_supervisor_unix_socket_request(request):
            return await handler(request)

        s = rt.settings
        mgr = hass.data.get(UNLOCK_MANAGER_KEY)
        geoip = rt.geoip
        decision = decide(
            remote=request.remote,
            path=request.path,
            trusted=s.trusted,
            is_unlocked=mgr.is_unlocked if mgr is not None else _never_unlocked,
            login_lock=rt.login_lock,
            country_filter=rt.country_filter,
            lookup_country=(
                geoip.lookup if geoip is not None and geoip.loaded else None
            ),
            allowed_countries=s.allowed_countries,
        )
        if decision.allowed:
            return await handler(request)

        rule = decision.rule
        assert rule is not None
        ip = parse_ip(request.remote)
        ip_str = str(ip) if ip is not None else "unknown"
        now = dt_util.utcnow()
        if rt.stats.record(ip_str, decision.country, rule.value, request.path, now):
            hass.bus.async_fire(
                EVENT_BLOCKED,
                {
                    "ip": ip_str,
                    "country": decision.country,
                    "path": request.path,
                    "method": request.method,
                    "rule": rule.value,
                },
            )
            _LOGGER.warning(
                "Blocked %s request from %s (%s) to %s",
                rule.value,
                ip_str,
                decision.country,
                request.path,
            )
        return _block_response(request, rule)

    return firewall_middleware


def install_hook(hass: HomeAssistant) -> bool:
    """Install the firewall middleware once per process; True if installed."""
    if hass.data.get(HOOK_INSTALLED_KEY):
        return True
    app = hass.http.app
    mw = _build_middleware(hass)
    try:
        if not app.frozen:
            # _prepare_middleware reverses the list: the last public element
            # becomes tuple element 0, i.e. the innermost middleware.
            app.middlewares.append(mw)
        else:
            handlers = getattr(app, "_middlewares_handlers", None)
            cache_clear = getattr(
                web_app._cached_build_middleware,  # noqa: SLF001
                "cache_clear",
                None,
            )
            if (
                not isinstance(handlers, tuple)
                or not callable(cache_clear)
                or not hasattr(app, "_run_middlewares")
            ):
                raise TypeError("unsupported aiohttp internals")  # noqa: TRY301
            old_run = app._run_middlewares  # noqa: SLF001
            try:
                # aiohttp wraps in tuple order: element 0 is innermost.
                app._middlewares_handlers = ((mw, True), *handlers)  # noqa: SLF001
                app._run_middlewares = True  # noqa: SLF001
                cache_clear()
            except Exception:
                app._middlewares_handlers = handlers  # noqa: SLF001
                app._run_middlewares = old_run  # noqa: SLF001
                raise
    except (AttributeError, TypeError, RuntimeError) as err:
        _LOGGER.error("Could not install HA Firewall request hook: %s", err)
        return False
    hass.data[HOOK_INSTALLED_KEY] = True
    return True

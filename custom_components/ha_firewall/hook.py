"""Request hook (aiohttp middleware) for HA Firewall."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from html import escape
import logging

from aiohttp import hdrs, web, web_app
from homeassistant.components.http.const import is_supervisor_unix_socket_request
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

try:
    from hass_nabucasa.remote import is_cloud_request as _is_cloud_request
except ImportError:  # pragma: no cover - hass-nabucasa ships with Home Assistant
    _is_cloud_request = None

from .blocklog import format_line
from .const import ALLOW_HEADER, EVENT_BLOCKED, HOOK_INSTALLED_KEY
from .rules import Rule, decide, parse_ip, resolve_client, sanitize
from .runtime import active
from .unlock import UNLOCK_MANAGER_KEY, forwarded_for

_LOGGER = logging.getLogger(__name__)


def is_remote_ui_request() -> bool:
    """True when the current request arrived through Nabu Casa Remote UI.

    Display and logging only: no decision depends on it.
    """
    return _is_cloud_request is not None and bool(_is_cloud_request.get())


# HA's own middlewares (components/http) the firewall must run inside. The
# forwarded middleware is always installed; the ban middleware only with
# `ip_ban_enabled` (the default).
_FORWARDED_MIDDLEWARE = "forwarded_middleware"
_OUTER_MIDDLEWARES = (_FORWARDED_MIDDLEWARE, "ban_middleware")

MESSAGES = {
    Rule.LOGIN: "Login is only possible from your home network.",
    Rule.COUNTRY: "Access from your location is not allowed.",
    Rule.METHOD: "Method not allowed.",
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
    """Build the response for a blocked request (no IP/config details)."""
    message = MESSAGES[rule]
    status = 405 if rule is Rule.METHOD else 403
    headers = {"Allow": ALLOW_HEADER} if rule is Rule.METHOD else None
    if _wants_html(request):
        return web.Response(
            status=status,
            text=_HTML.format(message=escape(message)),
            content_type="text/html",
            charset="utf-8",
            headers=headers,
        )
    return web.json_response({"message": message}, status=status, headers=headers)


def _encoded_separator(request: web.Request) -> bool:
    """Return True if the raw path holds an encoded slash, backslash or dot.

    aiohttp routes on the still-encoded path while ``request.path`` is
    decoded, so such a request may reach a different route than the decoded
    path suggests; it never gets the callback exemption.
    """
    raw = request.raw_path.split("?", 1)[0].lower()
    return "%2f" in raw or "%5c" in raw or "%2e" in raw


def _never_unlocked(_ip: object) -> bool:
    return False


def _build_middleware(hass: HomeAssistant) -> Callable[..., Awaitable[web.StreamResponse]]:
    """Create the firewall middleware bound to hass."""

    @web.middleware
    async def firewall_middleware(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        found = active(hass)
        if found is None or is_supervisor_unix_socket_request(request):
            return await handler(request)
        rt, _entry = found

        s = rt.settings
        mgr = hass.data.get(UNLOCK_MANAGER_KEY)
        xff = (
            forwarded_for(request) if hdrs.X_FORWARDED_FOR in request.headers else ()
        )
        decision = decide(
            remote=request.remote,
            path=request.path,
            method=request.method,
            method_filter=rt.method_filter,
            callback_exemption=rt.callback_exemption
            and not _encoded_separator(request),
            trusted=s.trusted,
            is_unlocked=mgr.is_unlocked if mgr is not None else _never_unlocked,
            login_lock=rt.login_lock,
            country_filter=rt.country_filter,
            lookup_country=rt.geoip.lookup if rt.geoip.loaded else None,
            allowed_countries=s.allowed_countries,
            lookup_asn=(
                rt.asn_db.lookup if rt.asn_db.loaded and s.allowed_asns else None
            ),
            allowed_asns=s.allowed_asns,
            forwarded_for=xff,
        )
        if decision.allowed:
            return await handler(request)

        rule = decision.rule
        assert rule is not None
        client = resolve_client(request.remote, xff, s.trusted)
        remote_ip = parse_ip(request.remote)
        # Attacker-controlled values: escape control characters, bound length.
        # That includes the address: an IPv6 scope id (`%...`) is free text.
        if client is not None:
            ip_str = sanitize(client, 64) or "unknown"
        elif remote_ip is not None:
            # Mixed forwarded chain: the remote is an intermediate hop.
            ip_str = f"unidentified via {sanitize(remote_ip, 64)}"
        else:
            ip_str = "unknown"
        path = sanitize(request.path)
        country = sanitize(decision.country, 8)
        now = dt_util.utcnow()
        via = "remote_ui" if is_remote_ui_request() else "direct"
        stats = rt.stats
        method = sanitize(request.method, 16)
        if rt.log_blocked and (block_log := rt.block_log) is not None:
            # Every block, unthrottled: queued only, a thread does the I/O.
            block_log.write(
                format_line(now, rule.value, via, ip_str, country, method, path)
            )
        if stats.record(ip_str, country, rule.value, path or "", now):
            hass.bus.async_fire(
                EVENT_BLOCKED,
                {
                    "ip": ip_str,
                    "country": country,
                    "path": path,
                    "method": method,
                    "rule": rule.value,
                    "via": via,
                },
            )
            _LOGGER.warning(
                "Blocked %s request from %s (%s) to %s",
                rule.value,
                ip_str,
                country,
                path,
            )
            if suppressed := stats.take_suppressed():
                _LOGGER.warning(
                    "HA Firewall: %d further blocked requests were not logged "
                    "individually (rate limit); see the blocked-today sensor",
                    suppressed,
                )
        return _block_response(request, rule)

    return firewall_middleware


def _effective_order(app: web.Application) -> list[str]:
    """Middleware names from innermost to outermost (as aiohttp will chain them)."""
    if app.frozen:
        return [getattr(m, "__name__", "") for m, _ in app._middlewares_handlers]  # noqa: SLF001
    # _prepare_middleware reverses the public list: the last one is innermost.
    return [getattr(m, "__name__", "") for m in reversed(app.middlewares)]


def hook_order_ok(hass: HomeAssistant) -> bool:
    """Self-check: the firewall runs inside HA's forwarded and ban middlewares.

    If the firewall ran before the forwarded middleware, `request.remote`
    would be the proxy address. The forwarded-chain check in `rules` makes
    that fail closed, but the ordering is still reported as broken.
    """
    try:
        names = _effective_order(hass.http.app)
    except (AttributeError, TypeError) as err:
        _LOGGER.error("HA Firewall: cannot verify the middleware order: %s", err)
        return False
    if "firewall_middleware" not in names or _FORWARDED_MIDDLEWARE not in names:
        _LOGGER.error("HA Firewall: unexpected middleware chain: %s", names)
        return False
    ours = names.index("firewall_middleware")
    for outer in _OUTER_MIDDLEWARES:
        if outer in names and names.index(outer) < ours:
            _LOGGER.error(
                "HA Firewall: request hook is not inside %s (order: %s)", outer, names
            )
            return False
    return True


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

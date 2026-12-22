"""Request hook (aiohttp middleware) for HA Firewall."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime
from html import escape
import logging
from urllib.parse import urlsplit

from aiohttp import hdrs, web, web_app
from homeassistant.components import persistent_notification
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

try:
    from hass_nabucasa.remote import is_cloud_request as _is_cloud_request
except ImportError:  # pragma: no cover - hass-nabucasa ships with Home Assistant
    _is_cloud_request = None

from . import compat
from .blocklog import format_line
from .const import (
    ALLOW_HEADER,
    EVENT_BLOCKED,
    EVENT_JAILED,
    HOOK_INSTALLED_KEY,
    NOTIFICATION_JAIL,
)
from .rules import (
    IPAddress,
    Rule,
    decide,
    parse_ip,
    resolve_client,
    sanitize,
    source_key,
    tripwire_category,
)
from .runtime import FirewallRuntime, active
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
    Rule.JAILED: "Access denied.",
    Rule.TRIPWIRE: "Access denied.",
    Rule.THREAT_LIST: "Access denied.",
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


def _hostname(value: str) -> str | None:
    """Hostname of a URL or Host header, lower-cased; None if missing."""
    raw = value.strip()
    if not raw or raw.lower() == "null":
        return None
    if "://" not in raw and not raw.startswith("//"):
        raw = f"//{raw}"
    try:
        host = urlsplit(raw).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def _foreign_site(value: str, local_host: str | None) -> bool:
    """True when a Referer or Origin names another host, or cannot be parsed."""
    host = _hostname(value)
    if host is None or local_host is None:
        return True
    return host != local_host


def _cross_site(request: web.Request) -> bool:
    """A browser fetch started by another site (a lure in a page or mail).

    ``Sec-Fetch-Site`` is the primary signal (modern browsers, typically HTTPS).
    A ``Referer`` or ``Origin`` whose host is not this request's host also
    counts, which covers some HTTP pages and webmail. A missing header is not
    treated as cross-site: scanners omit them, and so do many mail clients.
    """
    site = request.headers.get("Sec-Fetch-Site")
    if site is not None and site not in ("none", "same-origin"):
        return True
    local_host = _hostname(request.host) if request.host else None
    for header in ("Referer", "Origin"):
        value = request.headers.get(header)
        if value and _foreign_site(value, local_host):
            return True
    return False


def _jail_hit(
    hass: HomeAssistant,
    rt: FirewallRuntime,
    request: web.Request,
    client: IPAddress,
    ip_str: str,
    country: str | None,
    now: datetime,
) -> None:
    """Count a tripwire hit; announce a new jail entry. Never raises.

    Runs after the 403 is decided, so a failure here never allows a request.
    The announcement carries the category, never the attacker's path.
    """
    try:
        category = tripwire_category(request.path) or "other"
        entry = rt.jail.hit(
            client,
            category=category,
            country=country,
            days=rt.settings.jail_days,
            now=now,
            cross_site=_cross_site(request),
        )
        if entry is None or not rt.stats.take_emit_budget(now):
            return
        until = entry.until.isoformat() if entry.until is not None else None
        _LOGGER.warning(
            "HA Firewall: jailed %s (%s) after repeated tripwire hits (%s) until %s",
            ip_str,
            country,
            category,
            until or "permanent",
        )
        hass.bus.async_fire(
            EVENT_JAILED,
            {"ip": ip_str, "country": country, "category": category, "until": until},
        )
        persistent_notification.async_create(
            hass,
            # Canonical jail key (no client-chosen IPv6 scope text, which is
            # printable and would reach Markdown) and the fixed category only.
            f"{source_key(client)} was jailed after repeated tripwire hits "
            f"({category}).",
            "HA Firewall: address jailed",
            NOTIFICATION_JAIL,
        )
    except Exception:  # noqa: BLE001 - the 403 stands regardless
        _LOGGER.exception("HA Firewall: recording a tripwire hit failed")


def record_block(
    hass: HomeAssistant,
    rt: FirewallRuntime,
    *,
    rule: str,
    via: str,
    ip_str: str,
    country: str | None,
    method: str,
    path: str | None,
    source: str | None,
    now: datetime,
) -> None:
    """Record one block: block log (unthrottled), daily stats, throttled event and log line.

    `via` is `remote_ui` (Nabu Casa Remote UI) or `direct`.

    Shared by the HTTP middleware and the front door. Every argument must already be
    sanitized. Never raises into the caller's decision (the caller has decided already).
    """
    stats = rt.stats
    if rt.log_blocked and (block_log := rt.block_log) is not None:
        block_log.write(format_line(now, rule, via, ip_str, country, method, path))
    if stats.record(ip_str, country, rule, path or "", now):
        hass.bus.async_fire(
            EVENT_BLOCKED,
            {
                "ip": ip_str,
                "country": country,
                "path": path,
                "method": method,
                "rule": rule,
                "source": source,
                "via": via,
            },
        )
        _LOGGER.warning("Blocked %s request from %s (%s) to %s", rule, ip_str, country, path)
        if suppressed := stats.take_suppressed():
            _LOGGER.warning(
                "HA Firewall: %d further blocked requests were not logged "
                "individually (rate limit); see the blocked-today sensor",
                suppressed,
            )


def _build_middleware(hass: HomeAssistant) -> Callable[..., Awaitable[web.StreamResponse]]:
    """Create the firewall middleware bound to hass."""

    @web.middleware
    async def firewall_middleware(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        found = active(hass)
        if found is None or compat.is_supervisor_unix_socket_request(request):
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
            tripwire=rt.tripwire,
            is_jailed=rt.jail.contains,
            threat_lists=rt.threat_lists,
            lookup_lists=rt.threat.lookup_id if rt.threat is not None else None,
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
        method = sanitize(request.method, 16)
        record_block(
            hass,
            rt,
            rule=rule.value,
            via=via,
            ip_str=ip_str,
            country=country,
            method=method,
            path=path,
            source=decision.source,
            now=now,
        )
        if rule is Rule.TRIPWIRE and client is not None:
            _jail_hit(hass, rt, request, client, ip_str, country, now)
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

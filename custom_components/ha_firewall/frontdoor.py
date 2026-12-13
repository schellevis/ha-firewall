"""Front door: the firewall's path-independent rules for Nabu Casa Remote UI connections.

snitun's connector asks `check_policy(ip)` for every new channel before Home
Assistant's TLS handshake. The policy reads the same process-wide state as the
HTTP middleware, with dictionary lookups only, and never raises.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
import logging
import time
from typing import TYPE_CHECKING, Any
import weakref

from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util

from .const import DOMAIN, ISSUE_FRONT_DOOR_UNAVAILABLE
from .hook import record_block
from .rules import IPAddress, _is_trusted, parse_ip, sanitize
from .runtime import active
from .unlock import UNLOCK_MANAGER_KEY

if TYPE_CHECKING:
    from .runtime import FirewallRuntime

try:
    from snitun.client.access_list import AccessList

    SNITUN_AVAILABLE = True
except ImportError:  # core install without the cloud requirements
    SNITUN_AVAILABLE = False

    @dataclass(slots=True)
    class AccessList:  # type: ignore[no-redef]
        """Stand-in so the module imports; never installed."""

        def check_policy(self, ip_address: Any) -> bool:
            return True


_LOGGER = logging.getLogger(__name__)
SNITUN_LOGGER = "snitun.client.connector"
_SNITUN_BLOCK_MSG = "Block request from %s per policy"
DOOR_RULES = ("jailed", "ip_ban", "threat_list", "country")
_ERROR_INTERVAL = 60.0  # seconds between two "policy failed" log lines
_MAX_SUPPRESSED = 1024


def _ban_hit(hass: HomeAssistant, ip: IPAddress) -> bool:
    """HA's native ban list, read per call (the manager may be absent)."""
    http = getattr(hass, "http", None)
    app = getattr(http, "app", None)
    if app is None:
        return False
    manager = app.get(KEY_BAN_MANAGER)
    lookup = getattr(manager, "ip_bans_lookup", None)
    if not lookup:
        return False
    if ip in lookup:
        return True
    return isinstance(ip, IPv4Address) and IPv6Address(f"::ffff:{ip}") in lookup


class _OwnDenials(logging.Filter):
    """Drop snitun's warning only for denials our policy made: one slot per address (spec §4)."""

    def __init__(self) -> None:
        super().__init__()
        self.pending: dict[str, None] = {}  # insertion-ordered set, bounded

    def note(self, ip: str) -> None:
        if ip not in self.pending and len(self.pending) >= _MAX_SUPPRESSED:
            self.pending.pop(next(iter(self.pending)))
        self.pending[ip] = None

    def forget(self, ip: str) -> None:
        self.pending.pop(ip, None)

    def filter(self, record: logging.LogRecord) -> bool:
        if record.msg != _SNITUN_BLOCK_MSG or not record.args:
            return True
        key = str(record.args[0] if isinstance(record.args, tuple) else record.args)
        if key not in self.pending:
            return True
        del self.pending[key]
        return False


class FrontDoorPolicy(AccessList):
    """snitun access policy backed by the firewall state; wraps a foreign list."""

    # Identity semantics (the dataclass base would compare field values and be unhashable).
    __eq__ = object.__eq__
    __hash__ = object.__hash__

    def __init__(self, hass: HomeAssistant, denials: _OwnDenials | None = None) -> None:
        super().__init__()
        self._hass = hass
        self.wrapped: AccessList | None = None
        self.denials = denials or _OwnDenials()
        self._last_error = -_ERROR_INTERVAL

    def _log_failure(self, what: str) -> None:
        now = time.monotonic()
        if now - self._last_error >= _ERROR_INTERVAL:
            self._last_error = now
            _LOGGER.exception("HA Firewall: front-door %s failed", what)

    def check_policy(self, ip_address: Any) -> bool:
        """True = let snitun continue to Home Assistant's TLS upgrade. Never raises."""
        wrapped = self.wrapped
        if wrapped is not None:
            try:
                if not wrapped.check_policy(ip_address):
                    return False  # the foreign list's own denial: not recorded, not suppressed
            except Exception:  # noqa: BLE001 - a broken foreign list counts as "allows"
                self._log_failure("wrapped policy")
        try:
            rule, source = self._decide(ip_address)
        except Exception:  # noqa: BLE001 - fail open: the HTTP layers still apply
            self._log_failure("policy")
            return True
        if rule is None:
            return True
        try:
            self._record(ip_address, rule, source)
        except Exception:  # noqa: BLE001 - a decided denial stays a denial
            self.denials.forget(str(ip_address))
            self._log_failure("block recording")
        return False

    def _decide(self, raw: Any) -> tuple[str | None, str | None]:
        hass = self._hass
        found = active(hass)
        if found is None:
            return None, None
        rt: FirewallRuntime = found[0]
        if not rt.front_door:
            return None, None
        ip = parse_ip(str(raw))
        if ip is None or not ip.is_global:
            return None, None
        s = rt.settings
        if _is_trusted(ip, s.trusted):
            return None, None
        mgr = hass.data.get(UNLOCK_MANAGER_KEY)
        if mgr is not None and mgr.is_unlocked(ip):
            return None, None
        if rt.tripwire and rt.jail.contains(ip):
            return "jailed", None
        if _ban_hit(hass, ip):
            return "ip_ban", None
        if rt.threat_lists and rt.threat is not None:
            list_id = rt.threat.door_id(ip, dt_util.utcnow())
            if list_id is not None:
                return "threat_list", list_id
        if s.front_door_country and rt.country_filter and rt.geoip.loaded:
            country = rt.geoip.lookup(ip)
            if country is not None and country.upper() not in s.allowed_countries:
                if s.allowed_asns and rt.asn_db.loaded:
                    asn = rt.asn_db.lookup(ip)
                    if asn is not None and asn.number in s.allowed_asns:
                        return None, None
                return "country", None
        return None, None

    def _record(self, raw: Any, rule: str, source: str | None) -> None:
        found = active(self._hass)
        if found is None:
            return
        rt = found[0]
        ip = parse_ip(str(raw))
        country = rt.geoip.lookup(ip) if ip is not None and rt.geoip.loaded else None
        self.denials.note(str(raw))
        record_block(
            self._hass,
            rt,
            rule=f"door:{rule}",
            # The front door only ever sees Remote UI (snitun) connections.
            via="remote_ui",
            ip_str=sanitize(ip, 64) or "unknown",
            country=sanitize(country.upper() if country else None, 8),
            method="-",
            path="-",
            source=source,
            now=dt_util.utcnow(),
        )


class FrontDoor:
    """Process-wide attach/detach of the policy on Remote UI's snitun connector.

    One `FrontDoorPolicy` per attachment, each wrapping the list that connector had,
    so a connector replacement never moves one connector's foreign list onto another.
    """

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self.denials = _OwnDenials()  # shared by every policy this controller creates
        self.policy: FrontDoorPolicy | None = (
            FrontDoorPolicy(hass, self.denials) if SNITUN_AVAILABLE else None
        )  # the policy on the owned connector (or the not-yet-installed initial one)
        self._owned: weakref.ref[Any] | None = None
        self.unavailable = False
        self._filter_installed = False

    def _connector(self) -> tuple[bool, Any]:
        """(shape_ok, connector or None). shape_ok False = unexpected attribute layout."""
        cloud = self._hass.data.get("cloud")
        if cloud is None:
            return True, None  # cloud integration not loaded
        if not hasattr(cloud, "remote"):
            return False, None
        remote = cloud.remote
        if not hasattr(remote, "_snitun"):
            return False, None  # the private attribute most likely to change
        snitun = remote._snitun  # noqa: SLF001
        if snitun is None:
            return True, None  # backend not loaded
        if not hasattr(snitun, "_connector"):
            return False, None
        connector = snitun._connector  # noqa: SLF001 - documented private hook (DESIGN.md)
        if connector is None:
            return True, None
        if not hasattr(connector, "_access_list"):
            return False, None
        return True, connector

    def reconcile(self) -> None:
        """Install a policy on the current connector when the switch is on. Never raises."""
        if self.policy is None:  # snitun not importable
            self.unavailable = False
            return
        connector: Any = None
        staged: FrontDoorPolicy | None = None
        try:
            found = active(self._hass)
            if found is None or not found[0].front_door:
                return
            shape_ok, connector = self._connector()
            if not shape_ok:
                self.unavailable = True
                return
            self.unavailable = False
            if connector is None:
                return
            current = connector._access_list  # noqa: SLF001
            owned = self._owned() if self._owned is not None else None
            if current is self.policy:
                self._owned = weakref.ref(connector)
                return
            if isinstance(current, FrontDoorPolicy):
                current = current.wrapped  # a stale policy of ours: never wrap it twice
            if current is not None and not isinstance(current, AccessList):
                self.unavailable = True
                return
            ref = weakref.ref(connector)  # every fallible step before the first mutation
            self._install_filter()
            staged = FrontDoorPolicy(self._hass, self.denials)
            staged.wrapped = current
            connector._access_list = staged  # noqa: SLF001
            # Commit: release the previous connector only if it still holds our policy.
            previous = self.policy
            if (
                owned is not None
                and owned is not connector
                and getattr(owned, "_access_list", None) is previous
            ):
                owned._access_list = previous.wrapped  # noqa: SLF001
            self.policy = staged
            self._owned = ref
        except Exception:  # noqa: BLE001 - never break setup or the signal
            self.unavailable = True
            _LOGGER.exception("HA Firewall: attaching the front door failed")
            # Roll back only what this attempt changed.
            if staged is not None and getattr(connector, "_access_list", None) is staged:
                connector._access_list = staged.wrapped  # noqa: SLF001

    def detach(self) -> None:
        """Restore the wrapped (foreign) list on the owned connector. Idempotent."""
        policy = self.policy
        owned = self._owned() if self._owned is not None else None
        self._owned = None
        if policy is not None and owned is not None and getattr(owned, "_access_list", None) is policy:
            owned._access_list = policy.wrapped  # noqa: SLF001
        self._remove_filter()
        self.unavailable = False

    def _install_filter(self) -> None:
        if not self._filter_installed:
            logging.getLogger(SNITUN_LOGGER).addFilter(self.denials)
            self._filter_installed = True

    def _remove_filter(self) -> None:
        if self._filter_installed:
            logging.getLogger(SNITUN_LOGGER).removeFilter(self.denials)
            self.denials.pending.clear()
            self._filter_installed = False


@callback
def async_reconcile(hass: HomeAssistant) -> None:
    """Reconcile the front door and its Repairs issue (setup, signal, switch)."""
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is None or rt.door is None or active(hass) is None:
        return
    rt.door.reconcile()
    if rt.door.unavailable and rt.front_door:
        ir.async_create_issue(
            hass,
            DOMAIN,
            ISSUE_FRONT_DOOR_UNAVAILABLE,
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_FRONT_DOOR_UNAVAILABLE,
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_FRONT_DOOR_UNAVAILABLE)

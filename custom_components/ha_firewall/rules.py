"""Pure decision logic for HA Firewall."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

from homeassistant.util.network import is_local

from .const import (
    LOGIN_PATH_PREFIXES,
    LOGIN_PATHS_EXACT,
    UNLOCK_PATH_PREFIX,
)

type IPAddress = IPv4Address | IPv6Address
type IPNetwork = IPv4Network | IPv6Network


class Rule(StrEnum):
    """Rule that blocked a request."""

    LOGIN = "login"
    COUNTRY = "country"


@dataclass(frozen=True, slots=True)
class Decision:
    """Result of evaluating a request."""

    allowed: bool
    rule: Rule | None = None
    country: str | None = None


def parse_ip(remote: str | None) -> IPAddress | None:
    """Parse a remote address; None if missing or invalid. Unwraps IPv4-mapped."""
    if not remote:
        return None
    try:
        ip = ip_address(remote)
    except ValueError:
        return None
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_networks(values: Iterable[str]) -> list[IPNetwork]:
    """Parse networks; raises ValueError on the first invalid value."""
    return [ip_network(value, strict=False) for value in values]


def is_login_path(path: str) -> bool:
    """Return True if the path is a login path."""
    return path in LOGIN_PATHS_EXACT or path.startswith(LOGIN_PATH_PREFIXES)


def is_unlock_path(path: str) -> bool:
    """Return True if the path belongs to the unlock view."""
    return path.startswith(UNLOCK_PATH_PREFIX)


def decide(
    *,
    remote: str | None,
    path: str,
    trusted: Sequence[IPNetwork],
    is_unlocked: Callable[[IPAddress], bool],
    login_lock: bool,
    country_filter: bool,
    lookup_country: Callable[[IPAddress], str | None] | None,
    allowed_countries: frozenset[str],
) -> Decision:
    """Decide whether a request is allowed (rows 2-7 of the decision order)."""
    ip = parse_ip(remote)
    if ip is not None and (is_local(ip) or any(ip in n for n in trusted)):
        return Decision(True)
    if is_unlock_path(path):
        return Decision(True)
    if ip is not None and is_unlocked(ip):
        return Decision(True)
    if login_lock and is_login_path(path):
        return Decision(False, Rule.LOGIN)
    if country_filter and lookup_country is not None:
        country = lookup_country(ip) if ip is not None else None
        country = country.upper() if country else None
        if country is None or country not in allowed_countries:
            return Decision(False, Rule.COUNTRY, country)
        return Decision(True, None, country)
    return Decision(True)


# Representative paths for a dry run: one login path, one ordinary path.
_CHECK_LOGIN_PATH = "/auth/login_flow"
_CHECK_ACCESS_PATH = "/api/"


@dataclass(frozen=True, slots=True)
class Check:
    """What the firewall would do with one client (dry run, no side effects)."""

    ip: IPAddress | None
    local: bool
    trusted: bool
    unlocked: bool
    country: str | None
    login: Decision
    access: Decision


def check(
    *,
    remote: str | None,
    trusted: Sequence[IPNetwork],
    is_unlocked: Callable[[IPAddress], bool],
    login_lock: bool,
    country_filter: bool,
    lookup_country: Callable[[IPAddress], str | None] | None,
    allowed_countries: frozenset[str],
) -> Check:
    """Evaluate a client with the real `decide` for a login and an ordinary path."""
    ip = parse_ip(remote)
    country = None
    if ip is not None and lookup_country is not None:
        country = lookup_country(ip)
        country = country.upper() if country else None

    def run(path: str) -> Decision:
        return decide(
            remote=remote,
            path=path,
            trusted=trusted,
            is_unlocked=is_unlocked,
            login_lock=login_lock,
            country_filter=country_filter,
            lookup_country=lookup_country,
            allowed_countries=allowed_countries,
        )

    return Check(
        ip=ip,
        local=ip is not None and is_local(ip),
        trusted=ip is not None and any(ip in n for n in trusted),
        unlocked=ip is not None and is_unlocked(ip),
        country=country,
        login=run(_CHECK_LOGIN_PATH),
        access=run(_CHECK_ACCESS_PATH),
    )

"""Pure decision logic for HA Firewall."""

from __future__ import annotations

import re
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
    ALLOWED_METHODS,
    CALLBACK_PATH_PREFIXES,
    CALLBACK_PATHS_EXACT,
    LOGIN_PATH_PREFIXES,
    LOGIN_PATHS_EXACT,
    MAX_ASN,
    MAX_JAIL_DAYS,
    MAX_UNLOCK_MINUTES,
    MIN_ASN,
    MIN_UNLOCK_MINUTES,
    TELEGRAM_CALLBACK_PREFIX,
    UNLOCK_PATH_PREFIX,
)

_TELEGRAM_ID = re.compile(r"[1-9][0-9]*")

type IPAddress = IPv4Address | IPv6Address
type IPNetwork = IPv4Network | IPv6Network

IPV6_SOURCE_PREFIX = 64  # one IPv6 "host" (limiter bucket, jail key)
type Source = IPv4Address | IPv6Network


def source_key(ip: IPAddress) -> Source:
    """Bucket of a client: the IPv4 address, or the /64 of an IPv6 address."""
    if isinstance(ip, IPv6Address):
        # From the integer value: an IPv6 scope id (`%...`) is client-chosen
        # text and, for an address with zero host bits, would otherwise stay
        # in the network (a second identity for the same /64).
        return IPv6Network((int(ip), IPV6_SOURCE_PREFIX), strict=False)
    return ip


class Rule(StrEnum):
    """Rule that blocked a request."""

    LOGIN = "login"
    COUNTRY = "country"
    METHOD = "method"
    JAILED = "jailed"
    TRIPWIRE = "tripwire"
    THREAT_LIST = "threat_list"


@dataclass(frozen=True, slots=True)
class Decision:
    """Result of evaluating a request."""

    allowed: bool
    rule: Rule | None = None
    country: str | None = None
    source: str | None = None  # list id for Rule.THREAT_LIST


def parse_ip(remote: str | None) -> IPAddress | None:
    """Parse a remote address; None if missing, invalid or unspecified.

    Unwraps IPv4-mapped IPv6. The unspecified address (``0.0.0.0``, ``::``)
    is not a client: snitun sends every IPv6 visitor as ``0.0.0.0`` on
    protocols below 2, so treating it as one identified client would share
    unlock grants and jail entries between strangers (spec §0).
    """
    if not remote:
        return None
    try:
        ip = ip_address(remote)
    except ValueError:
        return None
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return None
    return ip


def _is_trusted(ip: IPAddress, trusted: Sequence[IPNetwork]) -> bool:
    """Return True if ip is local (HA's definition) or in a trusted network."""
    return is_local(ip) or any(ip in n for n in trusted)


def resolve_client(
    remote: str | None,
    forwarded_for: Sequence[str],
    trusted: Sequence[IPNetwork],
) -> IPAddress | None:
    """Return the client address used for policy, or None if unidentified.

    `remote` is the address HA resolved (after its forwarded middleware);
    `forwarded_for` are the raw X-Forwarded-For entries of the request. A
    local/trusted `remote` is only believed if every entry of the forwarded
    chain is local/trusted too: a chain that also names an outside address
    means the local address is an intermediate hop (or a spoofed claim), not
    the client. Such a request is treated as unidentified (never local,
    never unlocked, unknown country). This also fails closed if the hook were
    ever to run before HA's forwarded middleware (`remote` = proxy address).
    """
    ip = parse_ip(remote)
    if ip is None or not forwarded_for or not _is_trusted(ip, trusted):
        return ip
    for entry in forwarded_for:
        hop = parse_ip(entry.strip())
        if hop is None or not _is_trusted(hop, trusted):
            return None
    return ip


_MAX_SANITIZED = 200


def sanitize(value: object, max_len: int = _MAX_SANITIZED) -> str | None:
    """Escape non-printable characters and bound the length (for logs/events).

    Control, format and line/paragraph separator characters are written as
    Python escapes (`\\r`, `\\x1b`, `\\u2028`), backslashes are doubled, and
    the result is cut to max_len characters (marked with a trailing `...`).
    """
    if value is None:
        return None
    text = str(value)
    out: list[str] = []
    length = 0
    truncated = False
    for ch in text:
        if ch == "\\":
            piece = "\\\\"
        elif ch.isprintable():
            piece = ch
        else:
            piece = ch.encode("unicode_escape").decode("ascii")
        if length + len(piece) > max_len:
            truncated = True
            break
        out.append(piece)
        length += len(piece)
    if truncated:
        # Make room for the marker; escapes are dropped whole, never split.
        while out and length > max_len - 3:
            length -= len(out.pop())
        out.append("...")
    return "".join(out)


def clamp_minutes(value: object) -> int:
    """Return whole unlock minutes within the allowed range (raises ValueError)."""
    try:
        minutes = int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError) as err:
        raise ValueError(f"invalid unlock minutes {value!r}") from err
    return max(MIN_UNLOCK_MINUTES, min(MAX_UNLOCK_MINUTES, minutes))


def clamp_jail_days(value: object) -> int:
    """Return whole jail days within 0..MAX_JAIL_DAYS (0 = permanent).

    Raises ValueError for anything that is not a number (booleans included).
    """
    if isinstance(value, bool):
        raise ValueError(f"invalid jail days {value!r}")
    try:
        days = int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError) as err:
        raise ValueError(f"invalid jail days {value!r}") from err
    return max(0, min(MAX_JAIL_DAYS, days))


def parse_networks(values: Iterable[str]) -> list[IPNetwork]:
    """Parse networks; raises ValueError on the first invalid value."""
    return [ip_network(value, strict=False) for value in values]


_ASN_RE = re.compile(r"(?:[Aa][Ss])?[0-9]{1,10}", re.ASCII)


@dataclass(frozen=True, slots=True)
class AsnInfo:
    """AS number and organisation of an address (from the ASN database)."""

    number: int
    organization: str | None


def parse_asn(value: object) -> int:
    """Parse one AS number; raises ValueError when invalid or out of range.

    A string must match ``_ASN_RE`` in full after ``strip``. An int is
    accepted only when ``type(value) is int``. An empty string raises;
    ``parse_asns`` skips empty strings before calling this.
    """
    if type(value) is int:
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if _ASN_RE.fullmatch(text) is None:
            raise ValueError(f"invalid ASN {value!r}")
        if text[:1] in "Aa":
            text = text[2:]
        number = int(text)
    else:
        raise ValueError(f"invalid ASN {value!r}")
    if number < MIN_ASN or number > MAX_ASN:
        raise ValueError(f"invalid ASN {value!r}")
    return number


def parse_asns(values: object) -> list[int]:
    """Parse a list or tuple of AS numbers, de-duplicated in first-seen order.

    Any other container raises ValueError and is not iterated. Strings that
    are empty after strip are skipped; every other entry goes through
    ``parse_asn`` (the first invalid entry raises).
    """
    if not isinstance(values, (list, tuple)):
        raise ValueError(f"invalid ASN list {values!r}")
    result: list[int] = []
    seen: set[int] = set()
    for value in values:
        if isinstance(value, str) and not value.strip():
            continue
        number = parse_asn(value)
        if number not in seen:
            seen.add(number)
            result.append(number)
    return result


def format_asn(number: int) -> str:
    """Return the canonical ``AS1136`` form of an AS number."""
    return f"AS{number}"


def is_login_path(path: str) -> bool:
    """Return True if the path is a login path."""
    return path in LOGIN_PATHS_EXACT or path.startswith(LOGIN_PATH_PREFIXES)


def is_unlock_path(path: str) -> bool:
    """Return True if the path belongs to the unlock view."""
    return path.startswith(UNLOCK_PATH_PREFIX)

# Prefixes under which Home Assistant itself serves content (API and add-on
# ingress, the www folder, HACS, frontend assets): never a tripwire. Compared
# case-sensitively, like HA's routes, so `/API/.env` still trips.
_TRIPWIRE_EXCLUDED = ("/api/", "/local/", "/hacsfiles/", "/static/", "/frontend_")
_TRIPWIRE_VCS = (".git", ".svn", ".hg", ".bzr")
_TRIPWIRE_DOTFILES = frozenset(
    {
        ".aws",
        ".azure",
        ".ssh",
        ".docker",
        ".dockercfg",
        ".kube",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".ds_store",
        ".my.cnf",
        ".pgpass",
        ".s3cfg",
    }
)
_TRIPWIRE_PHP = re.compile(r"\.php[0-9]?(?:$|[.~_;-])")
# Every value `tripwire_category` can return, plus the hook's fallback "other".
# Stored jail entries with any other category are rejected on load, so only
# these fixed strings ever reach Markdown (dry run, notifications).
TRIPWIRE_CATEGORIES = frozenset(
    {"env", "vcs", "secrets", "wordpress", "php", "actuator", "aspnet", "sql", "other"}
)


def tripwire_category(path: str) -> str | None:
    """Category of a path Home Assistant never serves but scanners request.

    None for every other path. Deliberately conservative (repeated hits jail
    the client); see docs/superpowers/specs/2026-12-01-tripwire-ban-design.md
    §3. The category, not the raw path, is what the jail stores.
    """
    if path.startswith(_TRIPWIRE_EXCLUDED):
        return None
    segments = [segment.lower() for segment in path.split("/") if segment]
    if not segments:
        return None
    for index, segment in enumerate(segments):
        if segment.startswith(".env"):
            return "env"
        if (
            segment.startswith(_TRIPWIRE_VCS)
            or segment == "_darcs"
            or (
                segment == "cvs"
                and segments[index + 1 : index + 2] in (["root"], ["entries"])
            )
        ):
            return "vcs"
        if (
            segment in _TRIPWIRE_DOTFILES
            or segment.startswith(".htpasswd")
            or (segment.startswith(".") and segment.endswith("_history"))
        ):
            return "secrets"
        if segment.startswith("wp-"):
            return "wordpress"
    last = segments[-1]
    if _TRIPWIRE_PHP.search(last):
        return "php"
    if segments[0] == "actuator":
        return "actuator"
    if last.endswith(".axd"):
        return "aspnet"
    if last.endswith((".sql", ".sql.gz")):
        return "sql"
    return None


def is_tripwire_path(path: str) -> bool:
    """Return True if the path is a tripwire (see `tripwire_category`)."""
    return tripwire_category(path) is not None



def is_callback_path(path: str) -> bool:
    """Return True if the path is a known machine-to-machine callback route.

    Prefix routes match one non-empty path segment only (as the aiohttp
    ``{webhook_id}`` placeholder does); Telegram's remainder is a bot id.
    """
    if path in CALLBACK_PATHS_EXACT:
        return True
    for prefix in CALLBACK_PATH_PREFIXES:
        if path.startswith(prefix):
            rest = path[len(prefix) :]
            return rest != "" and "/" not in rest and rest not in (".", "..")
    if path.startswith(TELEGRAM_CALLBACK_PREFIX):
        return _TELEGRAM_ID.fullmatch(path[len(TELEGRAM_CALLBACK_PREFIX) :]) is not None
    return False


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
    forwarded_for: Sequence[str] = (),
    lookup_asn: Callable[[IPAddress], AsnInfo | None] | None = None,
    allowed_asns: frozenset[int] = frozenset(),
    method: str = "GET",
    method_filter: bool = False,
    callback_exemption: bool = False,
    tripwire: bool = False,
    is_jailed: Callable[[IPAddress], bool] | None = None,
    threat_lists: bool = False,
    lookup_lists: Callable[[IPAddress], str | None] | None = None,
) -> Decision:
    """Decide whether a request is allowed (rows 2-11 of the decision order).

    Jail, tripwire and threat-list rows apply only to an identified global
    client.

    An address the country filter would block is allowed when its AS number
    is on ``allowed_asns``. That lookup runs only in the would-block case.
    """
    ip = resolve_client(remote, forwarded_for, trusted)
    if ip is not None and _is_trusted(ip, trusted):
        return Decision(True)
    if is_unlock_path(path):
        return Decision(True)
    if method_filter and method not in ALLOWED_METHODS:
        return Decision(False, Rule.METHOD)
    if ip is not None and is_unlocked(ip):
        return Decision(True)
    if tripwire and ip is not None and ip.is_global:
        jailed = is_jailed is not None and is_jailed(ip)
        if jailed or is_tripwire_path(path):
            found = lookup_country(ip) if lookup_country is not None else None
            return Decision(
                False,
                Rule.JAILED if jailed else Rule.TRIPWIRE,
                found.upper() if found else None,
            )
    if (
        threat_lists
        and lookup_lists is not None
        and ip is not None
        and ip.is_global
        and (source := lookup_lists(ip)) is not None
    ):
        found = lookup_country(ip) if lookup_country is not None else None
        return Decision(
            False, Rule.THREAT_LIST, found.upper() if found else None, source
        )
    if login_lock and is_login_path(path):
        return Decision(False, Rule.LOGIN)
    if (
        country_filter
        and lookup_country is not None
        and not (callback_exemption and is_callback_path(path))
    ):
        country = lookup_country(ip) if ip is not None else None
        country = country.upper() if country else None
        if country is None or country not in allowed_countries:
            if (
                ip is not None
                and allowed_asns
                and lookup_asn is not None
                and (asn := lookup_asn(ip)) is not None
                and asn.number in allowed_asns
            ):
                return Decision(True, None, country)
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
    asn: AsnInfo | None
    asn_allowed: bool | None
    # Only an identified global client can be jailed; the dry run never
    # consults the jail for anyone else (spec §1).
    jailed: bool = False
    listed: tuple[str, ...] = ()


def check(
    *,
    remote: str | None,
    trusted: Sequence[IPNetwork],
    is_unlocked: Callable[[IPAddress], bool],
    login_lock: bool,
    country_filter: bool,
    lookup_country: Callable[[IPAddress], str | None] | None,
    allowed_countries: frozenset[str],
    forwarded_for: Sequence[str] = (),
    lookup_asn: Callable[[IPAddress], AsnInfo | None] | None = None,
    allowed_asns: frozenset[int] = frozenset(),
    tripwire: bool = False,
    is_jailed: Callable[[IPAddress], bool] | None = None,
    threat_lists: bool = False,
    lookup_lists: Callable[[IPAddress], str | None] | None = None,
    listed_in: Callable[[IPAddress], tuple[str, ...]] | None = None,
) -> Check:
    """Evaluate a client with the real `decide` for a login and an ordinary path."""
    ip = resolve_client(remote, forwarded_for, trusted)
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
            forwarded_for=forwarded_for,
            lookup_asn=lookup_asn,
            allowed_asns=allowed_asns,
            method="GET",
            method_filter=False,
            tripwire=tripwire,
            is_jailed=is_jailed,
            threat_lists=threat_lists,
            lookup_lists=lookup_lists,
        )

    asn = lookup_asn(ip) if ip is not None and lookup_asn is not None else None
    return Check(
        ip=ip,
        local=ip is not None and is_local(ip),
        trusted=ip is not None and any(ip in n for n in trusted),
        unlocked=ip is not None and is_unlocked(ip),
        country=country,
        login=run(_CHECK_LOGIN_PATH),
        access=run(_CHECK_ACCESS_PATH),
        asn=asn,
        asn_allowed=None if asn is None else asn.number in allowed_asns,
        jailed=(
            ip is not None
            and ip.is_global
            and is_jailed is not None
            and is_jailed(ip)
        ),
        listed=(
            listed_in(ip)
            if ip is not None and ip.is_global and listed_in is not None
            else ()
        ),
    )

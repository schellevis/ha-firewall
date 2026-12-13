"""Opt-in threat-intel IP lists: catalogue, parsing, validation, index, downloads.

The request middleware only calls `ThreatLists.lookup_id`/`listed_ids` (dict
lookups). Parsing, validation, file writes and index builds run in the
executor; downloads run from a timer task. The AbuseIPDB key never appears in
logs, exceptions, events or attributes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
import hashlib
from ipaddress import IPv4Address

from .const import MAX_IPSUM_SCORE, MIN_IPSUM_SCORE
from .rules import IPAddress, parse_ip

MAX_ENTRIES = 500_000
MAX_INVALID_SHARE = 0.01
MAX_CHANGE_SHARE = 0.5
MAX_BYTES = 16 * 1024 * 1024
STALE_AFTER = timedelta(days=3)


@dataclass(frozen=True, slots=True)
class ListSpec:
    """One downloadable list (fixed in code)."""

    id: str
    bit: int
    url: str
    refresh: timedelta
    minimum: int
    door_safe: bool
    keyed: bool


CATALOGUE: dict[str, ListSpec] = {
    "abuseipdb": ListSpec(
        "abuseipdb",
        1,
        "https://api.abuseipdb.com/api/v2/blacklist",
        timedelta(hours=6),
        1_000,
        door_safe=True,
        keyed=True,
    ),
    "blocklist_de": ListSpec(
        "blocklist_de",
        2,
        "https://lists.blocklist.de/lists/all.txt",
        timedelta(hours=6),
        1_000,
        door_safe=False,
        keyed=False,
    ),
    "ipsum": ListSpec(
        "ipsum",
        4,
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        timedelta(hours=24),
        1_000,
        door_safe=False,
        keyed=False,
    ),
}
_BY_BIT = {spec.bit: spec.id for spec in CATALOGUE.values()}


@dataclass(frozen=True, slots=True)
class Parsed:
    """Distinct global host addresses of one list, as integers per IP version."""

    v4: frozenset[int]
    v6: frozenset[int]
    total: int  # distinct valid global hosts in the file (IPsum: before the score filter)
    invalid: int
    lines: int  # non-empty, non-comment lines

    @property
    def size(self) -> int:
        """Number of addresses kept."""
        return len(self.v4) + len(self.v6)


def _host(token: str) -> IPAddress | None | bool:
    """Parse one host token: address, None (not global), or False (invalid)."""
    if "/" in token or "%" in token:
        return False
    ip = parse_ip(token)
    if ip is None:
        return False
    return ip if ip.is_global else None


def parse_list(list_id: str, text: str, *, ipsum_min_score: int = 2) -> Parsed:
    """Parse a downloaded list (host lines; IPsum: `address<TAB>score`)."""
    v4: set[int] = set()
    v6: set[int] = set()
    seen: set[int | tuple[int, int]] = set()
    invalid = lines = 0
    scored = list_id == "ipsum"
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines += 1
        score = None
        token = line
        if scored:
            parts = line.split()
            if len(parts) != 2 or not parts[1].isdigit():
                invalid += 1
                continue
            token, score = parts[0], int(parts[1])
        ip = _host(token)
        if ip is False:
            invalid += 1
            continue
        if ip is None:
            continue
        key = int(ip) if isinstance(ip, IPv4Address) else (6, int(ip))
        seen.add(key)
        if score is not None and score < ipsum_min_score:
            continue
        (v4 if isinstance(ip, IPv4Address) else v6).add(int(ip))
    return Parsed(frozenset(v4), frozenset(v6), len(seen), invalid, lines)


def looks_like_html(text: str) -> bool:
    """True when the body is an HTML page (error or captive page), not a list."""
    head = text[:1024].lstrip().lower()
    return head.startswith("<") or "<html" in head


def check_parsed(parsed: Parsed, spec: ListSpec) -> str | None:
    """Rejection reason for a parsed download, or None when it is acceptable."""
    if parsed.lines and parsed.invalid / parsed.lines > MAX_INVALID_SHARE:
        return "too many invalid lines"
    if parsed.total < spec.minimum:
        return "too few entries"
    if parsed.total > MAX_ENTRIES:
        return "too many entries"
    return None


def change_share(old: Parsed | None, new: Parsed) -> float:
    """Changed addresses relative to the previous accepted version (0 without one)."""
    if old is None:
        return 0.0
    changed = len(old.v4 ^ new.v4) + len(old.v6 ^ new.v6)
    return changed / max(old.size, 1)


def digest(parsed: Parsed) -> str:
    """Order-independent digest of the kept addresses."""
    h = hashlib.sha256()
    for value in sorted(parsed.v4):
        h.update(b"4" + value.to_bytes(4, "big"))
    for value in sorted(parsed.v6):
        h.update(b"6" + value.to_bytes(16, "big"))
    return h.hexdigest()


class ThreatIndex:
    """Address → bitmask of list ids, per IP version (hosts only)."""

    __slots__ = ("v4", "v6")

    def __init__(self, v4: dict[int, int], v6: dict[int, int]) -> None:
        """Wrap prebuilt dictionaries (built in the executor)."""
        self.v4 = v4
        self.v6 = v6

    @classmethod
    def build(cls, parsed: Mapping[str, Parsed]) -> ThreatIndex:
        """Build the index from the parsed lists (run in the executor)."""
        v4: dict[int, int] = {}
        v6: dict[int, int] = {}
        for list_id, entry in parsed.items():
            bit = CATALOGUE[list_id].bit
            for value in entry.v4:
                v4[value] = v4.get(value, 0) | bit
            for value in entry.v6:
                v6[value] = v6.get(value, 0) | bit
        return cls(v4, v6)

    def lookup(self, ip: IPAddress) -> int:
        """Bitmask of the lists holding this address (0 when none)."""
        table = self.v4 if isinstance(ip, IPv4Address) else self.v6
        return table.get(int(ip), 0)


EMPTY_INDEX = ThreatIndex({}, {})


def ids_in(mask: int) -> tuple[str, ...]:
    """List ids of a bitmask, in catalogue order."""
    return tuple(spec.id for spec in CATALOGUE.values() if mask & spec.bit)


def clean_selection(value: object) -> frozenset[str]:
    """Known list ids from a stored option (anything else → empty)."""
    if not isinstance(value, (list, tuple)):
        return frozenset()
    return frozenset(v for v in value if isinstance(v, str) and v in CATALOGUE)


def clamp_ipsum_score(value: object) -> int:
    """Whole IPsum minimum score within MIN..MAX (raises ValueError)."""
    if isinstance(value, bool):
        raise ValueError(f"invalid IPsum score {value!r}")
    try:
        score = int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError) as err:
        raise ValueError(f"invalid IPsum score {value!r}") from err
    return max(MIN_IPSUM_SCORE, min(MAX_IPSUM_SCORE, score))

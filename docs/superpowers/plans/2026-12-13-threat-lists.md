# Threat-intel lists (phase 2) Implementation Plan

> **For agentic workers:** steps use checkbox (`- [ ]`) syntax for tracking. Execute the steps yourself; do not delegate.

**Goal:** Add opt-in, downloaded threat-intel IP lists (AbuseIPDB with the owner's own key, IPsum with a minimum score, blocklist.de). The middleware looks them up in memory and answers a generic 403 for listed, global, identified clients. Lists are gated by a new `threat_lists` switch (default on) and selected in a new options step.

**Architecture:** A new `threatlists.py` has two parts. The pure part holds the catalogue, parsers, validation and a `dict[int, int]` index (address → bitmask of list ids). The I/O part (`ThreatLists`) downloads (https on every hop; the keyed AbuseIPDB request follows no redirects), validates and parses in the executor, writes the raw file atomically, keeps metadata in a `Store`, and swaps the index in one assignment. `rules.decide` gains row 8 (`Rule.THREAT_LIST`, `Decision.source`). The middleware only calls `ThreatLists.lookup_id` (dict lookups, no I/O). A 30-minute timer drives refreshes with per-list intervals, backoff and the AbuseIPDB call budget. Repairs report unavailable lists, stale lists and an invalid key.

**Tech Stack:** Python 3.14, Home Assistant 2026.10–2026.11 (`pytest-homeassistant` 2026.11.3), aiohttp, `homeassistant.helpers.storage.Store`, probatio, `aioclient_mock`.

**Spec:** `docs/superpowers/specs/2026-12-02-jail-threatlists-frontdoor-design.md` §1 row 8, §3, and the list parts of §5–§8. The source decision is `.paseo-autopilot/20261213T081017Z-threatlists/decisions/D1-sources.md`: the three spec sources are kept, plus a new option `ipsum_min_score` (1–8, default 2). The front door (§4) and the door-safe/stale use at the door are phase 3; this plan only records `door_safe` in the catalogue and computes staleness for Repairs.

## Global Constraints

- Read `AGENTS.md` and `docs/DESIGN.md` before changing `hook.py`, `__init__.py`.
- Run tests as `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q` (add a path or `-k` to narrow). Known pre-existing issues that are not yours: `tests/test_hook.py::test_event_throttling[before|after]` fails between 07:00 and 08:00 UTC, and `tests/test_init.py::test_block_log_start_failure_keeps_the_firewall` is order-dependent. If one of them alone fails, rerun once and report it; never fix them here.
- **No network in tests.** All downloads go through `aioclient_mock`. Integration tests that set up the entry patch `ThreatLists.async_refresh` with `AsyncMock()`, the same way `GeoIPDatabase.async_update` is patched.
- **The middleware does no I/O and schedules no executor job.** `ThreatLists.lookup_id` and `listed_ids` are pure dict lookups.
- **The AbuseIPDB key is a credential.** It lives only in the entry options (`abuseipdb_key`) and in a private attribute of `ThreatLists` (excluded from `repr`). It is sent only as the `Key` header to `https://api.abuseipdb.com/…`, and those requests never follow a redirect (a redirect is a failed fetch). It never appears in a log line, exception message, event, entity attribute, Repairs placeholder, block log or test output. Catch errors and log only the list id plus `type(err).__name__` or the HTTP status. The options form never pre-fills it. Tests use the dummy key `"test-key-0123456789"`.
- Rows 6–8 apply only to an identified, **global** client. Lists never match local, trusted, unlocked, unidentified or non-global clients. Row 8 comes after the jail and tripwire rows and before the login lock.
- Every download: generic `User-Agent` (`GEOIP_USER_AGENT`); https on every hop (manual redirects, at most 3; the AbuseIPDB request follows none); status 200 or 304; conditional `If-None-Match`/`If-Modified-Since` when an ETag or Last-Modified header is known; streamed with a 16 MiB cap; 60 s timeout; at most one request per second overall (sequential, 1 s gap).
- Validation (executor): host lines only (any line containing `/` is invalid); distinct valid **global** hosts counted (non-global dropped, not invalid). Reject the file and keep the previous version when: it looks like HTML; more than 1 % of non-comment lines are invalid; fewer than 1 000 or more than 500 000 distinct valid hosts (for IPsum counted over all scores, before the score filter); or the distinct set changes by more than 50 % against the previous accepted version, unless two consecutive downloads give the same digest.
- Refresh: abuseipdb 6 h (at most 4 of the 5 free daily calls), blocklist_de 6 h, ipsum 24 h; after a failure wait at least 1 h; on 429 wait `Retry-After` seconds (1 h if absent); on 401/403 from AbuseIPDB stop calling until the key changes and raise Repairs `abuseipdb_key_invalid`. The last attempt/success/ETag/Last-Modified per list is persisted in the `Store` `ha_firewall.threatlists`, so a restart never spends an extra call.
- Opt-in: no list is selected after install or upgrade, and nothing is downloaded until the owner selects a list. Switch `threat_lists` defaults to **on** (it only matters once a list is selected); `reset_flags` sets it on.
- Every new rule answers the generic message `"Access denied."` (403).
- `translations/en.json` stays byte-identical to `strings.json`; `nl.json` has the same keys and `{placeholders}`.
- Pre-existing uncommitted changes in `docs/DESIGN.md` and `docs/TESTING.md` (user plus the jail run's documentation builder) and the untracked `docs/SECURITY-REVIEW-2026-11-29.md` and `docs/superpowers/plans/2026-11-30-security-review-fixes.md` are never staged. Use `git add <your files>` only; never `git add -A`, `git commit -a` or `git stash`.
- Test addresses: `203.0.113.x` is not global. List tests use global addresses such as `34.77.83.204`, `45.155.205.233` and `2a01:4f8:1:2::1`.
- Commit after every task on branch `feat/jail`, with a message ending in `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push.

## File map

| File | Change |
|---|---|
| `custom_components/ha_firewall/rules.py` | `Rule.THREAT_LIST`, `Decision.source`, row 8 in `decide`, `check(..., threat_lists, lookup_lists, listed_in)`, `Check.listed` |
| `custom_components/ha_firewall/threatlists.py` (new) | catalogue, parsing, validation, index (pure); `fetch`; `ThreatLists` manager |
| `custom_components/ha_firewall/const.py` | option keys, defaults, issue ids |
| `custom_components/ha_firewall/runtime.py` | `FirewallSettings.threat_lists`/`ipsum_min_score`; `FirewallRuntime.threat_lists` (switch) and `.threat` (manager) |
| `custom_components/ha_firewall/hook.py` | row 8 arguments, message, `source` in the blocked event |
| `custom_components/ha_firewall/__init__.py` | create/load/refresh/configure the manager, 30-min timer, Repairs, removal |
| `custom_components/ha_firewall/switch.py` | `threat_lists` switch |
| `custom_components/ha_firewall/config_flow.py` | options step `threat_lists` (selection, key, min score, key check); settings step merges options; dry-run lines |
| `strings.json`, `translations/en.json`, `translations/nl.json` | step, selector labels, errors, switch, issues, dry run |
| `tests/test_rules.py`, `tests/test_threatlists.py` (new), `tests/test_hook.py`, `tests/test_init.py`, `tests/test_config_flow.py` | tests |
| `scripts/e2e/e2e.py` | threat-list stage (real downloads, optional real AbuseIPDB key from `HAFW_E2E_ABUSEIPDB_KEY`) |
| `README.md`, `docs/DESIGN.md`, `docs/TESTING.md`, `AGENTS.md` | docs |

---

### Task 1: Row 8 in `decide`, `Decision.source`, dry-run `listed`

**Files:**
- Modify: `custom_components/ha_firewall/rules.py`
- Test: `tests/test_rules.py`

**Interfaces:**
- Produces:
  - `Rule.THREAT_LIST == "threat_list"`; `Decision(allowed, rule=None, country=None, source=None)`, where `source: str | None` is the list id.
  - `decide(..., threat_lists: bool = False, lookup_lists: Callable[[IPAddress], str | None] | None = None)`. `lookup_lists` returns the id of a selected, loaded list that holds the address, or `None`.
  - `check(..., threat_lists: bool = False, lookup_lists=None, listed_in: Callable[[IPAddress], tuple[str, ...]] | None = None)`, and `Check.listed: tuple[str, ...] = ()` (only for an identified global client).

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_rules.py`; the module already has `SCANNER`, `_decide` and `_never` from the jail work.

```python
# --- threat-list row (phase 2) -------------------------------------------------


def test_threat_list_rule_name() -> None:
    assert Rule.THREAT_LIST == "threat_list"
    assert Decision(False, Rule.THREAT_LIST, "NL", "ipsum").source == "ipsum"
    assert Decision(True).source is None


def test_listed_client_is_blocked_with_source() -> None:
    decision = _decide(
        path="/api/states", threat_lists=True, lookup_lists=lambda _ip: "blocklist_de"
    )
    assert decision == Decision(False, Rule.THREAT_LIST, "NL", "blocklist_de")


def test_threat_list_switch_off_or_no_lookup() -> None:
    assert _decide(threat_lists=False, lookup_lists=lambda _ip: "ipsum") == Decision(
        True, None, "NL"
    )
    assert _decide(threat_lists=True, lookup_lists=None) == Decision(True, None, "NL")
    assert _decide(threat_lists=True, lookup_lists=lambda _ip: None) == Decision(
        True, None, "NL"
    )


def test_jail_and_tripwire_precede_lists() -> None:
    assert _decide(
        path="/.env", threat_lists=True, lookup_lists=lambda _ip: "ipsum"
    ).rule is Rule.TRIPWIRE
    assert _decide(
        is_jailed=lambda _ip: True, threat_lists=True, lookup_lists=lambda _ip: "ipsum"
    ).rule is Rule.JAILED


def test_lists_precede_login_lock_and_country() -> None:
    decision = _decide(
        path="/auth/login_flow", threat_lists=True, lookup_lists=lambda _ip: "ipsum"
    )
    assert decision.rule is Rule.THREAT_LIST


def test_unlocked_trusted_and_unlock_path_bypass_lists() -> None:
    assert _decide(
        is_unlocked=lambda _ip: True, threat_lists=True, lookup_lists=_never
    ) == Decision(True)
    assert _decide(
        trusted=(ip_network("34.77.83.0/24"),), threat_lists=True, lookup_lists=_never
    ) == Decision(True)
    assert _decide(
        path="/api/ha_firewall/unlock/abc", threat_lists=True, lookup_lists=_never
    ) == Decision(True)


@pytest.mark.parametrize("remote", ["192.168.1.5", "100.64.1.1", "203.0.113.5", "0.0.0.0"])
def test_non_global_clients_never_reach_lists(remote: str) -> None:
    decision = _decide(remote=remote, threat_lists=True, lookup_lists=_never)
    assert decision.rule is not Rule.THREAT_LIST


def test_unidentified_client_never_reaches_lists() -> None:
    decision = _decide(
        remote="127.0.0.1",
        forwarded_for=[SCANNER, "127.0.0.1"],
        threat_lists=True,
        lookup_lists=_never,
    )
    assert decision == Decision(False, Rule.COUNTRY, None)


def test_list_row_without_country_lookup() -> None:
    assert _decide(
        lookup_country=None, threat_lists=True, lookup_lists=lambda _ip: "abuseipdb"
    ) == Decision(False, Rule.THREAT_LIST, None, "abuseipdb")


def test_check_reports_listed_ids() -> None:
    result = check(
        remote=SCANNER,
        trusted=(),
        is_unlocked=lambda _ip: False,
        login_lock=True,
        country_filter=True,
        lookup_country=lambda _ip: "NL",
        allowed_countries=frozenset({"NL"}),
        threat_lists=True,
        lookup_lists=lambda _ip: "ipsum",
        listed_in=lambda _ip: ("blocklist_de", "ipsum"),
    )
    assert result.listed == ("blocklist_de", "ipsum")
    assert result.access == Decision(False, Rule.THREAT_LIST, "NL", "ipsum")


def test_check_never_lists_non_global_clients() -> None:
    result = check(
        remote="100.64.1.2",
        trusted=(),
        is_unlocked=lambda _ip: False,
        login_lock=True,
        country_filter=True,
        lookup_country=lambda _ip: None,
        allowed_countries=frozenset({"NL"}),
        threat_lists=True,
        lookup_lists=_never,
        listed_in=_never,
    )
    assert result.listed == ()
```

- [ ] **Step 2: Run them to verify they fail**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_rules.py`
Expected: `AttributeError: THREAT_LIST`.

- [ ] **Step 3: Implement in `rules.py`.**

Add `THREAT_LIST = "threat_list"` to `Rule`. Give `Decision` a last field `source: str | None = None` (docstring: "list id for `Rule.THREAT_LIST`"). In `decide`, add the keyword parameters `threat_lists: bool = False` and `lookup_lists: Callable[[IPAddress], str | None] | None = None` after `is_jailed`. Directly after the jail/tripwire block (before `if login_lock and is_login_path(path):`), insert:

```python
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
```

Update the `decide` docstring paragraph to "Jail, tripwire and threat-list rows apply only to an identified global client."

In `Check`, add the last field `listed: tuple[str, ...] = ()`. In `check`, add the parameters `threat_lists: bool = False`, `lookup_lists: Callable[[IPAddress], str | None] | None = None` and `listed_in: Callable[[IPAddress], tuple[str, ...]] | None = None`, pass `threat_lists=threat_lists, lookup_lists=lookup_lists` to the inner `decide`, and add to `Check(...)`:

```python
        listed=(
            listed_in(ip)
            if ip is not None and ip.is_global and listed_in is not None
            else ()
        ),
```

- [ ] **Step 4: Run the full suite** — expected all pass.

- [ ] **Step 5: Commit**

```bash
git add custom_components/ha_firewall/rules.py tests/test_rules.py
git commit -m "Add the threat-list row to the decision order

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: `threatlists.py` pure part — catalogue, parsing, validation, index

**Files:**
- Create: `custom_components/ha_firewall/threatlists.py`
- Modify: `custom_components/ha_firewall/const.py`
- Test: `tests/test_threatlists.py` (new)

**Interfaces:**
- Consumes: `rules.parse_ip`, `rules.IPAddress`; `const.GEOIP_USER_AGENT` (later tasks).
- Produces:
  - `const.CONF_THREAT_LISTS = "threat_lists"`, `CONF_ABUSEIPDB_KEY = "abuseipdb_key"`, `CONF_IPSUM_MIN_SCORE = "ipsum_min_score"`, `DEFAULT_IPSUM_MIN_SCORE = 2`, `MIN_IPSUM_SCORE = 1`, `MAX_IPSUM_SCORE = 8`, `ISSUE_THREAT_LIST_UNAVAILABLE = "threat_list_unavailable"`, `ISSUE_THREAT_LIST_STALE = "threat_list_stale"`, `ISSUE_ABUSEIPDB_KEY = "abuseipdb_key_invalid"`.
  - `ListSpec(id, bit, url, refresh, minimum, door_safe, keyed)` (frozen); `CATALOGUE: dict[str, ListSpec]` in display order `abuseipdb`, `blocklist_de`, `ipsum`.
  - `Parsed(v4: frozenset[int], v6: frozenset[int], total: int, invalid: int, lines: int)`, with property `size`.
  - `parse_list(list_id: str, text: str, *, ipsum_min_score: int = 2) -> Parsed`
  - `looks_like_html(text: str) -> bool`
  - `check_parsed(parsed: Parsed, spec: ListSpec) -> str | None` (rejection reason or `None`)
  - `change_share(old: Parsed | None, new: Parsed) -> float`
  - `digest(parsed: Parsed) -> str`
  - `ThreatIndex(v4: dict[int, int], v6: dict[int, int])` with `lookup(ip) -> int` and classmethod `build(parsed: Mapping[str, Parsed]) -> ThreatIndex`; `EMPTY_INDEX`
  - `ids_in(mask: int) -> tuple[str, ...]` (catalogue order); `clean_selection(value: object) -> frozenset[str]`; `clamp_ipsum_score(value: object) -> int` (raises `ValueError`).

- [ ] **Step 1: Write the failing tests.** Create `tests/test_threatlists.py`:

```python
"""Tests for the HA Firewall threat-intel lists."""

from __future__ import annotations

from ipaddress import ip_address

import pytest

from custom_components.ha_firewall import threatlists as tl
from custom_components.ha_firewall.threatlists import (
    CATALOGUE,
    EMPTY_INDEX,
    Parsed,
    ThreatIndex,
    change_share,
    check_parsed,
    clamp_ipsum_score,
    clean_selection,
    digest,
    ids_in,
    looks_like_html,
    parse_list,
)


def _hosts(n: int, start: str = "45.0.0.0") -> list[str]:
    base = int(ip_address(start))
    return [str(ip_address(base + i)) for i in range(n)]


def test_catalogue() -> None:
    assert list(CATALOGUE) == ["abuseipdb", "blocklist_de", "ipsum"]
    bits = [spec.bit for spec in CATALOGUE.values()]
    assert len(set(bits)) == 3 and all(b & (b - 1) == 0 for b in bits)
    assert CATALOGUE["abuseipdb"].keyed and CATALOGUE["abuseipdb"].door_safe
    assert not CATALOGUE["blocklist_de"].keyed and not CATALOGUE["ipsum"].door_safe
    for spec in CATALOGUE.values():
        assert spec.url.startswith("https://")


def test_parse_hosts_counts_distinct_global_and_rejects_networks() -> None:
    text = "\n".join(
        [
            "# comment",
            "",
            "45.155.205.233",
            "45.155.205.233",  # duplicate
            "2a01:4f8:1:2::1",
            "::ffff:45.155.205.234",  # mapped -> IPv4
            "10.0.0.1",  # not global: dropped, not invalid
            "203.0.113.5",  # documentation range: dropped
            "45.155.205.0/24",  # network: invalid
            "not-an-ip",  # invalid
            "2a01:4f8::1%eth0",  # scope id: invalid
        ]
    )
    parsed = parse_list("blocklist_de", text)
    assert parsed.v4 == frozenset(
        {int(ip_address("45.155.205.233")), int(ip_address("45.155.205.234"))}
    )
    assert parsed.v6 == frozenset({int(ip_address("2a01:4f8:1:2::1"))})
    assert parsed.total == 3
    assert parsed.invalid == 3
    assert parsed.lines == 9  # non-empty, non-comment lines
    assert parsed.size == 3


def test_parse_ipsum_filters_by_score_but_counts_all() -> None:
    text = "# IPsum\n45.0.0.1\t1\n45.0.0.2\t2\n45.0.0.3\t5\n45.0.0.4\tx\n45.0.0.5\n"
    parsed = parse_list("ipsum", text, ipsum_min_score=2)
    assert parsed.v4 == frozenset({int(ip_address("45.0.0.2")), int(ip_address("45.0.0.3"))})
    assert parsed.total == 3  # all valid scored lines, before the filter
    assert parsed.invalid == 2  # bad score, missing score
    assert parse_list("ipsum", text, ipsum_min_score=1).size == 3


def test_looks_like_html() -> None:
    assert looks_like_html("  <!DOCTYPE html><html>…")
    assert looks_like_html("<HTML><body>blocked</body>")
    assert not looks_like_html("45.0.0.1\n45.0.0.2\n")


def test_check_parsed() -> None:
    spec = CATALOGUE["blocklist_de"]
    ok = parse_list("blocklist_de", "\n".join(_hosts(1500)))
    assert check_parsed(ok, spec) is None
    few = parse_list("blocklist_de", "\n".join(_hosts(999)))
    assert check_parsed(few, spec) == "too few entries"
    bad = parse_list("blocklist_de", "\n".join(_hosts(1500) + ["x"] * 20))
    assert check_parsed(bad, spec) == "too many invalid lines"
    assert check_parsed(Parsed(frozenset(), frozenset(), 500_001, 0, 500_001), spec) == (
        "too many entries"
    )


def test_change_share_and_digest() -> None:
    a = parse_list("blocklist_de", "\n".join(_hosts(1000)))
    b = parse_list("blocklist_de", "\n".join(_hosts(1000, "45.0.1.244")))  # 500 shared
    assert change_share(None, a) == 0.0
    assert change_share(a, a) == 0.0
    assert change_share(a, b) == pytest.approx(1.0)  # 1000 changed / 1000 previous
    assert digest(a) == digest(parse_list("blocklist_de", "\n".join(reversed(_hosts(1000)))))
    assert digest(a) != digest(b)


def test_index_masks_and_ids() -> None:
    v4 = int(ip_address("45.155.205.233"))
    parsed = {
        "blocklist_de": Parsed(frozenset({v4}), frozenset(), 1, 0, 1),
        "ipsum": Parsed(
            frozenset({v4}), frozenset({int(ip_address("2a01:4f8:1:2::1"))}), 2, 0, 2
        ),
    }
    index = ThreatIndex.build(parsed)
    mask = index.lookup(ip_address("45.155.205.233"))
    assert ids_in(mask) == ("blocklist_de", "ipsum")
    assert ids_in(index.lookup(ip_address("2a01:4f8:1:2::1"))) == ("ipsum",)
    assert index.lookup(ip_address("45.155.205.234")) == 0
    assert EMPTY_INDEX.lookup(ip_address("45.155.205.233")) == 0
    assert ids_in(0) == ()


def test_clean_selection_and_score() -> None:
    assert clean_selection(["ipsum", "nope", "abuseipdb", "ipsum"]) == frozenset(
        {"ipsum", "abuseipdb"}
    )
    assert clean_selection("ipsum") == frozenset()
    assert clean_selection(None) == frozenset()
    assert clamp_ipsum_score(0) == 1 and clamp_ipsum_score(9) == 8
    assert clamp_ipsum_score(3.0) == 3 and clamp_ipsum_score("2") == 2
    for bad in (True, None, "x"):
        with pytest.raises(ValueError):
            clamp_ipsum_score(bad)
```

- [ ] **Step 2: Run them to verify they fail** — `ModuleNotFoundError`.

- [ ] **Step 3: Implement.** Append the constants listed under Interfaces to `const.py`. Create `custom_components/ha_firewall/threatlists.py` with this pure part (Task 3 appends the I/O part to the same module):

```python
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
```

`_BY_BIT` is not needed by any later code. Remove it if a linter flags it as unused.

- [ ] **Step 4: Run the full suite** — expected all pass.

- [ ] **Step 5: Commit**

```bash
git add custom_components/ha_firewall/threatlists.py custom_components/ha_firewall/const.py tests/test_threatlists.py
git commit -m "Add threat-list catalogue, parsing, validation and index

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: Downloads and the `ThreatLists` manager

**Files:**
- Modify: `custom_components/ha_firewall/threatlists.py` (append)
- Test: `tests/test_threatlists.py` (append)

**Interfaces:**
- Consumes: Task 2; `const.GEOIP_USER_AGENT`; `homeassistant.helpers.aiohttp_client.async_get_clientsession`; `Store`.
- Produces:
  - `Fetch(status, body, etag, last_modified, retry_after)`; `FetchError(Exception)`; `async fetch(session, spec, *, key: str = "", etag: str | None = None, last_modified: str | None = None) -> Fetch`
  - `STORE_KEY = "ha_firewall.threatlists"`, `STORE_VERSION = 1`, `REFRESH_TICK = timedelta(minutes=30)`, `FAILURE_BACKOFF = timedelta(hours=1)`, `REQUEST_GAP = 1.0`
  - `threat_store(hass) -> Store`
  - `ThreatLists(hass, directory: Path, store: Store | None)`, with:
    - attributes: `index: ThreatIndex`, `selection: frozenset[str]`, `ipsum_min_score: int`, `key_invalid: bool`, `loaded_ids` (property, frozenset[str]).
    - lookups (no I/O): `lookup_id(ip) -> str | None` and `listed_ids(ip) -> tuple[str, ...]`, both limited to selected and loaded lists.
    - state queries: `last_success(list_id) -> datetime | None`, `stale_ids(now) -> tuple[str, ...]`, `unavailable_ids() -> tuple[str, ...]` (selected, attempted at least once, not loaded).
    - async methods: `async_load()`, `async_configure(selection, key, ipsum_min_score)`, `async_refresh(now=None)`, `async_remove()`.
    - `async_add_listener(cb) -> unsubscribe`.
    - the key is kept in `self._key` and never exposed (`__repr__` returns `"<ThreatLists>"`).

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_threatlists.py`. Add these imports at the top: `from datetime import timedelta`, `from pathlib import Path`, `from unittest.mock import patch`, `from homeassistant.core import HomeAssistant`, `from homeassistant.util import dt as dt_util`, and from `custom_components.ha_firewall.threatlists` additionally `STORE_KEY, Fetch, FetchError, ThreatLists, fetch, threat_store`.

```python
# --- downloads -----------------------------------------------------------------

KEY = "test-key-0123456789"
BL_URL = CATALOGUE["blocklist_de"].url
IPSUM_URL = CATALOGUE["ipsum"].url
ABUSE_URL = CATALOGUE["abuseipdb"].url
LISTED = "45.0.0.7"


def _body(n: int = 1500, start: str = "45.0.0.0") -> str:
    return "\n".join(_hosts(n, start)) + "\n"


def _ipsum_body(n: int = 1500) -> str:
    return "".join(f"{h}\t{2 if i % 2 else 1}\n" for i, h in enumerate(_hosts(n)))


async def test_fetch_sends_generic_agent_and_conditional_headers(hass, aioclient_mock) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": 'W/"1"', "Last-Modified": "x"})
    result = await fetch(
        async_get_clientsession(hass), CATALOGUE["blocklist_de"], etag='W/"0"', last_modified="y"
    )
    assert result.status == 200 and result.etag == 'W/"1"' and result.last_modified == "x"
    _method, _url, _data, headers = aioclient_mock.mock_calls[0]
    assert headers["User-Agent"] == "Mozilla/5.0"
    assert headers["If-None-Match"] == 'W/"0"' and headers["If-Modified-Since"] == "y"
    assert "Key" not in headers


async def test_fetch_follows_https_redirects_only(hass, aioclient_mock) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    session = async_get_clientsession(hass)
    aioclient_mock.get(BL_URL, status=302, headers={"Location": "https://mirror.example/all.txt"})
    aioclient_mock.get("https://mirror.example/all.txt", text=_body())
    assert (await fetch(session, CATALOGUE["blocklist_de"])).status == 200
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=302, headers={"Location": "http://mirror.example/all.txt"})
    with pytest.raises(FetchError):
        await fetch(session, CATALOGUE["blocklist_de"])


async def test_fetch_too_many_redirects(hass, aioclient_mock) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    aioclient_mock.get(BL_URL, status=301, headers={"Location": BL_URL})
    with pytest.raises(FetchError, match="redirects"):
        await fetch(async_get_clientsession(hass), CATALOGUE["blocklist_de"])


async def test_fetch_abuseipdb_key_header_and_no_redirect(hass, aioclient_mock) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    session = async_get_clientsession(hass)
    aioclient_mock.get(ABUSE_URL, status=302, headers={"Location": "https://evil.example/"})
    with pytest.raises(FetchError) as err:
        await fetch(session, CATALOGUE["abuseipdb"], key=KEY)
    assert KEY not in str(err.value)
    assert len(aioclient_mock.mock_calls) == 1  # the redirect target was never requested
    _m, _u, _d, headers = aioclient_mock.mock_calls[0]
    assert headers["Key"] == KEY and headers["Accept"] == "text/plain"


async def test_fetch_statuses(hass, aioclient_mock) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    session = async_get_clientsession(hass)
    aioclient_mock.get(ABUSE_URL, status=429, headers={"Retry-After": "120"})
    assert await fetch(session, CATALOGUE["abuseipdb"], key=KEY) == Fetch(429, None, None, None, 120)
    aioclient_mock.clear_requests()
    aioclient_mock.get(ABUSE_URL, status=401)
    assert (await fetch(session, CATALOGUE["abuseipdb"], key=KEY)).status == 401
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=304)
    assert (await fetch(session, CATALOGUE["blocklist_de"], etag="e")).status == 304
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=500)
    with pytest.raises(FetchError, match="HTTP 500"):
        await fetch(session, CATALOGUE["blocklist_de"])


async def test_fetch_size_cap(hass, aioclient_mock) -> None:
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    aioclient_mock.get(BL_URL, content=b"1" * 200)
    with patch.object(tl, "MAX_BYTES", 100), pytest.raises(FetchError, match="size"):
        await fetch(async_get_clientsession(hass), CATALOGUE["blocklist_de"])


# --- manager -------------------------------------------------------------------


@pytest.fixture
def lists(hass: HomeAssistant, tmp_path: Path) -> ThreatLists:
    return ThreatLists(hass, tmp_path / "threatlists", threat_store(hass))


async def _configure(lists: ThreatLists, *ids: str, key: str = "", score: int = 2) -> None:
    await lists.async_configure(frozenset(ids), key, score)


async def test_nothing_selected_downloads_nothing(lists, aioclient_mock) -> None:
    await lists.async_load()
    await lists.async_refresh()
    assert aioclient_mock.call_count == 0
    assert lists.lookup_id(ip_address(LISTED)) is None


async def test_refresh_downloads_validates_and_indexes(lists, aioclient_mock, hass_storage) -> None:
    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": 'W/"1"'})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"
    assert lists.listed_ids(ip_address(LISTED)) == ("blocklist_de",)
    assert lists.loaded_ids == frozenset({"blocklist_de"})
    assert (lists._directory / "blocklist_de.txt").read_text() == _body()
    meta = hass_storage[STORE_KEY]["data"]["lists"]["blocklist_de"]
    assert meta["etag"] == 'W/"1"' and meta["last_success"] is not None


async def test_refresh_respects_interval_and_restart(lists, hass, tmp_path, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
        await lists.async_refresh()  # not due yet
    assert aioclient_mock.call_count == 1
    again = ThreatLists(hass, tmp_path / "threatlists", threat_store(hass))
    await again.async_load()
    await again.async_configure(frozenset({"blocklist_de"}), "", 2)
    assert again.lookup_id(ip_address(LISTED)) == "blocklist_de"  # from the raw file
    with patch.object(tl, "REQUEST_GAP", 0):
        await again.async_refresh()
    assert aioclient_mock.call_count == 1  # restart spent no extra download
    later = dt_util.utcnow() + timedelta(hours=6, seconds=1)
    with patch.object(tl, "REQUEST_GAP", 0):
        await again.async_refresh(later)
    assert aioclient_mock.call_count == 2


async def test_rejected_download_keeps_previous(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, text="<html>maintenance</html>")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(dt_util.utcnow() + timedelta(hours=7))
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"


async def test_large_change_needs_two_identical_downloads(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    other = _body(1500, "46.0.0.0")  # 100 % changed
    t = dt_util.utcnow()
    for hours, expected in ((7, "blocklist_de"), (14, None)):
        aioclient_mock.clear_requests()
        aioclient_mock.get(BL_URL, text=other)
        with patch.object(tl, "REQUEST_GAP", 0):
            await lists.async_refresh(t + timedelta(hours=hours))
        assert lists.lookup_id(ip_address(LISTED)) == expected
    assert lists.lookup_id(ip_address("46.0.0.7")) == "blocklist_de"


async def test_failure_backoff_one_hour(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=500)
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(t)
        await lists.async_refresh(t + timedelta(minutes=30))
        assert aioclient_mock.call_count == 1
        await lists.async_refresh(t + timedelta(hours=1, seconds=1))
    assert aioclient_mock.call_count == 2
    assert lists.unavailable_ids() == ("blocklist_de",)


async def test_304_counts_as_success(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body(), headers={"ETag": "e1"})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(t)
    aioclient_mock.clear_requests()
    aioclient_mock.get(BL_URL, status=304)
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(t + timedelta(hours=7))
    assert lists.last_success("blocklist_de") == t + timedelta(hours=7)
    assert lists.lookup_id(ip_address(LISTED)) == "blocklist_de"


async def test_abuseipdb_budget_429_and_invalid_key(lists, aioclient_mock, caplog) -> None:
    await lists.async_load()
    await _configure(lists, "abuseipdb", key=KEY)
    t = dt_util.utcnow()
    aioclient_mock.get(ABUSE_URL, status=429, headers={"Retry-After": "7200"})
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(t)
        await lists.async_refresh(t + timedelta(hours=1, minutes=59))
    assert aioclient_mock.call_count == 1  # waited for Retry-After
    aioclient_mock.clear_requests()
    aioclient_mock.get(ABUSE_URL, status=401)
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(t + timedelta(hours=2, seconds=1))
        assert lists.key_invalid is True
        await lists.async_refresh(t + timedelta(days=2))
    assert aioclient_mock.call_count == 1  # stopped until the key changes
    await _configure(lists, "abuseipdb", key=KEY + "x")
    assert lists.key_invalid is False
    assert KEY not in caplog.text and KEY not in repr(lists)


async def test_abuseipdb_without_key_is_not_called(lists, aioclient_mock) -> None:
    await lists.async_load()
    await _configure(lists, "abuseipdb", key="")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    assert aioclient_mock.call_count == 0


async def test_ipsum_score_change_refilters_from_disk(lists, aioclient_mock) -> None:
    aioclient_mock.get(IPSUM_URL, text=_ipsum_body())
    await lists.async_load()
    await _configure(lists, "ipsum", score=2)
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    score1 = ip_address(_hosts(1500)[0])  # index 0 has score 1
    assert lists.lookup_id(score1) is None
    await _configure(lists, "ipsum", score=1)
    assert lists.lookup_id(score1) == "ipsum"
    assert aioclient_mock.call_count == 1  # no new download


async def test_deselect_drops_list_and_late_rebuild_is_discarded(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    await _configure(lists)  # deselect everything
    assert lists.lookup_id(ip_address(LISTED)) is None
    assert lists.listed_ids(ip_address(LISTED)) == ()


async def test_stale_ids(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh(t)
    assert lists.stale_ids(t + timedelta(days=2)) == ()
    assert lists.stale_ids(t + timedelta(days=3, seconds=1)) == ("blocklist_de",)


async def test_remove_deletes_files_and_store(lists, aioclient_mock, hass_storage) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    with patch.object(tl, "REQUEST_GAP", 0):
        await lists.async_refresh()
    await lists.async_remove()
    assert not (lists._directory / "blocklist_de.txt").exists()
    assert STORE_KEY not in hass_storage
    assert lists.lookup_id(ip_address(LISTED)) is None
```

- [ ] **Step 2: Run them to verify they fail** (`ImportError: fetch`).

- [ ] **Step 3: Implement.** Append to `threatlists.py`. Add these imports at the top of the module: `import asyncio`, `from collections.abc import Callable`, `from datetime import datetime`, `import logging`, `import os`, `from pathlib import Path`, `from typing import Any`, `import aiohttp`, `from yarl import URL`, `from homeassistant.core import HomeAssistant, callback`, `from homeassistant.helpers.aiohttp_client import async_get_clientsession`, `from homeassistant.helpers.storage import Store`, `from homeassistant.util import dt as dt_util`, and `GEOIP_USER_AGENT` from `.const`.

```python
_LOGGER = logging.getLogger(__name__)

STORE_KEY = "ha_firewall.threatlists"
STORE_VERSION = 1
REFRESH_TICK = timedelta(minutes=30)
FAILURE_BACKOFF = timedelta(hours=1)
REQUEST_GAP = 1.0  # seconds between downloads (at most one request per second)
_MAX_REDIRECTS = 3
_REDIRECTS = (301, 302, 303, 307, 308)
_CHUNK = 64 * 1024


class FetchError(Exception):
    """A failed download (message never contains a credential)."""


@dataclass(frozen=True, slots=True)
class Fetch:
    """Outcome of one download attempt."""

    status: int
    body: bytes | None
    etag: str | None
    last_modified: str | None
    retry_after: int | None


def _int_or_none(value: str | None) -> int | None:
    try:
        return max(0, int(value)) if value is not None else None
    except ValueError:
        return None


async def fetch(
    session: aiohttp.ClientSession,
    spec: ListSpec,
    *,
    key: str = "",
    etag: str | None = None,
    last_modified: str | None = None,
) -> Fetch:
    """Download one list; https on every hop; the keyed request follows no redirect."""
    headers = {"User-Agent": GEOIP_USER_AGENT}
    if spec.keyed:
        headers["Key"] = key
        headers["Accept"] = "text/plain"
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    url = URL(spec.url)
    for _hop in range(_MAX_REDIRECTS + 1):
        if url.scheme != "https":
            raise FetchError("non-https hop")
        async with session.get(
            url,
            headers=headers,
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=60),
        ) as resp:
            if resp.status in _REDIRECTS:
                if spec.keyed:
                    raise FetchError(f"redirect {resp.status} refused")
                location = resp.headers.get("Location")
                if not location:
                    raise FetchError(f"redirect {resp.status} without location")
                url = url.join(URL(location))
                continue
            if resp.status == 304:
                return Fetch(304, None, etag, last_modified, None)
            if resp.status == 429:
                return Fetch(429, None, None, None, _int_or_none(resp.headers.get("Retry-After")))
            if resp.status in (401, 403):
                return Fetch(resp.status, None, None, None, None)
            if resp.status != 200:
                raise FetchError(f"HTTP {resp.status}")
            buf = bytearray()
            async for chunk in resp.content.iter_chunked(_CHUNK):
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise FetchError("size limit exceeded")
            return Fetch(
                200, bytes(buf), resp.headers.get("ETag"), resp.headers.get("Last-Modified"), None
            )
    raise FetchError("too many redirects")


def threat_store(hass: HomeAssistant) -> Store[dict[str, Any]]:
    """Metadata store (`.storage/ha_firewall.threatlists`)."""
    return Store(hass, STORE_VERSION, STORE_KEY, private=True, atomic_writes=True)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _dt(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return dt_util.parse_datetime(value)
    except ValueError:
        return None


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _remove_dir(directory: Path) -> None:
    if not directory.is_dir():
        return
    for child in directory.iterdir():
        child.unlink(missing_ok=True)
    directory.rmdir()


def _parse_checked(list_id: str, text: str, score: int) -> tuple[Parsed | None, str | None]:
    """Executor: parse and validate one list body."""
    if looks_like_html(text):
        return None, "looks like HTML"
    parsed = parse_list(list_id, text, ipsum_min_score=score)
    reason = check_parsed(parsed, CATALOGUE[list_id])
    return (None, reason) if reason else (parsed, None)


class ThreatLists:
    """Selected lists, their parsed contents, the index and the refresh logic."""

    def __init__(
        self, hass: HomeAssistant, directory: Path, store: Store[dict[str, Any]] | None
    ) -> None:
        """Initialize; nothing is read or downloaded until asked."""
        self._hass = hass
        self._directory = directory
        self._store = store
        self._key = ""
        self.index: ThreatIndex = EMPTY_INDEX
        self.selection: frozenset[str] = frozenset()
        self.ipsum_min_score = 2
        self.key_invalid = False
        self._parsed: dict[str, Parsed] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self._generation = 0
        self._listeners: list[Callable[[], None]] = []
        self._lock = asyncio.Lock()

    def __repr__(self) -> str:
        """Never show the key."""
        return "<ThreatLists>"

    # --- lookups (request path: dict operations only) ------------------------

    @property
    def loaded_ids(self) -> frozenset[str]:
        """Selected lists whose contents are in the index."""
        return frozenset(self._parsed) & self.selection

    def _mask(self) -> int:
        mask = 0
        for list_id in self.loaded_ids:
            mask |= CATALOGUE[list_id].bit
        return mask

    def lookup_id(self, ip: IPAddress) -> str | None:
        """First selected, loaded list holding the address, or None."""
        found = ids_in(self.index.lookup(ip) & self._mask())
        return found[0] if found else None

    def listed_ids(self, ip: IPAddress) -> tuple[str, ...]:
        """Every selected, loaded list holding the address (dry run)."""
        return ids_in(self.index.lookup(ip) & self._mask())

    # --- state for Repairs ----------------------------------------------------

    def last_success(self, list_id: str) -> datetime | None:
        """Time of the last accepted download or 304."""
        return _dt(self._meta.get(list_id, {}).get("last_success"))

    def stale_ids(self, now: datetime | None = None) -> tuple[str, ...]:
        """Selected lists whose last success is older than STALE_AFTER."""
        now = now or dt_util.utcnow()
        return tuple(
            list_id
            for list_id in CATALOGUE
            if list_id in self.loaded_ids
            and (ok := self.last_success(list_id)) is not None
            and now - ok > STALE_AFTER
        )

    def unavailable_ids(self) -> tuple[str, ...]:
        """Selected lists that were attempted but are not loaded."""
        return tuple(
            list_id
            for list_id in CATALOGUE
            if list_id in self.selection
            and list_id not in self._parsed
            and self._meta.get(list_id, {}).get("last_attempt") is not None
        )

    @callback
    def async_add_listener(self, cb: Callable[[], None]) -> Callable[[], None]:
        """Call cb after every load, configure and refresh."""
        self._listeners.append(cb)

        def remove() -> None:
            if cb in self._listeners:
                self._listeners.remove(cb)

        return remove

    def _notify(self) -> None:
        for cb in list(self._listeners):
            cb()

    # --- lifecycle ------------------------------------------------------------

    async def async_load(self) -> None:
        """Read the metadata (raw files are read by async_configure)."""
        if self._store is not None:
            try:
                data = await self._store.async_load()
            except Exception as err:  # noqa: BLE001 - start without metadata
                _LOGGER.error("HA Firewall: could not load threat-list metadata (%s)", type(err).__name__)
                data = None
            lists = data.get("lists") if isinstance(data, dict) else None
            if isinstance(lists, dict):
                self._meta = {k: dict(v) for k, v in lists.items() if k in CATALOGUE and isinstance(v, dict)}
        self._notify()

    async def async_configure(
        self, selection: frozenset[str], key: str, ipsum_min_score: int
    ) -> None:
        """Apply options: drop deselected lists, load newly selected ones from disk."""
        async with self._lock:
            if key != self._key:
                self.key_invalid = False
            self._key = key
            rescore = ipsum_min_score != self.ipsum_min_score
            self.ipsum_min_score = ipsum_min_score
            self.selection = frozenset(selection) & frozenset(CATALOGUE)
            self._generation += 1
            for list_id in list(self._parsed):
                if list_id not in self.selection or (list_id == "ipsum" and rescore):
                    del self._parsed[list_id]
            for list_id in self.selection - set(self._parsed):
                text = await self._hass.async_add_executor_job(
                    _read, self._directory / f"{list_id}.txt"
                )
                if text is None:
                    continue
                parsed, reason = await self._hass.async_add_executor_job(
                    _parse_checked, list_id, text, self.ipsum_min_score
                )
                if parsed is not None:
                    self._parsed[list_id] = parsed
                else:
                    _LOGGER.warning("HA Firewall: stored list %s rejected (%s)", list_id, reason)
            await self._rebuild()
        self._notify()

    async def _rebuild(self) -> None:
        """Build the index for the selected lists in the executor; publish once."""
        generation = self._generation
        wanted = {k: v for k, v in self._parsed.items() if k in self.selection}
        index = await self._hass.async_add_executor_job(ThreatIndex.build, wanted)
        if generation == self._generation:
            self.index = index

    def _due(self, list_id: str, now: datetime) -> bool:
        meta = self._meta.get(list_id, {})
        if list_id == "abuseipdb" and (not self._key or self.key_invalid):
            return False
        nxt = _dt(meta.get("next_allowed"))
        if nxt is not None and now < nxt:
            return False
        last = _dt(meta.get("last_attempt"))
        if last is None:
            return True
        ok = meta.get("last_ok", False)
        wait = CATALOGUE[list_id].refresh if ok else FAILURE_BACKOFF
        return now - last >= wait

    async def async_refresh(self, now: datetime | None = None) -> None:
        """Download every selected list that is due (sequentially, one per second)."""
        now = now or dt_util.utcnow()
        async with self._lock:
            first = True
            for list_id in [k for k in CATALOGUE if k in self.selection]:
                if not self._due(list_id, now):
                    continue
                if not first:
                    await asyncio.sleep(REQUEST_GAP)
                first = False
                await self._refresh_one(list_id, now)
            await self._save()
        self._notify()

    async def _refresh_one(self, list_id: str, now: datetime) -> None:
        spec = CATALOGUE[list_id]
        meta = self._meta.setdefault(list_id, {})
        meta["last_attempt"] = _iso(now)
        meta["last_ok"] = False
        session = async_get_clientsession(self._hass)
        try:
            result = await fetch(
                session,
                spec,
                key=self._key,
                etag=meta.get("etag") if list_id in self._parsed else None,
                last_modified=meta.get("last_modified") if list_id in self._parsed else None,
            )
        except (FetchError, aiohttp.ClientError, TimeoutError) as err:
            _LOGGER.warning("HA Firewall: downloading list %s failed (%s)", list_id, type(err).__name__)
            return
        if result.status == 304:
            meta["last_ok"] = True
            meta["last_success"] = _iso(now)
            return
        if result.status == 429:
            meta["next_allowed"] = _iso(now + timedelta(seconds=result.retry_after or 3600))
            _LOGGER.warning("HA Firewall: list %s rate-limited (HTTP 429)", list_id)
            return
        if result.status in (401, 403):
            self.key_invalid = True
            _LOGGER.warning("HA Firewall: list %s refused the API key (HTTP %s)", list_id, result.status)
            return
        assert result.body is not None
        generation = self._generation
        text = result.body.decode("utf-8", errors="replace")
        parsed, reason = await self._hass.async_add_executor_job(
            _parse_checked, list_id, text, self.ipsum_min_score
        )
        if parsed is None:
            _LOGGER.warning("HA Firewall: list %s rejected (%s)", list_id, reason)
            return
        if change_share(self._parsed.get(list_id), parsed) > MAX_CHANGE_SHARE:
            fingerprint = digest(parsed)
            if meta.get("pending_digest") != fingerprint:
                meta["pending_digest"] = fingerprint
                _LOGGER.warning("HA Firewall: list %s changed by more than half; waiting for confirmation", list_id)
                return
        await self._hass.async_add_executor_job(
            _write, self._directory / f"{list_id}.txt", result.body
        )
        meta.update(
            last_ok=True,
            last_success=_iso(now),
            etag=result.etag,
            last_modified=result.last_modified,
            pending_digest=None,
            count=parsed.size,
        )
        meta.pop("next_allowed", None)
        if generation != self._generation or list_id not in self.selection:
            return  # deselected or reconfigured meanwhile: discard
        self._parsed[list_id] = parsed
        await self._rebuild()

    async def _save(self) -> None:
        if self._store is not None:
            await self._store.async_save({"lists": self._meta})

    async def async_remove(self) -> None:
        """Forget everything and delete the raw files and the metadata (entry removal)."""
        async with self._lock:
            self._generation += 1
            self._parsed.clear()
            self._meta.clear()
            self.index = EMPTY_INDEX
            self.selection = frozenset()
            self._key = ""
            await self._hass.async_add_executor_job(_remove_dir, self._directory)
            if self._store is not None:
                await self._store.async_remove()
```

Notes for the implementer:
- With `aioclient_mock`, `resp.url`, `resp.headers` and `resp.content.iter_chunked` behave as in `geoip.py`'s download tests. If the mocker ignores `allow_redirects`, the manual redirect loop above still works, because the mocker never follows redirects itself.
- `test_large_change_needs_two_identical_downloads` relies on the second identical download being accepted. Its first refresh attempt sets `last_ok=False`, so the next attempt is due after `FAILURE_BACKOFF` (1 h); the test advances 7 h each time.
- If `_due` treats the pending-confirmation case as a failure, the confirmation arrives one hour later. That is intended.

- [ ] **Step 4: Run the full suite** — expected all pass.

- [ ] **Step 5: Commit**

```bash
git add custom_components/ha_firewall/threatlists.py tests/test_threatlists.py
git commit -m "Download, validate and index threat lists in a manager

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: Runtime, middleware, switch, setup wiring and Repairs

**Files:**
- Modify: `custom_components/ha_firewall/runtime.py`, `hook.py`, `switch.py`, `__init__.py`
- Modify: `strings.json`, `translations/en.json`, `translations/nl.json` (switch name, three issues)
- Test: `tests/test_hook.py`, `tests/test_init.py`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `FirewallSettings.threat_lists: frozenset[str] = frozenset()` and `FirewallSettings.ipsum_min_score: int = 2`, built from the options with `clean_selection` and `clamp_ipsum_score`. The key is NOT in `FirewallSettings`.
  - `FirewallRuntime.threat_lists: bool = True` (switch) and `FirewallRuntime.threat: ThreatLists | None = None`; `reset_flags()` sets `threat_lists = True`.
  - Entity `switch.ha_firewall_threat_lists` (translation key `threat_lists`, icon `mdi:shield-search`, default on).
  - Blocked event data gains `"source"` (list id or `None`). The block-log line format is unchanged (rule `threat_list`).
  - Repairs `threat_list_unavailable` (placeholder `lists`), `threat_list_stale` (placeholder `lists`), `abuseipdb_key_invalid`. All three are added to `_LIFETIME_ISSUES`.

- [ ] **Step 1: Write the failing tests.**

In `tests/test_hook.py`, add `from custom_components.ha_firewall.threatlists import Parsed, ThreatIndex` and append:

```python
# --- threat lists --------------------------------------------------------------

LISTED = "45.155.205.233"


class FakeLists:
    """Duck-typed ThreatLists for the middleware."""

    def __init__(self, listed: dict[str, str]) -> None:
        self.listed = listed

    def lookup_id(self, ip):
        return self.listed.get(str(ip))

    def listed_ids(self, ip):
        found = self.listed.get(str(ip))
        return (found,) if found else ()


@pytest.fixture
async def list_env(hass: HomeAssistant, hass_client_no_auth):
    await _setup_http(hass)
    rt = _runtime(geoip=FakeGeoIP({LISTED: "NL"}), threat=FakeLists({LISTED: "ipsum"}))
    hass.data[DOMAIN] = rt
    _enable(hass)
    assert install_hook(hass) is True
    return rt, await hass_client_no_auth()


async def test_listed_client_gets_generic_403_with_source_event(hass, list_env) -> None:
    rt, client = list_env
    events = async_capture_events(hass, EVENT_BLOCKED)
    resp = await client.get("/api/hafw_test", headers=_xff(LISTED))
    assert resp.status == 403
    assert await resp.json() == {"message": "Access denied."}
    await hass.async_block_till_done()
    assert events[0].data["rule"] == "threat_list"
    assert events[0].data["source"] == "ipsum"
    assert rt.stats.last_rule == "threat_list"


async def test_threat_list_switch_off_allows(hass, list_env) -> None:
    rt, client = list_env
    rt.threat_lists = False
    assert (await client.get("/api/hafw_test", headers=_xff(LISTED))).status == 200


async def test_no_manager_means_no_list_row(hass, list_env) -> None:
    rt, client = list_env
    rt.threat = None
    assert (await client.get("/api/hafw_test", headers=_xff(LISTED))).status == 200


async def test_other_blocks_carry_source_none(hass, list_env) -> None:
    _rt, client = list_env
    events = async_capture_events(hass, EVENT_BLOCKED)
    await client.get("/api/hafw_test", headers=_xff(FOREIGN))
    await hass.async_block_till_done()
    assert events[0].data["source"] is None
```

In `tests/test_init.py`, add `THREAT_LISTS = "switch.ha_firewall_threat_lists"` next to the other switch constants, add it to any test that enumerates all switches, and add these imports: `from custom_components.ha_firewall.threatlists import STORE_KEY as LISTS_STORE_KEY, ThreatLists`, plus `CONF_THREAT_LISTS, CONF_ABUSEIPDB_KEY, CONF_IPSUM_MIN_SCORE, ISSUE_THREAT_LIST_UNAVAILABLE, ISSUE_THREAT_LIST_STALE, ISSUE_ABUSEIPDB_KEY` from const. Extend the autouse `_no_network` fixture so it also patches `custom_components.ha_firewall.threatlists.ThreatLists.async_refresh` with `AsyncMock(return_value=None)`. Then append:

```python
# --- threat lists wiring -------------------------------------------------------


async def test_threat_lists_switch_default_on_and_restore(hass: HomeAssistant) -> None:
    await _setup(hass)
    assert hass.states.get(THREAT_LISTS).state == STATE_ON
    assert hass.data[DOMAIN].threat_lists is True
    await hass.services.async_call("switch", "turn_off", {"entity_id": THREAT_LISTS}, blocking=True)
    assert hass.data[DOMAIN].threat_lists is False


async def test_manager_created_and_configured_from_options(hass: HomeAssistant) -> None:
    await _setup(
        hass,
        **{CONF_THREAT_LISTS: ["ipsum", "bogus"], CONF_ABUSEIPDB_KEY: "", CONF_IPSUM_MIN_SCORE: 3},
    )
    rt = hass.data[DOMAIN]
    assert isinstance(rt.threat, ThreatLists)
    assert rt.settings.threat_lists == frozenset({"ipsum"})
    assert rt.settings.ipsum_min_score == 3
    await hass.async_block_till_done()
    assert rt.threat.selection == frozenset({"ipsum"})
    assert rt.threat.ipsum_min_score == 3


async def test_options_change_reconfigures_lists(hass: HomeAssistant) -> None:
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, CONF_THREAT_LISTS: ["blocklist_de"]}
    )
    await hass.async_block_till_done()
    assert rt.threat.selection == frozenset({"blocklist_de"})


async def test_refresh_timer_runs(hass: HomeAssistant) -> None:
    await _setup(hass, **{CONF_THREAT_LISTS: ["ipsum"]})
    refresh = ThreatLists.async_refresh  # the autouse AsyncMock
    refresh.reset_mock()
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=31))
    await hass.async_block_till_done()
    refresh.assert_called()


async def test_threat_list_repairs(hass: HomeAssistant) -> None:
    await _setup(hass, **{CONF_THREAT_LISTS: ["blocklist_de", "abuseipdb"]})
    rt = hass.data[DOMAIN]
    lists = rt.threat
    lists._meta["blocklist_de"] = {"last_attempt": dt_util.utcnow().isoformat()}
    lists.key_invalid = True
    lists._notify()
    issue = _issue(hass, ISSUE_THREAT_LIST_UNAVAILABLE)
    assert issue is not None and "blocklist_de" in issue.translation_placeholders["lists"]
    assert _issue(hass, ISSUE_ABUSEIPDB_KEY) is not None
    lists.key_invalid = False
    lists._meta.clear()
    lists._notify()
    assert _issue(hass, ISSUE_THREAT_LIST_UNAVAILABLE) is None
    assert _issue(hass, ISSUE_ABUSEIPDB_KEY) is None


async def test_remove_deletes_threat_list_data(hass: HomeAssistant, hass_storage) -> None:
    entry = await _setup(hass)
    rt = hass.data[DOMAIN]
    hass_storage[LISTS_STORE_KEY] = {"version": 1, "minor_version": 1, "key": LISTS_STORE_KEY, "data": {"lists": {}}}
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert LISTS_STORE_KEY not in hass_storage
    assert rt.threat.selection == frozenset()
```

If `_issue(...).translation_placeholders` is not the attribute name in this HA version, read the placeholders the way existing Repairs tests in `tests/test_init.py` do (search for `translation_placeholders`). If `ALL_ISSUES` exists in `tests/test_init.py`, add the three new issue ids to it.

- [ ] **Step 2: Run them to verify they fail.**

- [ ] **Step 3: Implement.**

`runtime.py`:
- Imports: `CONF_THREAT_LISTS`, `CONF_IPSUM_MIN_SCORE`, `DEFAULT_IPSUM_MIN_SCORE` from `.const`; `from .threatlists import ThreatLists, clamp_ipsum_score, clean_selection` (runtime import).
- `FirewallSettings`: add the last fields `threat_lists: frozenset[str] = frozenset()` and `ipsum_min_score: int = DEFAULT_IPSUM_MIN_SCORE`.
- `build_settings`: `threat_lists=clean_selection(options.get(CONF_THREAT_LISTS, [])), ipsum_min_score=clamp_ipsum_score(options.get(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE)),`.
- `build_safe_settings`: compute both inside `try/except Exception`, with fallbacks `frozenset()` and `DEFAULT_IPSUM_MIN_SCORE`, and pass them on.
- `FirewallRuntime`: after `tripwire`, add `threat_lists: bool = True` (comment: "Gates the threat-list row. On by default; it only matters once a list is selected."). After `jail`, add `threat: ThreatLists | None = None`.
- `reset_flags`: `self.threat_lists = True`.

`hook.py`:
- `MESSAGES[Rule.THREAT_LIST] = "Access denied."`.
- In the `decide(...)` call:

```python
            threat_lists=rt.threat_lists,
            lookup_lists=rt.threat.lookup_id if rt.threat is not None else None,
```

- In the `EVENT_BLOCKED` data dict add `"source": decision.source,`.

`switch.py`: after the tripwire switch add `FirewallSwitch(entry, runtime, "threat_lists", "threat_lists", "mdi:shield-search"),`.

`__init__.py`:
- Imports: `from .threatlists import REFRESH_TICK, ThreatLists, threat_store`; const `CONF_ABUSEIPDB_KEY, ISSUE_ABUSEIPDB_KEY, ISSUE_THREAT_LIST_STALE, ISSUE_THREAT_LIST_UNAVAILABLE`. Add the three issue ids to `_LIFETIME_ISSUES`.
- New helpers:

```python
@callback
def _update_list_issues(hass: HomeAssistant, rt: FirewallRuntime) -> None:
    """Re-evaluate the threat-list Repairs issues (no key in any placeholder)."""
    lists = rt.threat
    if lists is None:
        return
    unavailable = lists.unavailable_ids()
    stale = lists.stale_ids()
    _set_issue(hass, ISSUE_THREAT_LIST_UNAVAILABLE, bool(unavailable), ir.IssueSeverity.WARNING,
               {"lists": ", ".join(unavailable)} if unavailable else None)
    _set_issue(hass, ISSUE_THREAT_LIST_STALE, bool(stale), ir.IssueSeverity.WARNING,
               {"lists": ", ".join(stale)} if stale else None)
    _set_issue(hass, ISSUE_ABUSEIPDB_KEY,
               lists.key_invalid and "abuseipdb" in lists.selection, ir.IssueSeverity.WARNING)


async def _async_sync_lists(hass: HomeAssistant, refresh: bool = True) -> None:
    """Apply the stored options to the list manager, then refresh what is due."""
    found = active(hass)
    if found is None:
        return
    rt, entry = found
    if rt.threat is None:
        return
    s = rt.settings
    await rt.threat.async_configure(
        s.threat_lists, str(entry.options.get(CONF_ABUSEIPDB_KEY) or ""), s.ipsum_min_score
    )
    if refresh and active(hass) is not None:
        await rt.threat.async_refresh()
```

- `_create_state`: pass `threat=ThreatLists(hass, directory / "threatlists", threat_store(hass))` to `FirewallRuntime(...)`. Register `rt.threat.async_add_listener(lambda: active(hass) is not None and _update_list_issues(hass, hass.data[DOMAIN]))`, written as a named `@callback` function `_lists_changed` like `_asn_changed`.
- `_create_state._entry_changed`: after `_apply_asn(hass, state)`, schedule the sync (an options change takes effect without reload):

```python
        if (found := active(hass)) is not None:
            found[1].async_create_background_task(
                hass, _async_sync_lists(hass), "ha_firewall threat lists sync"
            )
```

- `async_setup_entry`: after `rt.jail` loading, add

```python
    if rt.threat is not None:
        await rt.threat.async_load()
    entry.async_create_background_task(
        hass, _async_sync_lists(hass), "ha_firewall threat lists sync"
    )
```

  and, next to the other timers,

```python
    async def _refresh_lists(_now: Any) -> None:
        if active(hass) is None or rt.threat is None:
            return
        await rt.threat.async_refresh()

    entry.async_on_unload(async_track_time_interval(hass, _refresh_lists, REFRESH_TICK))
```

- `async_remove_entry`: after the jail removal,

```python
    if rt is not None and rt.threat is not None:
        await rt.threat.async_remove()
    else:
        await threat_store(hass).async_remove()
        await hass.async_add_executor_job(
            _remove_lists_dir, Path(hass.config.path(GEOIP_DIR, "threatlists"))
        )
```

  where `_remove_lists_dir` deletes the files in that directory and the directory itself, if present (same body as `threatlists._remove_dir`; import that helper instead of duplicating it).

Strings (`strings.json`, then copy to `translations/en.json`; `nl.json` same keys):
- `entity.switch.threat_lists.name`: "Threat lists" / nl "Dreigingslijsten".
- `issues.threat_list_unavailable`: title "HA Firewall threat list unavailable", description "These selected threat lists could not be downloaded or validated yet: {lists}. Until they are available they block nothing; the other rules keep working. Check the log for the reason (network, size or format)." nl: title "HA Firewall-dreigingslijst niet beschikbaar", description "Deze gekozen dreigingslijsten konden nog niet worden gedownload of gecontroleerd: {lists}. Zolang ze ontbreken blokkeren ze niets; de andere regels werken gewoon. Kijk in het logboek voor de reden (netwerk, grootte of formaat)."
- `issues.threat_list_stale`: title "HA Firewall threat list out of date", description "These threat lists have not been refreshed for more than three days: {lists}. They are still used, but they no longer reflect recent attackers." nl: title "HA Firewall-dreigingslijst verouderd", description "Deze dreigingslijsten zijn al meer dan drie dagen niet ververst: {lists}. Ze worden nog gebruikt, maar bevatten geen recente aanvallers meer."
- `issues.abuseipdb_key_invalid`: title "HA Firewall: AbuseIPDB key refused", description "AbuseIPDB refused the API key. The AbuseIPDB list is no longer refreshed until you enter a valid key under Configure → Threat lists." nl: title "HA Firewall: AbuseIPDB-sleutel geweigerd", description "AbuseIPDB weigerde de API-sleutel. De AbuseIPDB-lijst wordt niet meer ververst tot je onder Configureren → Dreigingslijsten een geldige sleutel invult."

- [ ] **Step 4: Run the full suite** — expected all pass. `tests/test_translations.py` must be green.

- [ ] **Step 5: Commit**

```bash
git add custom_components/ha_firewall tests/test_hook.py tests/test_init.py
git commit -m "Block listed clients from the middleware and wire threat lists into setup

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: Options step `threat_lists`, settings merge, dry run

**Files:**
- Modify: `custom_components/ha_firewall/config_flow.py`
- Modify: `strings.json`, `translations/en.json`, `translations/nl.json`
- Test: `tests/test_config_flow.py`

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  - The options menu `["settings", "threat_lists", "check_connection", "reset_unlock"]`.
  - Step `threat_lists` with fields `threat_lists` (multi-select of catalogue ids, translation key `threat_list`), `abuseipdb_key` (password text, optional, never pre-filled; empty = keep the stored key) and `ipsum_min_score` (number 1–8).
  - Errors: `abuseipdb_key_required`, `invalid_api_key`, `abuseipdb_unreachable`.
  - `async_validate_abuseipdb_key(hass, key) -> str` returning `"ok"`, `"invalid"` or `"unreachable"`.
  - The settings step (and the new step) save `{**self.config_entry.options, **new}`, so neither step drops the other's keys.
  - Dry-run placeholders `threat_lists` (✅/❌, the switch) and `listed` (comma-separated ids, or `—`).

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_config_flow.py`, adding the imports `CONF_THREAT_LISTS, CONF_ABUSEIPDB_KEY, CONF_IPSUM_MIN_SCORE` from const.

```python
# --- threat lists options --------------------------------------------------------

KEY = "test-key-0123456789"
CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


async def _open_lists(hass: HomeAssistant, entry):
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert "threat_lists" in result["menu_options"]
    return await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "threat_lists"}
    )


async def test_threat_lists_step_defaults_and_save(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await _open_lists(hass, entry)
    defaults = {str(k): k.default() for k in result["data_schema"].schema if callable(getattr(k, "default", None))}
    assert defaults[CONF_THREAT_LISTS] == []
    assert defaults[CONF_IPSUM_MIN_SCORE] == 2
    assert CONF_ABUSEIPDB_KEY not in defaults or defaults[CONF_ABUSEIPDB_KEY] == ""
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["ipsum", "blocklist_de"], CONF_IPSUM_MIN_SCORE: 1}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_THREAT_LISTS] == ["blocklist_de", "ipsum"]
    assert entry.options[CONF_IPSUM_MIN_SCORE] == 1
    assert entry.options[CONF_ALLOWED_COUNTRIES] == ["NL"]  # settings kept


async def test_abuseipdb_requires_a_key(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    result = await _open_lists(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: ""}
    )
    assert result["errors"] == {"base": "abuseipdb_key_required"}


@pytest.mark.parametrize(
    ("status", "error"), [(401, "invalid_api_key"), (403, "invalid_api_key"), (500, "abuseipdb_unreachable")]
)
async def test_abuseipdb_key_checked(hass, aioclient_mock, status, error) -> None:
    entry = await _entry(hass)
    aioclient_mock.get(CHECK_URL, status=status)
    result = await _open_lists(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: KEY}
    )
    assert result["errors"] == {"base": error}
    assert KEY not in str(result)


async def test_valid_key_saved_and_never_prefilled(hass, aioclient_mock) -> None:
    entry = await _entry(hass)
    aioclient_mock.get(CHECK_URL, json={"data": {"ipAddress": "8.8.8.8"}})
    result = await _open_lists(hass, entry)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: KEY}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_ABUSEIPDB_KEY] == KEY
    _m, url, _d, headers = aioclient_mock.mock_calls[0]
    assert headers["Key"] == KEY and str(url).startswith(CHECK_URL)
    # Reopen: the key is not shown; submitting empty keeps it without a new check.
    result = await _open_lists(hass, entry)
    assert KEY not in str(result)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THREAT_LISTS: ["abuseipdb"], CONF_ABUSEIPDB_KEY: ""}
    )
    await hass.async_block_till_done()
    assert entry.options[CONF_ABUSEIPDB_KEY] == KEY
    assert aioclient_mock.call_count == 1


async def test_settings_step_keeps_threat_list_options(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, CONF_THREAT_LISTS: ["ipsum"], CONF_ABUSEIPDB_KEY: KEY}
    )
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )
    result = await hass.config_entries.options.async_configure(result["flow_id"], USER_INPUT)
    await hass.async_block_till_done()
    assert entry.options[CONF_THREAT_LISTS] == ["ipsum"]
    assert entry.options[CONF_ABUSEIPDB_KEY] == KEY


async def test_check_connection_reports_lists(hass: HomeAssistant) -> None:
    entry = await _entry(hass)
    rt = hass.data[DOMAIN]
    rt.geoip = _FakeGeoIP({"45.155.205.233": "NL"})

    class _Lists:
        def lookup_id(self, ip):
            return "ipsum" if str(ip) == "45.155.205.233" else None

        def listed_ids(self, ip):
            return ("blocklist_de", "ipsum") if str(ip) == "45.155.205.233" else ()

    rt.threat = _Lists()
    ph = await _check_placeholders(hass, entry, "45.155.205.233")
    assert ph["threat_lists"] == "✅" and ph["listed"] == "blocklist_de, ipsum"
    assert ph["access_result"] == "⛔"
    ph = await _check_placeholders(hass, entry, "34.77.83.205")
    assert ph["listed"] == "—"
```

Make sure the module's autouse `_no_network` fixture also patches `ThreatLists.async_refresh` with `AsyncMock()`, as in Task 4. Add `"threat_lists"` to the menu-options assertion near line 215. Add the menu option and the new placeholders to any existing assertion they affect, and keep `test_translations.py` green.

- [ ] **Step 2: Run them to verify they fail.**

- [ ] **Step 3: Implement in `config_flow.py`.**
- Imports: `TextSelectorType` from `homeassistant.helpers.selector`; `import aiohttp`; `from homeassistant.helpers.aiohttp_client import async_get_clientsession`; const `CONF_THREAT_LISTS, CONF_ABUSEIPDB_KEY, CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE, MIN_IPSUM_SCORE, MAX_IPSUM_SCORE, GEOIP_USER_AGENT`; `from .threatlists import CATALOGUE, clamp_ipsum_score, clean_selection`.
- Key check:

```python
_ABUSEIPDB_CHECK = "https://api.abuseipdb.com/api/v2/check"


async def async_validate_abuseipdb_key(hass: HomeAssistant, key: str) -> str:
    """One `check` call (not the 5-per-day blacklist budget): ok, invalid or unreachable."""
    try:
        async with async_get_clientsession(hass).get(
            _ABUSEIPDB_CHECK,
            params={"ipAddress": "8.8.8.8", "maxAgeInDays": "1"},
            headers={"Key": key, "Accept": "application/json", "User-Agent": GEOIP_USER_AGENT},
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            if resp.status == 200:
                return "ok"
            if resp.status in (401, 403):
                return "invalid"
            return "unreachable"
    except (aiohttp.ClientError, TimeoutError):
        return "unreachable"
```

  Import `HomeAssistant` from `homeassistant.core` if it is not imported.
- Schema:

```python
def _lists_schema(defaults: Mapping[str, Any]) -> probatio.Schema:
    return probatio.Schema(
        {
            probatio.Required(
                CONF_THREAT_LISTS,
                default=sorted(clean_selection(defaults.get(CONF_THREAT_LISTS, []))),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=list(CATALOGUE),
                    multiple=True,
                    mode=SelectSelectorMode.LIST,
                    translation_key="threat_list",
                )
            ),
            probatio.Optional(CONF_ABUSEIPDB_KEY, default=""): TextSelector(
                TextSelectorConfig(type=TextSelectorType.PASSWORD)
            ),
            probatio.Required(
                CONF_IPSUM_MIN_SCORE,
                default=defaults.get(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE),
            ): NumberSelector(
                NumberSelectorConfig(
                    min=MIN_IPSUM_SCORE, max=MAX_IPSUM_SCORE, step=1, mode=NumberSelectorMode.BOX
                )
            ),
        }
    )
```

- Menu: `menu_options=["settings", "threat_lists", "check_connection", "reset_unlock"]`.
- Settings step: `return self.async_create_entry(data={**self.config_entry.options, **cleaned})`.
- New step:

```python
    async def async_step_threat_lists(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose threat lists, the AbuseIPDB key and the IPsum minimum score."""
        errors: dict[str, str] = {}
        stored = self.config_entry.options
        if user_input is not None:
            selection = sorted(clean_selection(user_input.get(CONF_THREAT_LISTS, [])))
            new_key = str(user_input.get(CONF_ABUSEIPDB_KEY) or "").strip()
            key = new_key or str(stored.get(CONF_ABUSEIPDB_KEY) or "")
            try:
                score = clamp_ipsum_score(
                    user_input.get(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE)
                )
            except ValueError:
                score = DEFAULT_IPSUM_MIN_SCORE
            if "abuseipdb" in selection and not key:
                errors["base"] = "abuseipdb_key_required"
            elif "abuseipdb" in selection and new_key:
                outcome = await async_validate_abuseipdb_key(self.hass, new_key)
                if outcome == "invalid":
                    errors["base"] = "invalid_api_key"
                elif outcome == "unreachable":
                    errors["base"] = "abuseipdb_unreachable"
            if not errors:
                return self.async_create_entry(
                    data={
                        **stored,
                        CONF_THREAT_LISTS: selection,
                        CONF_ABUSEIPDB_KEY: key,
                        CONF_IPSUM_MIN_SCORE: score,
                    }
                )
        defaults = {k: v for k, v in (user_input or stored).items() if k != CONF_ABUSEIPDB_KEY}
        return self.async_show_form(
            step_id="threat_lists", data_schema=_lists_schema(defaults), errors=errors
        )
```

- Dry run: append `"threat_lists", "listed"` to `_CHECK_KEYS`. In `_connection_placeholders`, pass to `check(...)`:

```python
            threat_lists=rt.threat_lists,
            lookup_lists=rt.threat.lookup_id if rt.threat is not None else None,
            listed_in=rt.threat.listed_ids if rt.threat is not None else None,
```

  and add to the result dict `"threat_lists": mark(rt.threat_lists)` and `"listed": ", ".join(result.listed) or _NONE`.

Strings (`strings.json` → copy to `en.json`; `nl.json` with the same keys):
- `options.step.init.menu_options.threat_lists`: "Threat lists" / "Dreigingslijsten".
- `options.step.threat_lists`:
  - title: "Threat lists" / "Dreigingslijsten".
  - description: "Optional downloaded lists of recently reported attacking addresses. A listed address gets a 403, except from your local or trusted networks and while it is unlocked. Nothing is downloaded until you select a list. Lists catch recently reported attackers; scanners that rotate cloud addresses are better caught by the Tripwire switch (jail). AbuseIPDB needs your own free API key (abuseipdb.com → Account → API); it is stored in Home Assistant's configuration and sent only to AbuseIPDB." / "Optionele gedownloade lijsten met recent gemelde aanvallende adressen. Een adres op een lijst krijgt een 403, behalve vanuit je lokale of vertrouwde netwerken en zolang het ontgrendeld is. Er wordt niets gedownload tot je een lijst kiest. Lijsten vangen recent gemelde aanvallers; scanners die van cloudadres wisselen vang je beter met de schakelaar Struikeldraad (gevangenis). AbuseIPDB heeft je eigen gratis API-sleutel nodig (abuseipdb.com → Account → API); die wordt in de configuratie van Home Assistant bewaard en alleen naar AbuseIPDB gestuurd."
  - data: `threat_lists` "Lists" / "Lijsten"; `abuseipdb_key` "AbuseIPDB API key (leave empty to keep the current key)" / "AbuseIPDB API-sleutel (leeg laten om de huidige te houden)"; `ipsum_min_score` "IPsum minimum score" / "Minimale IPsum-score".
  - data_description `ipsum_min_score`: "Number of independent blocklists an address must be on. 2 is the default; 1 is aggressive (about four times as many addresses, more false positives)." / "Op hoeveel onafhankelijke blokkeerlijsten een adres moet staan. 2 is de standaard; 1 is agressief (ongeveer vier keer zoveel adressen, meer onterechte blokkades)."
- `options.error`: `abuseipdb_key_required` "Enter your AbuseIPDB API key to use the AbuseIPDB list." / "Vul je AbuseIPDB API-sleutel in om de AbuseIPDB-lijst te gebruiken."; `invalid_api_key` "AbuseIPDB refused this API key." / "AbuseIPDB weigerde deze API-sleutel."; `abuseipdb_unreachable` "AbuseIPDB could not be reached to check the key. Try again later." / "AbuseIPDB was niet bereikbaar om de sleutel te controleren. Probeer het later opnieuw."
- `selector.threat_list.options`: `abuseipdb` "AbuseIPDB (own API key, top 10 000)" / "AbuseIPDB (eigen API-sleutel, top 10.000)"; `blocklist_de` "blocklist.de (all attacks, last 48 hours)" / "blocklist.de (alle aanvallen, laatste 48 uur)"; `ipsum` "IPsum (aggregate of public blocklists)" / "IPsum (bundeling van openbare blokkeerlijsten)".
- `options.step.check_connection.description`: after the jail line insert `\nThreat lists on: {threat_lists}\nOn lists: {listed}` (nl: `\nDreigingslijsten aan: {threat_lists}\nOp lijsten: {listed}`).

- [ ] **Step 4: Run the full suite** — expected all pass.

- [ ] **Step 5: Commit**

```bash
git add custom_components/ha_firewall tests/test_config_flow.py
git commit -m "Add the threat lists options step and dry-run lines

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: End-to-end threat-list stage

**Files:**
- Modify: `scripts/e2e/e2e.py`

**Interfaces:**
- Consumes: the options step `threat_lists`, switch `switch.ha_firewall_threat_lists`, raw files `/config/ha_firewall/threatlists/<id>.txt` in the HA container, the e2e helpers (`host`, `client`, `expect`, `wait_for`, `cc`, `SECRETS`, `LOG`, `access`, `nl_access`).

- [ ] **Step 1: Add the stage** directly after the tripwire/jail stage (before `# --- log hygiene ---`). At the top of the file, add `import ipaddress` if missing, and read the optional key without printing it:

```python
ABUSE_KEY = os.environ.get("HAFW_E2E_ABUSEIPDB_KEY", "").strip()
if ABUSE_KEY:
    SECRETS.add(ABUSE_KEY)
```

(Place it right after `SECRETS` is defined.) The stage:

```python
    # --- threat lists (real downloads from the HA container) ---
    wanted = ["blocklist_de", "ipsum"] + (["abuseipdb"] if ABUSE_KEY else [])
    if not ABUSE_KEY:
        LOG.append("HAFW_E2E_ABUSEIPDB_KEY not set: AbuseIPDB stage skipped")
    entry_id = json.loads(host("GET", "/api/config/config_entries/entry?domain=ha_firewall", bearer=access)["body"])[0]["entry_id"]
    r = host("POST", "/api/config/config_entries/options/flow", "json", {"handler": entry_id}, bearer=access)
    fid = json.loads(r["body"])["flow_id"]
    r = host("POST", f"/api/config/config_entries/options/flow/{fid}", "json", {"next_step_id": "threat_lists"}, bearer=access)
    expect("threat lists step shown", json.loads(r["body"]).get("step_id") == "threat_lists", r["body"][:200])
    body = {"threat_lists": wanted, "ipsum_min_score": 2}
    if ABUSE_KEY:
        body["abuseipdb_key"] = ABUSE_KEY
    r = host("POST", f"/api/config/config_entries/options/flow/{fid}", "json", body, bearer=access)
    expect("threat lists saved (key accepted when given)", json.loads(r["body"]).get("type") == "create_entry", red(r["body"][:300]))

    def list_file(list_id):
        p = subprocess.run(["docker", "exec", "hafw-e2e-ha", "cat", f"/config/ha_firewall/threatlists/{list_id}.txt"], capture_output=True, text=True)
        return p.stdout if p.returncode == 0 else ""

    for list_id in wanted:
        ok = wait_for(lambda: len(list_file(list_id).splitlines()) >= 1000, timeout=180, step=5)
        expect(f"{list_id}: downloaded and stored (>=1000 lines)", ok)

    def pick(list_id):
        """A global IPv4 address on the list that the country filter allows (NL), else any."""
        candidates = []
        for line in list_file(list_id).splitlines():
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            if list_id == "ipsum" and (len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) < 2):
                continue
            try:
                ip = ipaddress.ip_address(parts[0])
            except ValueError:
                continue
            if ip.version == 4 and ip.is_global:
                if cc(str(ip)) == "NL":
                    return str(ip)
                candidates.append(str(ip))
        return candidates[0] if candidates else None

    for list_id in wanted:
        ip = pick(list_id)
        expect(f"{list_id}: found a listed address", ip is not None)
        if ip is None:
            continue
        r = client("GET", "/api/", xff=ip, bearer=nl_access)
        expect(f"{list_id}: listed address blocked (403)", r["status"] == 403, r)
        time.sleep(11)
        st = json.loads(host("GET", "/api/states/sensor.ha_firewall_blocked_today", bearer=access)["body"])
        expect(f"{list_id}: blocked by rule threat_list", st.get("attributes", {}).get("last_rule") == "threat_list", st.get("attributes"))

    r = host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_threat_lists"}, bearer=access)
    expect("threat lists switched off", r["status"] == 200, r)
    nl_listed = next((ip for ip in (pick(l) for l in wanted) if ip and cc(ip) == "NL"), None)
    if nl_listed:
        r = client("GET", "/api/", xff=nl_listed, bearer=nl_access)
        expect("lists off: NL listed address allowed again", r["status"] == 200, r)
    host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_threat_lists"}, bearer=access)
```

In the log-hygiene section, add:

```python
    if ABUSE_KEY:
        expect("HA log contains no AbuseIPDB key", ABUSE_KEY not in full, "")
```

The `red()` helper already redacts everything in `SECRETS`. Check that every place that prints request bodies or results goes through `red()` or `LOG` with redaction.

- [ ] **Step 2: Validate syntax**: `.venv/bin/python -m py_compile scripts/e2e/e2e.py`. Do **not** run the e2e (Docker is the orchestrator's). Run the full pytest suite.

- [ ] **Step 3: Commit**

```bash
git add scripts/e2e/e2e.py
git commit -m "Exercise threat lists end to end with real downloads

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

The orchestrator runs the e2e afterwards: `HAFW_E2E_ABUSEIPDB_KEY=… HAFW_E2E_DIR=/tmp/… .venv/bin/python scripts/e2e/e2e.py` on 2026.10.4 and 2026.12.0b3. At most two runs with the key per UTC day (AbuseIPDB free plan: 5 blacklist calls/day).

---

### Task 7: Documentation

**Files:** `README.md`, `docs/DESIGN.md`, `docs/TESTING.md`, `AGENTS.md`

- [ ] **Step 1: README.md**
  - A "Threat lists" feature item:
    - opt-in, nothing downloaded until selected;
    - the three sources with operator, licence and terms in one line each: AbuseIPDB (own free key, personal use, top 10 000 of the highest-confidence recent reports); IPsum (public domain / Unlicense, aggregate of public blocklists, minimum score 1–8, default 2); blocklist.de (free voluntary service; its terms are silent on automated downloads except "too large volume"; refreshed at most every 6 hours with conditional requests; data courtesy of blocklist.de);
    - the hosts each installation contacts (`api.abuseipdb.com`, `raw.githubusercontent.com`, `lists.blocklist.de`);
    - switch `Threat lists` (default on);
    - generic 403; the recovery: unlock or another network;
    - the honest coverage note: on 2026-12-13 none of the free lists held the three cloud scanners from the owner's log; rotating cloud scanners are caught by the jail.
  - Update the block-log rule list to include `threat_list`.
  - Visibility: the blocked event now has `source`.
  - Options: Threat lists step.
  - Recovery table: the threat-list row from spec §6 (without the front-door column, which is phase 3).
- [ ] **Step 2: docs/DESIGN.md**
  - Decision order row 8.
  - A "Threat lists" section: catalogue and choice (link the D1 evidence: the AbuseIPDB free list held 0/3 scanners), download rules (https hops, no redirect with the key, cap, timeout, conditional, 1 req/s), validation (HTML, invalid share, min/max, >50 % change needs two identical downloads), refresh intervals, backoff, AbuseIPDB budget and 429/401, metadata `Store`, raw files, index (`dict[int, int]`), fail-open behaviour and Repairs, key storage and hygiene.
  - Known limitations: blocklist.de terms at fleet scale, IPsum level 1 false positives, list lag behind rotating scanners.
  - Keep every existing uncommitted line intact; leave the file uncommitted.
- [ ] **Step 3: AGENTS.md**
  - Layout: `threatlists.py`.
  - Log hygiene: "never log, raise, store in an attribute, event or Repairs placeholder, or print in tests the AbuseIPDB key".
  - Switch count: six.
  - `decide` takes `threat_lists`/`lookup_lists`.
- [ ] **Step 4: docs/TESTING.md**
  - New test count (from your own full run) and the `tests/test_threatlists.py` row.
  - e2e check count (the orchestrator gives it in the handoff) and `HAFW_E2E_ABUSEIPDB_KEY`.
  - Keep the user's lines intact; leave the file uncommitted.
- [ ] **Step 5: Full suite, then commit README.md and AGENTS.md only**

```bash
git add README.md AGENTS.md
git commit -m "Document the threat lists

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

## Spec coverage (self-check)

| Spec item (phase 2) | Task |
|---|---|
| §1 row 8 after jail/tripwire, global identified only, `Rule.THREAT_LIST`, `Decision.source`, dry run lists ids | 1, 5 |
| §3 catalogue (abuseipdb, blocklist_de, ipsum; door-safe flag), host-only (`/` invalid) | 2, D1 (plus `ipsum_min_score`) |
| §3 AbuseIPDB key: per owner, options password field, required when selected, stored in options, never exposed, only to AbuseIPDB, no redirects, validation via `check`, budget 6 h, 429 Retry-After, 401/403 → Repairs; tests with a dummy key; e2e key from env | 3, 4, 5, 6 |
| §3 configuration: opt-in, switch `threat_lists` default on, deselect drops and discards late rebuilds | 3, 4, 5 |
| §3 download: generic UA, https every hop (max 3), 200/304, conditional, 16 MiB, 60 s, ≤1 req/s, 30-min timer, per-list refresh, ≥1 h backoff, metadata Store, raw files `.tmp` + `os.replace` | 3, 4 |
| §3 validation: distinct global hosts, HTML, min/max, >1 % invalid, >50 % change needs two identical downloads; max age 3 days → Repairs stale (door use in phase 3) | 2, 3, 4 |
| §3 index: `dict[int, int]` bitmask per IP version, lookup mask, display id lowest bit, built in executor, one-assignment swap | 2, 3 |
| §3 fail-open and Repairs `threat_list_unavailable`, `threat_list_stale` | 3, 4 |
| §5 switch, options, Repairs, translations | 4, 5 |
| §6 recovery (threat-list row) | 7 |
| §7 tests (`test_threatlists.py`, rules, hook, init, flow) and e2e | 1–6 |
| §8 documentation incl. outbound hosts and attribution | 7 |
| `.gitignore` `.env` (already done in the jail run) | — |

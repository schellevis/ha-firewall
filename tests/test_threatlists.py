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

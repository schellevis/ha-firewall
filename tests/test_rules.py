"""Tests for the pure decision rules."""

from ipaddress import ip_address

import pytest

from custom_components.ha_firewall.rules import (
    Decision,
    Rule,
    check,
    decide,
    is_login_path,
    is_unlock_path,
    parse_ip,
    parse_networks,
    resolve_client,
    sanitize,
)


def run(remote, path="/", *, trusted=(), unlocked=(), login_lock=True,
        country_filter=True, countries=None, allowed=frozenset({"NL"}),
        use_lookup=True):
    consulted = []

    def is_unlocked(ip):
        consulted.append(ip)
        return ip in unlocked

    lookup = None
    if use_lookup:
        lookup = lambda ip: countries.get(str(ip)) if countries else None  # noqa: E731
    d = decide(
        remote=remote, path=path, trusted=list(trusted), is_unlocked=is_unlocked,
        login_lock=login_lock, country_filter=country_filter,
        lookup_country=lookup, allowed_countries=allowed,
    )
    return d, consulted


PUBLIC_NL = "8.8.8.8"
PUBLIC_US = "1.1.1.1"
C = {PUBLIC_NL: "NL", PUBLIC_US: "US"}


def test_parse_ip():
    assert parse_ip("1.2.3.4") == ip_address("1.2.3.4")
    assert parse_ip("::ffff:1.2.3.4") == ip_address("1.2.3.4")
    assert parse_ip("2001:db8::1") == ip_address("2001:db8::1")
    for bad in (None, "", "garbage"):
        assert parse_ip(bad) is None


def test_parse_networks():
    nets = parse_networks(["10.0.0.0/8", "2001:db8::/32", "1.2.3.4"])
    assert len(nets) == 3
    with pytest.raises(ValueError):
        parse_networks(["nope"])


def test_paths():
    for p in ("/auth/authorize", "/auth/login_flow", "/auth/login_flow/abc", "/auth/providers"):
        assert is_login_path(p)
    for p in ("/auth/token", "/auth/revoke", "/auth/link_user", "/auth/login_flowx", "/api/"):
        assert not is_login_path(p)
    assert is_unlock_path("/api/ha_firewall/unlock/x")
    assert not is_unlock_path("/api/ha_firewall/unlockx")


def test_row2_local_allowed_even_with_filters():
    d, _ = run("192.168.1.5", "/auth/authorize", countries={"192.168.1.5": "US"})
    assert d == Decision(True)
    d, _ = run("127.0.0.1", "/auth/login_flow")
    assert d.allowed


def test_row2_trusted_public_network():
    nets = parse_networks([f"{PUBLIC_US}/32"])
    d, _ = run(PUBLIC_US, "/auth/authorize", trusted=nets, countries=C)
    assert d.allowed and d.rule is None


def test_mixed_family_trusted_no_exception():
    nets = parse_networks(["2001:db8::/32"])
    d, _ = run(PUBLIC_US, "/auth/authorize", trusted=nets, countries=C)
    assert d.rule is Rule.LOGIN


def test_row3_unlock_path_allowed():
    d, _ = run(PUBLIC_US, "/api/ha_firewall/unlock/x", countries=C)
    assert d.allowed


def test_row4_unlocked_allows_login_and_foreign():
    d, _ = run(PUBLIC_US, "/auth/authorize", unlocked={ip_address(PUBLIC_US)}, countries=C)
    assert d.allowed
    d, _ = run(PUBLIC_US, "/", unlocked={ip_address(PUBLIC_US)}, countries=C)
    assert d.allowed


def test_row5_login_lock_blocks_even_allowed_country():
    d, _ = run(PUBLIC_NL, "/auth/authorize", countries=C)
    assert d == Decision(False, Rule.LOGIN)


def test_row5_login_lock_off_allows_allowed_country():
    d, _ = run(PUBLIC_NL, "/auth/authorize", login_lock=False, countries=C)
    assert d.allowed and d.country == "NL"


def test_token_not_login_path():
    d, _ = run(PUBLIC_NL, "/auth/token", countries=C)
    assert d.allowed


def test_row6_country_block():
    d, _ = run(PUBLIC_US, "/", countries=C)
    assert d == Decision(False, Rule.COUNTRY, "US")


def test_row6_unknown_country_blocked():
    d, _ = run("9.9.9.9", "/", countries=C)
    assert d == Decision(False, Rule.COUNTRY, None)


def test_row6_filter_off_allows():
    d, _ = run(PUBLIC_US, "/", country_filter=False, countries=C)
    assert d.allowed


def test_row6_no_database_skipped():
    d, _ = run(PUBLIC_US, "/", use_lookup=False)
    assert d == Decision(True)


def test_row7_allowed_country():
    d, _ = run(PUBLIC_NL, "/", countries=C)
    assert d == Decision(True, None, "NL")


def test_country_case_insensitive():
    d, _ = run(PUBLIC_NL, "/", countries={PUBLIC_NL: "nl"})
    assert d.allowed and d.country == "NL"


def test_ipv4_mapped_unwrapped():
    d, _ = run("::ffff:192.168.1.5", "/auth/authorize")
    assert d.allowed
    d, _ = run(f"::ffff:{PUBLIC_US}", "/", countries=C)
    assert d == Decision(False, Rule.COUNTRY, "US")


@pytest.mark.parametrize("remote", [None, "", "garbage"])
def test_unidentified_client(remote):
    d, consulted = run(remote, "/auth/authorize", countries=C)
    assert d == Decision(False, Rule.LOGIN)
    d, consulted = run(remote, "/", login_lock=False, countries=C)
    assert d == Decision(False, Rule.COUNTRY, None)
    d, consulted = run(remote, "/", use_lookup=False)
    assert d == Decision(True)
    assert consulted == []
    d, _ = run(remote, "/api/ha_firewall/unlock/x")
    assert d.allowed


# --- check (dry run for one client) ---------------------------------------


def run_check(remote, *, trusted=(), unlocked=(), login_lock=True,
              country_filter=True, countries=None, allowed=frozenset({"NL"}),
              use_lookup=True):
    lookup = None
    if use_lookup:
        lookup = lambda ip: (countries or {}).get(str(ip))  # noqa: E731
    return check(
        remote=remote, trusted=parse_networks(trusted),
        is_unlocked=lambda ip: str(ip) in unlocked,
        login_lock=login_lock, country_filter=country_filter,
        lookup_country=lookup, allowed_countries=allowed,
    )


def test_check_local():
    c = run_check("172.17.0.1")
    assert c.ip == ip_address("172.17.0.1")
    assert c.local and not c.trusted and not c.unlocked
    assert c.login.allowed and c.access.allowed


def test_check_trusted():
    c = run_check("100.64.1.2", trusted=["100.64.0.0/10"])
    assert c.trusted and not c.local
    assert c.login.allowed and c.access.allowed


def test_check_unlocked():
    c = run_check(PUBLIC_US, unlocked={PUBLIC_US}, countries=C)
    assert c.unlocked
    assert c.country == "US"
    assert c.login.allowed and c.access.allowed


def test_check_allowed_country_login_locked():
    c = run_check(PUBLIC_NL, countries=C)
    assert c.country == "NL"
    assert c.login == Decision(False, Rule.LOGIN)
    assert c.access.allowed


def test_check_foreign():
    c = run_check(PUBLIC_US, countries=C)
    assert c.login == Decision(False, Rule.LOGIN)
    assert c.access == Decision(False, Rule.COUNTRY, "US")


def test_check_unknown_country():
    c = run_check("100.64.1.2", countries=C)
    assert c.country is None
    assert c.access == Decision(False, Rule.COUNTRY, None)


def test_check_switches_off():
    c = run_check(PUBLIC_US, login_lock=False, country_filter=False, countries=C)
    assert c.country == "US"  # still looked up for display
    assert c.login.allowed and c.access.allowed


def test_check_login_lock_off_country_blocks_login():
    c = run_check(PUBLIC_US, login_lock=False, countries=C)
    assert c.login == Decision(False, Rule.COUNTRY, "US")


def test_check_no_database():
    c = run_check(PUBLIC_US, use_lookup=False)
    assert c.country is None
    assert c.access.allowed


@pytest.mark.parametrize("remote", [None, "garbage"])
def test_check_unidentified(remote):
    c = run_check(remote, countries=C)
    assert c.ip is None
    assert not (c.local or c.trusted or c.unlocked)
    assert c.login == Decision(False, Rule.LOGIN)
    assert c.access == Decision(False, Rule.COUNTRY, None)


# --- forwarded chain (private hop after an outside address) ------------------


@pytest.mark.parametrize(
    ("remote", "chain", "expected"),
    [
        ("203.0.113.5", [], "203.0.113.5"),
        ("10.0.0.1", [], "10.0.0.1"),
        ("10.0.0.1", ["10.0.0.1"], "10.0.0.1"),
        ("192.168.1.10", ["192.168.1.10", " 172.30.33.5"], "192.168.1.10"),
        # a local "client" with an outside address in the chain is an
        # intermediate hop or a spoofed claim: unidentified
        ("10.0.0.1", ["8.8.8.8", " 10.0.0.1"], None),
        ("10.0.0.1", ["8.8.8.8", "10.0.0.1", "127.0.0.1"], None),
        ("::ffff:10.0.0.1", ["1.1.1.1", "::ffff:10.0.0.1"], None),
        ("10.0.0.1", ["garbage", "10.0.0.1"], None),
        # an outside client is unaffected (not upgraded, not downgraded)
        ("203.0.113.5", ["10.0.0.1", "203.0.113.5"], "203.0.113.5"),
        # hook running before HA's forwarded middleware: remote = proxy
        ("127.0.0.1", ["8.8.8.8"], None),
    ],
)
def test_resolve_client(remote, chain, expected) -> None:
    ip = resolve_client(remote, chain, [])
    assert ip == (ip_address(expected) if expected else None)


def test_resolve_client_trusted_network() -> None:
    """A trusted-network claim is subject to the same chain check."""
    trusted = parse_networks(["198.51.100.0/24"])
    assert resolve_client("198.51.100.7", ["198.51.100.7"], trusted) == ip_address(
        "198.51.100.7"
    )
    assert resolve_client("198.51.100.7", ["10.1.2.3", "198.51.100.7"], trusted) == (
        ip_address("198.51.100.7")
    )
    assert resolve_client("198.51.100.7", ["8.8.8.8", "198.51.100.7"], trusted) is None


def test_decide_private_hop_blocked() -> None:
    """XFF `8.8.8.8, 10.0.0.1`: neither local nor allowed; both rules apply."""
    for path, rule in (("/", Rule.COUNTRY), ("/auth/login_flow", Rule.LOGIN)):
        d = decide(
            remote="10.0.0.1", path=path, trusted=[], is_unlocked=lambda _ip: True,
            login_lock=True, country_filter=True,
            lookup_country=lambda _ip: "NL", allowed_countries=frozenset({"NL"}),
            forwarded_for=["8.8.8.8", "10.0.0.1"],
        )
        assert d == Decision(False, rule, None)


def test_check_uses_chain() -> None:
    """The dry run applies the same forwarded-chain rule."""
    c = check(
        remote="10.0.0.1", trusted=[], is_unlocked=lambda _ip: False,
        login_lock=True, country_filter=True, lookup_country=lambda _ip: "NL",
        allowed_countries=frozenset({"NL"}), forwarded_for=["8.8.8.8", "10.0.0.1"],
    )
    assert c.ip is None
    assert not c.local
    assert not c.login.allowed
    assert not c.access.allowed


# --- sanitize ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("/api/states", "/api/states"),
        ("/a\r\nFAKE LINE", "/a\\r\\nFAKE LINE"),
        ("/x\x1b[31mred", "/x\\x1b[31mred"),
        ("/ sep‮", "/\\u2028sep\\u202e"),
        ("/back\\slash", "/back\\\\slash"),
        ("/ünïcode/日本", "/ünïcode/日本"),
    ],
)
def test_sanitize(value, expected) -> None:
    assert sanitize(value) == expected


def test_sanitize_bounded() -> None:
    out = sanitize("/" + "a" * 5000)
    assert out is not None
    assert len(out) <= 203
    assert out.endswith("...")
    out = sanitize("\r" * 5000)
    assert out is not None and len(out) <= 203
    assert "\r" not in out

"""Tests for the pure decision rules."""

from ipaddress import IPv6Network, ip_address, ip_network
from pathlib import Path

import pytest

from custom_components.ha_firewall.rules import (
    AsnInfo,
    Decision,
    Rule,
    check,
    clamp_jail_days,
    decide,
    format_asn,
    is_callback_path,
    is_login_path,
    is_tripwire_path,
    is_unlock_path,
    parse_asn,
    parse_asns,
    parse_ip,
    parse_networks,
    resolve_client,
    sanitize,
    source_key,
    tripwire_category,
)


def run(remote, path="/", *, trusted=(), unlocked=(), login_lock=True,
        country_filter=True, countries=None, allowed=frozenset({"NL"}),
        use_lookup=True, method="GET", method_filter=False,
        callback_exemption=False):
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
        method=method, method_filter=method_filter,
        callback_exemption=callback_exemption,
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
    assert len(out) == 200
    assert out.endswith("...")
    out = sanitize("\r" * 5000)
    assert out is not None and len(out) <= 200
    assert "\r" not in out
    assert out.endswith("...")


def test_sanitize_exact_fit_not_cut() -> None:
    text = "/" + "a" * 199
    assert sanitize(text) == text
    assert sanitize(text + "b") == text[:197] + "..."


def test_sanitize_small_bound() -> None:
    assert sanitize("abcdefghij", 8) == "abcde..."
    assert sanitize("NL", 8) == "NL"


# --- ASN parsing -------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1136", 1136),
        ("AS1136", 1136),
        (" as1136 ", 1136),
        ("aS1136", 1136),
        (1136, 1136),
        ("4294967295", 4294967295),
    ],
)
def test_parse_asn_accept(value, expected) -> None:
    assert parse_asn(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "AS",
        "0",
        "4294967296",
        "-1",
        "+1136",
        "1_136",
        "１１３６",
        "AS 1136",
        "AS1136x",
        "1.5",
        "ASX",
        1136.0,
        True,
        None,
        "",
    ],
)
def test_parse_asn_reject(value) -> None:
    with pytest.raises(ValueError):
        parse_asn(value)


@pytest.mark.parametrize("values", ["1136", {"1136": 1}, {1136}, None])
def test_parse_asns_rejects_container(values) -> None:
    with pytest.raises(ValueError):
        parse_asns(values)


def test_parse_asns_skips_blanks_and_deduplicates() -> None:
    assert parse_asns(["AS1136", "", "  ", "33915", "as1136"]) == [1136, 33915]


@pytest.mark.parametrize("values", [[], ()])
def test_parse_asns_empty(values) -> None:
    assert parse_asns(values) == []


def test_format_asn() -> None:
    assert format_asn(1136) == "AS1136"


# --- ASN allowlist inside the country filter ---------------------------------

_ASN_COUNTRY = {"203.0.113.5": "US", "203.0.113.9": None}
_ASN_INFO = AsnInfo(1136, "KPN B.V.")


def _asn_decide(
    remote,
    path="/",
    *,
    allowed_asns=frozenset({1136}),
    login_lock=True,
    country_filter=True,
    allowed=frozenset({"NL"}),
    forwarded_for=(),
    use_country=True,
    use_asn=True,
    countries=None,
):
    """Run decide with the spec's recording ASN lookup."""
    calls: list[str] = []

    def lookup_asn(ip):
        calls.append(str(ip))
        if str(ip) in {"203.0.113.5", "203.0.113.9"}:
            return _ASN_INFO
        return None

    lookup_country = None
    if use_country:
        table = _ASN_COUNTRY if countries is None else countries

        def lookup_country(ip, table=table):
            return table.get(str(ip))

    decision = decide(
        remote=remote,
        path=path,
        trusted=[],
        is_unlocked=lambda _ip: False,
        login_lock=login_lock,
        country_filter=country_filter,
        lookup_country=lookup_country,
        allowed_countries=allowed,
        forwarded_for=forwarded_for,
        lookup_asn=lookup_asn if use_asn else None,
        allowed_asns=allowed_asns,
    )
    return decision, calls


def test_decide_allowlisted_foreign_allowed() -> None:
    decision, calls = _asn_decide("203.0.113.5")
    assert decision == Decision(True, None, "US")
    assert calls == ["203.0.113.5"]


def test_decide_not_allowlisted_blocked() -> None:
    decision, calls = _asn_decide("203.0.113.5", allowed_asns=frozenset({33915}))
    assert decision == Decision(False, Rule.COUNTRY, "US")
    assert calls == ["203.0.113.5"]


def test_decide_unknown_country_allowlisted() -> None:
    decision, calls = _asn_decide("203.0.113.9")
    assert decision == Decision(True, None, None)
    assert calls == ["203.0.113.9"]


def test_decide_allowlisted_login_still_locked() -> None:
    decision, calls = _asn_decide("203.0.113.5", "/auth/login_flow", login_lock=True)
    assert decision == Decision(False, Rule.LOGIN)
    assert calls == []


def test_decide_unidentified_client_not_exempt() -> None:
    decision, calls = _asn_decide(
        "10.0.0.1", forwarded_for=["8.8.8.8", "10.0.0.1"]
    )
    assert decision == Decision(False, Rule.COUNTRY, None)
    assert calls == []


def test_decide_no_asn_lookup_blocked() -> None:
    decision, _calls = _asn_decide("203.0.113.5", use_asn=False)
    assert decision == Decision(False, Rule.COUNTRY, "US")


def test_decide_empty_allowlist_does_not_look_up() -> None:
    decision, calls = _asn_decide("203.0.113.5", allowed_asns=frozenset())
    assert decision == Decision(False, Rule.COUNTRY, "US")
    assert calls == []


def test_decide_allowed_country_does_not_look_up() -> None:
    decision, calls = _asn_decide(
        "203.0.113.5", countries={"203.0.113.5": "NL"}
    )
    assert decision == Decision(True, None, "NL")
    assert calls == []


def test_decide_asn_only_allowlist() -> None:
    """No allowed countries: only the allowlisted AS passes, even from NL."""
    decision, _ = _asn_decide("203.0.113.5", allowed=frozenset())
    assert decision == Decision(True, None, "US")
    decision, _ = _asn_decide(
        "198.51.100.7", allowed=frozenset(), countries={"198.51.100.7": "NL"}
    )
    assert decision == Decision(False, Rule.COUNTRY, "NL")


def test_decide_no_country_database_allows() -> None:
    decision, calls = _asn_decide("203.0.113.5", use_country=False)
    assert decision == Decision(True)
    assert calls == []


def _asn_check(remote, *, allowed_asns=frozenset({1136}), lookup_returns=True):
    def lookup_country(ip):
        return _ASN_COUNTRY.get(str(ip))

    def lookup_asn(_ip):
        return _ASN_INFO if lookup_returns else None

    return check(
        remote=remote,
        trusted=[],
        is_unlocked=lambda _ip: False,
        login_lock=True,
        country_filter=True,
        lookup_country=lookup_country,
        allowed_countries=frozenset({"NL"}),
        lookup_asn=lookup_asn,
        allowed_asns=allowed_asns,
    )


def test_check_asn_allowlisted() -> None:
    result = _asn_check("203.0.113.5")
    assert result.asn == _ASN_INFO
    assert result.asn_allowed is True
    assert result.access.allowed is True


def test_check_asn_not_allowlisted() -> None:
    result = _asn_check("203.0.113.5", allowed_asns=frozenset({33915}))
    assert result.asn == _ASN_INFO
    assert result.asn_allowed is False
    assert result.access == Decision(False, Rule.COUNTRY, "US")


def test_check_asn_unknown() -> None:
    result = _asn_check("203.0.113.5", lookup_returns=False)
    assert result.asn is None
    assert result.asn_allowed is None


# --- method filter (row 4, after the unlock path) ---------------------------


@pytest.mark.parametrize(
    "method", ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
)
def test_method_filter_allows_the_seven_methods(method: str) -> None:
    """A public allowed-country client may use the seven registered methods."""
    d, _ = run("8.8.8.8", method=method, method_filter=True, countries=C)
    assert d.allowed and d.rule is None


@pytest.mark.parametrize(
    "method", ["TRACE", "TRACK", "CONNECT", "PROPFIND", "MKCOL", "FOO", "get"]
)
def test_method_filter_refuses_other_methods(method: str) -> None:
    """Other methods, including lower case, are refused for a public client."""
    d, _ = run("8.8.8.8", method=method, method_filter=True, countries=C)
    assert d == Decision(False, Rule.METHOD)


def test_method_filter_allows_local_and_trusted() -> None:
    """Local and trusted clients are allowed before the method row."""
    d, _ = run(
        "192.168.1.10", method="PROPFIND", method_filter=True,
        countries={"192.168.1.10": "US"},
    )
    assert d.allowed and d.rule is None
    nets = parse_networks(["1.1.1.1/32"])
    d, _ = run(
        "1.1.1.1", method="TRACE", method_filter=True, trusted=nets, countries=C,
    )
    assert d.allowed and d.rule is None


def test_method_filter_refuses_unlocked_client() -> None:
    """An unlock grant is row 5, so it does not bypass the method filter."""
    d, _ = run(
        "8.8.8.8", method="PROPFIND", method_filter=True,
        unlocked={ip_address("8.8.8.8")}, countries=C,
    )
    assert d == Decision(False, Rule.METHOD)


def test_method_filter_off_allows_other_methods() -> None:
    d, _ = run("8.8.8.8", method="PROPFIND", method_filter=False, countries=C)
    assert d.allowed and d.rule is None


def test_unlock_path_precedes_method_filter() -> None:
    """PROPFIND on the unlock path is allowed (row 3 before row 4)."""
    d, _ = run(
        "8.8.8.8", "/api/ha_firewall/unlock/x",
        method="PROPFIND", method_filter=True, countries=C,
    )
    assert d.allowed and d.rule is None


@pytest.mark.parametrize(
    "path",
    [
        "/api/webhook/abc123",
        "/api/alexa",
        "/api/alexa/smart_home",
        "/api/alexa/flash_briefings/daily",
        "/api/google_assistant",
        "/api/notify.html5/callback",
        "/api/telegram_webhooks_123456789",
    ],
)
def test_is_callback_path_true(path: str) -> None:
    assert is_callback_path(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "/api/webhook",
        "/api/webhook/",
        "/api/webhookx/abc",
        "/api/webhook/a/b",
        "/api/webhook/..",
        "/api/webhook/.",
        "/api/alexax",
        "/api/alexa/",
        "/api/alexa/smart_homex",
        "/api/alexa/flash_briefings/",
        "/API/webhook/abc",
        "/api/telegram_webhooks",
        "/api/telegram_webhooks/",
        "/api/telegram_webhooks_",
        "/api/telegram_webhooks_12a",
        "/api/telegram_webhooks_1/x",
        "/api/telegram_webhooks_-5",
        "/api/telegram_webhooks_0",
        "/api/telegram_webhooks_007",
        "/api/telegram_webhooks_\u0661\u0662",
        "/api/google_assistant/",
        "/auth/login_flow",
        "/",
    ],
)
def test_is_callback_path_false(path: str) -> None:
    assert is_callback_path(path) is False


def test_decide_callback_exemption_skips_country_filter() -> None:
    path = "/api/webhook/abc"
    d, _ = run(PUBLIC_US, path, method="POST", countries=C, callback_exemption=True)
    assert d.allowed and d.rule is None
    d, _ = run(PUBLIC_US, path, method="POST", countries=C, callback_exemption=False)
    assert d == Decision(False, Rule.COUNTRY, "US")


def test_decide_callback_exemption_only_for_callback_paths() -> None:
    d, _ = run(PUBLIC_US, "/api/states", countries=C, callback_exemption=True)
    assert d == Decision(False, Rule.COUNTRY, "US")


def test_decide_callback_exemption_keeps_method_filter() -> None:
    d, _ = run(
        PUBLIC_US, "/api/webhook/abc", method="TRACE", method_filter=True,
        countries=C, callback_exemption=True,
    )
    assert d == Decision(False, Rule.METHOD)


def test_decide_callback_exemption_keeps_login_lock() -> None:
    d, _ = run(PUBLIC_US, "/auth/login_flow", countries=C, callback_exemption=True)
    assert d == Decision(False, Rule.LOGIN)


# --- unspecified addresses (spec §0) -----------------------------------------


@pytest.mark.parametrize("remote", ["0.0.0.0", "::", "::ffff:0.0.0.0"])
def test_parse_ip_unspecified_is_unidentified(remote: str) -> None:
    assert parse_ip(remote) is None


def test_unspecified_peer_is_never_unlocked() -> None:
    """A 0.0.0.0 peer is one shared 'client': it must never use a grant."""

    def unlocked(_ip: object) -> bool:
        raise AssertionError("must not be consulted for an unidentified client")

    decision = decide(
        remote="0.0.0.0",
        path="/api/",
        trusted=(),
        is_unlocked=unlocked,
        login_lock=True,
        country_filter=True,
        lookup_country=lambda _ip: "NL",
        allowed_countries=frozenset({"NL"}),
    )
    assert decision == Decision(False, Rule.COUNTRY, None)


# --- tripwire paths ----------------------------------------------------------

_FIXTURES = Path(__file__).parent / "fixtures"


def _fixture_paths(name: str) -> list[str]:
    lines = (_FIXTURES / name).read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def test_new_rule_names() -> None:
    assert Rule.JAILED == "jailed"
    assert Rule.TRIPWIRE == "tripwire"


def test_tripwire_real_scan() -> None:
    """Exactly the listed paths of the 2026-12-01 scan do not trip."""
    paths = _fixture_paths("scan_paths_2026-12-01.txt")
    misses = set(_fixture_paths("scan_paths_2026-12-01.misses.txt"))
    assert len(paths) == 570 and len(misses) == 231
    assert misses <= set(paths)
    assert {p for p in paths if not is_tripwire_path(p)} == misses
    assert paths[:2] == ["/", "/.git/HEAD"] and is_tripwire_path(paths[1])


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "/config",
        "/config/backup",
        "/config/integrations/integration/ha_firewall",
        "/lovelace/0",
        "/history",
        "/logbook",
        "/energy",
        "/todo",
        "/profile/general",
        "/developer-tools/state",
        "/media-browser",
        "/hassio/dashboard",
        "/manifest.json",
        "/service_worker.js",
        "/sw-modern.js",
        "/robots.txt",
        "/.well-known/change-password",
        "/auth/authorize",
        "/auth/login_flow",
        "/auth/token",
        "/api/",
        "/api/.env",
        "/api/hassio_ingress/abc/.git/HEAD",
        "/api/hassio_ingress/abc/index.php",
        "/api/ha_firewall/unlock/abc",
        "/local/foo.php",
        "/local/.env",
        "/hacsfiles/card/.env",
        "/static/icons/x.png",
        "/frontend_latest/app.js",
        "/frontend_es5/app.js",
        "/x.phtml",
        "/x.phpx",
        "/foo/actuator/env",
        "/cvs",
        "/backup.zip",
    ],
)
def test_tripwire_not_real_ha_paths(path: str) -> None:
    assert is_tripwire_path(path) is False
    assert tripwire_category(path) is None


@pytest.mark.parametrize(
    ("path", "category"),
    [
        ("/.env", "env"),
        ("/.ENV", "env"),
        ("/API/.env", "env"),  # excluded prefixes are case-sensitive, like HA routes
        ("/.env/", "env"),
        ("/.env;", "env"),
        ("/Api/.git/HEAD", "vcs"),
        ("/a/b/.git/config", "vcs"),
        ("/_darcs/prefs/binaries", "vcs"),
        ("/CVS/Entries", "vcs"),
        ("/.bash_history", "secrets"),
        ("/.DS_Store", "secrets"),
        ("/.htpasswd.bak", "secrets"),
        ("/.aws/credentials", "secrets"),
        ("/wp-login", "wordpress"),
        ("/blog/wp-admin/", "wordpress"),
        ("/x.PHP", "php"),
        ("/x.php5", "php"),
        ("/x.php.bak", "php"),
        ("/x.php~", "php"),
        ("/x.php_", "php"),
        ("/x.php-old", "php"),
        ("/x.php;.jpg", "php"),
        ("/actuator", "actuator"),
        ("/actuator/heapdump", "actuator"),
        ("/elmah.AXD", "aspnet"),
        ("/dump.SQL", "sql"),
        ("/db.sql.gz", "sql"),
    ],
)
def test_tripwire_matches_with_category(path: str, category: str) -> None:
    assert is_tripwire_path(path) is True
    assert tripwire_category(path) == category


def test_source_key() -> None:
    assert source_key(ip_address("34.77.83.204")) == ip_address("34.77.83.204")
    assert source_key(ip_address("2a01:4f8:1:2::1")) == IPv6Network("2a01:4f8:1:2::/64")


@pytest.mark.parametrize(
    "raw", ["2a01:4f8:1:2::%x", "2a01:4f8:1:2::%[x](y)", "2a01:4f8:1:2::5%eth0"]
)
def test_source_key_drops_ipv6_scope(raw: str) -> None:
    """A scope id is client text: aligned and unaligned scoped addresses share one key."""
    key = source_key(ip_address(raw))
    assert key == IPv6Network("2a01:4f8:1:2::/64")
    assert str(key) == "2a01:4f8:1:2::/64"


# --- jail and tripwire rows ---------------------------------------------------

SCANNER = "34.77.83.204"


def _decide(**overrides) -> Decision:
    args = {
        "remote": SCANNER,
        "path": "/",
        "trusted": (),
        "is_unlocked": lambda _ip: False,
        "login_lock": True,
        "country_filter": True,
        "lookup_country": lambda _ip: "nl",
        "allowed_countries": frozenset({"NL"}),
        "tripwire": True,
        "is_jailed": lambda _ip: False,
    }
    args.update(overrides)
    return decide(**args)


def _never(_ip: object) -> bool:
    raise AssertionError("must not be consulted")


def test_tripwire_path_is_blocked() -> None:
    assert _decide(path="/.env") == Decision(False, Rule.TRIPWIRE, "NL")


def test_jailed_client_is_blocked_everywhere() -> None:
    for path in ("/", "/api/states", "/auth/login_flow"):
        assert _decide(path=path, is_jailed=lambda _ip: True) == Decision(
            False, Rule.JAILED, "NL"
        )


def test_jailed_takes_precedence_over_tripwire() -> None:
    assert _decide(path="/.env", is_jailed=lambda _ip: True).rule is Rule.JAILED


def test_rows_off_with_the_switch() -> None:
    assert _decide(path="/.env", tripwire=False, is_jailed=_never) == Decision(
        True, None, "NL"
    )


def test_unlocked_client_is_never_jailed_or_tripped() -> None:
    assert _decide(
        path="/.env", is_unlocked=lambda _ip: True, is_jailed=_never
    ) == Decision(True)


def test_unlock_path_and_method_filter_precede_the_jail() -> None:
    assert _decide(
        path="/api/ha_firewall/unlock/abc", is_jailed=lambda _ip: True
    ) == Decision(True)
    assert _decide(
        path="/.env", method="TRACE", method_filter=True, is_jailed=lambda _ip: True
    ) == Decision(False, Rule.METHOD)


@pytest.mark.parametrize("remote", ["192.168.1.5", "127.0.0.1", "100.64.1.1", "203.0.113.5"])
def test_local_and_non_global_clients_never_reach_the_rows(remote: str) -> None:
    decision = _decide(remote=remote, path="/.env", is_jailed=_never)
    assert decision.rule not in (Rule.JAILED, Rule.TRIPWIRE)


def test_trusted_client_never_reaches_the_rows() -> None:
    decision = _decide(
        path="/.env",
        trusted=(ip_network("34.77.83.0/24"),),
        is_jailed=_never,
    )
    assert decision == Decision(True)


def test_unidentified_client_never_reaches_the_rows() -> None:
    """A mixed forwarded chain is unidentified: country row (unknown) decides."""
    decision = _decide(
        remote="127.0.0.1",
        forwarded_for=[SCANNER, "127.0.0.1"],
        path="/.env",
        is_jailed=_never,
    )
    assert decision == Decision(False, Rule.COUNTRY, None)


def test_rows_without_country_lookup() -> None:
    assert _decide(path="/.env", lookup_country=None) == Decision(
        False, Rule.TRIPWIRE, None
    )


def test_check_reports_jailed() -> None:
    result = check(
        remote=SCANNER,
        trusted=(),
        is_unlocked=lambda _ip: False,
        login_lock=True,
        country_filter=True,
        lookup_country=lambda _ip: "NL",
        allowed_countries=frozenset({"NL"}),
        tripwire=True,
        is_jailed=lambda _ip: True,
    )
    assert result.jailed is True
    assert result.access == Decision(False, Rule.JAILED, "NL")
    assert result.login == Decision(False, Rule.JAILED, "NL")


def test_check_never_looks_up_non_global_clients() -> None:
    result = check(
        remote="100.64.1.2",
        trusted=(),
        is_unlocked=lambda _ip: False,
        login_lock=True,
        country_filter=True,
        lookup_country=lambda _ip: None,
        allowed_countries=frozenset({"NL"}),
        tripwire=True,
        is_jailed=_never,
    )
    assert result.jailed is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [(30, 30), (0, 0), (-5, 0), (99999, 3650), (7.0, 7), ("12", 12)],
)
def test_clamp_jail_days(value: object, expected: int) -> None:
    assert clamp_jail_days(value) == expected


@pytest.mark.parametrize("value", [None, "x", True, float("inf")])
def test_clamp_jail_days_invalid(value: object) -> None:
    with pytest.raises(ValueError):
        clamp_jail_days(value)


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

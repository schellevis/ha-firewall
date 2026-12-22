"""Front-door policy and controller."""

from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv6Address, ip_address, ip_network
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant.common import MockConfigEntry, async_capture_events
import pyotp
import pytest
from snitun.client.access_list import AccessList, AccessListAction
from snitun.client.connector import TransportConnector

from custom_components.ha_firewall.const import (
    CONF_ALLOWED_COUNTRIES,
    CONF_FRONT_DOOR_COUNTRY,
    CONF_JAIL_DAYS,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DOMAIN,
    EVENT_BLOCKED,
    ISSUE_FRONT_DOOR_UNAVAILABLE,
)
from custom_components.ha_firewall.frontdoor import (
    SNITUN_LOGGER,
    FrontDoor,
    FrontDoorPolicy,
    async_reconcile,
)
from custom_components.ha_firewall.rules import AsnInfo
from custom_components.ha_firewall.runtime import (
    FirewallRuntime,
    build_safe_settings,
    build_settings,
)
from custom_components.ha_firewall.unlock import UNLOCK_MANAGER_KEY
from tests.conftest import _fake_cloud

GLOBAL = ip_address("45.1.2.3")
OTHER = ip_address("46.4.0.1")


@pytest.fixture(autouse=True)
def _clear_snitun_filters():
    """A policy filter is process-wide; drop it after every test."""
    yield
    logging.getLogger(SNITUN_LOGGER).filters.clear()


def _door(hass: HomeAssistant, rt: FirewallRuntime) -> FrontDoorPolicy:
    rt.front_door = True
    return FrontDoorPolicy(hass)


def _issue(hass: HomeAssistant):
    return ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_FRONT_DOOR_UNAVAILABLE)


def test_settings_front_door_country() -> None:
    assert build_settings({}).front_door_country is False
    assert build_settings({CONF_FRONT_DOOR_COUNTRY: True}).front_door_country is True
    assert build_settings({CONF_FRONT_DOOR_COUNTRY: "yes"}).front_door_country is False
    assert build_safe_settings({CONF_FRONT_DOOR_COUNTRY: True}).front_door_country is True
    assert build_safe_settings(object()).front_door_country is False  # unusable container


def test_reset_flags_turns_the_front_door_off(runtime) -> None:
    runtime.front_door = True
    runtime.reset_flags()
    assert runtime.front_door is False


async def test_switch_off_or_no_entry_allows(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    runtime.front_door = False
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    assert policy.check_policy(GLOBAL) is True

    runtime.front_door = True
    assert await hass.config_entries.async_remove(entry.entry_id)
    assert policy.check_policy(GLOBAL) is True


def test_non_global_addresses_are_allowed(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    for raw in ("0.0.0.0", "::", "10.0.0.1", "192.168.1.5", "100.64.0.1", "203.0.113.5"):
        assert policy.check_policy(raw) is True
    runtime.jail.contains.assert_not_called()


def test_trusted_network_is_allowed_even_when_jailed(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    runtime.settings = replace(runtime.settings, trusted=(ip_network("45.1.0.0/16"),))
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    assert policy.check_policy(GLOBAL) is True
    runtime.jail.contains.assert_not_called()


def test_unlocked_is_allowed_even_when_jailed(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    hass.data[UNLOCK_MANAGER_KEY] = MagicMock(is_unlocked=lambda ip: True)
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    assert policy.check_policy(GLOBAL) is True
    runtime.jail.contains.assert_not_called()


def test_jailed_client_is_denied_only_while_the_tripwire_is_on(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    assert policy.check_policy(GLOBAL) is False
    runtime.tripwire = False
    assert policy.check_policy(GLOBAL) is True


def test_ha_ban_blocks_both_spellings(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    hass.http = MagicMock(app={KEY_BAN_MANAGER: MagicMock(ip_bans_lookup={GLOBAL: object()})})
    assert policy.check_policy(GLOBAL) is False
    assert policy.check_policy(IPv6Address("::ffff:45.1.2.3")) is False

    hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup = {IPv6Address("::ffff:46.4.0.1"): object()}
    assert policy.check_policy(OTHER) is False

    hass.http = MagicMock(app={})
    assert policy.check_policy(GLOBAL) is True


def test_missing_ban_manager_key_skips_the_door_ban_row(
    hass: HomeAssistant, runtime: FirewallRuntime, entry, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A renamed ban-manager key skips only the door's ip_ban row."""
    from custom_components.ha_firewall import compat

    policy = _door(hass, runtime)
    hass.http = MagicMock(app={KEY_BAN_MANAGER: MagicMock(ip_bans_lookup={GLOBAL: object()})})
    monkeypatch.setattr(compat, "KEY_BAN_MANAGER", None)
    assert policy.check_policy(GLOBAL) is True


def test_threat_list_denial_follows_the_switch_and_a_missing_manager(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    runtime.threat.door_id.return_value = "abuseipdb"
    assert policy.check_policy(GLOBAL) is False
    runtime.threat_lists = False
    assert policy.check_policy(GLOBAL) is True
    runtime.threat_lists = True
    runtime.threat = None
    assert policy.check_policy(GLOBAL) is True


def test_country_denial_and_asn_exemption(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    assert policy.check_policy(GLOBAL) is True  # front_door_country off; lookup is US

    runtime.settings = replace(runtime.settings, front_door_country=True)
    assert policy.check_policy(GLOBAL) is False  # US is not allowed
    runtime.geoip.lookup.return_value = "NL"
    assert policy.check_policy(GLOBAL) is True
    runtime.geoip.lookup.return_value = None
    assert policy.check_policy(GLOBAL) is True  # unknown country
    runtime.geoip.lookup.return_value = "US"
    runtime.country_filter = False
    assert policy.check_policy(GLOBAL) is True
    runtime.country_filter = True
    runtime.geoip.loaded = False
    assert policy.check_policy(GLOBAL) is True

    runtime.geoip.loaded = True
    runtime.settings = replace(
        runtime.settings, front_door_country=True, allowed_asns=frozenset({15169})
    )
    runtime.asn_db.loaded = True
    runtime.asn_db.lookup.return_value = AsnInfo(15169, "Google")
    assert policy.check_policy(GLOBAL) is True


def test_denial_order_is_jail_then_ban_then_list(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    runtime.threat.door_id.return_value = "abuseipdb"
    hass.http = MagicMock(app={KEY_BAN_MANAGER: MagicMock(ip_bans_lookup={GLOBAL: object()})})
    assert policy.check_policy(GLOBAL) is False
    assert runtime.stats.last_rule == "door:jailed"

    runtime.tripwire = False
    assert policy.check_policy(GLOBAL) is False
    assert runtime.stats.last_rule == "door:ip_ban"


def test_ipv4_mapped_input_is_unwrapped_for_the_jail(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    seen: list = []

    def contains(ip, now=None):
        seen.append(ip)
        return False

    runtime.tripwire = True
    runtime.jail.contains = contains
    assert policy.check_policy(IPv6Address("::ffff:45.1.2.3")) is True
    assert seen == [GLOBAL]


def test_policy_failure_fails_open_and_is_throttled(
    hass: HomeAssistant, runtime: FirewallRuntime, entry, caplog: pytest.LogCaptureFixture
) -> None:
    policy = _door(hass, runtime)
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(side_effect=RuntimeError("boom"))
    clock = {"t": 1000.0}
    with (
        patch("custom_components.ha_firewall.frontdoor.time.monotonic", lambda: clock["t"]),
        caplog.at_level(logging.ERROR),
    ):
        assert policy.check_policy(GLOBAL) is True
        failed = [r for r in caplog.records if "front-door policy failed" in r.getMessage()]
        assert len(failed) == 1
        assert failed[0].levelno == logging.ERROR
        clock["t"] = 1030.0
        assert policy.check_policy(GLOBAL) is True
        failed = [r for r in caplog.records if "front-door policy failed" in r.getMessage()]
        assert len(failed) == 1


def test_recording_failure_stays_a_denial(
    hass: HomeAssistant, runtime: FirewallRuntime, entry, caplog: pytest.LogCaptureFixture
) -> None:
    policy = _door(hass, runtime)
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)

    def boom() -> None:
        raise RuntimeError("listener")

    runtime.stats.listeners.append(boom)
    with caplog.at_level(logging.ERROR):
        assert policy.check_policy(GLOBAL) is False
    assert "HA Firewall: front-door block recording failed" in caplog.text
    assert str(GLOBAL) not in policy.denials.pending


def test_recording_uses_door_rule_names(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    policy = _door(hass, runtime)
    events = async_capture_events(hass, EVENT_BLOCKED)
    calls: list[dict] = []
    from custom_components.ha_firewall import frontdoor as fd

    real = fd.record_block

    def spy(hass, rt, **kwargs):
        calls.append(kwargs)
        real(hass, rt, **kwargs)

    runtime.geoip.lookup.reset_mock()
    with patch.object(fd, "record_block", spy):
        assert policy.check_policy("10.0.0.1") is True
        runtime.geoip.lookup.assert_not_called()

        runtime.tripwire = True
        runtime.jail.contains = MagicMock(return_value=True)
        before = runtime.stats.count
        assert policy.check_policy(GLOBAL) is False
        assert runtime.stats.count == before + 1
        runtime.geoip.lookup.assert_called()
        assert calls[0] == {
            "rule": "door:jailed",
            "via": "remote_ui",
            "ip_str": "45.1.2.3",
            "country": "US",
            "method": "-",
            "path": "-",
            "source": None,
            "now": calls[0]["now"],
        }

        runtime.tripwire = False
        runtime.threat.door_id.return_value = "abuseipdb"
        assert policy.check_policy(GLOBAL) is False
        assert calls[1]["rule"] == "door:threat_list"
        assert calls[1]["source"] == "abuseipdb"
        assert calls[1]["method"] == "-"
        assert calls[1]["path"] == "-"

    assert events[0].data == {
        "ip": "45.1.2.3",
        "country": "US",
        "path": "-",
        "method": "-",
        "rule": "door:jailed",
        "via": "remote_ui",
        "source": None,
    }
    assert events[1].data["rule"] == "door:threat_list"
    assert events[1].data["source"] == "abuseipdb"


def test_foreign_list_is_consulted_first(
    hass: HomeAssistant, runtime: FirewallRuntime, entry, caplog: pytest.LogCaptureFixture
) -> None:
    policy = _door(hass, runtime)
    policy.wrapped = AccessList(AccessListAction.BLOCK, {ip_network("46.4.0.1/32")})
    runtime.geoip.lookup.reset_mock()
    before = runtime.stats.count
    assert policy.check_policy(OTHER) is False
    assert runtime.stats.count == before
    assert not policy.denials.pending
    runtime.geoip.lookup.assert_not_called()

    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    assert policy.check_policy(GLOBAL) is False
    assert runtime.stats.last_rule == "door:jailed"
    runtime.tripwire = False
    assert policy.check_policy(ip_address("8.8.8.8")) is True

    class _Boom(AccessList):
        def check_policy(self, ip_address):  # noqa: ANN001
            raise RuntimeError("foreign")

    policy = _door(hass, runtime)
    policy.wrapped = _Boom()
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    with caplog.at_level(logging.ERROR):
        assert policy.check_policy(GLOBAL) is False
        runtime.tripwire = False
        assert policy.check_policy(ip_address("8.8.8.8")) is True
    assert "HA Firewall: front-door wrapped policy failed" in caplog.text


def test_policies_are_distinct_and_hashable(hass: HomeAssistant) -> None:
    first = FrontDoorPolicy(hass)
    second = FrontDoorPolicy(hass)
    assert first != second
    assert len({first, second}) == 2


def _arm(hass: HomeAssistant, runtime: FirewallRuntime):
    runtime.front_door = True
    door = FrontDoor(hass)
    runtime.door = door
    connector = TransportConnector(MagicMock(), MagicMock())
    _fake_cloud(hass, connector)
    return door, connector


def test_reconcile_installs_once(hass: HomeAssistant, runtime: FirewallRuntime, entry) -> None:
    door, connector = _arm(hass, runtime)
    door.reconcile()
    assert connector._access_list is door.policy  # noqa: SLF001
    assert door.policy is not None
    assert door.policy.wrapped is None
    logger = logging.getLogger(SNITUN_LOGGER)
    assert logger.filters.count(door.denials) == 1
    same = door.policy
    door.reconcile()
    assert door.policy is same
    assert connector._access_list is door.policy  # noqa: SLF001
    assert logger.filters.count(door.denials) == 1
    door.detach()


def test_switch_off_installs_nothing(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    runtime.front_door = False
    door = FrontDoor(hass)
    runtime.door = door
    connector = TransportConnector(MagicMock(), MagicMock())
    _fake_cloud(hass, connector)
    door.reconcile()
    assert connector._access_list is None  # noqa: SLF001


def test_detach_restores_a_foreign_list(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    door, connector = _arm(hass, runtime)
    foreign = AccessList(AccessListAction.BLOCK)
    connector._access_list = foreign  # noqa: SLF001
    door.reconcile()
    assert door.policy is not None
    assert door.policy.wrapped is foreign
    assert connector._access_list is door.policy  # noqa: SLF001
    door.detach()
    assert connector._access_list is foreign  # noqa: SLF001
    assert logging.getLogger(SNITUN_LOGGER).filters.count(door.denials) == 0


def test_connector_replacement_keeps_each_list(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    door, connector_a = _arm(hass, runtime)
    fa = AccessList(AccessListAction.BLOCK, {ip_network("46.4.0.1/32")})
    connector_a._access_list = fa  # noqa: SLF001
    door.reconcile()
    pa = door.policy
    assert isinstance(pa, FrontDoorPolicy)
    assert connector_a._access_list is pa  # noqa: SLF001
    assert pa.wrapped is fa

    fb = AccessList(AccessListAction.BLOCK, {ip_network("8.8.8.8/32")})
    connector_b = TransportConnector(MagicMock(), MagicMock())
    connector_b._access_list = fb  # noqa: SLF001
    _fake_cloud(hass, connector_b)
    door.reconcile()
    pb = door.policy
    assert pb is not pa
    assert pb is not None and pb.wrapped is fb
    assert connector_b._access_list is pb  # noqa: SLF001
    assert connector_a._access_list is fa  # noqa: SLF001

    door.detach()
    assert connector_b._access_list is fb  # noqa: SLF001

    # Third party replaces the list after a later attach: detach leaves it.
    door.reconcile()
    other = AccessList(AccessListAction.BLOCK)
    connector_b._access_list = other  # noqa: SLF001
    door.detach()
    assert connector_b._access_list is other  # noqa: SLF001

    # Failed replacement leaves both connectors as they were.
    door, connector_a = _arm(hass, runtime)
    connector_a._access_list = fa  # noqa: SLF001
    door.reconcile()
    pa = door.policy
    assert pa is not None and pa.wrapped is fa
    connector_c = TransportConnector(MagicMock(), MagicMock())
    fc = AccessList(AccessListAction.BLOCK)
    connector_c._access_list = fc  # noqa: SLF001
    _fake_cloud(hass, connector_c)
    with patch.object(FrontDoorPolicy, "__init__", side_effect=RuntimeError("ctor")):
        door.reconcile()
    assert connector_c._access_list is fc  # noqa: SLF001
    assert connector_a._access_list is pa  # noqa: SLF001
    assert pa.wrapped is fa
    assert door.unavailable is True
    assert fa.check_policy(ip_address("46.4.0.1")) is False

    # A stale policy of ours is unwrapped, never wrapped again.
    door, connector = _arm(hass, runtime)
    stale = FrontDoorPolicy(hass)
    stale.wrapped = fa
    connector._access_list = stale  # noqa: SLF001
    door.reconcile()
    assert door.policy is not stale
    assert door.policy is not None
    assert door.policy.wrapped is fa
    assert not isinstance(door.policy.wrapped, FrontDoorPolicy)


def test_missing_backend_is_available(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    door, connector = _arm(hass, runtime)
    hass.data["cloud"] = SimpleNamespace(remote=SimpleNamespace(_snitun=None))
    door.reconcile()
    assert connector._access_list is None  # noqa: SLF001
    assert door.unavailable is False
    hass.data.pop("cloud")
    door.reconcile()
    assert door.unavailable is False


def test_unexpected_shape_raises_a_repair_while_the_switch_is_on(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    door, _connector = _arm(hass, runtime)

    class _Bare:
        pass

    shapes = (
        SimpleNamespace(),
        SimpleNamespace(remote=SimpleNamespace()),
        SimpleNamespace(remote=SimpleNamespace(_snitun=SimpleNamespace())),
        SimpleNamespace(remote=SimpleNamespace(_snitun=SimpleNamespace(_connector=_Bare()))),
    )
    for cloud in shapes:
        hass.data["cloud"] = cloud
        door.reconcile()
        assert door.unavailable is True

    bad = TransportConnector(MagicMock(), MagicMock())
    bad._access_list = "x"  # noqa: SLF001
    _fake_cloud(hass, bad)
    door.reconcile()
    assert door.unavailable is True
    assert bad._access_list == "x"  # noqa: SLF001

    async_reconcile(hass)
    assert _issue(hass) is not None

    runtime.front_door = False
    async_reconcile(hass)
    assert _issue(hass) is None

    runtime.front_door = True
    async_reconcile(hass)
    assert _issue(hass) is not None

    good = TransportConnector(MagicMock(), MagicMock())
    _fake_cloud(hass, good)
    async_reconcile(hass)
    assert door.unavailable is False
    assert _issue(hass) is None
    assert good._access_list is door.policy  # noqa: SLF001
    door.detach()


def test_without_snitun_the_door_is_inert(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    with patch("custom_components.ha_firewall.frontdoor.SNITUN_AVAILABLE", False):
        door = FrontDoor(hass)
    assert door.policy is None
    runtime.door = door
    runtime.front_door = True
    connector = TransportConnector(MagicMock(), MagicMock())
    _fake_cloud(hass, connector)
    door.reconcile()
    assert connector._access_list is None  # noqa: SLF001
    assert door.unavailable is False
    async_reconcile(hass)
    assert _issue(hass) is None


def test_own_denials_suppress_one_snitun_warning(
    hass: HomeAssistant, runtime: FirewallRuntime, entry, caplog: pytest.LogCaptureFixture
) -> None:
    door, _connector = _arm(hass, runtime)
    door.reconcile()
    runtime.tripwire = True
    runtime.jail.contains = MagicMock(return_value=True)
    other = ip_address("8.8.8.8")
    logger = logging.getLogger(SNITUN_LOGGER)
    with caplog.at_level(logging.WARNING):
        assert door.policy is not None
        assert door.policy.check_policy(GLOBAL) is False
        logger.warning("Block request from %s per policy", GLOBAL)
        assert "Block request from" not in caplog.text
        logger.warning("Block request from %s per policy", GLOBAL)
        assert caplog.text.count("Block request from") == 1
        logger.warning("Block request from %s per policy", other)
        assert str(other) in caplog.text
    door.detach()


async def test_front_door_country_applies_without_reload(hass: HomeAssistant) -> None:
    """Saving the option denies at the door through the listener, with no reload."""
    secret = pyotp.random_base32()
    with (
        patch(
            "custom_components.ha_firewall.geoip.GeoIPDatabase.async_update",
            AsyncMock(return_value=False),
        ),
        patch(
            "custom_components.ha_firewall.threatlists.ThreatLists.async_refresh",
            AsyncMock(),
        ),
    ):
        entry = MockConfigEntry(
            domain=DOMAIN,
            data={
                CONF_UNLOCK_ID: "unlock-id-for-tests-0123456789abcdefghijklmnop",
                CONF_TOTP_SECRET: secret,
                "enrolled_counter": 0,
            },
            options={
                CONF_ALLOWED_COUNTRIES: ["NL"],
                CONF_TRUSTED_NETWORKS: [],
                CONF_UNLOCK_MINUTES: 60,
            },
        )
        entry.add_to_hass(hass)
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    runtime = hass.data[DOMAIN]
    door, connector = _arm(hass, runtime)
    door.reconcile()
    runtime.geoip = MagicMock(loaded=True, lookup=MagicMock(return_value="US"))
    assert connector._access_list.check_policy(ip_address("8.8.8.8")) is True  # noqa: SLF001

    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "settings"}
    )
    with patch.object(hass.config_entries, "async_reload", AsyncMock()) as reload:
        result = await hass.config_entries.options.async_configure(
            result["flow_id"],
            {
                CONF_ALLOWED_COUNTRIES: ["NL"],
                CONF_TRUSTED_NETWORKS: [],
                CONF_UNLOCK_MINUTES: 60,
                CONF_JAIL_DAYS: 30,
                CONF_FRONT_DOOR_COUNTRY: True,
            },
        )
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    reload.assert_not_called()
    assert runtime.settings.front_door_country is True
    assert connector._access_list is runtime.door.policy  # noqa: SLF001
    assert connector._access_list.check_policy(ip_address("8.8.8.8")) is False  # noqa: SLF001
    runtime.door.detach()


def test_attach_failure_leaves_the_previous_list(
    hass: HomeAssistant, runtime: FirewallRuntime, entry
) -> None:
    door, connector = _arm(hass, runtime)
    foreign = AccessList(AccessListAction.BLOCK)
    connector._access_list = foreign  # noqa: SLF001
    with patch.object(FrontDoor, "_install_filter", side_effect=RuntimeError("boom")):
        door.reconcile()
    assert connector._access_list is foreign  # noqa: SLF001
    assert door.unavailable is True
    assert door.policy is not None and door.policy.wrapped is None

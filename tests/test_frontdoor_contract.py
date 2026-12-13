"""Contract with the installed snitun/hass-nabucasa/HA cloud (private attributes, signal name)."""

from __future__ import annotations

from contextlib import ExitStack
from datetime import timedelta
import importlib.util
import inspect
from ipaddress import ip_address
import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from hass_nabucasa import remote as nabucasa_remote
from homeassistant.util import dt as dt_util
import pytest
from snitun.client.access_list import AccessList
from snitun.client.connector import TransportConnector
from snitun.utils.aiohttp_client import SniTunClientAioHttp

from custom_components.ha_firewall.const import SIGNAL_CLOUD_REMOTE_UPDATE
from custom_components.ha_firewall.frontdoor import SNITUN_AVAILABLE, SNITUN_LOGGER, FrontDoor, FrontDoorPolicy
from tests.conftest import _fake_cloud


@pytest.fixture(autouse=True)
def _clear_snitun_filters():
    yield
    logging.getLogger(SNITUN_LOGGER).filters.clear()


def _cloud_source(name: str) -> str:
    spec = importlib.util.find_spec("homeassistant.components.cloud")  # imports only homeassistant.components
    assert spec is not None and spec.submodule_search_locations
    return (Path(next(iter(spec.submodule_search_locations))) / name).read_text()


def test_signal_name_is_pinned() -> None:
    const = _cloud_source("const.py")
    assert f'DISPATCHER_REMOTE_UPDATE: SignalType[Any] = SignalType("{SIGNAL_CLOUD_REMOTE_UPDATE}")' in const
    client = _cloud_source("client.py")
    assert 'identifier.startswith("remote_")' in client
    assert "async_dispatcher_send(self._hass, DISPATCHER_REMOTE_UPDATE, data)" in client


def test_attribute_path_exists() -> None:
    assert SNITUN_AVAILABLE
    src = inspect.getsource(SniTunClientAioHttp)
    assert "self._connector" in src and "TransportConnector(" in src
    connector = TransportConnector(MagicMock(), MagicMock())
    assert connector._access_list is None  # noqa: SLF001
    assert issubclass(FrontDoorPolicy, AccessList)


async def test_denying_policy_never_calls_the_protocol_factory(hass) -> None:
    factory = MagicMock()
    policy = AccessList()  # ALLOW with no networks: denies everyone (snitun's own semantics)
    connector = TransportConnector(factory, MagicMock(), policy)
    multiplexer = MagicMock()
    channel = MagicMock(ip_address=ip_address("45.1.2.3"))
    await connector.handler(multiplexer, channel)
    factory.assert_not_called()
    multiplexer.delete_channel.assert_called_once_with(channel)


async def test_front_door_policy_in_a_real_connector(hass, runtime, entry, caplog) -> None:
    ip = ip_address("45.1.2.3")
    now = dt_util.utcnow()
    assert runtime.jail.hit(ip, category="login", country=None, days=30, now=now) is None
    assert runtime.jail.hit(ip, category="login", country=None, days=30, now=now) is not None
    runtime.front_door = True
    runtime.tripwire = True
    factory = MagicMock()
    connector = TransportConnector(factory, MagicMock())
    _fake_cloud(hass, connector)
    door = FrontDoor(hass)
    door.reconcile()
    multiplexer = MagicMock()
    channel = MagicMock(ip_address=ip)
    with caplog.at_level(logging.WARNING):
        await connector.handler(multiplexer, channel)
    factory.assert_not_called()
    multiplexer.delete_channel.assert_called_once_with(channel)
    assert "Block request from" not in caplog.text
    door.detach()


async def test_remote_ui_load_backend_leaves_an_unset_access_list(hass) -> None:
    """Real RemoteUI.load_backend, with registration and certificates stubbed.

    Patched on both hass-nabucasa 2.8.1 and 2.9.0 (whichever method exists):
    _fetch_ping_results, _generate_acme_handler, _create_context,
    _should_renew_certificates, _certificate_renewal_status.
    The acme double's load_certificate and hardening_files are AsyncMocks.
    SniTunClientAioHttp and start() are the real ones. 2.9.0 also awaits
    cloud.client.async_delete_repair_issue, so that is an AsyncMock too.
    """
    acme = MagicMock()
    acme.load_certificate = AsyncMock()
    acme.hardening_files = AsyncMock()
    acme.certificate_available = True
    acme.common_name = "x.ui.nabu.casa"
    acme.alternative_names = []
    acme.expire_date = dt_util.utcnow() + timedelta(days=90)
    acme.fingerprint = "ab" * 32

    cloud = MagicMock()
    cloud.instance.register = AsyncMock(
        return_value={"domain": "x.ui.nabu.casa", "email": "a@b.c", "server": "s.example"}
    )
    cloud.client.aiohttp_runner = MagicMock(server=MagicMock())
    cloud.client.remote_autostart = False
    cloud.client.async_delete_repair_issue = AsyncMock()
    cloud.client.async_create_repair_issue = AsyncMock()

    ui = nabucasa_remote.RemoteUI(cloud)
    saw: dict[str, bool] = {}

    def _message(identifier, data=None):  # noqa: ANN001
        if identifier == "remote_backend_up":
            connector = ui._snitun._connector  # noqa: SLF001
            saw["ok"] = isinstance(connector, TransportConnector) and connector._access_list is None  # noqa: SLF001

    cloud.client.dispatcher_message.side_effect = _message

    with ExitStack() as stack:
        stack.enter_context(patch.object(ui, "_fetch_ping_results", new=AsyncMock(return_value=None)))
        stack.enter_context(patch.object(ui, "_generate_acme_handler", return_value=acme))
        stack.enter_context(patch.object(ui, "_create_context", new=AsyncMock(return_value=MagicMock())))
        if hasattr(ui, "_should_renew_certificates"):
            stack.enter_context(
                patch.object(ui, "_should_renew_certificates", new=AsyncMock(return_value=False))
            )
        renewal = getattr(nabucasa_remote, "CertificateRenewalStatus", None)
        if renewal is not None and hasattr(ui, "_certificate_renewal_status"):
            stack.enter_context(
                patch.object(
                    ui,
                    "_certificate_renewal_status",
                    new=AsyncMock(return_value=renewal.VALID),
                )
            )
        assert await ui.load_backend() is True
    assert saw.get("ok") is True
    await ui.close_backend()
    assert ui._snitun is None  # noqa: SLF001

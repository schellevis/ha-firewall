"""Test-only component: snitun client on HA's runner for the front-door prototype.

Copied into the e2e config only by ``e2e.py`` front-door modes. Not part of the
integration. The Fernet key is kept on the process state and is never logged.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os
import ssl
import time
from ipaddress import ip_address, ip_network

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hass_nabucasa.remote import is_cloud_request
from snitun.client.access_list import AccessList, AccessListAction
from snitun.utils.aiohttp_client import SniTunClientAioHttp
from snitun.utils.server import generate_client_token

from homeassistant.core import HomeAssistant
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.http import KEY_HASS, HomeAssistantView
from homeassistant.helpers.typing import ConfigType

DOMAIN = "hafw_proto"
_SIGNAL = "cloud_remote_update"
_HOSTNAME = "hafw-proto.local"


class _Proto:
    """Process state. ``fernet`` is excluded from any log we emit (we emit none)."""

    def __init__(self) -> None:
        self.factory_calls = 0
        self.connector_id = 0
        self.client: SniTunClientAioHttp | None = None
        self.ctx: ssl.SSLContext | None = None
        self.server = ""
        self.port = 0
        self.fernet = ""
        self.mode = ""
        self.denied = ""
        # Value of remote._snitun before this component installed its client.
        self.remote_before: object = None
        self.captured_remote = False


def _build_server_context(directory: str) -> ssl.SSLContext:
    """Write a one-day P-256 certificate and return a server SSL context."""
    os.makedirs(directory, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _HOSTNAME)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(_HOSTNAME)]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, "cert.pem")
    key_path = os.path.join(directory, "key.pem")
    with open(cert_path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as handle:
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert_path, key_path)
    return ctx


def _hass(request: web.Request) -> HomeAssistant:
    return request.app[KEY_HASS]


def _local_ok(request: web.Request) -> bool:
    """Private peer, and not a request that arrived through snitun."""
    remote = request.remote or ""
    try:
        private = ip_address(remote).is_private
    except ValueError:
        return False
    return private and is_cloud_request.get() is False


def _install_gate_list(client: SniTunClientAioHttp, denied: str) -> None:
    """Fresh snitun AccessList that blocks only ``denied`` (a /32)."""
    connector = client._connector
    if connector is None:
        raise RuntimeError
    connector._access_list = AccessList(
        AccessListAction.BLOCK, {ip_network(f"{denied}/32")}
    )


def _wrap_factory(client: SniTunClientAioHttp, state: _Proto) -> None:
    original = client._protocol_factory

    def counting() -> object:
        state.factory_calls += 1
        return original()

    client._protocol_factory = counting


async def _open_client(hass: HomeAssistant, state: _Proto) -> None:
    """Start and connect one client. Caller has already set ``is_cloud_request``."""
    runner = hass.http.runner
    if runner is None or state.ctx is None:
        raise RuntimeError
    client = SniTunClientAioHttp(
        runner, state.ctx, snitun_server=state.server, snitun_port=state.port
    )
    _wrap_factory(client, state)
    state.connector_id += 1
    state.client = client
    await client.start()
    if state.mode == "gate":
        _install_gate_list(client, state.denied)
    else:
        remote = hass.data["cloud"].remote
        if not state.captured_remote:
            state.remote_before = remote._snitun
            state.captured_remote = True
        remote._snitun = client
        async_dispatcher_send(hass, _SIGNAL, {"hafw_proto": "backend_up"})
    aes_key = os.urandom(32)
    aes_iv = os.urandom(16)
    token = generate_client_token(
        [state.fernet], timedelta(days=1), _HOSTNAME, aes_key, aes_iv
    )
    await client.connect(token, aes_key, aes_iv, protocol_version=2)


class WhoamiView(HomeAssistantView):
    """Peer address as HA sees it, plus the raw X-Forwarded-For header."""

    url = "/api/hafw_proto/whoami"
    name = "api:hafw_proto:whoami"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        return self.json(
            {"remote": request.remote, "xff": request.headers.get("X-Forwarded-For")}
        )


class SetupView(HomeAssistantView):
    """Build the certificate, start a snitun client, and connect."""

    url = "/api/hafw_proto/setup"
    name = "api:hafw_proto:setup"
    requires_auth = False

    async def post(self, request: web.Request) -> web.Response:
        if not _local_ok(request):
            return self.json({"ok": False, "error": "forbidden"}, status_code=403)
        hass = _hass(request)
        state: _Proto = hass.data[DOMAIN]
        try:
            body = await request.json()
            state.server = str(body["server"])
            state.port = int(body["port"])
            state.fernet = str(body["fernet"])
            state.mode = str(body["mode"])
            state.denied = str(body["denied"])
            if state.mode not in ("gate", "real"):
                raise ValueError
        except Exception as err:
            return self.json({"ok": False, "error": type(err).__name__})
        if state.ctx is None:
            try:
                state.ctx = await hass.async_add_executor_job(
                    _build_server_context, hass.config.path(DOMAIN)
                )
            except Exception as err:
                return self.json({"ok": False, "error": type(err).__name__})

        async def _task() -> None:
            is_cloud_request.set(True)
            await _open_client(hass, state)

        return await _await_task(_task(), {"ok": True})


class StatsView(HomeAssistantView):
    """Factory counter, connector generation, and an optional latency probe."""

    url = "/api/hafw_proto/stats"
    name = "api:hafw_proto:stats"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        if not _local_ok(request):
            return self.json({"ok": False, "error": "forbidden"}, status_code=403)
        state: _Proto = _hass(request).data[DOMAIN]
        client = state.client
        connector = client._connector if client is not None else None
        # type(None).__name__ is "NoneType": the switch-off case installs nothing.
        policy = None
        if connector is not None:
            policy = type(connector._access_list).__name__
        payload: dict = {
            "factory_calls": state.factory_calls,
            "connected": bool(client is not None and client._client.is_connected),
            "connector_id": state.connector_id,
            "policy": policy,
            "latency_us": None,
        }
        probe = request.query.get("probe")
        if probe and connector is not None and connector._access_list is not None:
            address = ip_address(probe)
            started = time.perf_counter()
            for _ in range(1000):
                connector._access_list.check_policy(address)
            payload["latency_us"] = (time.perf_counter() - started) * 1_000_000 / 1000
        return self.json(payload)


class RecreateView(HomeAssistantView):
    """Stop the client and connect a new one, as close_backend + load_backend."""

    url = "/api/hafw_proto/recreate"
    name = "api:hafw_proto:recreate"
    requires_auth = False

    async def post(self, request: web.Request) -> web.Response:
        if not _local_ok(request):
            return self.json({"ok": False, "error": "forbidden"}, status_code=403)
        hass = _hass(request)
        state: _Proto = hass.data[DOMAIN]
        if state.client is None or state.ctx is None:
            return self.json(
                {"ok": False, "error": "RuntimeError", "connector_id": state.connector_id}
            )

        async def _task() -> None:
            is_cloud_request.set(True)
            old = state.client
            assert old is not None
            await old.stop()
            if state.mode == "real":
                remote = hass.data["cloud"].remote
                remote._snitun = None
                async_dispatcher_send(hass, _SIGNAL, {"hafw_proto": "backend_down"})
            # Same sequence as setup, which installs a new AccessList in gate mode.
            await _open_client(hass, state)

        return await _await_task(
            _task(),
            None,
            connector_id=lambda: state.connector_id,
        )


async def _await_task(coro, ok_body, connector_id=None):
    task = asyncio.create_task(coro)
    try:
        await asyncio.wait_for(task, 30)
    except Exception as err:
        body: dict = {"ok": False, "error": type(err).__name__}
        if connector_id is not None:
            body["connector_id"] = connector_id()
        return HomeAssistantView.json(body)
    if ok_body is None:
        return HomeAssistantView.json({"ok": True, "connector_id": connector_id()})
    return HomeAssistantView.json(ok_body)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the prototype views."""
    hass.data[DOMAIN] = _Proto()
    for view in (WhoamiView(), SetupView(), StatsView(), RecreateView()):
        hass.http.register_view(view)
    return True

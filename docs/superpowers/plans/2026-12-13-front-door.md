# Front door (phase 3) — implementation plan

> **For agentic workers:** execute only the task(s) assigned to you, step by step, test-first. Commit with the
> exact message given per task, staging only your own files with explicit paths.

**Goal:** apply the path-independent part of the firewall to Nabu Casa Remote UI connections *before* Home
Assistant's TLS handshake, via snitun's connector access policy (spec §4), plus two hardening fixes in
`threatlists.py` from the phase-2 verifier.

**Spec:** `docs/superpowers/specs/2026-12-02-jail-threatlists-frontdoor-design.md` §4 and the front-door parts of
§5–§8. Run record: `.paseo-autopilot/20261213T092534Z-frontdoor/` (`02-spec-resolution.md` lists the seven
recorded interpretations; they are repeated under Global Constraints).

**Architecture:** a new module `frontdoor.py` holds `FrontDoorPolicy` (a subclass of snitun's `AccessList`) and
`FrontDoor` (process-wide controller in `FirewallRuntime.door`: attach/reconcile/detach, log filter). The policy
reads the same process-wide state as the HTTP middleware (`runtime.active`, jail, unlock manager, HA ban manager,
`ThreatLists.door_id`, GeoIP/ASN) with dictionary lookups only, records blocks through a `record_block()` helper
extracted from `hook.py`, and never raises. Wiring adds the `front_door` switch (default off), the option
`front_door_country` (default off), the Repairs issue `front_door_unavailable`, one dispatcher listener on the
literal signal `cloud_remote_update`, and detach in `end_lifetime`. A Docker prototype harness proves the
mechanism against a real snitun server before the policy is built; the same harness then drives an e2e stage with
the real policy.

**Tech stack:** Python 3.14, Home Assistant 2026.10.0+ (test pin 2026.11.3 in `.venv`, 2026.12.0b3 in
`.venv-2026.12b`), hass-nabucasa 2.8.1, snitun 0.47.0, pytest with `pytest-homeassistant`.

## Global Constraints

- Branch `feat/jail`. Never push, never merge, never `git stash`, never `git add -A`/`git add .`/`git commit -a`.
  The working tree holds user changes that must stay unstaged: `docs/DESIGN.md`, `docs/TESTING.md` (modified)
  and `docs/SECURITY-REVIEW-2026-11-29.md`, `docs/superpowers/plans/2026-11-30-security-review-fixes.md`
  (untracked). Task 6 edits DESIGN.md/TESTING.md but does **not** stage or commit them.
- Test command (from the repository root): `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q`.
  Known pre-existing issues, not to be fixed: `tests/test_hook.py::test_event_throttling` fails between 07:00 and
  08:00 UTC; `tests/test_init.py::test_block_log_start_failure_keeps_the_firewall` is order-dependent. Baseline at
  `ccbf27d`: 664 passed.
- Second venv for the contract test: `PYTHONDONTWRITEBYTECODE=1 .venv-2026.12b/bin/python -m pytest -p no:cacheprovider -q tests/test_frontdoor_contract.py`.
- No network access in unit tests. No Docker use by builders (the orchestrator runs every Docker step).
- `AGENTS.md` conventions apply: `from __future__ import annotations`, full type hints, `@callback` for sync
  loop functions, no I/O and no executor jobs on the request path **and in `check_policy`**, log hygiene (never log
  unlock id/path, TOTP code/secret, User-Agent, the AbuseIPDB key; no reverse DNS), attacker-controlled values
  through `rules.sanitize`, `translations/en.json` byte-identical to `strings.json`, `nl.json` with identical keys
  and placeholders.
- Test addresses: `203.0.113.x`, `198.51.100.x`, `192.0.2.x` are **not** global. Use global addresses such as
  `45.1.2.3`, `46.4.0.1`, `8.8.8.8` where a global client is needed.
- Spec interpretations (from `02-spec-resolution.md`, binding):
  1. Door-safe list use: `ThreatLists.door_id(ip, now)` — selected, loaded, `door_safe`, last success within
     `STALE_AFTER` (3 days). A loaded list with no recorded last success is not used at the door.
  2. `ip_bans_lookup` "both spellings": the unwrapped address and, for IPv4, its IPv4-mapped IPv6 form.
  3. Door rule names: `door:jailed`, `door:ip_ban`, `door:threat_list`, `door:country`; method and path `-`.
  4. Switch off: reconcile installs nothing new; an installed policy stays and answers `True`. Detach only in
     `end_lifetime`.
  5. If `snitun` cannot be imported, the door is inert (no policy, no Repairs issue).
  6. Prototype snitun server: only on an `--internal` Docker network, no published port.
  7. The e2e front-door stage uses the real `FrontDoorPolicy` attached by `ha_firewall` via the real signal.
- Commit messages: the exact subject line given per task. A builder may keep a `Co-Authored-By` trailer that
  names its own model if its tooling adds one; add no other trailers.

## Verified upstream facts (installed sources)

- `hass_nabucasa/remote.py:421-431` (`load_backend`): `self._snitun = SniTunClientAioHttp(self.cloud.client.aiohttp_runner, context, snitun_server=…, snitun_port=443)`;
  `is_cloud_request.set(True)`; `await self._snitun.start()`; `dispatcher_message(DISPATCH_REMOTE_BACKEND_UP)`.
  `close_backend` sets `_snitun = None`. `is_cloud_request` is `hass_nabucasa.remote.is_cloud_request`
  (a `ContextVar`); HA's forwarded middleware skips X-Forwarded-For when it is true
  (`homeassistant/components/http/forwarded.py:79`).
- HA forwards every `remote_*` dispatcher message as `async_dispatcher_send(hass, "cloud_remote_update", data)`
  (`homeassistant/components/cloud/const.py:103`, `DISPATCHER_REMOTE_UPDATE = SignalType("cloud_remote_update")`).
  `hass.data["cloud"]` is the `Cloud` object (`DATA_CLOUD = HassKey("cloud")`); `.remote` is the `RemoteUI`.
- `snitun/utils/aiohttp_client.py`: `SniTunClientAioHttp(runner, context, snitun_server, snitun_port)`;
  `self._protocol_factory = runner.server`; `self._connector: Connector | None = None`;
  `start(access_list=None)` creates `TransportConnector(self._protocol_factory, self._ssl_context, access_list)`;
  `connect(fernet_key, aes_key, aes_iv, throttling=None, protocol_version=0, cipher=…)`; `stop()`.
- `snitun/client/connector.py`: `Connector.__init__(access_list=None)` stores `self._access_list`;
  `handler(multiplexer, channel)` calls `self._access_list.check_policy(channel.ip_address)` (when not None)
  **before** `_handle_connection` (TLS upgrade); on `False`: `_LOGGER.warning("Block request from %s per policy", channel.ip_address)`
  and `multiplexer.delete_channel(channel)`. Logger name `snitun.client.connector`.
  `TransportConnector(protocol_factory, ssl_context, access_list=None)`; `_handle_connection` calls the factory
  through `ConnectorHandler(...).start(self._protocol_factory, self._ssl_context)`.
- `snitun/client/access_list.py`: `class AccessListAction(StrEnum)` with `ALLOW` ("only the listed networks may
  connect") and `BLOCK` ("the listed networks are blocked"); `@dataclass(slots=True) class AccessList` with
  `default_action: AccessListAction = ALLOW`, `networks: set[IPNetwork] = field(default_factory=set)`,
  `add()`, `remove()`, `check_policy(ip) -> bool`. **A default `AccessList()` (ALLOW, empty) denies everyone**;
  `AccessList(AccessListAction.BLOCK)` allows everyone. Slots: instance attributes cannot be monkeypatched; subclass
  instead.
- `snitun/server/run.py:152`: `SniTunServerSingle(fernet_keys, host=None, port=None, throttling=None, proxy_protocol=False)`,
  `await start()`; with `proxy_protocol=True` a PROXY v1 header is optional per connection (peer connections
  without a header work); the header's source becomes the channel's `ip_address`.
- `snitun/utils/server.py:31`: `generate_client_token(tokens: list[str], valid_delta: timedelta, hostname: str, aes_key: bytes, aes_iv: bytes, cipher=DEFAULT_CIPHER) -> bytes`.
- Image versions (checked 2026-12-13 with `docker run --rm --network none --entrypoint python3 IMAGE`): 2026.10.4 ships snitun 0.47.0 + hass-nabucasa 2.7.0; 2026.12.0b3 ships snitun 0.47.0 + hass-nabucasa 2.9.0. The gate re-prints them (Task 2, step 0).
- HA ban manager: `hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup: dict[IPv4Address | IPv6Address, IpBan]`
  (`homeassistant.components.http.ban.KEY_BAN_MANAGER`); absent when `ip_ban_enabled` is false.

## Task DAG

| Task | Wave | Depends on | Owns |
|---|---|---|---|
| 1 hardening | 1 | — | `custom_components/ha_firewall/threatlists.py`, `tests/test_threatlists.py` |
| 2 prototype harness | 1 | — | `scripts/e2e/frontdoor/**`, `scripts/e2e/e2e.py` |
| GATE (orchestrator) | — | 2 | Docker run of `e2e.py --frontdoor-proto` on 2026.10.4 and 2026.12.0b3 |
| 3 policy | 2 | 1, GATE | `frontdoor.py`, `hook.py`, `threatlists.py`, `runtime.py`, `const.py`, `tests/test_frontdoor.py`, `tests/test_frontdoor_contract.py`, `tests/test_threatlists.py`, `tests/test_hook.py`, `tests/conftest.py` |
| 4 wiring | 3 | 3 | `__init__.py`, `switch.py`, `config_flow.py`, `strings.json`, `translations/en.json`, `translations/nl.json`, `tests/test_init.py`, `tests/test_config_flow.py`, `tests/test_frontdoor.py`, `tests/conftest.py`, `tests/test_translations.py` |
| 5 e2e stage | 4 | 4 | `scripts/e2e/e2e.py`, `scripts/e2e/frontdoor/**` |
| 6 docs | 4 | 4 | `README.md`, `AGENTS.md`, `docs/DESIGN.md` (unstaged), `docs/TESTING.md` (unstaged) |
| DOC reconciliation | 5 (deferred) | 1–6 | per `.paseo-autopilot/20261213T092534Z-frontdoor/tasks/DOC.md` |

---

## Task 1: threat-list hardening (phase-2 verifier R1/R2)

**Files:** modify `custom_components/ha_firewall/threatlists.py`; test `tests/test_threatlists.py`.

**Interfaces:** produces `MAX_RETRY_AFTER = timedelta(days=7)` (module constant). No other change in behaviour.

- [ ] **Step 1: failing tests** (append to `tests/test_threatlists.py`, manager section):

```python
async def test_huge_retry_after_is_capped_at_seven_days(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=429, headers={"Retry-After": "9" * 30})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)  # must not raise OverflowError
    assert aioclient_mock.call_count == 1
    nxt = dt_util.parse_datetime(lists._meta["blocklist_de"]["next_allowed"])
    assert nxt == t + tl.MAX_RETRY_AFTER
    await lists.async_refresh(t + tl.MAX_RETRY_AFTER - timedelta(seconds=1))
    assert aioclient_mock.call_count == 1
    await lists.async_refresh(t + tl.MAX_RETRY_AFTER + timedelta(seconds=1))
    assert aioclient_mock.call_count == 2


async def test_negative_retry_after_falls_back_to_the_backoff(lists, aioclient_mock) -> None:
    aioclient_mock.get(BL_URL, status=429, headers={"Retry-After": "-5"})
    await lists.async_load()
    await _configure(lists, "blocklist_de")
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    nxt = dt_util.parse_datetime(lists._meta["blocklist_de"]["next_allowed"])
    assert nxt == t + tl.FAILURE_BACKOFF


async def test_list_file_write_error_skips_only_that_list(lists, aioclient_mock, caplog) -> None:
    aioclient_mock.get(BL_URL, text=_body())
    aioclient_mock.get(IPSUM_URL, text=_ipsum_body())
    await lists.async_load()
    await _configure(lists, "blocklist_de", "ipsum")
    real_write = tl._write

    def failing(path, data):
        if path.name == "blocklist_de.txt":
            raise PermissionError("denied")
        real_write(path, data)

    with patch.object(tl, "_write", side_effect=failing):
        await lists.async_refresh()  # must not raise
    assert lists.loaded_ids == frozenset({"ipsum"})
    assert lists._meta["blocklist_de"]["last_ok"] is False
    assert "list blocklist_de not stored (PermissionError)" in caplog.text
    assert not (lists._directory / "blocklist_de.txt").exists()
```

Use the module's existing names for the IPsum URL and body helpers (`IPSUM_URL` / `_ipsum_body`); if the
URL constant has another name in the test module, use that name. Run:
`PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_threatlists.py -k "retry_after or write_error"`
→ expected: 2 failures (OverflowError; PermissionError raised). The negative case already passes (`_int_or_none` clamps to 0, `threatlists.py:263-267`); it is a regression guard — do not change it to force a failure.

- [ ] **Step 2: implement.** In `threatlists.py` next to `FAILURE_BACKOFF`:

```python
MAX_RETRY_AFTER = timedelta(days=7)  # cap: a huge Retry-After must not overflow timedelta
```

In `_refresh_one`, the 429 branch becomes:

```python
        elif result.status == 429:
            seconds = result.retry_after if result.retry_after and result.retry_after > 0 else 3600
            wait = max(
                min(timedelta(seconds=min(seconds, int(MAX_RETRY_AFTER.total_seconds()))), MAX_RETRY_AFTER),
                FAILURE_BACKOFF,
            )
            if spec.keyed:
                wait = max(wait, spec.refresh)
            meta["next_allowed"] = _iso(now + wait)
            _LOGGER.warning("HA Firewall: list %s rate-limited (HTTP 429)", list_id)
```

(`min(seconds, …)` runs on ints before `timedelta` is built, so no `OverflowError`.) Note: for the negative
test, `retry_after` is already 0, so `seconds = 3600` → `wait = max(1 h, FAILURE_BACKOFF)` = `FAILURE_BACKOFF` (1 h).

In `_accept`, replace the bare raw-file write with:

```python
        try:
            await self._hass.async_add_executor_job(
                _write, self._directory / f"{list_id}.txt", result.body
            )
        except OSError as err:
            meta.pop("pending_digest", None)
            _LOGGER.warning(
                "HA Firewall: list %s not stored (%s); keeping the previous version",
                list_id,
                type(err).__name__,
            )
            return
```

`_write` leaves a stray `.tmp` only if `os.replace` fails; also make `_write` remove its temp file on failure:

```python
def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
```

- [ ] **Step 3:** run the three tests (pass), then the full suite (664 + 3 pass, known window aside).
- [ ] **Step 4: commit** `git add custom_components/ha_firewall/threatlists.py tests/test_threatlists.py` and
  `git commit -m "Cap Retry-After and keep refreshing other lists after a write error"`.

---

## Task 2: front-door prototype harness (the spec §4 gate)

**Files:** create `scripts/e2e/frontdoor/snitun_server.py`, `scripts/e2e/frontdoor/tls_client.py`,
`scripts/e2e/frontdoor/hafw_proto/__init__.py`, `scripts/e2e/frontdoor/hafw_proto/manifest.json`; modify
`scripts/e2e/e2e.py` (new `--frontdoor-proto` mode). Builders do **not** run Docker; validate with
`.venv/bin/python -m py_compile` on every new/changed Python file and by reading the code against the facts above.

**Interfaces produced (consumed by Task 5 and the orchestrator's gate run):**

- Docker topology (created by `e2e.py`): existing network `hafw-e2e` (10.231.77.0/24, HA 10.231.77.10, client
  10.231.77.20) **plus** `docker network create --internal --subnet 10.231.78.0/24 hafw-e2e-door`; HA joins it as
  10.231.78.10 (`docker network connect --ip 10.231.78.10 hafw-e2e-door hafw-e2e-ha`), the client container as
  10.231.78.20, and a new container `hafw-e2e-snitun` (same HA `IMAGE`, `--network hafw-e2e-door --ip 10.231.78.30`,
  entrypoint overridden: `--entrypoint python3 IMAGE /proto/snitun_server.py`, env `-e HAFW_PROTO_FERNET` **without a
  value on the command line** — pass the value through the `env=` of the `subprocess.run` call so it never appears in
  process arguments) — **no `-p`/`--publish`**. `cleanup()` also removes `hafw-e2e-snitun` and `hafw-e2e-door`.
  Copy the harness directory into the created (not yet started) container with
  `docker cp scripts/e2e/frontdoor/. hafw-e2e-snitun:/proto` (copying a directory creates `/proto`; copying a single
  file into a missing `/proto/` fails). `sh()` gains an optional `env=None` parameter passed to `subprocess.run`
  (merged over `os.environ`).
- `snitun_server.py` (runs in the HA image, which ships snitun and cryptography):

```python
"""Prototype snitun server for the front-door e2e (internal Docker network only)."""
import asyncio, logging, os
from snitun.server.run import SniTunServerSingle

async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    server = SniTunServerSingle([os.environ["HAFW_PROTO_FERNET"]], host="0.0.0.0", port=8443, proxy_protocol=True)
    await server.start()
    await asyncio.Event().wait()

asyncio.run(main())
```

  (`0.0.0.0` is inside the container on the internal network only; nothing is published to the host.)
- `hafw_proto` custom component (copied by `e2e.py` into `/config/custom_components/hafw_proto` only in the
  front-door modes; enabled by `hafw_proto:` in `configuration.yaml`). `manifest.json`:
  `{"domain": "hafw_proto", "name": "HAFW front-door prototype (test only)", "version": "0.0.1", "documentation": "https://example.invalid", "codeowners": [], "dependencies": ["http"], "after_dependencies": ["cloud"], "requirements": [], "iot_class": "local_push"}`.
  `async_setup(hass, config)` registers three views and returns True:
  - `GET /api/hafw_proto/whoami` (`requires_auth = False`): returns JSON `{"remote": request.remote, "xff": request.headers.get("X-Forwarded-For")}`.
  - `POST /api/hafw_proto/setup` (`requires_auth = False`, but rejects with 403 unless `ip_address(request.remote).is_private` **and** the request did not come through snitun — check `hass_nabucasa.remote.is_cloud_request.get()` is False): JSON body
    `{"server": "10.231.78.30", "port": 8443, "fernet": "<key>", "mode": "gate" | "real", "denied": "<ip>"}`. Builds a
    self-signed certificate for `hafw-proto.local` in the executor (cryptography: EC P-256 key, `x509.CertificateBuilder`,
    1 day validity; write `cert.pem`/`key.pem` under `hass.config.path("hafw_proto")`; `ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)` + `load_cert_chain`, also in the executor),
    creates `client = SniTunClientAioHttp(hass.http.runner, ctx, snitun_server=server, snitun_port=port)`, wraps
    `client._protocol_factory` in a counting callable (`self.factory_calls += 1` then delegate) **before** `start()`,
    then in a background task whose first statement is `is_cloud_request.set(True)`: `await client.start()`,
    `token = generate_client_token([fernet], timedelta(days=1), "hafw-proto.local", aes_key, aes_iv)` with
    `aes_key = os.urandom(32)`, `aes_iv = os.urandom(16)`, `await client.connect(token, aes_key, aes_iv, protocol_version=2)`.
    Mode `gate`: after `start()` set
    `client._connector._access_list = AccessList(AccessListAction.BLOCK, {ip_network(f"{denied}/32")})` (blocks only
    `denied`); never touch `hass.data["cloud"]`. Mode `real`: after `start()` and before `connect()`
    set `hass.data["cloud"].remote._snitun = client` (keep the previous value to restore on `recreate`) and call
    `async_dispatcher_send(hass, "cloud_remote_update", {"hafw_proto": "backend_up"})`; do not install any access list.
    The view returns `{"ok": true}` once `connect()` finished (await the task with a 30 s timeout) or
    `{"ok": false, "error": type(err).__name__}`.
  - `GET /api/hafw_proto/stats` (same local-only check): returns
    `{"factory_calls": n, "connected": client._client.is_connected, "connector_id": <int, incremented by the component for every client it creates; not id()>, "policy": type(client._connector._access_list).__name__ if client._connector else None, "latency_us": <float|null>}`.
    With query `?probe=<ip>`, call the installed `client._connector._access_list.check_policy(ip_address(probe))` 1000 times
    and report the mean in µs as `latency_us` (only probe an allowed address: a denial would be recorded).
  - `POST /api/hafw_proto/recreate` (same local-only check): simulates a backend re-creation like
    `close_backend` + `load_backend`: `await old.stop()`; in mode `real` first set `remote._snitun = None` and send
    `cloud_remote_update` (`{"hafw_proto": "backend_down"}`), then build and connect a fresh client exactly as in
    `setup` (new connector object), and in mode `gate` install a fresh plain `AccessList` on the new connector. The
    factory counter carries over (one counter for the component). Returns `{"ok": ..., "connector_id": <the new counter value>}`.
- `tls_client.py` (stdlib only, runs in `python:3.14-slim`): `python tls_client.py HOST PORT SRC_IP SNI PATH` → opens TCP to
  HOST:PORT, sends `f"PROXY TCP4 {SRC_IP} 10.231.78.30 40000 {PORT}\r\n"`, wraps with
  `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` (`check_hostname=False`, `verify_mode=CERT_NONE`) and
  `server_hostname=SNI`, sends `GET PATH HTTP/1.1\r\nHost: SNI\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n`,
  reads until EOF (10 s socket timeout), prints one JSON line
  `{"tls": true|false, "status": int|null, "body": str, "error": str|null}` (`tls` false when the handshake fails;
  `error` is `type(err).__name__`). Exit code 0 always.
- `e2e.py --frontdoor-proto`: runs the normal flow up to and including the GeoIP download and the `nl_ip`/`us_ip`
  selection (and the `blocked_today sensor exists` check), then runs `frontdoor_gate(...)` and skips every later
  stage. The new function, using the existing `expect`/`LOG`/`sh` helpers:
  1. Create the internal network and the snitun container (above) in `main()` right after the existing
     network/containers are created, only when `--frontdoor-proto` is given (Task 5 makes this unconditional);
     before `docker start hafw-e2e-ha`, connect HA to the internal network. Generate the Fernet key with `cryptography.fernet.Fernet.generate_key().decode()` **inside** the driver
     (the dev venv has cryptography via Home Assistant) and add it to `SECRETS`.
  0. Print and `LOG` the snitun and hass-nabucasa versions inside `IMAGE`
     (`docker exec hafw-e2e-ha python3 -c "import importlib.metadata as m; print(m.version('snitun'), m.version('hass-nabucasa'))"`)
     and `expect` that `from snitun.client.access_list import AccessListAction` and
     `inspect.signature(SniTunServerSingle).parameters` contains `proxy_protocol` inside the image. If either is
     missing the gate fails with that reason (orchestrator decides: harness adaptation or a user decision on the
     minimum version).
  2. Copy `tls_client.py` into the client container (`/e2e/tls_client.py`).
  3. `host("POST", "/api/hafw_proto/setup", "json", {..., "mode": "gate", "denied": us_ip})` → expect `ok`.
  4. Allowed: `tls_client.py 10.231.78.30 8443 <nl_ip> hafw-proto.local /api/hafw_proto/whoami` → expect `tls` true,
     `status` 200, body JSON `remote == nl_ip`, `xff` is `"1.2.3.4"` in the header but `remote` is not `1.2.3.4`
     (proof that X-Forwarded-For is ignored for cloud requests).
  5. Record `factory_calls` (`stats`) → `f0`; denied: `tls_client.py … <us_ip> …` → expect `tls` false and `status` null;
     `stats` again → expect `factory_calls == f0` (the denied connection never reached the protocol factory).
  6. Latency: `stats?probe=<nl_ip>` → expect `latency_us` is a number < 500 (the spec asks for a measurement; the
     review measured 16–40 µs on the host); log the value.
  7. `recreate` → expect a different `connector_id`; repeat steps 4–5 on the new connector (allowed passes, denied
     closed, counter unchanged by the denial).
  8. Log hygiene: the HA log contains no Fernet key (`expect`), and `"Block request from"` appears in the HA log for
     the denied address (the plain AccessList is not ours, so snitun's warning stays — record the count in `LOG`).
  Write the summary and exit as in the normal flow.

- [ ] **Step 1:** write the four new files and the `e2e.py` changes as specified.
- [ ] **Step 2:** `.venv/bin/python -m py_compile scripts/e2e/e2e.py scripts/e2e/frontdoor/snitun_server.py scripts/e2e/frontdoor/tls_client.py scripts/e2e/frontdoor/hafw_proto/__init__.py`
  → no output. `python3 -c "import json;json.load(open('scripts/e2e/frontdoor/hafw_proto/manifest.json'))"` → no output.
- [ ] **Step 3:** do **not** run pytest (Task 1 owns the pytest run in this wave; the harness is not imported by tests).
- [ ] **Step 4: commit** the five paths explicitly: `git commit -m "Add the front-door prototype harness"`.

### GATE (orchestrator only)

`HAFW_E2E_IMAGE=ghcr.io/home-assistant/home-assistant:2026.10.4 HAFW_E2E_DIR=/tmp/hafw-e2e-door .venv/bin/python scripts/e2e/e2e.py --frontdoor-proto`
and the same with `2026.12.0b3`. Pass = every gate `expect` passes on both images. On failure the orchestrator
records the evidence and asks the user (`AWAITING_USER`); Tasks 3–6 do not start. A harness bug (not a mechanism
failure) is repaired by the builder of Task 2 or a repairer and the gate re-run.

---

## Task 3: `frontdoor.py` — policy, controller, shared recorder

**Files:** create `custom_components/ha_firewall/frontdoor.py`, `tests/test_frontdoor.py`,
`tests/test_frontdoor_contract.py`; modify `hook.py` (extract `record_block`), `threatlists.py` (`door_id`),
`runtime.py` (flag, setting, `door` field), `const.py`; tests in `tests/test_hook.py` and
`tests/test_threatlists.py` only if existing assertions need the extraction (they should not).

**Interfaces produced:**

```python
# const.py
CONF_FRONT_DOOR_COUNTRY = "front_door_country"
DEFAULT_FRONT_DOOR_COUNTRY = False
ISSUE_FRONT_DOOR_UNAVAILABLE = "front_door_unavailable"
SIGNAL_CLOUD_REMOTE_UPDATE = "cloud_remote_update"  # HA cloud's DISPATCHER_REMOTE_UPDATE, pinned by the contract test

# runtime.py
FirewallSettings.front_door_country: bool = False        # build_settings/build_safe_settings: options.get(...) is True
FirewallRuntime.front_door: bool = False                  # switch flag; reset_flags() sets False
FirewallRuntime.door: FrontDoor | None = None             # created by _create_state (Task 4); TYPE_CHECKING import

# threatlists.py
ThreatLists.door_id(self, ip: IPAddress, now: datetime) -> str | None

# hook.py
def record_block(hass, rt, *, rule: str, ip_str: str, country: str | None, method: str, path: str,
                 source: str | None, now: datetime) -> None
# frontdoor.py
SNITUN_AVAILABLE: bool
DOOR_RULES = ("jailed", "ip_ban", "threat_list", "country")
class FrontDoorPolicy(AccessList): ...
class FrontDoor: reconcile() -> None; detach() -> None; unavailable: bool; policy: FrontDoorPolicy | None
def async_reconcile(hass: HomeAssistant) -> None   # @callback: rt.door.reconcile() + Repairs issue
```

- [ ] **Step 1: `record_block` extraction (behaviour-preserving).** Move the block-recording part of
  `firewall_middleware` (block-log write, `stats.record`, event, warning, suppressed line) into:

```python
def record_block(
    hass: HomeAssistant,
    rt: FirewallRuntime,
    *,
    rule: str,
    ip_str: str,
    country: str | None,
    method: str,
    path: str,
    source: str | None,
    now: datetime,
) -> None:
    """Record one block: block log (unthrottled), daily stats, throttled event and log line.

    Shared by the HTTP middleware and the front door. Every argument must already be
    sanitized. Never raises into the caller's decision (the caller has decided already).
    """
    stats = rt.stats
    if rt.log_blocked and (block_log := rt.block_log) is not None:
        block_log.write(format_line(now, rule, ip_str, country, method, path))
    if stats.record(ip_str, country, rule, path or "", now):
        hass.bus.async_fire(
            EVENT_BLOCKED,
            {"ip": ip_str, "country": country, "path": path, "method": method, "rule": rule, "source": source},
        )
        _LOGGER.warning("Blocked %s request from %s (%s) to %s", rule, ip_str, country, path)
        if suppressed := stats.take_suppressed():
            _LOGGER.warning(
                "HA Firewall: %d further blocked requests were not logged "
                "individually (rate limit); see the blocked-today sensor",
                suppressed,
            )
```

  The middleware calls it with `rule=rule.value`, `method=method`, `path=path`, `source=decision.source`. Keep the
  same values and order as today (including `path` possibly `None` in the event). Run `tests/test_hook.py` → all pass
  unchanged. No new test is needed for the extraction itself.

- [ ] **Step 2: `door_id` (TDD).** Test in `tests/test_threatlists.py`:

```python
async def test_door_id_only_door_safe_selected_loaded_fresh(lists, aioclient_mock) -> None:
    aioclient_mock.get(ABUSE_URL, text=_body())
    aioclient_mock.get(BL_URL, text=_body())
    await lists.async_load()
    await _configure(lists, "abuseipdb", "blocklist_de", key=KEY)
    t = dt_util.utcnow()
    await lists.async_refresh(t)
    ip = ip_address(LISTED)
    assert lists.lookup_id(ip) == "abuseipdb"
    assert lists.door_id(ip, t) == "abuseipdb"            # door-safe, fresh
    assert lists.door_id(ip, t + tl.STALE_AFTER + timedelta(seconds=1)) is None  # stale at the door
    lists.set_selection(frozenset({"blocklist_de"}), KEY, 2)
    assert lists.door_id(ip, t) is None                   # blocklist_de is not door-safe
    assert lists.door_id(ip_address("8.8.8.8"), t) is None
```

  Use the module's existing names (`ABUSE_URL`, `KEY`, `LISTED`, `set_selection` signature as in the file). Implement:

```python
    def door_id(self, ip: IPAddress, now: datetime) -> str | None:
        """First selected, loaded, door-safe list holding ip whose last success is fresh (front door)."""
        found = self.index.lookup(ip) & self._mask()
        if not found:
            return None
        for list_id in ids_in(found):
            if not CATALOGUE[list_id].door_safe:
                continue
            ok = self.last_success(list_id)
            if ok is not None and now - ok <= STALE_AFTER:
                return list_id
        return None
```

- [ ] **Step 3: settings and flags (TDD).** In `tests/test_frontdoor.py` (new) start with:

```python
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
```

  (`runtime` fixture: see Step 4.) Implement in `runtime.py` (`front_door_country=options.get(CONF_FRONT_DOOR_COUNTRY) is True`
  in `build_settings`; in `build_safe_settings` inside `try/except Exception` with fallback `False`).

- [ ] **Step 4: the policy (TDD).** Test fixtures in `tests/test_frontdoor.py` build a real `FirewallRuntime` without
  Home Assistant setup:

```python
@pytest.fixture
def runtime(hass) -> FirewallRuntime:
    rt = FirewallRuntime(
        settings=build_settings({CONF_ALLOWED_COUNTRIES: ["NL"]}),
        geoip=MagicMock(loaded=True, lookup=MagicMock(return_value="US")),
        asn_db=MagicMock(loaded=False),
        block_log=MagicMock(),
        jail=Jail(),
        threat=MagicMock(door_id=MagicMock(return_value=None)),
    )
    hass.data[DOMAIN] = rt
    return rt


@pytest.fixture
def entry(hass) -> MockConfigEntry:
    e = MockConfigEntry(domain=DOMAIN, data={}, options={})
    e.add_to_hass(hass)
    return e
```

  (`active(hass)` returns the runtime once an enabled entry exists.) A helper `_door(hass, rt)` returns
  `FrontDoorPolicy(hass)` with `rt.front_door = True`. Tests (each one assertion block):

  1. switch off → `True`; no active entry → `True` (remove the entry).
  2. `0.0.0.0`, `::`, `10.0.0.1`, `192.168.1.5`, `100.64.0.1`, `203.0.113.5` → `True` (non-global/unspecified),
     even when `jail.contains` would say yes (patch `rt.jail.contains` to return True and assert it is not called).
  3. trusted network (`settings.trusted` contains `45.1.0.0/16`) → `True` for `45.1.2.3` even if jailed.
  4. unlocked (`hass.data[UNLOCK_MANAGER_KEY] = MagicMock(is_unlocked=lambda ip: True)`) → `True` even if jailed.
  5. jailed (`rt.tripwire = True`, `rt.jail.contains` → True) → `False`; tripwire off → not jailed-blocked.
  6. HA ban: `hass.http = MagicMock(app={KEY_BAN_MANAGER: MagicMock(ip_bans_lookup={ip_address("45.1.2.3"): object()})})`
     → `False` for `45.1.2.3` and for `IPv6Address("::ffff:45.1.2.3")`; a ban stored as
     `IPv6Address("::ffff:46.4.0.1")` blocks `46.4.0.1`; no ban manager (`app={}`) → no error, `True`.
  7. threat: `rt.threat.door_id` → `"abuseipdb"` → `False`; `rt.threat_lists = False` → `True`; `rt.threat = None` → `True`.
  8. country: `front_door_country` off → `True` for a US address; on + `country_filter` on + geoip loaded + `"US"`
     not allowed → `False`; `"NL"` → `True`; lookup `None` (unknown) → `True`; `country_filter` off → `True`;
     geoip not loaded → `True`; AS allowlisted (`settings.allowed_asns={15169}`, `asn_db.loaded=True`,
     `asn_db.lookup` → `AsnInfo(15169, "Google")`) → `True`.
  9. order: jailed **and** banned **and** listed → the recorded rule is `door:jailed`; banned and listed → `door:ip_ban`.
  10. IPv4-mapped input `::ffff:45.1.2.3` is treated as `45.1.2.3` (jail lookup receives the IPv4 address).
  11. never raises: `rt.jail.contains` raising `RuntimeError` → `True`, one `ERROR` log line
      `"HA Firewall: front-door policy failed"`; a second failure within 60 s logs nothing more (patch
      `time.monotonic`). Recording failure (a `rt.stats.listeners` callback raising) on a jailed address → still
      `False`, log line `"HA Firewall: front-door block recording failed"`, and no pending suppression slot left for
      that address.
  12. recording: a denial calls `record_block` with `rule="door:jailed"`, `method="-"`, `path="-"`,
      `source=None` (and `source="abuseipdb"` for a list denial), `ip_str="45.1.2.3"`, `country="US"`
      (geoip lookup on denial only); assert `hass.bus` event `ha_firewall_blocked` with those keys and that
      `rt.stats.count` increased.
  13. foreign list chaining: `policy.wrapped = AccessList(AccessListAction.BLOCK, {ip_network("46.4.0.1/32")})`
      → `False` for `46.4.0.1` without recording or suppression; for an address it allows → our decision applies;
      a foreign subclass whose `check_policy` raises → treated as "allows": a jailed address is still `False`, an
      unlisted one `True`, log line `"HA Firewall: front-door wrapped policy failed"`, never raises.
  14. identity: two `FrontDoorPolicy(hass)` instances are not equal and both are hashable.

  Implementation (`frontdoor.py`, complete):

```python
"""Front door: the firewall's path-independent rules for Nabu Casa Remote UI connections.

snitun's connector asks `check_policy(ip)` for every new channel before Home
Assistant's TLS handshake. The policy reads the same process-wide state as the
HTTP middleware, with dictionary lookups only, and never raises.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
import logging
import time
from typing import TYPE_CHECKING, Any
import weakref

from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util

from .const import DOMAIN, ISSUE_FRONT_DOOR_UNAVAILABLE
from .hook import record_block
from .rules import IPAddress, _is_trusted, parse_ip, sanitize
from .runtime import active
from .unlock import UNLOCK_MANAGER_KEY

if TYPE_CHECKING:
    from .runtime import FirewallRuntime

try:
    from snitun.client.access_list import AccessList

    SNITUN_AVAILABLE = True
except ImportError:  # core install without the cloud requirements
    SNITUN_AVAILABLE = False

    @dataclass(slots=True)
    class AccessList:  # type: ignore[no-redef]
        """Stand-in so the module imports; never installed."""

        def check_policy(self, ip_address: Any) -> bool:
            return True


_LOGGER = logging.getLogger(__name__)
SNITUN_LOGGER = "snitun.client.connector"
_SNITUN_BLOCK_MSG = "Block request from %s per policy"
DOOR_RULES = ("jailed", "ip_ban", "threat_list", "country")
_ERROR_INTERVAL = 60.0  # seconds between two "policy failed" log lines
_MAX_SUPPRESSED = 1024


def _ban_hit(hass: HomeAssistant, ip: IPAddress) -> bool:
    """HA's native ban list, read per call (the manager may be absent)."""
    http = getattr(hass, "http", None)
    app = getattr(http, "app", None)
    if app is None:
        return False
    manager = app.get(KEY_BAN_MANAGER)
    lookup = getattr(manager, "ip_bans_lookup", None)
    if not lookup:
        return False
    if ip in lookup:
        return True
    return isinstance(ip, IPv4Address) and IPv6Address(f"::ffff:{ip}") in lookup


class _OwnDenials(logging.Filter):
    """Drop snitun's warning only for denials our policy made: one slot per address (spec §4)."""

    def __init__(self) -> None:
        super().__init__()
        self.pending: dict[str, None] = {}  # insertion-ordered set, bounded

    def note(self, ip: str) -> None:
        if ip not in self.pending and len(self.pending) >= _MAX_SUPPRESSED:
            self.pending.pop(next(iter(self.pending)))
        self.pending[ip] = None

    def forget(self, ip: str) -> None:
        self.pending.pop(ip, None)

    def filter(self, record: logging.LogRecord) -> bool:
        if record.msg != _SNITUN_BLOCK_MSG or not record.args:
            return True
        key = str(record.args[0] if isinstance(record.args, tuple) else record.args)
        if key not in self.pending:
            return True
        del self.pending[key]
        return False


class FrontDoorPolicy(AccessList):
    """snitun access policy backed by the firewall state; wraps a foreign list."""

    # Identity semantics (the dataclass base would compare field values and be unhashable).
    __eq__ = object.__eq__
    __hash__ = object.__hash__

    def __init__(self, hass: HomeAssistant, denials: _OwnDenials | None = None) -> None:
        super().__init__()
        self._hass = hass
        self.wrapped: AccessList | None = None
        self.denials = denials or _OwnDenials()
        self._last_error = -_ERROR_INTERVAL

    def _log_failure(self, what: str) -> None:
        now = time.monotonic()
        if now - self._last_error >= _ERROR_INTERVAL:
            self._last_error = now
            _LOGGER.exception("HA Firewall: front-door %s failed", what)

    def check_policy(self, ip_address: Any) -> bool:
        """True = let snitun continue to Home Assistant's TLS upgrade. Never raises."""
        wrapped = self.wrapped
        if wrapped is not None:
            try:
                if not wrapped.check_policy(ip_address):
                    return False  # the foreign list's own denial: not recorded, not suppressed
            except Exception:  # noqa: BLE001 - a broken foreign list counts as "allows"
                self._log_failure("wrapped policy")
        try:
            rule, source = self._decide(ip_address)
        except Exception:  # noqa: BLE001 - fail open: the HTTP layers still apply
            self._log_failure("policy")
            return True
        if rule is None:
            return True
        try:
            self._record(ip_address, rule, source)
        except Exception:  # noqa: BLE001 - a decided denial stays a denial
            self.denials.forget(str(ip_address))
            self._log_failure("block recording")
        return False

    def _decide(self, raw: Any) -> tuple[str | None, str | None]:
        hass = self._hass
        found = active(hass)
        if found is None:
            return None, None
        rt: FirewallRuntime = found[0]
        if not rt.front_door:
            return None, None
        ip = parse_ip(str(raw))
        if ip is None or not ip.is_global:
            return None, None
        s = rt.settings
        if _is_trusted(ip, s.trusted):
            return None, None
        mgr = hass.data.get(UNLOCK_MANAGER_KEY)
        if mgr is not None and mgr.is_unlocked(ip):
            return None, None
        if rt.tripwire and rt.jail.contains(ip):
            return "jailed", None
        if _ban_hit(hass, ip):
            return "ip_ban", None
        if rt.threat_lists and rt.threat is not None:
            list_id = rt.threat.door_id(ip, dt_util.utcnow())
            if list_id is not None:
                return "threat_list", list_id
        if s.front_door_country and rt.country_filter and rt.geoip.loaded:
            country = rt.geoip.lookup(ip)
            if country is not None and country.upper() not in s.allowed_countries:
                if s.allowed_asns and rt.asn_db.loaded:
                    asn = rt.asn_db.lookup(ip)
                    if asn is not None and asn.number in s.allowed_asns:
                        return None, None
                return "country", None
        return None, None

    def _record(self, raw: Any, rule: str, source: str | None) -> None:
        found = active(self._hass)
        if found is None:
            return
        rt = found[0]
        ip = parse_ip(str(raw))
        country = rt.geoip.lookup(ip) if ip is not None and rt.geoip.loaded else None
        self.denials.note(str(raw))
        record_block(
            self._hass,
            rt,
            rule=f"door:{rule}",
            ip_str=sanitize(ip, 64) or "unknown",
            country=sanitize(country.upper() if country else None, 8),
            method="-",
            path="-",
            source=source,
            now=dt_util.utcnow(),
        )


class FrontDoor:
    """Process-wide attach/detach of the policy on Remote UI's snitun connector.

    One `FrontDoorPolicy` per attachment, each wrapping the list that connector had,
    so a connector replacement never moves one connector's foreign list onto another.
    """

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self.denials = _OwnDenials()  # shared by every policy this controller creates
        self.policy: FrontDoorPolicy | None = (
            FrontDoorPolicy(hass, self.denials) if SNITUN_AVAILABLE else None
        )  # the policy on the owned connector (or the not-yet-installed initial one)
        self._owned: weakref.ref[Any] | None = None
        self.unavailable = False
        self._filter_installed = False

    def _connector(self) -> tuple[bool, Any]:
        """(shape_ok, connector or None). shape_ok False = unexpected attribute layout."""
        cloud = self._hass.data.get("cloud")
        if cloud is None:
            return True, None  # cloud integration not loaded
        if not hasattr(cloud, "remote"):
            return False, None
        remote = cloud.remote
        if not hasattr(remote, "_snitun"):
            return False, None  # the private attribute most likely to change
        snitun = remote._snitun  # noqa: SLF001
        if snitun is None:
            return True, None  # backend not loaded
        if not hasattr(snitun, "_connector"):
            return False, None
        connector = snitun._connector  # noqa: SLF001 - documented private hook (DESIGN.md)
        if connector is None:
            return True, None
        if not hasattr(connector, "_access_list"):
            return False, None
        return True, connector

    def reconcile(self) -> None:
        """Install a policy on the current connector when the switch is on. Never raises."""
        if self.policy is None:  # snitun not importable
            self.unavailable = False
            return
        connector: Any = None
        staged: FrontDoorPolicy | None = None
        try:
            found = active(self._hass)
            if found is None or not found[0].front_door:
                return
            shape_ok, connector = self._connector()
            if not shape_ok:
                self.unavailable = True
                return
            self.unavailable = False
            if connector is None:
                return
            current = connector._access_list  # noqa: SLF001
            owned = self._owned() if self._owned is not None else None
            if current is self.policy:
                self._owned = weakref.ref(connector)
                return
            if isinstance(current, FrontDoorPolicy):
                current = current.wrapped  # a stale policy of ours: never wrap it twice
            if current is not None and not isinstance(current, AccessList):
                self.unavailable = True
                return
            ref = weakref.ref(connector)  # every fallible step before the first mutation
            self._install_filter()
            staged = FrontDoorPolicy(self._hass, self.denials)
            staged.wrapped = current
            connector._access_list = staged  # noqa: SLF001
            # Commit: release the previous connector only if it still holds our policy.
            previous = self.policy
            if (
                owned is not None
                and owned is not connector
                and getattr(owned, "_access_list", None) is previous
            ):
                owned._access_list = previous.wrapped  # noqa: SLF001
            self.policy = staged
            self._owned = ref
        except Exception:  # noqa: BLE001 - never break setup or the signal
            self.unavailable = True
            _LOGGER.exception("HA Firewall: attaching the front door failed")
            # Roll back only what this attempt changed.
            if staged is not None and getattr(connector, "_access_list", None) is staged:
                connector._access_list = staged.wrapped  # noqa: SLF001

    def detach(self) -> None:
        """Restore the wrapped (foreign) list on the owned connector. Idempotent."""
        policy = self.policy
        owned = self._owned() if self._owned is not None else None
        self._owned = None
        if policy is not None and owned is not None and getattr(owned, "_access_list", None) is policy:
            owned._access_list = policy.wrapped  # noqa: SLF001
        self._remove_filter()
        self.unavailable = False

    def _install_filter(self) -> None:
        if not self._filter_installed:
            logging.getLogger(SNITUN_LOGGER).addFilter(self.denials)
            self._filter_installed = True

    def _remove_filter(self) -> None:
        if self._filter_installed:
            logging.getLogger(SNITUN_LOGGER).removeFilter(self.denials)
            self.denials.pending.clear()
            self._filter_installed = False


@callback
def async_reconcile(hass: HomeAssistant) -> None:
    """Reconcile the front door and its Repairs issue (setup, signal, switch)."""
    rt: FirewallRuntime | None = hass.data.get(DOMAIN)
    if rt is None or rt.door is None or active(hass) is None:
        return
    rt.door.reconcile()
    if rt.door.unavailable and rt.front_door:
        ir.async_create_issue(
            hass,
            DOMAIN,
            ISSUE_FRONT_DOOR_UNAVAILABLE,
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_FRONT_DOOR_UNAVAILABLE,
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_FRONT_DOOR_UNAVAILABLE)
```

  If `FrontDoorPolicy.__init__` cannot call `super().__init__()` without arguments on the installed `AccessList`
  (check: both fields have defaults), pass the defaults explicitly. Verify `rules._is_trusted` still exists; if a
  public alias is preferred, add `is_trusted = _is_trusted` in `rules.py` **only** if `rules.py` is otherwise
  untouched — prefer importing the private name (it is module-internal API of the same package).

- [ ] **Step 5: controller tests** in `tests/test_frontdoor.py` with a fake cloud whose connector is a **real**
  `TransportConnector(MagicMock(), MagicMock())` (weak-referenceable; `types.SimpleNamespace` is not and must not be
  used for the connector): `hass.data["cloud"] = SimpleNamespace(remote=SimpleNamespace(_snitun=SimpleNamespace(_connector=connector)))`.
  A helper `_fake_cloud(hass, connector)` builds it; Task 4 reuses the same helper (move it to `tests/conftest.py`):
  1. switch on → `reconcile()` installs `rt.door.policy` (`connector._access_list is rt.door.policy`,
     `rt.door.policy.wrapped is None`); reconcile twice → same policy object, filter added once
     (`logging.getLogger(SNITUN_LOGGER).filters.count(rt.door.denials) == 1`).
  2. switch off → nothing installed.
  3. foreign `AccessList(AccessListAction.BLOCK)` present → wrapped; `detach()` restores exactly that object and removes the filter.
  4. connector replacement keeps every connector's own list (plan-review re-review PA2-B1): connector A holds a
     foreign `fa = AccessList(AccessListAction.BLOCK, {ip_network("46.4.0.1/32")})`; reconcile → A holds a
     `FrontDoorPolicy` `pa` with `pa.wrapped is fa`. Replace with connector B holding foreign `fb` (another BLOCK list)
     and reconcile → B holds a **new** policy `pb` (`pb is not pa`, `pb.wrapped is fb`, `rt.door.policy is pb`) and A
     is restored to exactly `fa` (`A._access_list is fa`). Failed replacement: from the state "A holds `pa`", switch to
     connector C and patch `frontdoor.FrontDoorPolicy` construction to raise → C's `_access_list` unchanged, A still
     holds `pa` with `pa.wrapped is fa`, `unavailable` True; `fa.check_policy(ip_address("46.4.0.1"))` decisions on A
     unchanged. A third party replaces B's list after attach (`B._access_list = other`) → `detach()` leaves `other`
     in place. Final `detach()` after a successful replacement restores B to exactly `fb`. A stale `FrontDoorPolicy` of
     ours found on a connector is unwrapped, never wrapped twice (the new policy's `wrapped` is the stale one's
     `wrapped`).
  5. `_snitun = None` / no `"cloud"` key → nothing, `unavailable` False.
  6. `hass.data["cloud"]` without `remote`, `remote` without `_snitun`, `_snitun` without `_connector`, a
     connector object without `_access_list` (a plain `object()` subclass instance), or `_access_list = "x"` →
     `unavailable` True; `async_reconcile` creates the Repairs issue `front_door_unavailable` only while the switch is
     on, and deletes it when the shape is fine again.
  7. `SNITUN_AVAILABLE = False` (patch `frontdoor.SNITUN_AVAILABLE` and construct `FrontDoor`) → `policy is None`,
     reconcile does nothing, no issue.
  8. log filter: with the policy installed, a denial for `45.1.2.3` followed by
     `logging.getLogger(SNITUN_LOGGER).warning("Block request from %s per policy", ip_address("45.1.2.3"))` emits
     nothing (caplog), a second identical warning **is** emitted (one-shot), and a warning for another address
     is emitted.
  9. attach failure after a partial step (patch `FrontDoor._install_filter` to raise) → the connector's
     `_access_list` is unchanged (still the previous value), `unavailable` True, no exception.

- [ ] **Step 6: behavioural contract test** `tests/test_frontdoor_contract.py` (runs on both venvs). Do **not**
  import `homeassistant.components.cloud.*`: its package `__init__` pulls in `alexa` → `camera` → `turbojpeg`/`numpy`,
  which are not installed in either test venv (collection error). Pin the signal by reading the source text instead.

```python
"""Contract with the installed snitun/hass-nabucasa/HA cloud (private attributes, signal name)."""

from __future__ import annotations

import importlib.util
import inspect
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from hass_nabucasa import remote as nabucasa_remote
from snitun.client.access_list import AccessList
from snitun.client.connector import TransportConnector
from snitun.utils.aiohttp_client import SniTunClientAioHttp

from custom_components.ha_firewall.const import SIGNAL_CLOUD_REMOTE_UPDATE
from custom_components.ha_firewall.frontdoor import SNITUN_AVAILABLE, FrontDoorPolicy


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
```

  If the exact source strings differ on one venv (check both: `.venv` HA 2026.11.3, `.venv-2026.12b` HA 2026.12.0b3),
  assert the smallest stable fragments that still pin (a) the literal `"cloud_remote_update"` bound to
  `DISPATCHER_REMOTE_UPDATE` and (b) that `remote_*` dispatcher messages are forwarded with it; report what you chose.

  Add two more tests to the same file:

  - `test_front_door_policy_in_a_real_connector(hass, ...)`: using the `runtime`/`entry` fixtures (move them and
    `_fake_cloud` to `tests/conftest.py`), jail `45.1.2.3` (`rt.jail.hit(...)` twice or a direct entry as
    `tests/test_jail.py` does), turn `rt.front_door` and `rt.tripwire` on, attach through `FrontDoor(hass).reconcile()`
    on a real `TransportConnector(factory, MagicMock())` held by `_fake_cloud`, `await connector.handler(multiplexer, channel)`,
    and assert `factory.assert_not_called()`, `delete_channel` called once, and `"Block request from"` not in
    `caplog.text`.
  - `test_remote_ui_load_backend_leaves_an_unset_access_list(hass)`: runs the real
    `nabucasa_remote.RemoteUI.load_backend()` (spec §4: "the RemoteUI attach path … covered by tests with stubbed
    registration/certificate parts"). Build `cloud = MagicMock()` with `cloud.instance.register = AsyncMock(return_value={"domain": "x.ui.nabu.casa", "email": "a@b.c", "server": "s.example"})`,
    `cloud.client.aiohttp_runner = MagicMock(server=MagicMock())`, `cloud.client.remote_autostart = False`; create
    `ui = nabucasa_remote.RemoteUI(cloud)` and patch on the instance/class: `_fetch_ping_results` (AsyncMock → None),
    `_generate_acme_handler` (returns a MagicMock acme with `load_certificate=AsyncMock()`, `certificate_available=True`,
    `common_name="x.ui.nabu.casa"`, `alternative_names=[]`, a far-future `expire_date`), `_should_renew_certificates`
    (→ False, if present), `_create_context` (AsyncMock → MagicMock), plus any other private helper `load_backend`
    awaits before line ~421 that would touch network or disk (list each one you patch in the report; never patch
    `SniTunClientAioHttp` or `start`). Record the state inside the `cloud.client.dispatcher_message` side effect:
    on `"remote_backend_up"` assert `isinstance(ui._snitun._connector, TransportConnector)` and
    `ui._snitun._connector._access_list is None`. After `await ui.load_backend()` (returns True) assert the side effect
    ran; then `await ui.close_backend()` and assert `ui._snitun is None`. If `RemoteUI.__init__` needs more of the
    cloud mock, extend the mock, not the code under test. This test must pass on both venvs (hass-nabucasa 2.8.1 and
    2.9.0).

- [ ] **Step 7:** run `tests/test_frontdoor.py tests/test_frontdoor_contract.py tests/test_hook.py tests/test_threatlists.py`,
  then the full suite, then the contract test on `.venv-2026.12b` (commands under Global Constraints). All pass.
- [ ] **Step 8: commit** the owned files explicitly: `git commit -m "Add the front-door policy and share block recording"`.

---

## Task 4: wiring — switch, option, signal, Repairs, strings

**Files:** modify `__init__.py`, `switch.py`, `config_flow.py`, `strings.json`, `translations/en.json`,
`translations/nl.json`; tests in `tests/test_init.py`, `tests/test_config_flow.py`, `tests/test_frontdoor.py`
(integration-level additions), `tests/test_translations.py` only if it enumerates keys.

**Interfaces consumed:** everything Task 3 produced. **Produced:** entity `switch.ha_firewall_front_door` (name
  "Front door" / "Voordeur": with `_attr_has_entity_name = True` the entity id derives from the translated name, see
  `switch.ha_firewall_log_blocked_requests`)
(unique id `<entry_id>_front_door`, translation key `front_door`, icon `mdi:door-closed-lock`), option
`front_door_country` in the **settings** step, Repairs translation `front_door_unavailable`.

- [ ] **Step 1: tests first** (`tests/test_init.py`, using the file's existing setup helpers):
  1. After setup, `rt.door` is a `FrontDoor`, `rt.front_door` is False, and a fake cloud connector has
     `_access_list is None` (switch off).
  2. Turn `switch.ha_firewall_front_door` on (admin service call) → the fake connector's `_access_list` is
     `rt.door.policy`; off → policy stays installed but `check_policy(ip_address("8.8.8.8"))` is True even for a
     jailed address.
  3. `async_dispatcher_send(hass, "cloud_remote_update", {"x": 1})` after replacing the fake connector → policy on
     the new connector (switch on).
  4. Disable the entry (end of lifetime) → `detach()` ran: the connector's `_access_list` is back to the foreign
     value it had before attach (seed it with a foreign `AccessList(AccessListAction.BLOCK)`), switch flag False, Repairs issue
     `front_door_unavailable` deleted. Reload (not disable) → policy stays attached and enforcing.
  5. Unexpected shape (`_access_list = "x"`) with the switch on → Repairs issue present; fixed shape + signal →
     issue gone.
  6. The front-door switch restores its last state (`mock_restore_cache`) like the other switches, is unavailable
     without the hook, and rejects non-admin users (copy the pattern of the existing tripwire switch tests).
  7. Exactly one dispatcher listener for `cloud_remote_update` per process: set up, reload twice, then count
     `len(hass.data[DATA_DISPATCHER].get("cloud_remote_update", {}))` (or the HA 2026.11 structure used by
     `async_dispatcher_connect`; assert it is 1).
  `tests/test_config_flow.py`: the settings step shows `front_door_country` (default False) and saves a bool; the
  two whole-dict option assertions at `tests/test_config_flow.py:156` and `:256` gain `CONF_FRONT_DOOR_COUNTRY: False`
  (the user step shares the schema); every other existing test keeps passing; `tests/test_frontdoor.py`: `settings.front_door_country` changes apply in
  place via the options listener (country denial at the door appears without reload).
- [ ] **Step 2: implement.**
  - `__init__.py`: in `_create_state` create `door=FrontDoor(hass)` in the `FirewallRuntime(...)` call; register
    `async_dispatcher_connect(hass, SIGNAL_CLOUD_REMOTE_UPDATE, _cloud_remote_update)` where

```python
    @callback
    def _cloud_remote_update(_data: Any) -> None:
        async_reconcile(hass)
```

    (no import of `homeassistant.components.cloud`). In `async_setup_entry`, after `entry.runtime_data = rt` and
    before platforms are forwarded, call `async_reconcile(hass)`. In the options listener `_entry_changed`, after the
    settings swap, call `async_reconcile(hass)` (settings changes never need a re-attach, but a no-op reconcile is
    cheap and keeps one code path). In `end_lifetime`, after `rt.reset_flags()`, call `rt.door.detach()` if
    `rt.door is not None`. Add `ISSUE_FRONT_DOOR_UNAVAILABLE` to `_LIFETIME_ISSUES`.
  - `switch.py`: add `FrontDoorSwitch(FirewallSwitch)` whose `_set` calls `super()._set(value)` and then
    `async_reconcile(self.hass)` (only when attached and active, like `BlockLogSwitch`); register
    `FrontDoorSwitch(entry, runtime, "front_door", "front_door", "mdi:door-closed-lock")` after the threat-lists switch.
  - `config_flow.py`: `_settings_schema` gains
    `probatio.Required(CONF_FRONT_DOOR_COUNTRY, default=bool(defaults.get(CONF_FRONT_DOOR_COUNTRY, DEFAULT_FRONT_DOOR_COUNTRY))): BooleanSelector()`
    (import `BooleanSelector` from `homeassistant.helpers.selector`); `_validate_settings` copies it as
    `user_input.get(CONF_FRONT_DOOR_COUNTRY) is True`. The **user** (initial config) step shares the schema; the e2e
    payload (no `front_door_country`) stays valid because the field has a default.
  - Strings (`strings.json`, identical copy to `translations/en.json`):
    - `entity.switch.front_door.name`: `"Front door"`
    - `options.step.settings.data.front_door_country`: `"Apply the country filter at the Nabu Casa front door"`
    - `options.step.settings.data_description.front_door_country`: `"Blocks Remote UI connections from countries that are not allowed before Home Assistant's TLS handshake. Warning: from abroad the unlock page is then unreachable over Nabu Casa; use a direct connection or another network."`
    - `issues.front_door_unavailable.title`: `"Front door could not attach"`
    - `issues.front_door_unavailable.description`: `"The Nabu Casa Remote UI connection has an unexpected internal structure (probably after a Home Assistant Cloud update), so the front door is not active. The firewall still protects every HTTP request. Turn the front door switch off to dismiss this, and check for an HA Firewall update."`
    - The config-flow `user` step shares `_settings_schema`/`_validate_settings` (`config_flow.py:119-120, 364-378`):
      add the same `data`/`data_description` keys under `config.step.user` too (en and nl).
    `translations/nl.json` (same keys): `"Voordeur"`;
    `"Landenfilter ook toepassen bij de Nabu Casa-voordeur"`;
    `"Blokkeert Remote UI-verbindingen uit niet-toegestane landen vóór de TLS-handshake van Home Assistant. Let op: vanuit het buitenland is de ontgrendelpagina dan niet bereikbaar via Nabu Casa; gebruik een directe verbinding of een ander netwerk."`;
    `"Voordeur kon niet koppelen"`;
    `"De Remote UI-verbinding van Nabu Casa heeft een onverwachte interne structuur (waarschijnlijk na een update van Home Assistant Cloud), dus de voordeur is niet actief. De firewall beschermt nog steeds elk HTTP-verzoek. Zet de voordeurschakelaar uit om deze melding te sluiten en kijk of er een update van HA Firewall is."`
- [ ] **Step 3:** run the touched test modules, then the full suite and `tests/test_translations.py`; then
  `cmp custom_components/ha_firewall/strings.json custom_components/ha_firewall/translations/en.json`.
- [ ] **Step 4: commit** the owned files explicitly: `git commit -m "Wire the front door into setup, switches, options and Repairs"`.

---

## Task 5: e2e front-door stage with the real policy

**Files:** `scripts/e2e/e2e.py`, `scripts/e2e/frontdoor/**` (only if the harness needs a fix). Builders do not run
Docker; `py_compile` only.

- [ ] **Step 1:** make the internal network, snitun container and `hafw_proto` component part of **every** e2e run
  (not only `--frontdoor-proto`), and add `frontdoor_stage(...)` to the normal flow right after the tripwire/jail
  stage and before the threat-list stage:
  1. `setup` with `mode: "real"` → expect `ok`; then `stats` → expect `policy == "NoneType"` while the
     `front_door` switch is off (nothing installed).
  2. Turn on `switch.ha_firewall_front_door` → `stats` → expect `policy == "FrontDoorPolicy"`.
  3. Allowed NL address through snitun (`tls_client.py … <nl_ip> …/api/hafw_proto/whoami`) → `tls` true, 200,
     `remote == nl_ip`.
  4. Jail a fresh global NL-or-any address `jail_ip` (pick a second NL address from the candidate list; fall back
     to `us_ip2` with the country filter irrelevant because jailing happens on the direct path): tripwire on, two
     tripwire hits via `client(..., xff=jail_ip)`, then through snitun → `tls` false; `stats.factory_calls` unchanged
     by that attempt; the blocked-today sensor's `last_rule` becomes `door:jailed` (wait 11 s like the list stage);
     the HA log has **no** `"Block request from"` line for `jail_ip` (our denial is suppressed).
  5. Latency: `stats?probe=<nl_ip>` → `latency_us` < 500, logged.
  6. `recreate` → new `connector_id`; `stats` → `policy == "FrontDoorPolicy"` again (reinstalled by the
     `cloud_remote_update` listener); jailed address still closed, NL still 200.
  7. Turn the front door off → jailed address through snitun gets TLS and an HTTP answer (403 from the HTTP jail
     row — the door no longer stops it before TLS).
  8. `jail_release` for `jail_ip`, tripwire off, front door left off.
- [ ] **Step 2:** `--frontdoor-proto` keeps working (gate only). `py_compile` all changed files. Do not run pytest
  (nothing it imports changed).
- [ ] **Step 3: commit** `git commit -m "Exercise the front door end to end through a real snitun server"`.

The orchestrator then runs the full e2e on 2026.10.4 and 2026.12.0b3 (at most two runs with the AbuseIPDB key on
2026-12-13; further runs without it).

---

## Task 6: documentation

**Files:** `README.md`, `AGENTS.md` (committed); `docs/DESIGN.md`, `docs/TESTING.md` (edited, **not** staged — they
carry earlier uncommitted user changes; never revert or reformat those).

- [ ] README: feature list gains the front door (switch default off, what it checks, Nabu Casa only); option
  `front_door_country` with the abroad warning; the recovery table gets the front-door column exactly as spec §6:

  | Blocked by | Direct connection | Nabu Casa | Way out |
  |---|---|---|---|
  | Jail | 403, unlock URL reachable | blocked before TLS | unlock (releases), or other network + `jail_release` |
  | Threat list | 403, unlock URL reachable | blocked if door-safe | unlock, or other network |
  | Country | 403, unlock URL reachable | blocked if `front_door_country` | unlock (direct), or other network |
  | HA native ban | blocked by HA before the firewall, also the unlock URL | blocked | edit `ip_bans.yaml` locally + restart |

  plus: only AbuseIPDB is door-safe; a list older than 3 days is not used at the door; Repairs
  `front_door_unavailable`; door blocks appear as `door:<rule>` in the sensor, events and block log.
- [ ] AGENTS.md: module list gains `frontdoor.py` (one paragraph like the others: `FrontDoorPolicy`, `FrontDoor`,
  `async_reconcile`, private snitun attributes guarded by `tests/test_frontdoor_contract.py`), `hook.py` gains
  `record_block`, `threatlists.py` gains `door_id`, switches become seven, `scripts/e2e/frontdoor/` described.
- [ ] DESIGN.md: a "Front door" section (mechanism with the verified line references from this plan, order 1–9,
  attach/detach/reconcile, log filter, the private-attribute risk and the contract test, fail-open choices,
  interpretations 1–5); TESTING.md: the prototype harness, the internal network, `--frontdoor-proto`, the new
  stage, the contract test on both venvs.
- [ ] Commit only `README.md` and `AGENTS.md`: `git commit -m "Document the front door"`.

---

## Spec coverage

| Spec item | Task |
|---|---|
| §4 mechanism (attribute path, signal, connector check before TLS) | 2 (gate), 3 (contract test) |
| §4 policy: subclass, wraps foreign list, order 1–9, never raises, rate-limited error log | 3 |
| §4 recording via shared recorder `door:<rule>`, throttle; one-shot snitun log suppression | 3, 5 |
| §4 attach/detach: one listener on literal signal, reconcile on setup/signal/switch, owned connector, Repairs, detach in `end_lifetime` | 3, 4 |
| §4 live prototype gate (denied never reaches TLS, PROXY address as `request.remote`, XFF ignored, latency, re-creation) | 2, GATE |
| §5 switch `front_door` default off + reset_flags; option `front_door_country` + warning; Repairs id; strings en/nl | 3, 4 |
| §6 recovery table front-door column | 6 |
| §7 `test_frontdoor.py` list; contract test on both venvs; e2e prototype stage | 3, 4, 5 |
| §8 README/DESIGN/AGENTS/TESTING | 6 |
| phase-2 verifier R1 (Retry-After overflow), R2 (raw-file OSError) | 1 |

## Verification plan (orchestrator and verifier)

- Integrated revision: `feat/jail` HEAD after Task 6, plus the unstaged DESIGN/TESTING edits. Workspace
  `/workspace/ha-firewall`, serial execution (one pytest run at a time; the verifier is the only agent running).
- Commands: full suite on `.venv` twice (determinism), full suite on `.venv-2026.12b` once, contract test on both,
  `cmp strings.json translations/en.json`, `git diff ccbf27d..HEAD --stat`, credential scan
  (`git log -p ccbf27d..HEAD | grep -c -F -f ~/.config/hafw/abuseipdb.key`, run by the orchestrator only, reporting the count; the key is never on a command line).
- e2e (orchestrator, Docker, serial): full run on 2026.10.4 and 2026.12.0b3; logs in the run's `reports/e2e/`.

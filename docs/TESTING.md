# Testing HA Firewall

## Unit and integration tests

```bash
uv venv --python 3.14 .venv
uv pip install --python .venv/bin/python -r requirements_test.txt
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q
```

240 tests (`pytest-homeassistant` 2026.11.3 → Home Assistant 2026.11.3, aiohttp
3.14.5; also green on 2026.12.0b2). Tests never touch the network.

`pytest-homeassistant` is Home Assistant's own test package and is versioned like
Home Assistant: to test against another release, install
`pytest-homeassistant==<version>`. The older `pytest-homeassistant-custom-component`
stopped at 2026.10.4 and cannot load Home Assistant 2026.11 or newer.

| File | Covers |
|---|---|
| `tests/test_rules.py` | decision order, IP parsing, login/unlock path classification, dry-run `check`, forwarded-chain rule (`resolve_client`), `sanitize` |
| `tests/test_hook.py` | middleware install (both timings), effective order vs. HA's forwarded/ban middleware, order self-check (incl. a deliberately wrong order failing closed), private hop after a public address, cache-clear regression on a warmed route, block responses, throttled events, global emission budget, path sanitizing |
| `tests/test_unlock.py` | TOTP verification and replay, limiters (per source incl. IPv6 /64, soft/hard global, alert), concurrent-burst TOCTOU regression, view responses/headers (GET rate limit, wrong id not counted / no ban poisoning), confirmed write and failure paths, record validation, native ban accounting (incl. Supervisor IP, both IPv4 spellings), log hygiene, cancellation, retirement, clamped durations, monotonic expiry, notification failure |
| `tests/test_geoip.py` | load/download/fallback month (no re-download of an installed fallback month), rejection cases (corrupt, wrong type, missing sentinel, size limits, truncated gzip), cache swap, meta retry |
| `tests/test_config_flow.py` | user/TOTP flow, options (in place, clamped minutes), reset of the unlock secret, connection check (incl. over the real REST flow with `X-Forwarded-For`, and a spoofed private hop) |
| `tests/test_init.py` | setup/unload/reload/disable/remove lifecycle (GeoIP reader kept on reload, fail-safe setup on invalid options, migration), switches (admin-only, unavailable without hook), sensor restore/flush, Repairs issues (hook install and order), reset revoking before acknowledging and recovering a corrupt record, end-to-end inside the HA test harness |

### Test-harness pitfalls (learned while building)

- `pyproject.toml` sets `addopts = "-p no:respx"`: Home Assistant aliases `httpx`
  to `httpx2` on import and fails if respx's pytest plugin imported `httpx` first.
  Whether that happens depends on entry-point load order, so without the option
  the suite can break in one venv and work in another.
- Custom integrations are enabled by default in `pytest-homeassistant`; no
  `enable_custom_integrations` wrapper fixture is needed.
- `tests/conftest.py` overrides `hass_config_dir` with `hass_tmp_config_dir`;
  without it HA writes (`ip_bans.yaml`, `.storage/*`) land in the plugin's
  `testing_config` inside `.venv` and leak between runs.
- Simulate foreign clients only through HA's real forwarded handling
  (`use_x_forwarded_for: true`, `trusted_proxies: [127.0.0.1]`,
  `X-Forwarded-For`), never by patching `request.remote` — otherwise middleware
  order is not really tested.
- `pyotp.TOTP.at(int)` goes through naive local time and can mismatch under the
  test timezone; use `unlock.verify_totp(...)` / `generate_otp(int(t // 30))`.
- Under the `freezer` fixture `asyncio.sleep(>0)` hangs, and a large
  `freezer.tick` can fire HA's http config auto-revert timer — use
  `freezer.move_to` or patch `dt_util.utcnow`.
- `hass.async_block_till_done()` waits for the manager-owned unlock task; with a
  paused write, release it first.
- Concurrency regressions must force the interleaving: an HTTP burst through the
  test client is often processed request by request. `test_concurrent_burst_respects_limit`
  holds the manager lock, spins `asyncio.sleep(0)` until all requests wait on it,
  then releases (it fails against the pre-fix code with 50 × 403).
- HA's `security_filter` middleware rejects CR/LF/TAB in the path with 400 before
  the firewall runs; test log sanitizing with other controls (ESC, VT, U+2028).
- A switch service call with `Context(user_id=...)` of a `MockUser` in
  `GROUP_ID_USER` passes HA's entity permission check and reaches the switch's own
  admin check; a read-only user is already rejected by HA.
- MMDB fixtures: `mmdb_writer.MMDBWriter(ip_version=4, database_type=...)` +
  `insert_network(netaddr.IPSet([cidr]), {"country": {"iso_code": ...}})`.

## End-to-end test in a real Home Assistant container

`scripts/e2e/e2e.py` starts `ghcr.io/home-assistant/home-assistant:2026.10.4` with
the integration, performs onboarding, adds the integration through the REST config
flow (including TOTP enrollment), lets it download the real DB-IP database, and
checks 34 behaviours:

- NL client: `refresh_token` grant → 200 and authenticated `/api/` → 200, but
  `/auth/login_flow` → 403 JSON and `/auth/authorize` → 403 HTML;
- US client: `/api/` and `/` → 403;
- local client (no `X-Forwarded-For`): login flow → 200 form;
- unlock: form served, valid code unlocks, replay → 403, wrong id → 404, unlocked
  client can use the API and the login flow;
- switch: country filter off → US allowed (login lock still blocks), on → blocked;
- sensor counts blocks; HA log contains no unlock id or TOTP secret.

```bash
.venv/bin/python scripts/e2e/e2e.py          # cleans up containers afterwards
.venv/bin/python scripts/e2e/e2e.py --keep   # keep containers for inspection
```

Requirements and notes:

- `docker` CLI with access to a daemon; network access for the images and for the
  DB-IP download made by HA inside the container. Working dir: `$HAFW_E2E_DIR`
  (default `/tmp/hafw-e2e`).
- It creates network `hafw-e2e` (`10.231.77.0/24`), containers `hafw-e2e-ha`
  (`10.231.77.10`) and `hafw-e2e-client` (`10.231.77.20`). The subnet must be
  **private** (the client without `X-Forwarded-For` must count as local) and must
  not overlap existing Docker networks — change it in the script if needed.
- All requests are made from the client container and the config is copied with
  `docker cp`, so it also works when the Docker daemon is remote (e.g. a mounted
  socket from another host/container, where `127.0.0.1` port publishing and bind
  mounts would refer to the daemon's host).
- `trusted_proxies` is the client container's IP; foreign visitors are simulated
  with `X-Forwarded-For`. Nabu Casa Remote UI and a physical Companion app are not
  exercised.
- The test user's password and all tokens/secrets are random per run and redacted
  from the printed log.

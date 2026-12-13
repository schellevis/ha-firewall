# Testing HA Firewall

## Unit and integration tests

```bash
uv venv --python 3.14 .venv
uv pip install --python .venv/bin/python -r requirements_test.txt
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q
```

534 tests (`pytest-homeassistant` 2026.11.3 → Home Assistant 2026.11.3, aiohttp
3.14.5). Tests never touch the network.

`pytest-homeassistant` is Home Assistant's own test package and is versioned like
Home Assistant: to test against another release, install
`pytest-homeassistant==<version>`. The older `pytest-homeassistant-custom-component`
stopped at 2026.10.4 and cannot load Home Assistant 2026.11 or newer.

| File | Covers |
|---|---|
| `tests/test_rules.py` | decision order, IP parsing, login/unlock path classification, dry-run `check`, forwarded-chain rule (`resolve_client`), `sanitize`, AS-number parsing and grammar (`parse_asn`/`parse_asns`/`format_asn`), the country-filter AS exemption in `decide`/`check` (allowlisted / unknown country / login-locked / unidentified client, lookup only in the would-block case), the callback exemption (`is_callback_path` examples; `decide` with and without the exemption, method filter and login lock unaffected), the method filter (the seven methods, other methods including lower case, local and trusted allowed, an unlock grant still refused, the filter off, the unlock path before the method row) |
| `tests/test_hook.py` | middleware install (both timings), effective order vs. HA's forwarded/ban middleware, order self-check (incl. a deliberately wrong order failing closed), private hop after a public address, cache-clear regression on a warmed route, block responses, throttled events, global emission budget, path sanitizing, the Remote UI marker (`hook._is_cloud_request` monkeypatched; event `via`), the callback exemption through the real app (encoded paths sent with `yarl.URL(..., encoded=True)` and the raw path the server receives asserted) |
| `tests/test_compat.py` | `compat.missing_surfaces` / `native_accounting_ok` / `body_limit_ok` (each surface broken by monkeypatch, keys set to `None`, ban disabled, an exception while checking), per-symbol import failure by reloading `compat` (restored in a `finally`), full setup with each key missing or a string threshold (`compat_changed` issue, hook installed, firewall enforcing, unlock answering 403 with the once-only warning), issue removal on fix/unload |
| `tests/test_unlock.py` | TOTP verification and replay, degradation without HTTP 500 (plain-dict failed-attempts mapping, renamed key, disabled ban silent) and the body-limit fallback (chunked / encoded / oversized → 413 before accounting), limiters (per source incl. IPv6 /64, soft/hard global, alert), concurrent-burst TOCTOU regression, view responses/headers (GET rate limit, wrong id not counted / no ban poisoning), confirmed write and failure paths, record validation, native ban accounting (incl. Supervisor IP, both IPv4 spellings), log hygiene, cancellation, retirement, clamped durations, monotonic expiry, notification failure |
| `tests/test_geoip.py` | load/download/fallback month (no re-download of an installed fallback month), rejection cases (corrupt, wrong type, missing sentinel, size limits, truncated gzip), cache swap, meta retry; both kinds via `DatabaseKind` (ASN install/lookup, kind and `database_type`-marker rejection, country and ASN sharing a directory, ASN sentinel rejected when `autonomous_system_number` is missing or not an `int`), concurrent `async_update` (single download), `close` during an in-flight install/load, queued work skipped after close, no fallback request after close, caller cancellation not cancelling the install, `update_attempted` (set after a failed or raised attempt, not when stale after `close()`, reset by `close()`) |
| `tests/test_blocklog.py` | opt-in blocked-requests file: line format, owner-only file (also for an existing wider file and after rotation), append on restart, full queue (drop reported without further traffic, non-blocking stop that counts the evicted line), off/on while the writer is still draining (one thread, order kept), thread-start failure, rotation bound, write error reported once, the `remote_ui`/`direct` column (hook marker monkeypatched via `hook._is_cloud_request`), the middleware writing every block only when opted in (no query string, line separators escaped), and an IPv6 scope id escaped in file and event |
| `tests/test_config_flow.py` | user/TOTP flow, options (in place, clamped minutes), reset of the unlock secret, connection check (incl. over the real REST flow with `X-Forwarded-For`, and a spoofed private hop), `allowed_asns` option (stored as `list[int]`, `invalid_asn` error, defaults render stored ints as `AS…`), `check_connection` ASN placeholders (`asn`/`asn_db`/`asn_allowed`, the `—` states, Markdown removed from the organisation, an AS-exempted client shown reachable) |
| `tests/test_init.py` | setup/unload/reload/disable/remove lifecycle (one process-wide state, never replaced; GeoIP reader kept on reload, fail-safe setup on invalid options, migration), switches (admin-only, unavailable without hook; the method-filter switch default on, admin-only, restored off, unavailable without the hook; the callback-exemption switch (`switch.ha_firewall_callbacks_bypass_country_filter`: default on, admin-only, restored off, retired entity cannot write), the block-log switch starting/stopping the writer, restored on, and seeded once from the former `log_blocked` option; a retired entity cannot change the shared flags), sensor restore/flush, Repairs issues (hook install and order), reset revoking before acknowledging and recovering a corrupt record, end-to-end inside the HA test harness; ASN lifecycle (not loaded and no download when the allowlist is empty, background sync loads it when non-empty, empty→non-empty loads and non-empty→empty closes without reload, one ASN object across option changes and reload, race / setup-revocation / reload-revocation tests, one change listener and one ASN observer for the process, daily update, `asn_database_unavailable` / `hosting_asn_allowed` issues, `build_settings` / `build_safe_settings` on `allowed_asns`); end of lifetime (disable or remove after a failed reload, an ASN swap during the reload gap clearing `asn_database_unavailable`, a failed first setup keeping the same state and enforcing, a late install not swapping in, deferred unlock-manager retirement awaited by the next setup, disable of an enabled-but-unloaded entry, an enabled unload and a reload still enforcing); method filter through the real app (firewall 405 with the literal `Allow` value on an existing route, JSON and HTML, one event and one sensor count per distinct IP; a `*` route refused only for a public client while the switch is on; the unlock URL left to aiohttp and not recorded; `CONNECT` with an empty path logged as `-`) |
| `tests/test_translations.py` | `strings.json` byte-identical to `translations/en.json`; `nl.json` has the same key paths and the same `{placeholder}` set per string |

### Test-harness pitfalls (learned while building)

- The harness fails a test that leaves a thread behind. A test that turns
  the `log_blocked` switch on must stop the `BlockLog` and join the thread `stop()` returns (in a
  `finally`), also when the entry is torn down by the test itself.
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
HAFW_E2E_IMAGE=ghcr.io/home-assistant/home-assistant:2026.12.0b3 \
  .venv/bin/python scripts/e2e/e2e.py        # another Home Assistant image
```

The image defaults to 2026.10.4 (the minimum supported version); all 34 checks
also pass on 2026.11.3 and 2026.12.0b3.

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

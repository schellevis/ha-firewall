# Testing HA Firewall

## Unit and integration tests

```bash
uv venv --python 3.14 .venv
uv pip install --python .venv/bin/python -r requirements_test.txt
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q
```

807 tests after merging the callback exemption and the jail, threat lists and front
door onto `main` (2026-12-13; `pytest-homeassistant` 2026.11.3 → Home Assistant
2026.11.3, aiohttp 3.14.5). Tests never touch the network. On the jail branch alone
the suite was 664 tests before the front door. Before the jail work the 436 tests also
passed with `pytest-homeassistant` 2026.12.0b3 (separate venv, checked 2026-12-01).
After the front door the same command reports 709 tests. That run passed on
2026-12-13, twice on `.venv` and once on `.venv-2026.12b`. The 664 count is the
suite before the front door.
With release 0.2.4 (2026-12-22) the suite is 827 tests; that run passed on `.venv`
and in CI, and was not repeated on `.venv-2026.12b`.

Known issues (both pre-existing, not caused by the jail): between 07:00 and 08:00
UTC `tests/test_hook.py::test_event_throttling[before|after]` fails, because
pytest-homeassistant uses US/Pacific and the test's +1h01m clock shift crosses
local midnight; and `tests/test_init.py::test_block_log_start_failure_keeps_the_firewall`
is order-dependent and can fail intermittently. Jail tests use 34.77.83.204 and
2a01:4f8:1:2::1 (203.0.113.x is not global, so it is never jailed).

`pytest-homeassistant` is Home Assistant's own test package and is versioned like
Home Assistant: to test against another release, install
`pytest-homeassistant==<version>`. The older `pytest-homeassistant-custom-component`
stopped at 2026.10.4 and cannot load Home Assistant 2026.11 or newer.

| File | Covers |
|---|---|
| `tests/test_rules.py` | decision order, IP parsing, login/unlock path classification, dry-run `check`, forwarded-chain rule (`resolve_client`), `sanitize`, AS-number parsing and grammar (`parse_asn`/`parse_asns`/`format_asn`), the country-filter AS exemption in `decide`/`check` (allowlisted / unknown country / login-locked / unidentified client, lookup only in the would-block case), the callback exemption (`is_callback_path` examples; `decide` with and without the exemption, method filter and login lock unaffected), the method filter (the seven methods, other methods including lower case, local and trusted allowed, an unlock grant still refused, the filter off, the unlock path before the method row), the threat-list row (rule name, listed client blocked with `source`, switch off or no lookup, jail/tripwire before lists and lists before login lock/country, unlocked/trusted/unlock path/non-global/unidentified clients never reach lists, no country lookup for the list row, `check` reporting listed ids) |
| `tests/test_hook.py` | middleware install (both timings), effective order vs. HA's forwarded/ban middleware, order self-check (incl. a deliberately wrong order failing closed), private hop after a public address, cache-clear regression on a warmed route, block responses, throttled events, global emission budget, path sanitizing, the Remote UI marker (`hook._is_cloud_request` monkeypatched; event `via`), the callback exemption through the real app (encoded paths sent with `yarl.URL(..., encoded=True)` and the raw path the server receives asserted), listed client answered with the generic 403 and a `source` event, `threat_lists` switch off allows, no manager means no list row, other blocks carry `source` none, tripwire hits with a foreign `Referer`/`Origin` refused but not jailed |
| `tests/test_compat.py` | `compat.missing_surfaces` / `native_accounting_ok` / `body_limit_ok` (each surface broken by monkeypatch, keys set to `None`, ban disabled, an exception while checking), per-symbol import failure by reloading `compat` (restored in a `finally`), a missing Supervisor helper, a subprocess that deletes the private HA symbols and still imports the package, full setup with each key missing or a string threshold (`compat_changed` issue, hook installed, firewall enforcing, unlock answering 403 with the once-only warning), issue removal on fix/unload |
| `tests/test_jail.py` | the jail: key (IPv4, IPv6 /64, scope id dropped), two-hit corroboration and window, cross-site hits not counted, caps and eviction, expiry, permanent entries, release/release_all, store load/merge/gating (releases before load, memory-only after a load error), `peek` read-only, stored-record validation |
| `tests/test_threatlists.py` | threat lists: catalogue, parsers (host-only, `/` rejected), validation (HTML, invalid share, min/max, distinct counting), the >50 % change rule with two consecutive identical downloads (reset by 304/invalid/different), index masks and lookup, fetch (https on every hop, redirects only within the source host, keyed request without redirects, 304, 429, key refusal, size cap), AbuseIPDB budget persisted before sending, backoff, set_selection and discarded late rebuilds, stale ids, key absent from logs and `repr` after a refusal; `aioclient_mock` only, dummy key `test-key-0123456789` |
| `tests/test_unlock.py` | TOTP verification and replay, degradation without HTTP 500 (plain-dict failed-attempts mapping, renamed key, disabled ban silent) and the body-limit fallback (chunked / encoded / oversized → 413 before accounting), limiters (per source incl. IPv6 /64 and the daily cap, expired per-source failures not counted, soft/hard global per hour, the global daily cap, escalating lockout, alert on doubling and daily while guessing continues), concurrent-burst TOCTOU regression, view responses/headers (GET rate limit, wrong id not counted / no ban poisoning), confirmed write and failure paths, record validation, native ban accounting (incl. Supervisor IP, both IPv4 spellings), log hygiene, cancellation, retirement, clamped durations, monotonic expiry, notification failure |
| `tests/test_geoip.py` | load/download/fallback month (no re-download of an installed fallback month), rejection cases (corrupt, wrong type, missing sentinel, size limits, truncated gzip), cache swap, meta retry; both kinds via `DatabaseKind` (ASN install/lookup, kind and `database_type`-marker rejection, country and ASN sharing a directory, ASN sentinel rejected when `autonomous_system_number` is missing or not an `int`), concurrent `async_update` (single download), `close` during an in-flight install/load, queued work skipped after close, no fallback request after close, caller cancellation not cancelling the install, `update_attempted` (set after a failed or raised attempt, not when stale after `close()`, reset by `close()`) |
| `tests/test_blocklog.py` | opt-in blocked-requests file: line format, owner-only file (also for an existing wider file and after rotation), append on restart, full queue (drop reported without further traffic, non-blocking stop that counts the evicted line), off/on while the writer is still draining (one thread, order kept), thread-start failure, rotation bound, write error reported once, the `remote_ui`/`direct` column (hook marker monkeypatched via `hook._is_cloud_request`), the middleware writing every block only when opted in (no query string, line separators escaped), and an IPv6 scope id escaped in file and event |
| `tests/test_config_flow.py` | user/TOTP flow, options (in place, clamped minutes), reset of the unlock secret, connection check (incl. over the real REST flow with `X-Forwarded-For`, and a spoofed private hop), `allowed_asns` option (stored as `list[int]`, `invalid_asn` error, defaults render stored ints as `AS…`), `check_connection` ASN placeholders (`asn`/`asn_db`/`asn_allowed`, the `—` states, Markdown removed from the organisation, an AS-exempted client shown reachable), the `threat_lists` options step (defaults and save, AbuseIPDB key required, key checked once against AbuseIPDB on save and refusal mapped to an error, key saved and never prefilled, settings step keeps the threat-list options), `check_connection` reporting listed ids |
| `tests/test_init.py` | setup/unload/reload/disable/remove lifecycle (one process-wide state, never replaced; GeoIP reader kept on reload, fail-safe setup on invalid options, migration), switches (admin-only, unavailable without hook; the method-filter switch default on, admin-only, restored off, unavailable without the hook; the callback-exemption switch (`switch.ha_firewall_callbacks_bypass_country_filter`: default on, admin-only, restored off, retired entity cannot write), the block-log switch starting/stopping the writer, restored on, and seeded once from the former `log_blocked` option; a retired entity cannot change the shared flags), sensor restore/flush, Repairs issues (hook install and order), reset revoking before acknowledging and recovering a corrupt record, end-to-end inside the HA test harness; ASN lifecycle (not loaded and no download when the allowlist is empty, background sync loads it when non-empty, empty→non-empty loads and non-empty→empty closes without reload, one ASN object across option changes and reload, race / setup-revocation / reload-revocation tests, one change listener and one ASN observer for the process, daily update, `asn_database_unavailable` / `hosting_asn_allowed` issues, `build_settings` / `build_safe_settings` on `allowed_asns`); end of lifetime (disable or remove after a failed reload, an ASN swap during the reload gap clearing `asn_database_unavailable`, a failed first setup keeping the same state and enforcing, a late install not swapping in, deferred unlock-manager retirement awaited by the next setup, disable of an enabled-but-unloaded entry, an enabled unload and a reload still enforcing); method filter through the real app (firewall 405 with the literal `Allow` value on an existing route, JSON and HTML, one event and one sensor count per distinct IP; a `*` route refused only for a public client while the switch is on; the unlock URL left to aiohttp and not recorded; `CONNECT` with an empty path logged as `-`); threat lists: switch default on and turn-off, manager created and configured from the options, options change reconfigures lists, refresh timer, Repairs (unavailable and key invalid, set and cleared), removal deleting the list data |
| `tests/test_translations.py` | `strings.json` byte-identical to `translations/en.json`; `nl.json` has the same key paths and the same `{placeholder}` set per string |
| `tests/test_frontdoor.py` | front door: policy order, fail-open, foreign list consulted first, reconcile and detach, log filter, switch off, missing backend, unexpected connector shape, inert without snitun, `front_door_country` without reload |
| `tests/test_frontdoor_contract.py` | pins `cloud_remote_update` and the private attribute path against installed sources (no import of `homeassistant.components.cloud`), a real `TransportConnector` whose factory is not called when the policy denies, and `RemoteUI.load_backend` |

`tests/test_threatlists.py` also covers the 7-day `Retry-After` cap, a negative
`Retry-After` falling back to the 1 hour backoff, a raw-file `OSError` that skips
only that list, and `door_id` (door-safe, selected, loaded, fresh).
`tests/test_init.py` covers the front-door switch (install, restore, non-admin
rejection, reload keeps it, disable detaches, one `cloud_remote_update` listener).
`tests/test_config_flow.py` covers saving `front_door_country`.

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
checks 62 behaviours (34 base checks, 9 jail checks and 19 threat-list checks):

- NL client: `refresh_token` grant → 200 and authenticated `/api/` → 200, but
  `/auth/login_flow` → 403 JSON and `/auth/authorize` → 403 HTML;
- US client: `/api/` and `/` → 403;
- local client (no `X-Forwarded-For`): login flow → 200 form;
- unlock: form served, valid code unlocks, replay → 403, wrong id → 404, unlocked
  client can use the API and the login flow;
- switch: country filter off → US allowed (login lock still blocks), on → blocked;
- callback stage (8 checks): with the blocked-requests file on, a US `POST /api/webhook/<id>` passes the country filter, the same path with an encoded `/` (`%2F`) and the login flow stay 403, with the callback switch off the webhook is 403, and `blocked.log` has exactly one `country direct <ip> US POST /api/webhook/<id>` line (the `via` column);
- sensor counts blocks; HA log contains no unlock id or TOTP secret;
- jail stage: tripwire switch on, a single hit passes as 403 without jailing, the second hit jails an allowed-country global address, the API then answers the generic 403, `jail_list` shows the entry (category), `jail_release` frees it;
- threat-list stage (19 checks): one source at a time with real downloads, a listed address answered with the generic 403, deselecting or switching off stops blocking; the AbuseIPDB part needs a real key in `HAFW_E2E_ABUSEIPDB_KEY` (sent to the container over stdin and redacted from all output; never on a command line).

```bash
.venv/bin/python scripts/e2e/e2e.py          # cleans up containers afterwards
.venv/bin/python scripts/e2e/e2e.py --keep   # keep containers for inspection
HAFW_E2E_IMAGE=ghcr.io/home-assistant/home-assistant:2026.12.0b3 \
  .venv/bin/python scripts/e2e/e2e.py        # another Home Assistant image
```

The image defaults to 2026.10.4 (the minimum supported version). With the jail and threat-list stages all 62 checks passed on 2026-12-13 on 2026.10.4 and on ghcr.io/home-assistant/home-assistant:2026.12.0b3. Earlier: after the
lifecycle refactor and the method filter (2026-12-01) the 34 checks passed on
2026.11.3 and 2026.12.0b3, together with 26 extra checks run from a wrapper
outside the repository: method filter (firewall 405 JSON/HTML, local client and
unlock path untouched, switch off), options applied without reload, reload keeps
enforcing, disable → everything allowed and unlock URL 404, re-enable → enforcing
again and an earlier unlock grant revoked, remove → everything allowed, re-add →
login lock and method filter on and the old unlock URL 404. 2026.10.4 was not
re-run after the refactor.

With the front-door stage the same `e2e.py` run is 83 checks: the 62 above plus
21 front-door checks. On 2026-12-13 that run was 83/83 on 2026.10.4 and on
2026.12.0b3. `e2e.py --frontdoor-proto` was 28/28 on both images.
`tests/test_frontdoor_contract.py` passed on `.venv` and on `.venv-2026.12b`.

After merging the callback exemption and the jail branch onto `main` (2026-12-13) the
run is 91 checks with an AbuseIPDB key (the 83 above plus 8 callback checks) and 84
without one (the 7 AbuseIPDB checks are skipped; the key-dependent total was not re-run). Without a
key: 84/84 on 2026.12.0b3 and on 2026.10.4 (2026.10.4 also 76/76 before the callback
stage was added).

With an AbuseIPDB key on 2026-12-13 (2026.10.4) the run was 87/89: AbuseIPDB answered
the `blacklist` download with HTTP 429 (the key's daily `blacklist` quota was already
used; the key check on save uses `/check` and passed), so "downloaded and stored" and
"found an address only on this list" failed. The integration logged the 429 with the
list id only, and the key appeared in no log. When a later list gives no probe, the
final list-row check now selects the probe's own list again and waits for the index
rebuild (a few seconds) with the country filter off.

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
- Disabling or enabling a config entry has no REST endpoint
  (`/api/config/config_entries/entry/<id>/disable` answers 404); use the
  websocket command `config_entries/disable` with `disabled_by: "user"` or
  `null`. Reload (`.../entry/<id>/reload`), removal (`DELETE .../entry/<id>`) and
  the options flow (`/api/config/config_entries/options/flow`) are REST.

## Front door

### Prototype harness

`scripts/e2e/frontdoor/` holds three pieces:

- `snitun_server.py` — snitun's `SniTunServerSingle` with the PROXY protocol
  enabled, listening inside the container only;
- `tls_client.py` — opens TLS through that SNI listener and sends a PROXY v1
  header with a chosen source address;
- `hafw_proto/` — a test component loaded into the Home Assistant container.
  Its views are `/api/hafw_proto/whoami`, `setup`, `stats` and `recreate`.

`e2e.py --frontdoor-proto` creates the Docker network `hafw-e2e-door`
(`10.231.78.0/24`) with `--internal` (no published port), attaches the Home
Assistant container at `10.231.78.10` and the client at `10.231.78.20`, and
runs `hafw-e2e-snitun` at `10.231.78.30`. The gate checks that an allowed PROXY
address reaches Home Assistant as `request.remote`, that `X-Forwarded-For` is
ignored, that a denied address never completes TLS and does not call the
protocol factory, and that the same holds after a simulated backend
re-creation. Builders do not run this; it needs Docker.

### Front-door stage

A normal `e2e.py` run (not only `--frontdoor-proto`) brings up the same
internal network, snitun container and `hafw_proto` component, and calls
`frontdoor_stage` after the tripwire/jail stage and before the threat-list
stage. The stage uses the real `FrontDoorPolicy` through
`switch.ha_firewall_front_door`:

1. `setup` with `mode: "real"` returns ok, and `stats` reports
   `policy == "NoneType"` while the switch is off.
2. Turning the switch on makes `stats` report `policy == "FrontDoorPolicy"`.
3. An allowed NL address through snitun returns TLS, HTTP 200, and `remote`
   equal to that address.
4. A second global address is jailed from the direct path (tripwire on, two
   hits). Through snitun, TLS fails, `stats.factory_calls` does not increase,
   and after the usual 11 s wait the blocked-today sensor's `last_rule` is
   `door:jailed`. The Home Assistant log has no `Block request from` line for
   that address.
5. `stats?probe=<nl address>` reports `latency_us` under 500.
6. `recreate` yields a new connector id and `stats` reports `FrontDoorPolicy`
   again. The jailed address stays closed; the NL address still returns 200.
7. With the front door switched off, the jailed address completes TLS and gets
   the HTTP jail 403.
8. The stage releases that jail entry, turns the tripwire off and leaves the
   front door off.

`--frontdoor-proto` still runs only the gate.

### Contract test

`tests/test_frontdoor.py` covers the policy order, fail-open, the foreign
list, reconcile, detach and the log filter. `tests/test_frontdoor_contract.py`
pins the private attribute path and the signal name against the installed
packages, and runs a real `TransportConnector` and `RemoteUI.load_backend`.
The contract test does not import `homeassistant.components.cloud`. Run it on
both venvs (no Docker):

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_frontdoor_contract.py
PYTHONDONTWRITEBYTECODE=1 .venv-2026.12b/bin/python -m pytest -p no:cacheprovider -q tests/test_frontdoor_contract.py
```

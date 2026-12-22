# AGENTS.md

Instructions for automated agents and contributors working in this repository.

## What this repository is

A Home Assistant custom integration, domain `ha_firewall`, that filters HTTP
requests to Home Assistant's own aiohttp web server: a login lock (login flow
reachable only from local/trusted/unlocked IPs), a country filter, emergency
TOTP unlock via a secret URL, a Nabu Casa front door (path-independent rules
before the Remote UI TLS handshake, default off), eight switches (login lock,
country filter, method filter, callback exemption, tripwire, threat lists, front door,
blocked-requests file) and a blocked-requests sensor. See
`README.md` for user-facing behaviour, the trust boundary and limitations.

## Repository layout

- `custom_components/ha_firewall/` — the integration.
  - `const.py` — shared constants (domain, config keys, defaults, login/unlock paths, limits, GeoIP and ASN URLs/paths, the `HOSTING_ASNS` advisory table, event and issue ids, `ALLOWED_METHODS` and the `ALLOW_HEADER` sent with a method-filter 405). Module-private tuning constants live in their module (e.g. `geoip.py` size limits and sentinels, `unlock.py` TOTP step and tracking caps).
  - `rules.py` — pure, I/O-free decision logic (`decide`, `parse_ip`, `parse_networks`, `is_login_path`, `is_unlock_path`, `is_callback_path`). `decide` takes `method` and `method_filter` (the method row is immediately after the unlock path) and `tripwire`/`is_jailed` (the jailed and tripwire rows come after the unlock grant) and `threat_lists`/`lookup_lists` (the threat-list row, `Rule.THREAT_LIST` with `Decision.source`, comes after the tripwire row and before the login lock). `decide` also takes `callback_exemption` (default `False`): it lets the callback routes in `const.CALLBACK_*` skip the country-filter row only. It also holds `tripwire_category`/`is_tripwire_path`, `source_key` (IPv4 address or IPv6 /64), `clamp_jail_days`; `parse_ip` returns `None` for unspecified addresses. Its only Home Assistant import is `homeassistant.util.network.is_local`.
  - `runtime.py` — the one process-wide `FirewallRuntime` (`active()`, immutable `FirewallSettings`, `BlockStats`). It is created once, never replaced, and `active()` is `None` when no entry is enabled.
  - `hook.py` — the aiohttp request middleware, its install (`install_hook`) and the middleware-order self-check (`hook_order_ok`); the middleware does no per-request I/O and no executor jobs. `record_block` is the shared recorder (block log, blocked-today sensor, throttled event and log line) used by the middleware and the front door; every argument is already sanitized. The middleware passes `callback_exemption` to `decide` (never for raw paths with encoded `/`, `\` or `.`) and tags blocked events and block-log lines with `via` (`remote_ui` or `direct`) from `is_remote_ui_request()`, which is display only; the front door always records `via=remote_ui`. It re-imports `forwarded_for` from `unlock.py` (`from .hook import forwarded_for` still resolves).
  - `compat.py` — runtime compatibility check (`missing_surfaces`, `native_accounting_ok`, `body_limit_ok`) and the only module that imports the private `http.ban` symbols (`KEY_BAN_MANAGER`, `KEY_FAILED_LOGIN_ATTEMPTS`, `KEY_LOGIN_THRESHOLD`) and `is_supervisor_unix_socket_request`, each resolved independently; other modules use `compat.KEY_*` and `compat.is_supervisor_unix_socket_request` module-qualified and handle `None`. A missing Supervisor helper returns `False` (fail closed).
  - `unlock.py` — TOTP verification, the unlock view, the grant/limiter/persistence `UnlockManager`, the HA native ban-accounting adapter `async_count_native_failure`, and `forwarded_for` (defined here so this module does not import `hook.py`).
  - `jail.py` — `Jail`, `JailEntry`, `jail_store`: the own jail (process-wide, in `FirewallRuntime.jail`), consulted synchronously by the middleware, persisted through a delayed `Store`.
  - `threatlists.py` — opt-in threat-intel lists. Pure part: catalogue (`CATALOGUE`, `ListSpec`), parsers, validation, the `dict[int, int]` index (address → bitmask of list ids). I/O part: `fetch` and `ThreatLists` (download, executor-side validation, atomic raw files, metadata `Store`, refresh scheduling and budget, `lookup_id`/`listed_ids` as pure dict lookups for the middleware). `door_id(ip, now)` is the front-door lookup: the first selected, loaded, `door_safe` list holding the address whose last success is within `STALE_AFTER` (3 days); a list with no recorded last success is not used. One `ThreatLists` lives in `FirewallRuntime.threat`.
  - `frontdoor.py` — the Nabu Casa front door. `FrontDoorPolicy` subclasses snitun's `AccessList` and overrides `check_policy` (no I/O, never raises; one policy per attachment, wrapping that connector's previous list). `FrontDoor` (process-wide, `FirewallRuntime.door`) attaches, reconciles and detaches it and owns the snitun log filter. `async_reconcile` runs from setup, from the literal dispatcher signal `cloud_remote_update`, from an options change and from the front-door switch, and raises or clears Repairs `front_door_unavailable`. Detach runs only in `end_lifetime`. If snitun cannot be imported the door is inert (no policy, no Repairs issue). The attach path reads private snitun attributes (`remote._snitun._connector._access_list`); `tests/test_frontdoor_contract.py` pins that path and the signal name.
  - `services.py`, `services.yaml` — admin services `jail_release` and `jail_list`.
  - `blocklog.py` — the opt-in blocked-requests log file (`BlockLog`): bounded queue filled by the middleware, rotating file written by a daemon thread.
  - `geoip.py` — DB-IP Lite MMDB download, validation, atomic swap and cached lookup for the country and ASN databases (`DatabaseKind`); `update_attempted` is true once a download attempt completed since the last `close()` (the GeoIP/ASN Repairs issues wait for it). `lookup` returns `None` instead of raising on a corrupt record (`InvalidDatabaseError`, `RecursionError`) and when a country code is not two ASCII letters. A download is rejected when the final URL scheme is not `https`; an http intermediate redirect hop followed by an https final hop is not detected.
  - `config_flow.py` — config + options flows (settings and TOTP enrollment/reset).
  - `switch.py`, `sensor.py` — the eight switches (`BlockLogSwitch` also starts/stops the block log writer; `FrontDoorSwitch` reconciles the front door) and the blocked-today sensor.
  - `__init__.py` — integration setup/unload/remove wiring.
  - `strings.json`, `translations/en.json`, `translations/nl.json` — UI strings.
  - `manifest.json` — integration manifest (`single_config_entry: true`, `config_flow: true`). `dependencies` is `http` only; there is no `after_dependencies` (setup does not wait for `cloud`).
- `hacs.json` — HACS metadata (min Home Assistant `2026.10.0`).
- `.github/workflows/validate.yaml` — CI: hassfest, HACS validation and the pytest suite (same commands as below).
- `CHANGELOG.md` — user-visible changes; note format changes (for example the block-log columns) there.
- `docs/DESIGN.md` — design decisions, verified upstream facts and pitfalls. **Read it before changing `hook.py`, `unlock.py`, `__init__.py`, `geoip.py`, or `frontdoor.py`.**
- `docs/TESTING.md` — test overview, test-harness pitfalls, end-to-end test.
- `scripts/e2e/` — end-to-end test against a real Home Assistant 2026.10.4 container (needs Docker).
- `scripts/e2e/frontdoor/` — the front-door harness: `snitun_server.py` (snitun server with the PROXY protocol), `tls_client.py` (TLS through that server with a PROXY header) and `hafw_proto/` (the in-HA test component). `e2e.py --frontdoor-proto` runs the prototype gate on the internal Docker network `hafw-e2e-door`; a normal e2e run uses the same harness for the front-door stage. Builders do not run Docker.
- `tests/` — pytest suite (`pytest-homeassistant`, Home Assistant's own test package).
- `pyproject.toml` — pytest config (`asyncio_mode = "auto"`, `testpaths = ["tests"]`, `-p no:respx`).
- `requirements_test.txt` — pinned test/dev dependencies.

## Development environment

Create the venv with [uv](https://docs.astral.sh/uv/) and Python 3.14 from the
repository root:

```bash
uv venv --python 3.14 .venv
uv pip install --python .venv/bin/python -r requirements_test.txt
```

## Running the tests

From the repository root, always run with `PYTHONDONTWRITEBYTECODE=1` and
`-p no:cacheprovider` so concurrent runs share no mutable cache and no `.pyc`
files are written:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q
```

`tests/conftest.py` overrides the `hass_config_dir` fixture to a per-test
temporary directory, so Home Assistant writes (`.storage/*`, `ip_bans.yaml`,
`ha_firewall/*`) never land inside the package's `testing_config` under `.venv`.
Tests must not depend on the wall clock: `tests/test_hook.py::test_event_throttling`
patches the hook clock to a fixed local-midday base so the daily counter cannot
roll over mid-test. Join the thread that `BlockLog.stop()` returns before
reading the log file (see `docs/TESTING.md` "Test-harness pitfalls").
Do not add network access to tests: the GeoIP download is exercised via the
`aioclient_mock` fixture (patch `GeoIPDatabase.async_update` with an
`AsyncMock(return_value=False)` in integration tests).

## Conventions (as evident in the code)

- Python 3.14; `from __future__ import annotations`, full type hints,
  `StrEnum`, and `@dataclass(frozen=True, slots=True)` for immutable value
  types.
- Config/option flow schemas use `probatio` (not `voluptuous`); selectors from
  `homeassistant.helpers.selector`.
- All blocking file I/O and CPU-heavy work runs through
  `hass.async_add_executor_job`; the request middleware performs no I/O and no
  executor jobs, and neither does `FrontDoorPolicy.check_policy` (keep it that way).
- Settings are immutable and swapped in a single assignment so enforcement
  continues uninterrupted on options changes; options are applied in place (no
  reload).
- One `FirewallRuntime` lives in `hass.data[DOMAIN]` for the process. The
  first setup creates it (settings from the stored options, rule switches
  on, block log off) and calls `install_hook` before its first `await`. If that
  setup then fails, the same state stays and the login lock keeps enforcing. A
  reload reuses it. `runtime.active(hass)` is what the middleware consults: the
  state plus the enabled entry, or `None` (allow) when the entry is disabled or
  gone. One `SIGNAL_CONFIG_ENTRY_CHANGED` listener applies options in place and,
  together with unload and removal, calls `end_lifetime` where no further unload
  of this lifetime will follow.
- Log hygiene (security-critical): never log the unlock id, unlock path, TOTP
  code, secret or `User-Agent`, and never trigger reverse DNS. Wrong codes on
  the valid unlock id feed Home Assistant's native ban accounting via
  `async_count_native_failure` (wrong ids are not counted); never call
  `process_wrong_login`. Attacker-controlled values (paths etc.) go through
  `rules.sanitize` before they reach logs, events or entity attributes.
- Threat-list key hygiene (security-critical): never log, raise, store in an attribute, event or Repairs placeholder, or print in tests the AbuseIPDB key. It lives only in the entry options and a private, `repr`-excluded attribute of `ThreatLists`, and goes only into the `Key` header of requests to `api.abuseipdb.com`, which never follow a redirect. Log only the list id and `type(err).__name__` or the HTTP status. Tests use the dummy key `test-key-0123456789`; the e2e key comes from `HAFW_E2E_ABUSEIPDB_KEY` and is redacted.
- Jail hygiene: never put a request path into a jail entry, notification or event; store the tripwire category.
- Translations: `translations/en.json` must stay byte-identical to
  `strings.json`; `translations/nl.json` carries the Dutch text with identical
  keys and the same `{placeholder}` tokens.
- Entity naming uses `_attr_has_entity_name = True` plus
  `_attr_translation_key`; unique ids are `<entry_id>_<key>`.
- Verify Home Assistant APIs against a published release (the test pin, 2026.11.3, is in `.venv`; the minimum supported version is 2026.10.0), not the HA `dev` branch — they differ (see `docs/DESIGN.md` "Version pitfalls").
- After upgrading Home Assistant or aiohttp, run the full suite: the request hook depends on private aiohttp internals and `tests/test_hook.py` guards them.

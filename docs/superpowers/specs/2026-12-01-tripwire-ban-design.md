# Tripwire ban and banned-request logging — design

Date: 2026-12-01. Status: approved in conversation, awaiting written-spec review.
Follow-up (separate spec, not part of this one): threat-intel IP lists.

## Goal

Stop scanners that currently get through the country filter — clients from an
allowed country or an allowlisted AS (e.g. a Dutch VPS) — by banning them on
their first request for a path Home Assistant never serves (`/.env`,
`/.git/HEAD`, `*.php`, …). Bans go into Home Assistant's own `ip_bans.yaml`
(permanent). Requests that keep arriving from banned addresses stay visible in
the block log, the sensor and the HA log.

## Decisions (from the brainstorm)

| Topic | Decision |
|---|---|
| Purpose | Real protection for traffic that passes today (option A), not log noise |
| Scope | Applies on top of the country filter and AS allowlist: an allowed-country or allowlisted-AS client is banned too |
| Never banned | Local addresses (HA `is_local`) and configured trusted networks; unidentified clients (mixed `X-Forwarded-For` chain) get a 403 but no ban |
| Unlock grant | An address with an active unlock grant **is** banned (owner accepted the hotel-NAT risk) |
| Ban store | HA's native `IpBanManager` → `ip_bans.yaml`, permanent; no own ban list (DESIGN non-goal stays) |
| `ip_ban_enabled: false` | Tripwire still answers 403 and logs; no ban; Repairs issue `tripwire_ban_unavailable` |
| Pattern list | Built-in, conservative, not user-extendable |
| Control | New switch `tripwire`, **default off** (also in the provisional runtime) |
| Banned-IP visibility | New observing middleware between HA's `forwarded` and `ban` middlewares logs every request from a banned address |

## 1. Decision order

`rules.decide` gains a parameter `tripwire: bool = False` and `Rule` gains
`TRIPWIRE = "tripwire"` and `BANNED = "banned"`. New order (first match wins):

1. Supervisor unix socket → allow *(middleware, unchanged)*
2. Local or trusted → allow *(unchanged)*
3. Unlock path → allow *(unchanged; lies under `/api/`, which is excluded from tripwires anyway)*
4. **`tripwire` on and `is_tripwire_path(path)` → `Decision(False, Rule.TRIPWIRE, country)`**
5. Active unlock grant → allow
6. Login lock (unchanged)
7. Country filter + AS exemption (unchanged)
8. Allow

For row 4, `country` is looked up (if a country lookup is available and the
client is identified) only so it can be logged; it does not affect the decision.

`rules.check` (dry run) passes `tripwire` through unchanged; its two
representative paths never match a tripwire, so its output is unaffected.

## 2. Ban mechanics (`hook.py`)

When the decision is `Rule.TRIPWIRE`:

- `client = resolve_client(...)`. Ban **only** if `client is not None`.
  (Row 2 already returned for local/trusted clients, so the Supervisor IP —
  private — is never reached here.)
- `mgr = request.app.get(KEY_BAN_MANAGER)`. If `mgr is None`: no ban (the
  Repairs issue is managed by the switch/setup, see §5).
- New ban only if `client` is not yet in `mgr.ip_bans_lookup`. Then, for each
  form in `unlock._native_forms(client)` (IPv4 and `::ffff:` spelling):
  `hass.async_create_task(mgr.async_add_ban(form), eager_start=True)`.
  With `eager_start` the synchronous part of `async_add_ban` runs immediately
  and puts the address into `ip_bans_lookup` before the 403 is returned; the
  YAML append runs in the executor inside HA's own coroutine. The middleware
  itself performs no I/O and schedules no executor job (project rule kept).
  `eager_start=True` is passed explicitly (not relied upon as a default).
- On a new ban: `_LOGGER.warning("HA Firewall: banned %s (tripwire: %s)", ip_str, path)`
  (sanitized values) and `persistent_notification.async_create(hass,
  f"HA Firewall tripwire: banned {ip_str}", "Banning IP address",
  NOTIFICATION_ID_BAN)` — HA's own notification id, so later bans replace the
  notification instead of stacking.
- The request itself is recorded like every block (block log line, sensor,
  throttled event/log line, see §4) with rule `tripwire`, and answered with a
  403 whose message is a bare `"Access denied."` (`MESSAGES[Rule.TRIPWIRE]`).
- If HA's YAML write fails (`OSError`), HA logs it and the ban holds until
  restart (HA behaviour, unchanged).
- Known race: requests already inside the middleware chain when the ban lands
  are evaluated normally; only later requests meet HA's ban middleware.

## 3. Tripwire paths (`rules.is_tripwire_path`)

Pure function on `request.path` (already percent-decoded by aiohttp).

**Excluded prefixes (case-sensitive, never a tripwire):** `/api/` (includes
`/api/hassio_ingress/…`, where add-ons such as VS Code legitimately fetch
`.git`/`.env` files), `/local/`, `/hacsfiles/`, `/static/`, `/frontend_`.
Case-sensitive on purpose: HA's routes are case-sensitive, so `/API/.env` is not
an HA route and should still trip.

Otherwise split the path on `/`, drop empty segments, lowercase each segment.
The path is a tripwire if **any** of these holds:

1. a segment starts with `.env`
2. a segment starts with `.git`, `.svn`, `.hg` or `.bzr`, or equals `_darcs`
3. a segment equals one of `.aws`, `.azure`, `.ssh`, `.docker`, `.dockercfg`,
   `.kube`, `.npmrc`, `.pypirc`, `.netrc`, `_netrc`, `.ds_store`, `.my.cnf`,
   `.pgpass`, `.s3cfg`, or starts with `.htpasswd`
4. a segment starts with `.` and ends with `_history`
5. the last segment matches `\.php[0-9]?(?:$|[.~_;-])`
6. a segment starts with `wp-`
7. the first segment equals `actuator`, or the last segment ends with `.axd`
8. the last segment ends with `.sql` or `.sql.gz`
9. a segment `cvs` is directly followed by `root` or `entries`

Deliberately **not** tripwires: `/config…` (HA settings panel), `/backup`,
`.zip`, `.bak` alone, `.yml`, `.json`, `credentials`, `/server-status`,
`/phpinfo` without extension. Consequence: `/api/.env` does not trip (accepted;
scanners request the root variants first).

Tests: every path from the 2026-12-01 block log (the Belgian scan) is a fixture
with its expected result; a negative fixture of real HA paths
(`/`, `/config`, `/config/backup`, `/lovelace/0`, `/history`, `/manifest.json`,
`/sw-modern.js`, `/auth/authorize`, `/api/hassio_ingress/x/.git/HEAD`,
`/local/foo.php`, `/hacsfiles/x/.env`, `/frontend_latest/app.js`,
`/api/ha_firewall/unlock/<id>`) must never match.

## 4. Banned-request observer (`hook.py`)

HA's middleware order (outer → inner, `http/server.py`): `security_filter`,
`forwarded`, `request_context`, `ban`, `headers`, …, firewall (innermost). A
banned address is rejected by `ban_middleware` before the firewall sees it, and
HA logs nothing. A second middleware `banned_observer` is therefore placed
**directly outside `ban_middleware`** (inside `forwarded`, so `request.remote`
is the real client):

- Skips the Supervisor unix socket and runs only if `hass.data[DOMAIN]` exists.
- `mgr = request.app.get(KEY_BAN_MANAGER)`; if missing or `ip_bans_lookup` is
  empty → `return await handler(request)`.
- Looks up the raw `ip_address(request.remote)` exactly as HA's ban middleware
  does (`ValueError` → pass through). On a hit it records the request with
  `Rule.BANNED` (§ shared recording below), then **always** calls
  `await handler(request)` — HA's ban middleware produces the 403. The observer
  never decides or blocks.
- Covers every ban in `ip_bans.yaml`, including native wrong-login and
  wrong-TOTP bans.
- No I/O, no executor jobs; dict lookups only, plus the in-memory GeoIP lookup
  for the country column when the database is loaded.

**Shared recording.** The block-recording tail of `firewall_middleware`
(address string, sanitizing, block log line, `BlockStats.record`, throttled
`ha_firewall_blocked` event and warning, suppressed-count warning) is extracted
into one helper used by both middlewares, so `tripwire` and `banned` lines are
formatted, throttled (per address+rule per hour, global budget) and counted on
the blocked-today sensor exactly like `login`/`country`. Block log example:

```
2026-12-01T09:41:00+01:00 tripwire 34.77.83.204 BE GET /.git/HEAD
2026-12-01T09:41:00+01:00 banned 34.77.83.204 BE GET /.git/index
```

**Installation.** A separate `install_ban_observer(hass) -> bool` (called by
`async_setup_entry` right after `install_hook`) installs the observer once per
process (own `hass.data` key), only when `KEY_BAN_MANAGER` is in the app;
`install_hook` itself is unchanged. Placement is
computed and validated **before** mutating:

- frozen app: in `_middlewares_handlers` (element 0 innermost) insert at
  `index(ban_middleware) + 1`; require `forwarded_middleware` at a higher index;
  then `cache_clear()` as for the firewall.
- unfrozen app: in the public `app.middlewares` list (registration order =
  outer → inner) insert directly before `ban_middleware`.

If `ban_middleware` or `forwarded_middleware` is not found in the expected
order, the observer is not installed, an error is logged and the Repairs issue
`ban_observer_failed` is raised; the firewall itself is unaffected.
A separate `ban_observer_ok(hass) -> bool` checks the order: true when there is
no `ban_middleware`; otherwise the observer must sit inside `forwarded` and
outside `ban`, else `ban_observer_failed`.
Every reload retries a failed observer install (like the firewall hook).

## 5. Switch, Repairs, strings

- `FirewallRuntime.tripwire: bool = False`; the provisional runtime keeps it
  off. `decide` is called with `tripwire=rt.tripwire`.
- Switch `tripwire` (`FirewallSwitch`, translation key `tripwire`, icon
  `mdi:alarm-light-outline`, `EntityCategory.CONFIG`, restored state, admin-only,
  unavailable when the hook is not installed), unique id `<entry_id>_tripwire`.
  No restored state → off.
- Repairs `tripwire_ban_unavailable` (warning): raised while the switch is on
  and the app has no `KEY_BAN_MANAGER`; deleted when the switch goes off or on
  unload. Evaluated at setup and on every switch change.
- Repairs `ban_observer_failed` (warning), see §4.
- `const.py`: `ISSUE_TRIPWIRE_BAN = "tripwire_ban_unavailable"`,
  `ISSUE_BAN_OBSERVER = "ban_observer_failed"`, observer `hass.data` key.
- `strings.json` = `translations/en.json` byte-identical; `nl.json` same keys
  and placeholders (switch name "Struikeldraad", both issues).

## 6. Tests (TDD, no network)

- `test_rules.py`: §3 fixtures; decision order — trusted/local never tripwire,
  unlocked address trips, unidentified client trips (decision only), tripwire
  off → no effect, tripwire precedes login lock and country filter.
- `test_hook.py`: tripwire request → 403 with rule `tripwire`, both spellings in
  `ip_bans_lookup` before the response, YAML written; next request (any path)
  → 403 from HA's ban middleware and recorded by the observer as `banned`;
  unidentified client → 403, no ban; already-banned → no second notification;
  no ban manager → 403, no ban, no observer; observer placement and
  `hook_order_ok` for frozen and unfrozen apps, and the failure path
  (`ban_observer_failed`, firewall still enforcing); a route warmed before
  install is still observed (cache clear).
- Switch tests: default off, restore, admin check, Repairs issue lifecycle.
- `test_translations.py` covers the new keys automatically.
- E2E (`scripts/e2e/`, HA 2026.10.4): with the tripwire on, a simulated foreign
  client requests `/.env` → 403; `ip_bans.yaml` contains its address; a
  following `GET /` → 403; `blocked.log` holds a `tripwire` and a `banned`
  line. The e2e's `trusted_proxies` must be in the stable config (HA reverts
  YAML-only `trusted_proxies` after 5 minutes).

## 7. Documentation

- README: what the tripwire does; bans are permanent; unban = remove the entry
  from `ip_bans.yaml` and restart HA (HA has no unban UI); CGNAT/shared-NAT risk
  (including for unlocked addresses); the race window; `/api/` and other
  excluded prefixes.
- DESIGN.md: new decision order; non-goal reworded ("no own ban list — the
  tripwire feeds HA's"); observer placement in "Request hook"; new entries in
  "Known limitations".
- AGENTS.md: mention the observer in the `hook.py` line.

## Out of scope

- An unban service or UI.
- User-defined tripwire patterns.
- Threat-intel IP lists (next spec).

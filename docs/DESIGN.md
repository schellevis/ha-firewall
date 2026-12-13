# HA Firewall — design notes

Background, decisions and verified upstream facts behind the integration. User-facing
behaviour is in [`README.md`](../README.md); contributor conventions are in
[`AGENTS.md`](../AGENTS.md); testing is in [`TESTING.md`](TESTING.md).

All upstream references below were checked against the **published Home Assistant
2026.10.4 wheel** and **aiohttp 3.14.5**, and re-checked on 2026-11-30 against
**2026.12.0b2** (same aiohttp; middleware order, `forwarded.py`, login routes and
the ban accounting unchanged — see "Version pitfalls"). The test suite pins
`pytest-homeassistant==2026.11.3`. The HA `dev` branch differs in places — always
verify against a published wheel.

## Goals and non-goals

Goals (as requested):

1. Act as a firewall for Home Assistant's own web server, **also for Nabu Casa
   Remote UI traffic**.
2. **Login lock**: the login flow is only reachable from the home network (all
   private/loopback/link-local addresses) plus user-configured trusted networks.
3. **Country filter**: block *all* HTTP traffic from outside an allowlist of
   countries (default `NL`).
4. **Emergency access**, both: switches in HA *and* a TOTP-protected secret unlock
   URL that temporarily allowlists the caller's IP.
5. Repeated failed logins → blocked: delegated to HA's built-in `ip_ban`.

Non-goals (decided deliberately):

- **No own blocklist / ban manager** — HA's `http: ip_ban_enabled` +
  `login_attempts_threshold` already does this and sees the real IP via Nabu Casa.
- **Allowlist only**, no country denylist mode.
- **No public-IP detection** (router sensor, DynDNS, "what is my IP" service): home
  access is detected via the local address. Logging in at home must therefore use
  the internal URL (see README "Companion app").
- No filtering of cloudhooks, Alexa or Google Assistant (they do not pass through
  aiohttp, see below).
- No MaxMind support, no user-supplied database file, no per-user rules.

## Prior art (searched 2026-11-29)

No existing integration combines login restriction, country filtering and an
emergency unlock:

- [`raivisdejus/ha-disable-external-login`](https://github.com/raivisdejus/ha-disable-external-login)
  — blocks `/auth/login_flow` and `/auth/authorize` outside configured networks; no
  country filter, no unlock. Its middleware injection technique was the starting
  point, but it does **not** clear aiohttp's middleware cache (see below).
- [`ichnusa82/gatekeeper_ip`](https://github.com/ichnusa82/gatekeeper_ip) — a UI
  around HA's ban list (whitelist, timed bans, Telegram). No login restriction or
  country blocking; geolocates by sending visitor IPs to `http://ip-api.com`
  (third party, unencrypted) — exactly what this integration avoids.
- HA's per-user **`local_only`** option is *not* equivalent: it blocks **all**
  non-local traffic including token refresh (so the Companion app stops working on
  mobile data), rejects every cloud connection, and is only checked *after* the
  password has been validated (`components/http/auth_util.py`,
  `components/auth/login_flow.py`).
- Forum answers usually suggest a GeoIP reverse proxy (nginx) in front of HA, which
  does not cover Nabu Casa Remote UI.

## Verified facts the design relies on

- **Nabu Casa passes the real client IP.** snitun sets the transport `peername` to
  the client IP (`snitun/multiplexer/transport.py`, snitun 0.47.0), so
  `request.remote` is the visitor's address. HA's forwarded middleware skips cloud
  requests (`components/http/forwarded.py`), so the address cannot be spoofed with
  `X-Forwarded-For` over Remote UI. Remote UI uses the same aiohttp app as direct
  connections, so one hook covers both. *Verified by source reading only; not
  tested live.*
- **Cloudhooks, Alexa and Google bypass aiohttp**: cloud webhooks are dispatched via
  `MockRequest(remote=None)` (`components/cloud/client.py`), never through the HTTP
  server.
- **Login vs. staying logged in are separate endpoints.** Login: `/auth/providers`,
  `/auth/login_flow`, `/auth/login_flow/{flow_id}` (and the `/auth/authorize` page).
  Token refresh: `/auth/token` with `grant_type=refresh_token`, which is *not*
  blocked. Access tokens live 30 minutes; refresh tokens expire after **90 days
  without use** and every use extends them (`auth/const.py`, `auth/auth_store.py`).
  A Companion app that logged in once keeps working; a fresh login is only needed
  after 90 idle days, a revoked token, or a reinstall.
- **HA's built-in ban is off by default**: `login_attempts_threshold` defaults to
  `-1`. A Repairs issue tells the user to enable it.
- **Middlewares are frozen before custom integrations load.** HA starts the HTTP
  server as soon as `frontend` is set up, before custom integrations; aiohttp then
  freezes the middleware list. HA keeps the *router* unfrozen (it patches
  `app._router.freeze`) so integrations can still register views.

## Request hook (the core trick)

`hook.install_hook()` adds one aiohttp middleware to the already-running app:

- aiohttp builds the chain with `for m, _ in app._middlewares_handlers:
  handler = partial(m, handler=handler)`, so **tuple element 0 is innermost** and
  the last element is outermost.
- The firewall must be **innermost**: it must run *after* HA's forwarded middleware
  (so `request.remote` reflects a trusted `X-Forwarded-For` behind a reverse proxy)
  and after the ban middleware (natively banned IPs are rejected by HA first).
- Frozen app (normal case): **prepend** `(middleware, True)` to
  `app._middlewares_handlers`, set `app._run_middlewares = True`, and call
  `aiohttp.web_app._cached_build_middleware.cache_clear()`.
- Unfrozen app (some test setups): **append** to the public `app.middlewares` list —
  `_prepare_middleware` iterates `reversed(app._middlewares)`, so the last public
  element becomes tuple element 0. Both timings are tested.
- **Cache clear is essential**: aiohttp memoises built chains per handler in an
  `lru_cache`. Without clearing it, every route served before installation keeps
  its old chain and bypasses the firewall. ha-disable-external-login misses this.
  Tests warm a *real* route first (a non-existent route uses an uncached
  `SystemRoute` and would hide the bug).
- Prerequisites are validated before mutating; on failure everything is rolled
  back, a `hook_failed` Repairs issue is raised, and setup still succeeds (so the
  user sees that the firewall is **not** protecting). The switches are then
  **unavailable** (`FirewallRuntime.hook_installed`), so they cannot look healthy
  while nothing is enforced. Every reload retries the install.
- **Order self-check** (`hook.hook_order_ok`): after install the effective chain
  (frozen: `_middlewares_handlers` order; unfrozen: reversed public list) must
  contain HA's `forwarded_middleware` *outside* the firewall, and the
  `ban_middleware` (when present) too. Otherwise the `hook_failed` issue is
  raised. The middleware stays installed: the forwarded-chain rule below makes a
  firewall that runs before `forwarded` fail **closed** for proxied requests
  (`request.remote` is then the proxy, but the `X-Forwarded-For` chain names an
  outside client), and for direct connections the peer *is* the client.
- These are private aiohttp attributes. `tests/test_hook.py` fails if they change —
  re-run the suite after every HA/aiohttp upgrade.
- On every request the middleware calls `runtime.active(hass)`: the one
  process-wide state plus the enabled `ha_firewall` entry, or `None`. `None`
  (no state, or the entry disabled, ignored or removed) allows the request.
  The call only reads `hass.data` and the in-memory config-entry index. The
  middleware still does no I/O, starts no task and awaits only the next handler.

## Decision order

First match wins (`rules.decide`, plus row 1 in the middleware):

1. Supervisor unix socket (HA's `is_supervisor_unix_socket_request`) → allow.
2. Local (HA's `is_local`) or trusted network → allow.
3. Unlock path `/api/ha_firewall/unlock/…` → allow (handled by the unlock view). This row is before every refusing rule, so the unlock path never appears in block records.
4. Method filter on and the method is not one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS → 405 (`Rule.METHOD`), with `Allow` listing those seven methods in that order. The comparison is case-sensitive. Home Assistant's C parser delivers only llhttp's upper-case methods; the pure-Python parser upper-cases. A lower-case method passed straight to `decide` is refused.
5. IP has an unexpired unlock grant → allow.
6. Login lock on and login path → 403.
7. Country filter on, database loaded, and not (callback exemption on and the path is a callback route, see below), country not allowed or unknown → 403, unless the client is identified and its AS number (ASN database loaded) is on the AS allowlist → allow.
8. Otherwise allow.

**Callback exemption (row 7).** `rules.is_callback_path` matches the exact paths in `const.CALLBACK_PATHS_EXACT`, the prefixes in `CALLBACK_PATH_PREFIXES` followed by exactly one non-empty segment that is not `.` or `..` (aiohttp's `{webhook_id}` placeholder also matches one segment), and `TELEGRAM_CALLBACK_PREFIX` followed by a canonical positive decimal bot id (Telegram registers `/api/telegram_webhooks_<bot id>`; the bare `/api/telegram_webhooks` is never requested). These routes authenticate the caller themselves, and a sender (Telegram, Alexa, Google, a webhook source) cannot be expected to come from an allowed country. The middleware passes `callback_exemption=rt.callback_exemption and not _encoded_separator(request)`: aiohttp routes on the still-encoded path while `request.path` is decoded, so a raw path containing `%2f`, `%5c` or `%2e` never gets the exemption. Only row 7 is affected: the method filter, unlock grants, trusted rows and the login lock are unchanged (no callback route is a login path). Not exempted: `/auth/token` (authenticates with user credentials and is a brute-force target), and Meraki, Foursquare and DoorBird callbacks (not core machine-to-machine routes of the verified set; use an AS allowlist entry for their network).

**Method filter, verified on HA 2026.11.3 / aiohttp 3.14.5.** Every `HomeAssistantView` registers only GET, POST, DELETE, PUT, PATCH, HEAD and OPTIONS (`helpers/http.py` around the method tuple), including ingress (`components/hassio/ingress.py`). The only `*` route in core is the separate HTTP→HTTPS redirect application (`components/http/server.py`). aiohttp resolves the route before middlewares run, so for any other method its 405 or 404 handler is already selected. The firewall is the innermost middleware: it replaces that response with its own and records the block. Home Assistant's auth middleware is outer and has already run. The C parser rejects method tokens outside llhttp's table (for example `TRACK`, `FOO`, and lower-case names) with 400 before any middleware, so those requests are never seen here. The filter's value is the block log, the sensor and the events, plus coverage of a custom integration that registers a `*` route. There is no ingress exemption: ingress itself only registers the seven methods.

IPv4-mapped IPv6 addresses are normalised for policy. A missing/unparseable remote
is an *unidentified client*: never trusted, never unlocked, unknown country.

**Forwarded-chain rule** (`rules.resolve_client`, security review 2026-11-29 #1):
HA's forwarded middleware takes the right-most *untrusted* `X-Forwarded-For`
entry as `request.remote`. With a pass-through proxy (or too wide
`trusted_proxies`) a client sending `X-Forwarded-For: 8.8.8.8, 10.0.0.1` became
`10.0.0.1` — local — and bypassed the rules. A local/trusted `request.remote`
is therefore only believed when **every** entry of the raw `X-Forwarded-For`
chain is local/trusted too; otherwise the client is unidentified. Legitimate
setups are unaffected: an appending proxy puts the real client right-most (a LAN
client via the proxy yields an all-local chain), and a private address never
legitimately appears to the right of an outside one. Basing "local" on the
transport peer instead is not an option: behind a proxy the peer is always the
(local) proxy. Not fixable here: a pass-through proxy lets the client send a
*single* private, allowed-country or allowlisted-AS address (documented in the README).

**Exceptions in `decide`** (review #21) are not caught: aiohttp answers 500 and
the handler is never reached, i.e. the hook fails closed.

**Fail-open on GeoIP is deliberate**: if the database cannot be loaded, only the
country rule is skipped (with a Repairs issue). The login lock still works, so
nobody can log in from outside, while the user's own app does not get locked out on
mobile data because of a broken download.

**Fail-closed AS exemption**: an address the country filter would block is allowed
only when the client is identified, the AS allowlist is non-empty, an ASN lookup is
available and the looked-up number is on the allowlist. If the ASN database is not
loaded nothing is exempted (the country filter behaves as before). The ASN lookup runs
only in that would-block case, so it never affects allowed countries or an empty
allowlist, and never the login lock (row 6 precedes row 7, so a login path from an
allowlisted AS is still blocked).

## TOTP unlock

- Secret 256-bit path id (`secrets.token_urlsafe(32)`) + 6-digit TOTP (30 s step,
  ±1 step window). Enrollment requires a valid code; that code's time-step counter
  is stored as `enrolled_counter` so it cannot be replayed on the unlock URL.
- **Replay protection**: a code is accepted only if its counter is strictly greater
  than the last used counter. Verify → write → grant is one serialized operation
  (an `asyncio.Lock`, run as a manager-owned task awaited through
  `asyncio.shield`, so a cancelled HTTP request cannot release the lock while the
  executor write is still running).
- **Confirmed write**: HA's `Store.async_save` is *not* used for the counter
  record. In 2026.10.4 it silently defers writes while stopping, skips read-only
  storage and catches/logs write errors — a grant could survive a failed write and
  the code could be replayed after a restart. The record is written with
  `helpers.json.save_json(..., private=True, atomic_writes=True)` to
  `.storage/ha_firewall.unlock` (Store-compatible envelope) via the executor, and
  `hass.is_stopping` is checked before and after; any failure → HTTP 503, no grant.
  Unreadable/malformed records put the unlock in an "unavailable" state (503)
  instead of silently treating it as first use.
- **Wrong ids are not counted** (review #3): a request with a wrong id is a plain
  404, like any unknown URL. Counting them let anyone *without* the 256-bit id get
  a spoofable address (via `X-Forwarded-For`) banned by HA or rate-limited — ban
  poisoning, e.g. of the owner's home IP. Scanning the id space is hopeless anyway.
- **Wrong codes on the valid id feed HA's native ban** through a local adapter
  (`unlock.async_count_native_failure`) that reproduces the accounting tail of
  `process_wrong_login` (threshold check, Supervisor-IP exemption,
  `async_add_ban`). The address is normalised (IPv4-mapped → IPv4) for counting,
  and a ban is added for **both** spellings of an IPv4 address, because HA's ban
  middleware compares the raw `request.remote` and either spelling could
  otherwise evade a ban on the other (review #13). `process_wrong_login` itself is
  **not** used: it logs the requested URL — which contains the secret id — and
  does a reverse-DNS lookup of the visitor IP. HA 2026.10.4 has no separate
  accounting helper; 2026.12 adds `_async_count_wrong_login`, but it is private
  and `process_wrong_login` still logs the URL, so the adapter stays.
- **Limiter** (wrong codes on the valid id, window 1 h; review #4):
  - per *source* (IPv4 address or IPv6 `/64`, so rotating interface ids does not
    help): 5 → that source is limited;
  - soft global 20 → only sources without a failure in the window may try (one
    attempt each); a persistent notification suggests resetting the URL;
  - hard global 60 → nobody may try (absolute cap on TOTP guesses).

  Trade-off: a pure global lock let four addresses that know the URL lock the
  owner out for an hour; without any global cap an attacker with many addresses
  could brute-force the 6-digit code. Now locking everyone out needs ~40 fresh
  sources per hour, while total guesses stay ≤ 60/hour (≈ 1.8·10⁻⁴ success
  chance per hour with 3 valid codes in the ±1 window).
- **Check and accounting are one operation** (reviews #5, #17): the
  authoritative `limited()` check, verification, the failure record and the
  native accounting all run in the manager-owned, shielded task under the lock.
  A concurrent burst can no longer pass the check before the first failure is
  counted, and cancelling the HTTP request cannot skip the accounting. The view
  still does a cheap `limited()` pre-check (before reading the body), and the GET
  form is rate-limited too (review #16). `UnlockResult.LIMITED` is returned from
  the locked check.
- **Committed grant wins** (review #18): country lookup and notification after a
  committed grant are isolated (logged on failure); the caller gets 200.
- **Grant expiry** uses the wall-clock expiry *and* a `time.monotonic()` deadline,
  whichever comes first, so setting the system clock back cannot extend a grant
  (review #24). Durations are clamped to 5–1440 minutes at grant time.
- **Record validation** (review #10): a missing file is a fresh start; a file with
  JSON `null`, a wrong `key`, an unsupported `version`, a `minor_version` < 1, a
  malformed `secret_id` or a negative/non-integer counter puts the unlock in the
  "unavailable" state (503). A verified reset writes a fresh record for the new
  secret (`async_write_fresh_record`), which also recovers a corrupt record.
- One live `UnlockManager` per process. A reload with the same secret reuses it
  (lock, counter, grants, limiter). **Rotation** ("Reset emergency unlock")
  retires the old manager under its lock — waiting for an in-flight write,
  revoking all grants, making the old URL 404 — *inside the options flow, before
  the reset is acknowledged* (review #12); the scheduled reload then only loads the
  manager for the new secret. If that reload fails, unlocking stays disabled
  (fail closed) until the next successful reload.

## Configuration lifecycle

One `FirewallRuntime` lives in `hass.data[DOMAIN]` for the whole process. It is
created on the first setup, before that setup's first `await`, and it is never
replaced or removed. The request middleware calls `runtime.active(hass)` on every
request: the state plus the one enabled `ha_firewall` config entry, or `None`
(allow) when there is no state or no enabled entry. `single_config_entry` means
at most one such entry. Enforcement therefore stops at the moment of a disable
or removal, because Home Assistant updates `disabled_by` and drops the entry
from its in-memory index before it awaits the integration.

- Options are applied **in place** by one process-lifetime
  `SIGNAL_CONFIG_ENTRY_CHANGED` listener (never removed): a new immutable
  `FirewallSettings` is assigned in one statement, with no reload, so enforcement
  never pauses and grants keep their expiry. The listener ignores other domains,
  ignored entries (`source=ignore`) and changes other than `ADDED`/`UPDATED`.
  Invalid options (any exception from `build_settings`, including type errors
  from API writes) keep the previous settings.
- **Setup never fails open on bad options** (review #14, and non-`ValueError`
  failures such as `OverflowError` on `unlock_minutes: 1e400`): `_settings_from`
  catches `Exception` and uses `build_safe_settings` — unusable trusted networks
  are dropped, an unusable country list falls back to the default, an unusable
  duration to 60 minutes, an unusable AS list to no exemptions — and the hook is
  still installed. `rules.clamp_minutes` itself is unchanged and still raises.
- **State before the first await.** The first setup creates the runtime
  (settings from the stored options, rule switches on, block log off, GeoIP not
  yet loaded), stores it, and installs the hook before its first `await`. The
  login lock therefore holds while the GeoIP database and the unlock manager
  load, and keeps holding if that setup then fails (`SETUP_ERROR`). A reload or
  a later entry reuses the same object: settings are derived again, the blocked
  count is rolled to today, and the hook install is idempotent. There is no
  second runtime and no publication turn.
- `unlock_minutes` is clamped to 5–1440 server-side (flow, setup, grant time;
  review #15); the selector only limits the UI.
- `async_migrate_entry` accepts version 1 and refuses newer versions (downgrade).
  A missing `enrolled_counter` falls back to the current time step, so only codes
  newer than setup are accepted (review #23).
- **One database object per kind, owned by the state:** `async_setup_entry`
  constructs the country `GeoIPDatabase`, the ASN `GeoIPDatabase` and the one
  `BlockLog` when it creates the state (no I/O, no thread). Every later setup
  reuses those same objects. `close()` bumps the generation so in-flight
  database work cannot swap a reader in afterwards; a later setup loads the same
  object again. A loaded database is therefore reused instead of being re-read
  from disk, so a deleted or damaged file cannot switch the country filter off
  on reload; only a validated download replaces it.
- **Settings published before any await:** the change listener assigns
  `rt.settings = build_settings(entry.options)` synchronously, and setup derives
  settings in the same turn as it creates or reuses the state. An options change
  during a reload gap or after a failed setup is applied to the live state
  immediately. Invalid options keep the previous settings.
- **ASN observer on the state object:** one swap/close listener is registered on
  `rt.asn_db` when the state is created and is never removed. On notification,
  when `active(hass)` is not `None`, it re-evaluates the ASN issues, including a
  swap that finishes during a reload or after a failed setup. The country
  database listener stays entry-scoped (`entry.async_on_unload`).
- **Database-owned, race-safe work** (unchanged, in `geoip.py`): `GeoIPDatabase`
  serialises `async_load`/`async_update` per instance under an `asyncio.Lock`,
  and the work runs as a database-owned background task awaited through
  `asyncio.shield`, so cancelling a caller never cancels the work, never
  releases the lock while an executor job is still writing, and never strands
  an opened reader. Each call captures a generation at call time and re-checks
  it after acquiring the lock, before every HTTP attempt (including the
  previous-month fallback) and after the executor job. An update also re-checks
  after the download and before submitting the install. A changed generation
  returns at each of those checks that runs before a fetch or before an install
  is submitted, so work that has not started — including a call still queued on
  the lock — neither fetches nor installs. The checks do not cancel a fetch
  already in progress or an install callback already handed to the executor.
  That callback can still `os.replace` the database file and write the month
  metadata. After any executor job already submitted, a changed generation
  closes the reader the job returned and does not swap that reader in.
  `close()` bumps the generation, drops the reader and clears the cache.
- **ASN load follows the allowlist:** the ASN reader is loaded only while
  `allowed_asns` is non-empty. The sync task returns immediately when
  `active(hass)` is `None`, and after every await it closes the reader when the
  list is now empty. An exception is logged as one warning naming the exception
  type and does not itself close the reader. A reader that is already loaded
  stays loaded. `asn_database_unavailable` is raised only while an enabled entry
  has a non-empty allowlist and the reader is not loaded.
- **Hosting-ASN advisory:** when `allowed_asns` contains a number from the
  built-in `HOSTING_ASNS` table, a `hosting_asn_allowed` Repairs warning lists
  the matches (`AS16509 (Amazon AWS), AS24940 (Hetzner)`, sorted by number and
  `", "` joined), re-evaluated at setup and on every options change. It is
  advisory only: saving such an option is not refused, the table lists
  recognised providers only, and the absence of a warning says nothing about
  whether a network hosts third parties.
- **Reload gap:** unloading an enabled entry leaves the state in place, so the
  firewall keeps enforcing during a reload and while the entry stays enabled
  and `NOT_LOADED`. Entry-scoped listeners and timers go with the unload; the
  state, the readers and the block log do not.
- **End of lifetime** (`end_lifetime`, synchronous, idempotent, not gated):
  resets the rule switches to their defaults and the settings to the strict
  defaults (so a successor entry is never judged with a removed entry's trust),
  replaces the blocked-today stats and clears the "already restored" flag, stops
  the block log, closes both readers, deletes the Repairs issues, and pops the
  unlock manager into `rt.retiring` (a task that revokes every grant). The state
  object stays. Callers that can await then await `rt.retiring`.
  `_async_get_manager` awaits a pending retirement before it loads a new manager,
  so a successor never shares the manager that is being retired.
- **Where the lifetime ends.** Home Assistant dispatches `disabled_by` before it
  unloads, and the sensor's restore data is captured when the platform unload
  removes the entity. The lifetime is therefore ended only where no unload of
  this lifetime will follow: after `async_unload_platforms` succeeds on a
  disabled entry, on removal, and from the change listener when a disabled
  entry's state is not `LOADED`, `SETUP_IN_PROGRESS` or `UNLOAD_IN_PROGRESS`
  (`NOT_LOADED`, `SETUP_ERROR`, `SETUP_RETRY`, `MIGRATION_ERROR`,
  `FAILED_UNLOAD`). A disable during a running setup is cleaned up by the
  unload that follows, or by the listener when that setup fails. Removal with
  no state in this process only deletes the unlock record. Background work
  (ASN sync, the daily update, the issue observers) returns without loading or
  touching issues when `active(hass)` is `None`.
- **Switches.** Each switch sets `_attached` only after it has been added, and
  clears it in `async_will_remove_from_hass`. `_set` (including restore) does
  nothing unless the entity is attached and `active(hass)` is not `None`, so an
  entity left over from a reload cannot change the shared flags or the writer.
  Restore runs after the entity is attached, so it is not dropped.
- The blocked-today count lives on the state's `BlockStats`. `roll_over(today)`
  resets it when the stored day is not `today` (the day argument, not a fresh
  read of the clock). Setup rolls over before its awaits and again after them;
  `record()` rolls over before it counts; the midnight timer rolls over with
  the callback's local date and does not reset a day that a block already
  rolled. The sensor restores the persisted count once per lifetime
  (`stats_restored`), adding it to blocks already counted, and only when the
  stored day is today. A disable ends the lifetime after the sensor has stored
  that extra data, so a same-day re-enable shows the same count. The sensor
  flushes on `EVENT_HOMEASSISTANT_STOP`.

## GeoIP and ASN databases

Two DB-IP Lite MMDB databases share one generic implementation. A
`geoip.DatabaseKind` parameterises everything that differs between them: the file
name, the meta-file name, the download URL, the `database_type` marker a candidate
must contain (lower-cased) and an `extract` callback that maps a record to a value and
must never raise. `COUNTRY` reads `dbip-country-lite.mmdb` / `meta.json` from
`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz` (marker `country`,
value = ISO code); `ASN` reads `dbip-asn-lite.mmdb` / `asn-meta.json` from
`https://download.db-ip.com/free/dbip-asn-lite-YYYY-MM.mmdb.gz` (marker `asn`, value =
`rules.AsnInfo(number, organization)`). Both kinds share the `ha_firewall/` directory
and the same download, validation and swap machinery, and never touch each other's
files or temp files (`<file>.tmp`).

Both kinds fall back to the previous month on 404 (DB-IP "IP to Country Lite" and
"IP to ASN Lite", CC BY 4.0, attribution in README); if that previous month is
already installed nothing is downloaded, so an unpublished new month does not cause
a daily re-download. Downloaded with `User-Agent: Mozilla/5.0` only, checked daily,
replaced when the month changes. Download and decompression are size-limited (64 MiB compressed / 256 MiB
decompressed), gzip must reach end-of-stream with no trailing data, and a candidate
must carry the kind's `database_type` marker and answer for the sentinels `1.1.1.1`
and `8.8.8.8` before it atomically replaces the old one. Lookups are local
(`maxminddb`, `MODE_MEMORY`, LRU 4096). While the AS allowlist is empty the country
download is the only outbound request of the whole integration (it reveals HA's own IP
to DB-IP, nothing else); a non-empty AS allowlist adds a second, conditional monthly
download.

**Structural sentinels**: for both kinds a sentinel is accepted only when
`kind.extract(reader.get(ip))` is non-`None` — for the ASN kind an
`autonomous_system_number` that is an `int` (not `bool`). The sentinels check that a
database answers for known addresses *of the right shape*, deliberately **not** that
it returns specific AS numbers or countries: an exact-number sentinel would turn an
upstream renumbering into a permanent fail-closed state.

**ASN loaded only when used**: the ASN reader is loaded and downloaded only while
`allowed_asns` is non-empty (see "Configuration lifecycle"); when the list is emptied
the reader is closed and no further download is attempted. The downloaded file stays
on disk (like the country file); if the list is later re-enabled the stale file on
disk is used until the next monthly download replaces it. While the list is non-empty
and the ASN database is not loaded, a `asn_database_unavailable` Repairs issue is
active (fail-closed: the allowlist then exempts nobody).

**Repairs grace**: `geoip_unavailable` and `asn_database_unavailable` appear only once
`GeoIPDatabase.update_attempted` is true: the flag is set in a `finally` of
`_run_update` after a download attempt has completed (successful, failed or raised),
only if `close()` did not run meanwhile (stale generation), and `_notify()` then makes
the listeners re-evaluate. `close()` resets the flag, so a restart or lifetime end
starts the grace over; the daily update does not. There is no wall-clock bound (an
attempt may try two candidate months). This stops the issues flashing on a first
install, where the first download is still running when setup finishes.

Supply-chain trust (review #22): the checks are structural only. DB-IP publishes no
checksum or signature for either Lite file and the download uses normal HTTPS CA
validation (no pinning), so country and AS classification depend on DB-IP and the TLS
path.

## Version pitfalls (HA 2026.10.4)

**Compatibility check** (`compat.py`): the private `http.ban` symbols
(`KEY_BAN_MANAGER`, `KEY_FAILED_LOGIN_ATTEMPTS`, `KEY_LOGIN_THRESHOLD`) are imported
only there, each resolved independently with `getattr` behind an `ImportError`
fallback, so a rename in Home Assistant can never stop the integration (and its hook)
from loading. Consumers use module-qualified access (`compat.KEY_...`) so a patched
value reaches every use site. A `None` key means "renamed or removed" and is distinct
from "IP ban disabled" (keys resolved, ban manager not in the app). Setup calls
`missing_surfaces(hass)` before its first `await` and raises the `compat_changed`
Repairs issue (the names go in the `{surfaces}` placeholder); the check never raises
(an unexpected exception reports that surface as missing). Degradation: native ban
accounting is skipped (logged once per process) when `native_accounting_ok(app)` is
false; when `aiohttp.web.BaseRequest.ATTRS` no longer lists `_client_max_size` the
unlock POST accepts only an identity-encoded body with a known `Content-Length` within
the limit and answers 413 otherwise, before any code evaluation or accounting (aiohttp
decompresses bodies, so the length alone would not bound the decoded form). The
threshold comparison in setup never raises on a malformed value.

- Flow schemas use `probatio`, not `voluptuous`.
- `hass.async_add_executor_job(target, *args)` accepts **no keyword arguments** —
  wrap with `functools.partial`.
- `Store.async_save` does not confirm persistence (see TOTP unlock).
- `process_wrong_login` logs the URL and does reverse DNS; no `_async_count_wrong_login`
  (2026.12 adds it as a private helper and bounds the reverse DNS to 1 s, but still
  logs the URL).
- 2026.12: `util.network.is_local` treats all of `fc00::/7` as local (was
  `fd00::/8`), so the login lock and country filter inherit that wider range.
- Checked in the cached 2026.10.4 wheel
  (`config_entries.py`): `async_set_disabled_by` does **not** dispatch
  `SIGNAL_CONFIG_ENTRY_CHANGED` (only `async_update_entry` and state changes
  do). On 2026.10.x a disable of a `LOADED` entry is cleaned up by
  `async_unload_entry`, a disable of a `SETUP_ERROR` entry by the listener on
  the following `NOT_LOADED` state change, and a disable of an entry that is
  already enabled-`NOT_LOADED`, `FAILED_UNLOAD` or `MIGRATION_ERROR` is not
  cleaned up until removal or restart. Enforcement still stops immediately,
  because the middleware's enabled-entry check does not depend on that signal.
  Home Assistant 2026.11.3 does dispatch from `async_set_disabled_by`, so the
  listener runs the cleanup at once in those states. See "Known limitations".
- `homeassistant.helpers.http` logs every view path at DEBUG (including the unlock
  path); `aiohttp.access` logs request lines at INFO when enabled.

## Logging and events

- Block events/log lines: once per `(ip, rule)` per hour **and** at most
  `BLOCK_EMIT_LIMIT` (30) per `BLOCK_EMIT_WINDOW` (1 min) globally (review #6). A
  source suppressed by the global budget is not marked as logged, so it can be
  logged later; the number of suppressed emissions is logged as one summary line
  with the next emitted block. The counter always counts.
- Attacker-controlled values (`request.path`, country, method) are passed through
  `rules.sanitize` before logs, events and the sensor attributes: non-printable
  characters become Python escapes, backslashes are doubled, length ≤ 200
  (review #7). Note that HA's own `security_filter` already rejects CR/LF/TAB in
  the path with 400, before the firewall; ESC, VT, U+2028 etc. do get through.
- The unlock view logs one line per *wrong code* (IP only); wrong ids are silent.
- **Blocked-requests file** (opt-in, `blocklog.py`): one line per
  block, *not* throttled, in `<config>/ha_firewall/blocked.log`. The attacker
  controls the volume, so both resources are bounded: disk by rotation (5 MB,
  two backups) and memory by one bounded queue (10,000 lines) that lives as long
  as the `BlockLog` object. Overflow is dropped and counted; the writer writes
  the count as a `#` line when the queue is empty again and before it exits, so
  the loss is reported even when no further request arrives. The middleware
  keeps its "no I/O, no executor job" rule: it formats the line from already
  sanitized values and calls `put_nowait`; a daemon thread owns the file and is
  the only code that touches the disk. Files are created 0600 and an existing
  file is `fchmod`ed to 0600 on open (rotated files keep that mode). A write
  error is logged once per failure streak (exception type only) and the writer
  keeps running.
- **Block log lifecycle.** The `BlockLog` object is process-wide like the
  databases. `start`/`stop`/`write` are called from the event loop only and
  never block or raise; in particular a thread that cannot be started is logged
  and leaves `active` false, so it cannot prevent `install_hook`. Accepting
  lines follows the `log_blocked` switch (`FirewallRuntime.log_blocked`, a
  runtime flag like the rule switches, not a setting; `sync_block_log` on toggle
  and restore, the flag lives on the process-wide state and survives reloads;
  a switch that is no longer attached,
  or that runs while no entry is enabled, does not write the flag and does not
  start or stop the shared writer); `end_lifetime` calls `stop()`. It was an
  option in earlier builds: setup seeds the flag from a stored `log_blocked`
  option (only a literal `true` turns it on) and removes the option once. There is at most **one** writer
  thread: `stop()` only queues a sentinel, and a `start()` while the old thread
  is still draining re-uses that thread instead of creating a second one (two
  handlers rotating the same file would lose lines). The thread ends at a
  sentinel only if, under the lock, logging is still off and the queue is
  empty; all its file work is done before that decision. On
  `EVENT_HOMEASSISTANT_CLOSE` the log is stopped and the thread joined in the
  executor (at most 5 s), so a normal shutdown writes out the queue.
- **Block log line format.** Space separated, path last because a path may
  contain spaces; spaces in the earlier fields become `_`. `sanitize` escapes
  every character `str.splitlines` splits on, so one block is always one line.
  The address goes through `sanitize` too (in the hook, so also for the HA log,
  the event and the sensor): an IPv6 scope id (`%...`) is free text that
  `ipaddress` and HA's forwarded middleware keep verbatim. The unlock path can
  never appear: `decide` allows it (row 3) before the method rule (row 4) and
  before every other refusing rule.
- **Remote UI column (display only).** The line is
  `<stamp> <rule> <via> <ip> <country> <method> <path>`; `via` is `remote_ui`
  or `direct`, from `hook.is_remote_ui_request()`, which reads hass-nabucasa's
  `is_cloud_request` ContextVar (set by HA's forwarded middleware when the
  request comes through Remote UI). It lives in `hook.py`, not `rules.py`. The
  event carries the same `via` field and Check my connection shows it. No
  decision, trust, unlock or rate-limit key depends on it. The extra column
  changed the file format; consumers of older files must account for it.

## Secrets at rest

The TOTP secret and the unlock id are stored in plain text in the config entry
(`.storage/core.config_entries`) and therefore in backups (review #20). HA offers
no secret store for integrations; keeping the seed elsewhere would not survive a
restore. The README tells users to protect backups and to reset the emergency
unlock after possible exposure. The replay record holds only `sha256(secret)[:16]`.

## Known limitations and open issues

- Nabu Casa Remote UI and a physical Companion app were not tested live (E2E
  simulates foreign clients via trusted-proxy `X-Forwarded-For`).
- Already-open websockets are not closed when a grant expires or a switch is turned on.
- A grant is per IP address, not per person: everyone behind the same public
  address (CGNAT, hotel/office Wi-Fi) passes during the grant (review #19).
- The unlock view answers 200 for the right id and a 404 identical to aiohttp's own
  (`404: Not Found`) otherwise (review #25); with a 256-bit id this is not a
  practical oracle. It identifies the client exactly like the firewall
  (`resolve_client`): an unidentified client gets 404 without any accounting.
  Bodies are limited to 64 KiB, like HA's own unauthenticated auth views. The
  view sets `request._client_max_size` itself before parsing the form, because
  `HomeAssistantView.max_body_size` is only honoured from HA 2026.11 (on 2026.10.x
  the general 16 MiB limit would apply; found by the Docker e2e on 2026.10.4).
- A pass-through reverse proxy (client `X-Forwarded-For` forwarded unchanged) lets
  a client claim any single address; only the forwarded-chain rule above is
  enforced (review #1).
- Minor: the per-IP limiter's purge stops at the first dict entry with fresh
  timestamps, so stale failures of later entries can linger and a user may hit the
  per-IP 429 slightly early (strict direction only).
- Minor: the Dutch translation says "nood-release-URL"; "noodontgrendel-URL" reads better.
- The compressed database download is buffered in memory (≤ 64 MiB).
- Startup window: the HTTP server starts in bootstrap stage 0 (with `frontend`),
  custom integrations in stage 2. Before `async_setup_entry` runs nothing is
  enforced; from its first event-loop turn the process-wide state enforces (see
  "Configuration lifecycle"). Recovery/safe mode never load the integration.
- Disabling the entry while its platform unload fails turns enforcement off.
  Previously the previous runtime kept enforcing.
- On Home Assistant 2026.10.x, disabling an entry that is already
  enabled-`NOT_LOADED` (only reachable by unloading an enabled entry without
  reloading it) stops enforcement immediately, but the cleanup runs only at
  removal: an unexpired unlock grant from before the disable is valid again
  after a re-enable until its own expiry; switch flags are restored from their
  last state as usual. Likewise on 2026.10.x, disabling an entry that is already
  `FAILED_UNLOAD` or `MIGRATION_ERROR` (Home Assistant's reload then raises and
  no state changes) stops enforcement immediately and leaves the cleanup to
  removal or restart. On Home Assistant 2026.11 and newer the change listener
  runs the cleanup immediately in these cases. See "Version pitfalls".
- Stored options whose `unlock_minutes` raises something other than
  `ValueError` (for example `OverflowError` for `1e400`) used to prevent the
  firewall from starting. Setup now falls back to 60 minutes and still installs
  the hook. The options flow cannot store such a value.
- GeoIP download: the final URL must be https; an http intermediate redirect hop
  followed by an https final hop is not detected (redirects are still followed).
- Out of scope, recorded from the 2026-11-30 review (functional changes): redacting
  secret path segments (webhook ids, tokens) from `last_path`/logs/events; a
  long-term budget for wrong TOTP codes (≈79 %/year at the 60/h hard cap with a
  leaked URL); rejecting host bits and `/0` in trusted networks; putting the
  authorization-code exchange on `/auth/token` under the login lock; reporting a
  failed record write in the TOTP reset flow.

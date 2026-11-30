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
  user sees that the firewall is **not** protecting). The two switches are then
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

## Decision order

First match wins (`rules.decide`, plus row 1 in the middleware):

1. Supervisor unix socket (HA's `is_supervisor_unix_socket_request`) → allow.
2. Local (HA's `is_local`) or trusted network → allow.
3. Unlock path `/api/ha_firewall/unlock/…` → allow (handled by the unlock view).
4. IP has an unexpired unlock grant → allow.
5. Login lock on and login path → 403.
6. Country filter on, database loaded, country not allowed or unknown → 403.
7. Otherwise allow.

IPv4-mapped IPv6 addresses are normalised for policy. A missing/unparseable remote
is an *unidentified client*: never trusted, never unlocked, unknown country.

**Forwarded-chain rule** (`rules.resolve_client`, security review 2026-11-29 #1):
HA's forwarded middleware takes the right-most *untrusted* `X-Forwarded-For`
entry as `request.remote`. With a pass-through proxy (or too wide
`trusted_proxies`) a client sending `X-Forwarded-For: 8.8.8.8, 10.0.0.1` became
`10.0.0.1` — local — and bypassed both rules. A local/trusted `request.remote`
is therefore only believed when **every** entry of the raw `X-Forwarded-For`
chain is local/trusted too; otherwise the client is unidentified. Legitimate
setups are unaffected: an appending proxy puts the real client right-most (a LAN
client via the proxy yields an all-local chain), and a private address never
legitimately appears to the right of an outside one. Basing "local" on the
transport peer instead is not an option: behind a proxy the peer is always the
(local) proxy. Not fixable here: a pass-through proxy lets the client send a
*single* private or allowed-country address (documented in the README).

**Exceptions in `decide`** (review #21) are not caught: aiohttp answers 500 and
the handler is never reached, i.e. the hook fails closed.

**Fail-open on GeoIP is deliberate**: if the database cannot be loaded, only the
country rule is skipped (with a Repairs issue). The login lock still works, so
nobody can log in from outside, while the user's own app does not get locked out on
mobile data because of a broken download.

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

- Options are applied **in place** (a new immutable `FirewallSettings` assigned in
  one statement) — no reload, enforcement never pauses, grants keep their expiry.
  Invalid options (also type errors from API writes) keep the previous settings.
- **Setup never fails open on bad options** (review #14): if `build_settings`
  rejects the stored options, `build_safe_settings` is used — unusable trusted
  networks are dropped, an unusable country list falls back to the default, an
  unusable duration to 60 minutes — and the hook is still installed.
- `unlock_minutes` is clamped to 5–1440 server-side (flow, setup, grant time;
  review #15); the selector only limits the UI.
- `async_migrate_entry` accepts version 1 and refuses newer versions (downgrade).
  A missing `enrolled_counter` falls back to the current time step, so only codes
  newer than setup are accepted (review #23).
- **GeoIP across reloads** (review #9): a database that is loaded in memory is
  reused by the new runtime instead of being re-read from disk, so a deleted or
  damaged file cannot switch the country filter off on reload; only a validated
  download replaces it.
- **Reload gap**: on unload the last runtime stays in `hass.data`, so the firewall
  keeps enforcing while a reload is in progress. It is only removed when the entry
  is **disabled** (`entry.disabled_by` is set before unload) or **removed**.
- The blocked-today count lives in runtime stats, is carried over across same-day
  reloads, restored on startup only if `last_reset_date` is today, and flushed on
  `EVENT_HOMEASSISTANT_STOP`. Because HA's restore-state dump may run before that
  flush, the sensor also stores its counters as restore *extra data*.

## GeoIP database

DB-IP "IP to Country Lite" (CC BY 4.0, attribution in README), URL
`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz` (falls back to
the previous month on 404; if that previous month is already installed nothing is
downloaded, so an unpublished new month does not cause a daily re-download). Downloaded with `User-Agent: Mozilla/5.0` only, checked
daily, replaced when the month changes. Download and decompression are size-limited
(64 MiB compressed / 256 MiB decompressed), gzip must reach end-of-stream, and a
candidate must be a "Country" database answering for the sentinels `1.1.1.1` and
`8.8.8.8` before it atomically replaces the old one. Lookups are local
(`maxminddb`, `MODE_MEMORY`, LRU 4096). The only outbound request of the whole
integration is this monthly download (it reveals HA's own IP to DB-IP, nothing else).

Supply-chain trust (review #22): the checks are structural only. DB-IP publishes
no checksum or signature for the Lite files and the download uses normal HTTPS CA
validation (no pinning), so country accuracy depends on DB-IP and the TLS path.

## Version pitfalls (HA 2026.10.4)

- Flow schemas use `probatio`, not `voluptuous`.
- `hass.async_add_executor_job(target, *args)` accepts **no keyword arguments** —
  wrap with `functools.partial`.
- `Store.async_save` does not confirm persistence (see TOTP unlock).
- `process_wrong_login` logs the URL and does reverse DNS; no `_async_count_wrong_login`
  (2026.12 adds it as a private helper and bounds the reverse DNS to 1 s, but still
  logs the URL).
- 2026.12: `util.network.is_local` treats all of `fc00::/7` as local (was
  `fd00::/8`), so the login lock and country filter inherit that wider range.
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
- The unlock view answers 200 for the right id and 404 otherwise (review #25); with
  a 256-bit id this is not a practical oracle.
- A pass-through reverse proxy (client `X-Forwarded-For` forwarded unchanged) lets
  a client claim any single address; only the forwarded-chain rule above is
  enforced (review #1).
- Minor: the per-IP limiter's purge stops at the first dict entry with fresh
  timestamps, so stale failures of later entries can linger and a user may hit the
  per-IP 429 slightly early (strict direction only).
- Minor: the Dutch translation says "nood-release-URL"; "noodontgrendel-URL" reads better.
- The compressed database download is buffered in memory (≤ 64 MiB).

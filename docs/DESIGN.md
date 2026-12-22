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
6. **Tripwire and jail** (added 2026-12): repeat scanners are jailed in an own list (see "Jail").

Non-goals (decided deliberately):

- ~~No own blocklist / ban manager~~ — dropped 2026-12. HA's `ip_ban` still handles
  wrong passwords and wrong unlock codes, but it only reacts to failed logins. The
  owner's block log of 2026-12-01 showed scanners rotating between cloud addresses
  (two Google Cloud hosts with the same ~600-path wordlist four hours apart, one AWS
  host) from allowed-country/allowed-AS space, which neither the country filter nor
  `ip_ban` stops. The jail is a separate list, only fed by tripwire hits (never by
  login-lock hits).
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

1. Supervisor unix socket (`compat.is_supervisor_unix_socket_request`, wrapping HA's helper) → allow. If the helper is missing the request is not treated as Supervisor (fail closed) and `compat_changed` names the surface.
2. Local (HA's `is_local`) or trusted network → allow.
3. Unlock path `/api/ha_firewall/unlock/…` → allow (handled by the unlock view). This row is before every refusing rule, so the unlock path never appears in block records.
4. Method filter on and the method is not one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS → 405 (`Rule.METHOD`), with `Allow` listing those seven methods in that order. The comparison is case-sensitive. Home Assistant's C parser delivers only llhttp's upper-case methods; the pure-Python parser upper-cases. A lower-case method passed straight to `decide` is refused.
5. IP has an unexpired unlock grant → allow.
6. Tripwire switch on, client identified and global, and jailed → 403 (`Rule.JAILED`).
7. Tripwire switch on, client identified and global, and the path is a tripwire → 403 (`Rule.TRIPWIRE`); the middleware then counts the hit and may jail (see "Jail").
8. Threat lists switch on, client identified and global, and the address is on a selected list → 403 (`Rule.THREAT_LIST`, `Decision.source` = lowest-bit list id). Never for local, trusted, unlocked, unidentified or non-global clients.
9. Login lock on and login path → 403.
10. Country filter on, database loaded, and not (callback exemption on and the path is a callback route, see below), country not allowed or unknown → 403, unless the client is identified and its AS number (ASN database loaded) is on the AS allowlist → allow.
11. Otherwise allow.

**Callback exemption (row 10).** `rules.is_callback_path` matches the exact paths in `const.CALLBACK_PATHS_EXACT`, the prefixes in `CALLBACK_PATH_PREFIXES` followed by exactly one non-empty segment that is not `.` or `..` (aiohttp's `{webhook_id}` placeholder also matches one segment), and `TELEGRAM_CALLBACK_PREFIX` followed by a canonical positive decimal bot id (Telegram registers `/api/telegram_webhooks_<bot id>`; the bare `/api/telegram_webhooks` is never requested). These routes authenticate the caller themselves, and a sender (Telegram, Alexa, Google, a webhook source) cannot be expected to come from an allowed country. The middleware passes `callback_exemption=rt.callback_exemption and not _encoded_separator(request)`: aiohttp routes on the still-encoded path while `request.path` is decoded, so a raw path containing `%2f`, `%5c` or `%2e` never gets the exemption. Only row 10 is affected: the method filter, unlock grants, trusted rows, the jail, tripwire and threat-list rows and the login lock are unchanged (no callback route is a login path). Not exempted: `/auth/token` (authenticates with user credentials and is a brute-force target), and Meraki, Foursquare and DoorBird callbacks (not core machine-to-machine routes of the verified set; use an AS allowlist entry for their network).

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
allowlist, and never the login lock (the login row precedes the country row, so a login path from an
allowlisted AS is still blocked).

## Jail

`jail.py`; the middleware consults it synchronously (dict operations, no I/O).
Gated by the `tripwire` switch (default off) for identified, global clients only.

- **Key**: an IPv4 address, or the IPv6 /64 (`rules.source_key`, built from the
  integer value so a client-chosen scope id never survives).
- **Corroboration**: a client is jailed on its second tripwire hit within 10 minutes.
  A hit is answered 403 but not counted when `Sec-Fetch-Site` is present and not
  `none`/`same-origin`, or when `Referer` or `Origin` names a host other than the
  request's host (or cannot be parsed). A lure (`<img src=…/.git/HEAD>` in a page
  or mail) is ignored when the client sends one of those signals: modern browsers
  over HTTPS send `Sec-Fetch-Site`; a page on another host over HTTP often sends
  `Referer`. Many mail clients send neither, so a lure there can still jail.
  A scanner can skip the jail by sending `Sec-Fetch-Site: cross-site` or a
  `Referer`/`Origin` of another host itself (it is still refused).
  Local, trusted and unlocked clients and non-global addresses are never jailed.
- **Caps**: 10,000 entries and 10,000 hit counters in `OrderedDict`s; the oldest is
  evicted in O(1). Expired entries are dropped lazily on lookup and by a daily purge.
  `jail_days` 0 = permanent; changing the option affects new entries only.
- **Store** (`.storage/ha_firewall.jail`, private, atomic, delayed save 10 s): the
  entry holds `since`, `until`, the tripwire *category* and the country, never the path.
  The load is gated: changes before the load finishes are kept and merged
  (the longer `until` wins, permanent beats everything); releases made before the load
  are applied to the stored data, also when the key was jailed again meanwhile. After a
  load error the jail stays memory-only and the file is left untouched. Stored keys with
  `%`, a non-global address or a wrong prefix are skipped. Shutdown flushes the pending
  save; removing the entry deletes the file.
- **Release**: a successful TOTP unlock releases the address; admin services
  `jail_release` (`ip` or `all`) and `jail_list`.
- **Announcements** (notification, event, log line) go through the global emission
  budget, name the canonical key and the category, never the request path.
- **Dry run** uses the read-only `Jail.peek` and skips non-global clients, so it has no
  side effects.

## Threat lists

`threatlists.py`; opt-in, off until the owner selects a list. Row 8 of the decision
order; the middleware only calls `ThreatLists.lookup_id` (pure dict lookups, no I/O).

- **Catalogue and choice.** Three host-only sources, fixed in code (`CATALOGUE`):
  `abuseipdb` (own key, top 10 000 highest-confidence recent reports, door-safe),
  `blocklist_de` (`lists.blocklist.de/lists/all.txt`) and `ipsum` (minimum score option
  `ipsum_min_score`, 1–8, default 2). Evidence for the choice:
  `.paseo-autopilot/20261213T081017Z-threatlists/decisions/D1-sources.md`. On
  2026-12-13 no free list held the owner's three cloud scanners at the default
  thresholds; the AbuseIPDB free list (9 999 addresses) held 0 of 3 although all three
  scored 100; IPsum level 1 held 2 of 3. Not added: Spamhaus DROP (networks only, 0/3),
  CrowdSec, GreenSnow ("reproduction strictly prohibited"), CINS, Emerging Threats,
  Binary Defense, FireHOL (L1 contains private and bogon ranges, unsafe). The
  `door_safe` flag is recorded only; the front door (phase 3) is not built.
- **Download rules.** Generic `User-Agent`; https on every hop, redirects only within
  the source's own host (manual, at most 3); the keyed AbuseIPDB request follows no
  redirect (a redirect is a failed fetch); status 200 or 304 (401/403 mean a key refusal
  for AbuseIPDB only); conditional `If-None-Match`/`If-Modified-Since` when known;
  streamed with a 16 MiB cap; 60 s timeout; at most one outbound request per second
  overall, enforced by a shared monotonic deadline across lists, hops and refresh runs.
  Decoding, parsing, validation, comparison and the digest run in the executor.
- **Validation.** Host lines only (a line with `/` is invalid); distinct valid global
  hosts are counted (non-global are dropped, not invalid). The file is rejected, and the
  previous version kept, when it looks like HTML, more than 1 % of non-comment lines are
  invalid, it has fewer than 1 000 or more than 500 000 distinct valid hosts (IPsum:
  counted over all scores, before the score filter), or the distinct set changes by more
  than 50 % against the previous accepted version. A large change is held once and
  accepted on the next **consecutive** download that is again a large change against the
  accepted version; that download is the one stored and it need not equal the held one
  (until 0.2.2 it had to have the same digest, which froze AbuseIPDB: its free top-10 000
  list never repeats itself between 6-hour downloads, so it stayed on a copy from
  2026-12-14 and fell out of the front door after 3 days). A 304, an invalid download or
  a small change in between resets the candidate. The persisted key is still
  `pending_digest`, so a candidate held by 0.2.2 is confirmed by the first download
  after an update.
- **Refresh and backoff.** A 30-minute timer asks each selected list whether it is due:
  abuseipdb and blocklist_de 6 h, ipsum 24 h. A public list waits at least 1 h after a
  failure. On 429 the wait is the longer of `Retry-After` (1 h when absent) and 1 h; for
  AbuseIPDB also at least 6 h. AbuseIPDB's free key allows 5 calls a day; the 6 h floor
  (at most 4 a day) is persisted **before** the request leaves, in its own atomically
  written file, so it holds after failures and restarts. On 401/403 the integration stops
  calling until the key changes and raises Repairs `abuseipdb_key_invalid`; the refusal
  survives restarts as a short non-reversible key fingerprint, never the key.
- **Storage.** The last attempt, success, ETag and Last-Modified per list live in the
  `Store` `ha_firewall.threatlists`; the raw files are written atomically (`.tmp` plus
  `os.replace`) in a `threatlists` directory beside the GeoIP files and loaded again on
  start. Removing the entry deletes the store and the directory.
- **Retry-After cap.** `MAX_RETRY_AFTER` is 7 days. On HTTP 429 a positive
  `Retry-After` is capped at 7 days before the `timedelta` is built, so a huge
  header cannot raise `OverflowError`. A missing, zero or negative value is treated
  as 1 hour. The wait is still at least the 1 hour failure backoff, and for
  AbuseIPDB at least 6 hours, as in the refresh bullet above.
- **Raw-file write errors.** `_write` removes its `.tmp` file and re-raises on
  `OSError`. For a list body, the caller drops that list's `pending_digest`, logs
  only the list id and `type(err).__name__`, keeps the previous raw file, and
  continues with the other selected lists. The same helper writes the AbuseIPDB
  reservation file; if that write fails, the keyed request is not sent.
- **Index.** `dict[int, int]` per IP version, address → bitmask of list ids, built in
  the executor and swapped in one assignment. A lookup intersects the mask with the
  current selection, so a deselected list stops blocking at once
  (`ThreatLists.set_selection`, called synchronously from the options listener); an
  in-flight download or rebuild for an older configuration is discarded by a generation
  check before the disk write and before publishing.
- **Fail-open and Repairs.** A list that never loaded blocks nothing. Repairs:
  `threat_list_unavailable` (selected but not loaded or failing), `threat_list_stale`
  (last success older than 3 days) and `abuseipdb_key_invalid`. Placeholders carry list
  names only, never the key.
- **Key storage and hygiene.** The key is a credential: it lives in the entry options
  (`abuseipdb_key`) and in a private attribute of `ThreatLists`, excluded from `repr`;
  the options form never pre-fills it; it is sent only as the `Key` header to
  `https://api.abuseipdb.com/…`; it never appears in a log line, exception message,
  event, entity attribute, Repairs placeholder, block log or test output (errors log the
  list id plus `type(err).__name__` or the HTTP status). The e2e passes a real key through
  stdin, redacted (see `docs/TESTING.md`).

## Front door

`frontdoor.py`. Optional (`FirewallRuntime.front_door`, default off; `reset_flags`
sets it off). It applies the path-independent rules to Nabu Casa Remote UI
connections before Home Assistant's TLS handshake. Direct connections are not
attached. `check_policy` does no I/O and starts no executor job.

The catalogue note above, that `door_safe` is recorded only and that the front
door is not built, is the phase-2 wording and is left as it was written. This
section is the phase-3 behaviour: `ThreatLists.door_id` consults `door_safe`.

### Mechanism

Checked against snitun 0.47.0, hass-nabucasa 2.7.0 (image 2026.10.4) and 2.9.0
(image 2026.12.0b3), and the Home Assistant 2026.11.3 sources installed in
`.venv` (line references from the front-door plan's verified facts):

- `hass_nabucasa/remote.py:421-431` (`load_backend`) builds
  `SniTunClientAioHttp` and calls `await self._snitun.start()` with no access
  list, and sets `is_cloud_request`. `close_backend` sets `_snitun = None`.
- `snitun/utils/aiohttp_client.py`: `start(access_list=None)` creates a
  `TransportConnector` and stores it on `self._connector`. The connector keeps
  the policy in `_access_list`.
- `snitun/client/connector.py`: `handler` calls
  `_access_list.check_policy(channel.ip_address)` before `_handle_connection`
  (the TLS upgrade). On `False` it logs `Block request from %s per policy`
  (logger `snitun.client.connector`) and deletes the channel.
- Home Assistant forwards every `remote_*` dispatcher message as
  `async_dispatcher_send(hass, "cloud_remote_update", data)`
  (`homeassistant/components/cloud/const.py`, `DISPATCHER_REMOTE_UPDATE`).
  The integration listens for the literal string `cloud_remote_update`
  (`SIGNAL_CLOUD_REMOTE_UPDATE` in `const.py`). It does not import
  `homeassistant.components.cloud`.
- `hass.data["cloud"]` is the Cloud object; `.remote` is the `RemoteUI`.
- snitun's `AccessList` uses slots, so the policy is a subclass rather than a
  patched instance. A default `AccessList()` (action ALLOW, empty networks)
denies everyone. `FrontDoorPolicy` keeps identity equality and hashing: the
dataclass base would compare field values and would not be hashable. The
owned connector is held with a `weakref`, not the policy.

### Decision order

`FrontDoorPolicy.check_policy` never raises. A wrapped foreign `AccessList` is
asked first. Its denial is returned unchanged: not recorded, and snitun's
warning for it is not suppressed. An exception from the foreign list is logged
at most once per 60 seconds and then treated as allow, after which our rules
run. First match wins:

1. Front-door switch off, or no active firewall → allow.
2. Unspecified address or a non-global address → allow (the HTTP middleware
   decides). `parse_ip` unwraps an IPv4-mapped IPv6 address first.
3. Trusted network → allow.
4. Active unlock grant → allow.
5. Tripwire switch on and the address is jailed → deny `jailed`.
6. Present in Home Assistant's `ip_bans_lookup`, read on every call (the ban
   manager may be absent) → deny `ip_ban`. An IPv4 address is also looked up
   as its IPv4-mapped IPv6 form.
7. Threat-lists switch on and `ThreatLists.door_id` returns a list id → deny
   `threat_list` (the event `source` is that list id).
8. Option `front_door_country` on, country-filter switch on, GeoIP loaded,
   country known and not allowed, and the AS is not on the allowlist → deny
   `country`. An unknown country → allow (the HTTP country filter decides).
9. Otherwise allow.

An exception in our decision fails open (allow) and is logged at most once per
60 seconds. An exception while recording a denial that was already decided
stays a denial: the one-shot suppression slot for that address is dropped and
the error is logged.

### Recording and the snitun log filter

Denials go through `hook.record_block` with rule `door:jailed`, `door:ip_ban`,
`door:threat_list` or `door:country`, method `-`, path `-` and `via` `remote_ui`
(the door only sees Remote UI connections). The callback exemption needs the path
and therefore never applies at the door. The same
throttle as HTTP blocks applies to the event and the Home Assistant log; the
blocked-requests file is not throttled. Before `record_block`, the policy notes
the address on a shared `_OwnDenials` filter (one slot per address, at most
1024). That filter is attached to logger `snitun.client.connector` and drops
the next `Block request from %s per policy` record for exactly that address.
A foreign list's denial is not noted, so snitun's own warning for it stays.

### Attach, reconcile, detach

`FrontDoor` is created in `_create_state` and stored on `FirewallRuntime.door`.
One `@callback` listener per process is registered there on
`cloud_remote_update`. `async_reconcile` runs from `async_setup_entry`, from
that signal, from the options-changed listener, and from `FrontDoorSwitch`
when the flag changes.

Each attachment gets its own `FrontDoorPolicy`, wrapping the access list that
connector already held. Replacing the connector does not move one connector's
foreign list onto another. Reconcile builds the weak reference, installs the
log filter and builds the new policy before it writes `_access_list`. If that
write fails, only what that attempt changed is rolled back, and the previous
connector's list is restored only when it still holds our previous policy. If
the connector already holds our current policy, nothing is reinstalled. A
stale policy of ours is unwrapped once so it is not wrapped again.

Switch off: reconcile installs nothing. A policy that is already installed
stays, and `check_policy` returns allow while the switch is off. Detach runs
only in `end_lifetime` (not on every unload). It writes the wrapped foreign
list back onto the owned connector and removes the log filter. A reload keeps
the door, because the policy reads `active()`.

No `cloud` entry, or a backend that is not loaded (`_snitun` or `_connector`
is `None`), is a no-op and is not a Repair. A missing attribute, or an access
list that is not an `AccessList`, sets `unavailable`. While the switch is on,
`async_reconcile` then creates Repairs issue `front_door_unavailable`; turning
the switch off deletes it. HTTP filtering is unchanged. If `snitun` cannot be
imported, `SNITUN_AVAILABLE` is false, no policy object is created, reconcile
returns immediately and no Repair is raised.

### Private attributes

The attach path reads `hass.data["cloud"].remote._snitun._connector._access_list`.
Those names are private to hass-nabucasa and snitun. A cloud update that
renames them makes the door unavailable (the Repair above) rather than
attaching to the wrong object. `tests/test_frontdoor_contract.py` pins the
signal by reading `homeassistant/components/cloud/const.py` and `client.py` as
text (it does not import `homeassistant.components.cloud`), pins `_connector`
from the installed `SniTunClientAioHttp` source, and runs a real
`TransportConnector` plus `RemoteUI.load_backend` with stubbed registration.
Run that file on `.venv` and on `.venv-2026.12b` after a snitun, hass-nabucasa
or cloud upgrade.

### Recorded interpretations

1. Door-safe list use is `ThreatLists.door_id(ip, now)`: selected, loaded,
   `door_safe`, and last success within `STALE_AFTER` (3 days). A loaded list
   with no recorded last success is not used. Only AbuseIPDB has `door_safe`.
2. `ip_bans_lookup` is checked for the unwrapped address and, for IPv4, for
   `::ffff:` plus that address.
3. Recorded rule names are `door:jailed`, `door:ip_ban`, `door:threat_list`
   and `door:country`. Method and path are `-`.
4. Switch off: reconcile installs nothing new; an installed policy stays and
   answers allow. Detach only in `end_lifetime`.
5. If snitun cannot be imported, the door is inert: no policy and no Repairs
   issue.

### Fail-open choices

- An exception in our decision allows the connection. The HTTP rules still run
  after TLS.
- An exception in a wrapped foreign list is treated as allow, then our rules run.
- An unknown country is allowed at the door.
- Non-global and unspecified addresses are allowed at the door.
- A missing snitun install leaves the door inert. The HTTP firewall is unchanged.
- A failure while recording a denial does not turn that denial into an allow.
- An unexpected connector shape installs nothing and raises
  `front_door_unavailable` while the switch is on.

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
- **Limiter** (wrong codes on the valid id; review #4):
  - per *source* (IPv4 address or IPv6 `/64`, so rotating interface ids does not
    help): 5 per hour and 10 per day → that source is limited;
  - soft global 10 per hour → only sources without a failure in the hour may try
    (one attempt each);
  - hard global 20 per hour → nobody may try; a lockout of 1 hour starts, then
    2, 4, … up to 24 hours if the hard cap is hit again within 24 hours of the
    previous lockout ending; 24 hours of rest reset the duration to 1 hour;
  - hard global 40 per day → nobody may try until older failures leave the
    24-hour window. Without it a guesser staying just under the hourly cap
    (18 per hour from fresh sources) never started a lockout and kept 432
    guesses per day;
  - a persistent notification at 10 wrong codes in an hour or in a day, repeated
    each time that count doubles and at least once per 24 hours while the daily
    count stays at 10 or more (the doubling alone goes quiet at a steady rate).

  Per-source counts are taken by time, not by deque length: `_purge` trims only
  the least recently active sources, so a deque can hold expired stamps. All
  limiter state is in memory; a restart of Home Assistant clears it.

  Trade-off: a pure global lock let a few addresses that know the URL lock the
  owner out; without any global cap an attacker with many addresses could
  brute-force the 6-digit code. Locking everyone out still needs fresh sources
  (the soft cap), while a sustained guesser is held to at most 40 codes per day
  by the daily cap, and to about 20 once the lockout has grown (≈ 4 % success
  chance per year at 40 per day with 3 valid codes in the ±1 window, versus
  ≈ 79 % at the former 60/hour cap). Under the notification threshold 9 per day
  remain possible (≈ 3 % per year). The cost is that someone who has the URL
  can keep the emergency unlock closed for as long as they keep guessing; a
  leaked URL should be reset anyway, and the notification says so.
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
(`KEY_BAN_MANAGER`, `KEY_FAILED_LOGIN_ATTEMPTS`, `KEY_LOGIN_THRESHOLD`) and
`is_supervisor_unix_socket_request` are imported only there, each resolved
independently with `getattr` behind an `ImportError` fallback, so a rename in
Home Assistant can never stop the integration (and its hook) from loading.
Consumers use module-qualified access (`compat.KEY_...`,
`compat.is_supervisor_unix_socket_request`) so a patched value reaches every use
site. The unlock view receives `hass` at registration and does not import
`KEY_HASS`. The front door reads `compat.KEY_BAN_MANAGER` and skips only its
`ip_ban` row when that key is `None`. A missing Supervisor helper returns
`False`. A `None` key means "renamed or removed" and is distinct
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

- **Unspecified addresses** (`0.0.0.0`, `::`): `parse_ip` returns `None`, so the client
  is unidentified and cannot unlock or be jailed. Reason: snitun peers below protocol 2
  send every IPv6 visitor as `0.0.0.0` (`snitun/multiplexer/channel.py:321-325`;
  IPv6 visitors were added in NabuCasa/snitun#484/#490, shipped in snitun 0.47.0), and
  invalid address bytes also decode to `0.0.0.0` (`snitun/utils/ipaddress.py:38-41`);
  otherwise `0.0.0.0` would be one shared identified client with a shared grant and
  jail entry. Whether Remote UI uses protocol 2 is decided by Nabu Casa's backend and
  is not verified; the Remote UI servers have no AAAA record (2026-12-03).
- **Threat-list limits.** blocklist.de's terms are silent on automated downloads
  except for an undefined "too large volume" clause; a single installation downloading
  every 6 hours with conditional requests is modest, but at fleet scale the operator
  (one person, Cloudflare-fronted) might object. IPsum level 1 is aggressive (about four
  times the entries) and can list innocent shared addresses. Every list lags behind
  rotating cloud scanners: on 2026-12-13 none of the free lists held the owner's three
  scanners at the default thresholds, so the jail is the answer for those, not the lists.

- **Shared addresses** (CGNAT, NAT64/464XLAT on IPv6-only mobile networks, hotel Wi-Fi)
  are jailed for everyone behind them. Mitigations: two-hit corroboration, the unlock
  exemption, the cross-site check (`Sec-Fetch-Site`, `Referer`, `Origin`).
- A tripwire hit already inside the middleware chain is evaluated before its jail entry
  exists; the first jailing hit is a 403 anyway (tripwire row), so nothing leaks.

- Nabu Casa Remote UI and a physical Companion app were not tested live (E2E
  simulates foreign clients via trusted-proxy `X-Forwarded-For`).
- The front door is also exercised by the local snitun harness in
  `docs/TESTING.md` (not a live Nabu Casa connection). That run checks the door
  before TLS, including that `X-Forwarded-For` is ignored on that path.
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
  rejecting host bits and `/0` in trusted networks; putting the
  authorization-code exchange on `/auth/token` under the login lock; reporting a
  failed record write in the TOTP reset flow.
- Test gaps found by mutation testing during the lifecycle refactor (code present
  and correct by inspection, but removing it fails no test): the switch's
  `active()` guard, `UnlockView._resolve` answering 404 without an enabled entry,
  the start guard of `_async_sync_asn`, and the unlock view taking trusted
  networks from the settings. The disable-during-ASN-sync test gates before
  `_async_sync_asn` starts rather than inside the ASN load.
- Cosmetic follow-ups: some `tests/test_init.py` docstrings still mention the
  removed periodic owner check and the "publication" of a runtime (one test keeps
  a now meaningless `async_fire_time_changed(+2 min)`); `tests/test_hook.py`
  leaves an empty `/tmp/hafw-hook-*` directory per bare-runtime test; the
  `GeoIPDatabase` docstring in `geoip.py` states the close/race guarantee more
  strongly than the code gives (see "Database-owned, race-safe work" for the
  exact behaviour).

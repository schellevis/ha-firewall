# Jail, threat-intel lists and the Nabu Casa front door — design

Date: 2026-12-02. Status: **revision 2**, after review by Claude Fable 5.2 and
GPT-6.2-Astra (both read-only against the installed sources). Decisions were
taken in conversation with the owner; items marked *(review)* changed because of
the reviews and still need the owner's confirmation. Open questions at the end.

Builds on and partly replaces `docs/superpowers/specs/2026-12-01-tripwire-ban-design.md`
(branch `feat/tripwire-ban`, not implemented). That spec predates the
`refactor/simplify` merge (`8769ac6`: no provisional runtime, method-filter row
in `decide`). Its tripwire path matcher (§3 there) and fixtures are kept; its
ban store (§2) and banned-request observer (§4) are replaced.

## Delivery order *(review)*

Three separate specs/plans, each shippable on its own:

1. **Jail** (tripwire + own jail store), including the defensive
   unspecified-address rule (§0).
2. **Threat-intel lists.**
3. **Front door**, only after the live prototype in §4 has passed.

## Goal

1. **Jail** — an own, expiring list of addresses that repeatedly requested paths
   Home Assistant never serves (`/.git/HEAD`, `/.env`, …). Replaces the tripwire
   spec's bans in `ip_bans.yaml`.
2. **Threat-intel lists** — downloaded public lists of recently abusive
   addresses, looked up in memory.
3. **Front door** — the path-independent part of the decision applied to Nabu
   Casa Remote UI connections **before HA's TLS handshake**, via snitun's
   connector access policy.

Evidence (owner's block log of 2026-12-01): two Google Cloud scanners
(34.77.83.204, 34.140.28.27; same ~600-path wordlist four hours apart — rotating
addresses) and one AWS host (13.140.157.203). All three were on AbuseIPDB
s100/30d; two on blocklist.de and IPsum (score 2); none on Spamhaus DROP, FireHOL
level 1, CINS or ET compromised. The address probing `/auth/*` was the owner
pentesting — login-lock hits must never jail.

## Decisions

| Topic | Decision |
|---|---|
| Ban store | Own jail (HA `Store`), not `ip_bans.yaml`. DESIGN.md non-goal "no own ban list" is dropped. |
| Jail duration | 30 days default, option `jail_days` (0 = permanent). Changing it affects new entries only. |
| Unlocked addresses | Never jailed; an active unlock passes jail, lists and front door (option A). |
| Jail trigger | Tripwire only, **with corroboration** *(review)*: ≥ 2 tripwire hits from the same key within 10 minutes, none of them cross-site (`Sec-Fetch-Site` present and not `none`/`same-origin` → 403 but no count). The BE scanners hit ~300 tripwires in 2 s; an `<img src=…/.git/HEAD>` lure in a web page or mail no longer jails the owner. |
| Jail key | IPv4 address; IPv6 **/64** *(review)*, like `limiter_source` in `unlock.py`. |
| Jail switch | Jail enforcement (adding and blocking) is gated by the `tripwire` switch *(review)*. |
| HA native bans | Unchanged (wrong passwords / wrong unlock codes → `IpBanManager`). Front door honours `ip_bans_lookup`. |
| Lists | Ship three: AbuseIPDB blacklist via the owner's **own API key** (owner, 2026-12-03; replaces the borestad mirror, which has no licence), blocklist.de all, IPsum score ≥ 2 *(review: dropped CINS, GreenSnow, ET, Spamhaus — 0/3 hits on the evidence)*. |
| List defaults | **Opt-in for every install** (owner, 2026-12-03): no list is selected and nothing is downloaded until the owner selects it. |
| Jail at the front door | **Yes** (owner, 2026-12-03: "a jail is a jail"). Fable's suggestion to keep jailed addresses out of the door is declined; recovery as in §6. |
| Block message | All new rules answer the existing generic 403 *(review)*; the reason is visible to the owner in the dry run (`check`), not to the client. |
| Front door | Separate switch, default off. Native bans, jail, door-safe lists, optional country. |
| Front-door recovery | Accepted: through Nabu Casa a blocked, not-unlocked address cannot reach the unlock page; recovery = another network (Companion app stays logged in) + `jail_release`. Documented per layer (§6). |

## 0. Defensive rule: the unspecified address *(review, both reviewers)*

snitun peers below protocol 2 cannot carry IPv6 and send every IPv6 visitor as
`0.0.0.0` (`snitun/multiplexer/channel.py:321-325`). IPv6 visitor addresses
were added to snitun in June 2026 (NabuCasa/snitun#484, hardened in #490) and
ship in snitun 0.47.0 (HA 2026.10+). Whether a connection uses protocol 2 is
decided per token by Nabu Casa's closed backend (`/instance/snitun_token`
response field `protocol_version`, `hass_nabucasa/remote.py:488-506`); the
client default when the field is absent is 0 (`DEFAULT_PROTOCOL_VERSION`,
NabuCasa/snitun#419: "until we decide to switch"), while snitun's own token
generator writes 2. No public statement on the production setting was found;
verifiable only on a live instance (an IPv6 Remote UI visitor showing up with a
real IPv6 address vs `0.0.0.0`). **In practice moot today:** the Remote UI
servers have no IPv6 address (2026-12-03: `eu-central-1.ui.nabu.casa` resolves
to A records only, no AAAA), so visitors always reach Nabu Casa over IPv4 — the
owner sees IPv4 addresses despite having IPv6. Consequence: phones on
IPv6-only mobile networks arrive via the carrier's NAT64/464XLAT IPv4 address,
shared by many customers (relevant to jail and list false positives, see §2
corroboration and the unlock exemption). Invalid address bytes also decode to
`0.0.0.0` (`snitun/utils/ipaddress.py:38-41`).
snitun passes it on as the transport peername, HA skips forwarded handling for
cloud requests, and HA's `is_local(0.0.0.0)` is false — so if it ever occurred,
`0.0.0.0` would be one shared "identified" client (shared unlock grant, shared
jail entry).

Rule (part of phase 1, low cost): `parse_ip`/`resolve_client` return `None`
(unidentified) for unspecified addresses; unlock, accounting, jail, lists and
the front door treat them as unidentified. Test: a request with peer `0.0.0.0`
cannot be unlocked or jailed.

## 1. Decision order (HTTP middleware)

First match wins; new rows in **bold**. `decide` stays pure: it receives lookup
callables and returns a decision; side effects (jailing) stay in `hook.py`.

1. Supervisor unix socket → allow *(middleware)*
2. Local or trusted → allow
3. Unlock path → allow
4. Method filter → 405
5. Active unlock grant → allow
6. **Tripwire switch on and client jailed → 403, rule `jailed`**
7. **Tripwire switch on and `is_tripwire_path(path)` → 403, rule `tripwire`** (hook then counts/jails, §2)
8. **Threat-lists switch on and a loaded, selected list matches → 403, rule `threat_list`**
9. Login lock → 403
10. Country filter + AS exemption → 403
11. Allow

- Rows 6–8 require an identified, **global** client; unspecified and other
  non-global addresses never reach jail or list lookups.
- Lists never match an address in a trusted network (row 2 already returns; the
  front door repeats the check).
- `Rule` gains `JAILED`, `TRIPWIRE`, `THREAT_LIST`; `Decision` gains
  `source: str | None` (list ids, for logs/events/dry run).
- `check` (dry run) reports jail entry (category, since, until) and matching
  list ids for the caller.

## 2. Jail (`jail.py`)

**One process-owned object** in `FirewallRuntime` (created in `_create_state`,
never replaced; survives reloads like the rest of the state).

**Entry:** `key` (IPv4 address or IPv6 /64), `since`, `until | None`,
`category` (the tripwire rule that matched, e.g. `git`, `env`, `php` — not the
raw path *(review: data minimisation)*), `country`.

**In memory:** `OrderedDict[key, JailEntry]` in insertion order; `contains` is
a dict lookup plus lazy expiry; cap 10 000 with O(1) eviction of the oldest
(`popitem(last=False)`). Corroboration counters: bounded dict key →
(count, first_seen), 10-minute window, cap 10 000, O(1) eviction.

**Persistence:** `homeassistant.helpers.storage.Store` (`ha_firewall.jail`,
private) *(review: replaces own save_json/debounce/corrupt handling)* with
`async_delay_save` (10 s). Startup: the hook enforces before the jail is loaded;
entries added before load are **merged** into the loaded data (union, later
`until` wins; releases made before load are applied after the merge), and no
save is scheduled until load has finished. Every save writes an immutable
snapshot. Shutdown: `Store` flushes delayed saves. Entry removal deletes the
store.

**Adding (hook, after a row-7 decision):** synchronous, no I/O: skip if the
client is unidentified/non-global/unlocked; skip the count if the request is
cross-site per `Sec-Fetch-Site`; otherwise count; on the second hit within the
window add to the jail and schedule the save. Announcements (log line, event,
persistent notification `ha_firewall_jail`) go through the existing throttled
`BlockStats` budget; the notification text contains the address and category
only, never the attacker-controlled path (Markdown). Admission is decided
before telemetry; a failure in recording never turns a deny into an allow.

**Releasing:** service `ha_firewall.jail_release` (admin; `ip` or `all`);
service `ha_firewall.jail_list` (admin, returns entries as response data)
*(review)*; a successful TOTP unlock releases the caller's key; expiry with
lazy removal plus a daily purge.

## 3. Threat-intel lists (`threatlists.py`)

### Catalogue (fixed in code)

| id | Source (https) | Format | Refresh | Door-safe |
|---|---|---|---|---|
| `abuseipdb` | `api.abuseipdb.com/api/v2/blacklist` with the owner's API key (§3 "AbuseIPDB API key") | plaintext, one IP (v4/v6) per line, **hosts only** | 6 h (max 4 of the 5 free daily calls) | yes |
| `blocklist_de` | `lists.blocklist.de/lists/all.txt` | one IP per line, **hosts only** | 6 h | no |
| `ipsum` | `raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt` | `IP<TAB>score`, keep ≥ 2, **hosts only** | 24 h | no |

All three are host lists: any line containing `/` is invalid *(review)*, so a
tampered file cannot inject networks. Sizes on 2026-12-02: blocklist.de
26 866, IPsum ≥ 2 38 692; AbuseIPDB is capped at **10 000** addresses on the
free plan (100 000 / 500 000 on paid plans), ordered by confidence and then by
most recent report — far smaller than the 169 053 of the mirror measured in the
benchmark, so the owner's scanners being in it is unverified until a key is
available. Terms of blocklist.de still to confirm (open question 1).

### AbuseIPDB API key

Source: AbuseIPDB APIv2 docs (docs.abuseipdb.com, read 2026-12-03). Free
"Standard" plan: `blacklist` endpoint 5 calls/day, list truncated to 10 000;
`confidenceMinimum` is a subscriber feature (free keys get the default list);
`Accept: text/plain` returns one address per line with `X-Generated-At`;
`429` with `Retry-After` when the daily limit is used up; `check` endpoint
1 000 calls/day.

The key never lives in the repository:

- **Per owner.** Each owner creates a free AbuseIPDB account and pastes the key
  into the options flow (password `TextSelector`). Selecting `abuseipdb`
  without a key shows a form error.
- **Storage.** In the config entry's options (`.storage/core.config_entries`),
  like every other integration's credentials; HA has no separate secret store.
- **Never exposed.** Redacted in diagnostics (`async_redact_data`), never
  logged (also not in exception messages: catch and log the status only), not
  in entity attributes, events, Repairs or the block log. Added to the log
  hygiene list in AGENTS.md.
- **Only to AbuseIPDB.** Sent solely as the `Key` header to
  `https://api.abuseipdb.com/api/v2/…`; the request does **not follow
  redirects** (a redirect is a failed fetch), so the key cannot be forwarded to
  another host.
- **Validation** when the key is entered: one call to the `check` endpoint for
  a documented test address (not the 5-per-day `blacklist` budget); 401/403 →
  form error `invalid_api_key`.
- **Budget.** At most one `blacklist` call per 6 h (4/day), persisted in the
  meta `Store` so restarts never spend extra calls; on `429` wait for
  `Retry-After`; on 401/403 stop and raise Repairs `abuseipdb_key_invalid`.
- **Development and tests.** Unit tests use `aioclient_mock` with a dummy key.
  The e2e reads a real key only from an environment variable
  (`HAFW_E2E_ABUSEIPDB_KEY`), adds it to its redaction set, and skips the stage
  when it is absent; nothing is written to the repo. `.gitignore` currently
  lists only `.venv/`: add `.env` and `*.env` in the first commit of this work.

### Configuration

- Options: multi-select of the catalogue, **empty by default for every
  install** (opt-in); the AbuseIPDB key field appears in the same step.
- Switch `threat_lists` (default on): gates row 8 and list use in the front door.
- Deselecting drops a list from memory and stops its downloads; a rebuild that
  finishes after a deselection is discarded (generation + selection check before
  publishing) *(review)*.

### Download

- HA's aiohttp session, the existing generic `User-Agent`.
- **Every redirect hop** must be https (follow redirects manually, max 3)
  *(review: `geoip.py` only checks the final URL)*; the AbuseIPDB request
  follows no redirects at all (API key); status 200 or 304;
  conditional requests with `ETag`/`If-Modified-Since` where the source supports
  them; streamed with a 16 MiB cap; timeout 60 s; ≤ 1 request/s
  overall.
- Timer every 30 min; per-list minimum refresh; after a failure ≥ 1 h backoff.
  Last success/attempt/ETag in a `Store` (`ha_firewall.threatlists`), so a
  restart never triggers an extra download. Raw files kept as downloaded
  (`.tmp` + `os.replace`).

### Validation (executor)

- Count **distinct** valid global host addresses; drop non-global ones.
- Reject the file (keep the previous version) if: it looks like HTML; distinct
  entries below the per-list minimum (abuseipdb 1 000, blocklist_de 1 000,
  ipsum 1 000) or above 500 000; > 1 % invalid lines; **the distinct set changes
  by more than 50 % versus the previous accepted version** *(review)* (a
  deliberate update of more than that needs two consecutive identical
  downloads).
- **Maximum age:** a list whose last successful refresh is older than 3 days
  stays in use for row 8 but is no longer used by the front door *(review)*;
  Repairs `threat_list_stale`.

### Index

- Hosts only, so the index is `dict[int, int]` per IP version: address →
  bitmask of list ids *(review: return all lists, not the first)*. No interval
  logic is needed for the shipped lists.
- `lookup(ip) -> int` (mask); callers intersect with the enabled mask (row 8) or
  the door-safe mask (front door); the display id is the lowest set bit.
- Built in the executor, swapped in one assignment.
- Parsing with `ipaddress` per line measured 6–7 s for ~235 k entries
  (prototype). Start with `ipaddress` *(review: no second IP classifier
  without a reproducible benchmark)*; optimise only if the e2e benchmark shows
  event-loop stalls (measure p99 latency during a rebuild).
- Benchmark (prototype, HA 2026.11.3, Docker): lookup < 1 µs; no measurable
  throughput or p50 change for unlisted clients (≈ 3 000 req/s, 6.5 ms, noise
  ±10 %); +15 MB RSS for the three lists.

### Fail-open and Repairs

A selected list that is not loaded is skipped. Repairs
`threat_list_unavailable`, `threat_list_stale`.

## 4. Front door (`frontdoor.py`)

### Mechanism (verified against snitun 0.47.0, hass-nabucasa 2.7.0–2.9.0)

- `hass.data["cloud"].remote` is a `RemoteUI` (`hass_nabucasa/__init__.py:317`).
  `load_backend()` creates `_snitun` and calls `start()` without an access list
  (`remote.py:421-430`); `start()` creates a `TransportConnector` holding the
  policy in `_access_list` (`snitun/utils/aiohttp_client.py:56-63`).
- `Connector.handler` calls `_access_list.check_policy(channel.ip_address)` for
  every new channel before HA's TLS upgrade; on `False` it logs
  `Block request from %s per policy` and deletes the channel
  (`snitun/client/connector.py:56-75`).
- `remote_backend_up` is dispatched after `start()` and before the connect task
  (`remote.py:430-439`); HA forwards every `remote_*` message as the
  `cloud_remote_update` dispatcher signal **with the data, not the event name**
  (`cloud/client.py:320-331`). Backend shutdown clears `_snitun` first.
- snitun's `AccessList.check_policy` scans its networks linearly
  (`access_list.py:61`).

### Policy object

`FrontDoorPolicy` **subclasses `AccessList`** and overrides `check_policy`
*(review: keeps the public `access_list` property type-correct)*. If a foreign
`AccessList` is already installed, ours wraps it: allow only if both allow
*(review: chain instead of standing down)*; detaching restores the foreign one.

`check_policy(ip)` — synchronous, never raises (exception → `True`, rate-limited
error log):

1. Front-door switch off or no active firewall → `True`
2. Unwrap IPv4-mapped; unspecified or non-global → `True` (HTTP decides)
3. Trusted network → `True`
4. Active unlock grant → `True`
5. Tripwire switch on and jailed → `False`
6. In HA's `ip_bans_lookup` (read per call; both spellings; manager may be
   absent) → `False`
7. Threat-lists switch on and a door-safe, non-stale list matches → `False`
8. `front_door_country` option on **and** country-filter switch on, GeoIP
   loaded, country **known** and not allowed, AS not allowlisted → `False`
   (unknown country → `True`, HTTP decides) *(review)*
9. `True`

Blocks are recorded via the shared recorder (rule `door:<rule>`, method/path
`-`), within the throttle budget. snitun's warning is suppressed **only for
blocks made by our policy**: `check_policy` records the denied address in a
one-shot slot, and a `logging.Filter` on `snitun.client.connector` drops the
next matching record for exactly that address *(review)*.

### Attach / detach *(review)*

- One `@callback` dispatcher listener per process, registered in
  `_create_state` on the literal signal `cloud_remote_update` (no import of
  `homeassistant.components.cloud`; the contract test pins the name).
- `reconcile()` runs on setup, on every signal, and on every front-door switch
  change or restore: if `hass.data.get("cloud")` → `.remote._snitun._connector`
  exists and the switch is on, install our policy and remember **which
  connector** we own; if the connector changed, reinstall. Absent backend →
  nothing to do; attribute present but of unexpected type → Repairs
  `front_door_unavailable`.
- Detach only in `end_lifetime` (not on every unload: the policy consults
  `active()`, so a reload keeps the door working).

### Live prototype (gate before implementation)

On an internal Docker network next to the e2e HA container: run snitun's own
`SniTunServer` with the PROXY protocol enabled on an isolated listener; in HA, a
test-only component builds a `SniTunClientAioHttp` on HA's runner, sets
`is_cloud_request` like `remote.py:429` does, and installs the policy; a client
sends TLS through the SNI listener with PROXY headers carrying chosen addresses.
Assert: denied addresses never reach HA's TLS upgrade (protocol factory not
called); allowed ones see `request.remote` equal to the PROXY address and
`X-Forwarded-For` ignored; `check_policy` latency; behaviour across a simulated
backend re-creation. The `RemoteUI` attach path itself (needs a logged-in cloud
and ACME) is covered by tests with stubbed registration/certificate parts.

## 5. Entities, options, strings

- Switches (admin, restored, unavailable without hook): `tripwire` (default off;
  gates the jail), `threat_lists` (default on), `front_door` (default off).
  `reset_flags` sets these defaults for a new lifetime.
- Options: `threat_lists`, `jail_days` (0–3650, default 30),
  `front_door_country` (default off; warning that the unlock page is then
  unreachable from abroad over Nabu Casa).
- Services: `jail_release`, `jail_list`.
- Repairs: `threat_list_unavailable`, `threat_list_stale`, `abuseipdb_key_invalid`,
  `front_door_unavailable`.
- Translations: `strings.json` = `translations/en.json`; `nl.json` same keys.

## 6. Recovery per layer (README) *(review)*

| Blocked by | Direct connection | Nabu Casa | Way out |
|---|---|---|---|
| Jail | 403, unlock URL reachable | blocked before TLS | unlock (releases), or other network + `jail_release` |
| Threat list | 403, unlock URL reachable | blocked if door-safe | unlock, or other network |
| Country | 403, unlock URL reachable | blocked if `front_door_country` | unlock (direct), or other network |
| HA native ban | blocked by HA before the firewall, also the unlock URL | blocked | edit `ip_bans.yaml` locally + restart |

## 7. Tests

- `test_rules.py`: decision order incl. new rows; unlocked never jailed; non-global
  and unspecified never jailed or list-matched; tripwire fixtures.
- `test_jail.py`: corroboration window, `Sec-Fetch-Site` cross-site, /64 keys,
  O(1) eviction, merge on load (gated load), releases before load, snapshot
  saves, release/list services (admin), release on unlock, expiry, reload/
  disable/remove/shutdown with gated writes.
- `test_threatlists.py`: parsers (host-only, `/` rejected), distinct counting,
  change cap, HTML, size/min/max, redirect hops, 304 path, stale state, late
  rebuild after deselection discarded, masks; `aioclient_mock` only.
- `test_frontdoor.py`: policy order; never raises; IPv4-mapped; absent ban
  manager; chaining a foreign list; reconcile on signal/switch/connector change;
  log filter drops only our records.
- Behavioural contract test: a real `TransportConnector` with a denying policy
  never calls the protocol factory; attribute path; signal name. Run on the main
  venv and `.venv-2026.12b`.
- E2E: two tripwire hits → jailed → next request `jailed`; release; a list
  served from the client container; the front-door prototype stage.

## 8. Documentation

README (features, recovery table, outbound hosts per list, attribution), DESIGN.md
(decision order, dropped non-goal, front-door internals and their risks, the
unspecified-address rule), AGENTS.md (modules), TESTING.md.

## Open questions

1. **blocklist.de terms** for automated refreshes by many installations
   (rate, attribution) — check before implementation.
2. **Jail by /24** for rotating IPv4 scanners — out of scope.
3. **AbuseIPDB free-plan coverage**: the free list is the 10 000 most recent
   100 %-confidence addresses. Re-run the block-log comparison with a real key
   before relying on it as the main door-safe list.

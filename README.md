## Warning: experimental

# HA Firewall

A Home Assistant custom integration (domain `ha_firewall`) that filters HTTP requests to Home Assistant's own web server. Because [Nabu Casa Remote UI](https://www.nabucasa.com/) tunnels into the same aiohttp application and sets the real client IP as the transport peer address, the firewall applies equally to Nabu Casa traffic and to direct connections.

## Trust boundary (read this first)

**All private, loopback and link-local addresses count as local**, using Home Assistant's own `is_local` definition. This deliberately includes:

- routed private networks (e.g. a site-to-site or client VPN into your home network),
- Docker networks,
- the Supervisor network (`172.30.32.0/23`),
- any address in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `127.0.0.0/8` and their IPv6 equivalents.

Anyone or anything reachable via such an address (including a VPN you may consider "external") is trusted and bypasses all rules. If part of your private address space is not fully trusted, you cannot rely on the built-in "local" trust and should firewall that space at the network level.

**Behind a reverse proxy** the client address is the one Home Assistant derives from `X-Forwarded-For` (`use_x_forwarded_for` / `trusted_proxies`). The firewall only believes a *local or trusted* client address if every address in the `X-Forwarded-For` chain is local or trusted as well: a chain such as `8.8.8.8, 10.0.0.1` (an outside address followed by a private hop) is treated as an unidentified client — never local, never unlocked, unknown country — so the login lock, the country filter and the method filter apply. This cannot protect a proxy that passes a client-supplied `X-Forwarded-For` through **unchanged**: then the client controls the whole header and can claim any address, including a single private one, an allowed-country one, or one in an allowlisted AS. Configure the proxy to *append* the real client address (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, or overwrite it with `$remote_addr`) and keep `trusted_proxies` limited to the proxy itself.

## What it does

- **Login lock** — the login flow (`/auth/authorize`, `/auth/login_flow`, `/auth/providers`) is only reachable from local/trusted networks and temporarily unlocked IPs. A foreign IP sees "Access denied"; brute-forcing the login form from abroad is blocked once the integration has started (see Limitations for the short startup window).
- **Country filter** — every HTTP request from an IP whose country is not in your allowed list (or cannot be resolved) is refused with HTTP 403. Local, trusted and unlocked IPs always pass.
- **AS allowlist** — an optional list of autonomous system (AS) numbers. A request from an address in one of these networks passes the **country filter** even when its country is wrong or unknown (useful for a mobile carrier whose IP ranges are geolocated incorrectly). It never affects the **login lock**: the login flow stays reachable only from local/trusted/unlocked addresses.
- **Method filter** — a request that is not from a local or trusted address, and that is not the emergency unlock URL, is refused with HTTP 405 when its method is not GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS. The response carries `Allow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS`. Home Assistant's own routes accept only those seven methods, so Home Assistant already refuses other methods (405 on an existing path, 404 otherwise) and its parser rejects unknown tokens such as `TRACK` with 400 before any middleware. The filter's value is visibility (the blocked-requests file, the blocked-today sensor and `ha_firewall_blocked` events) and coverage of custom integrations that register a route for every method. Turn the switch off if such an integration must serve other methods (for example WebDAV, CalDAV or `QUERY`) to clients that are not on a local or trusted network.
- **Callback exemption** — `switch.ha_firewall_callbacks_bypass_country_filter` (shown as "Country filter ignores webhooks and assistants"; the entity id keeps its original name), **on by default**. Requests to a fixed list of machine-to-machine callback routes skip the **country filter** (and only that filter; the method filter and login lock still apply): `/api/webhook/<id>`, `/api/telegram_webhooks_<bot id>`, `/api/alexa`, `/api/alexa/smart_home`, `/api/alexa/flash_briefings/<id>`, `/api/google_assistant` and `/api/notify.html5/callback`. Each route authenticates its caller itself (webhook id secret; Telegram source IP and secret-token header; Alexa and Google Assistant Home Assistant access token; flash briefings password; html5 signed JWT). Requests whose raw path contains an encoded slash, backslash or dot (`%2F`, `%5C`, `%2E`) never get the exemption. The exemption needs the request path, so it does not apply at the front door: with the front door and its country option on, a Remote UI connection from a disallowed country is refused before TLS whatever route it is for. Turn the switch off to filter these routes by country like everything else.
- **Tripwire and jail** — off by default (`switch.ha_firewall_tripwire`). Two requests within 10 minutes for paths Home Assistant never serves (for example `/.env`, `/.git/HEAD`, `*.php`, `wp-*`) put the client in the jail for `jail_days` days (default 30, 0 = permanent; changing the option affects new entries only). An IPv6 client is jailed per /64. Local, trusted and unlocked clients and non-global addresses are never jailed. A jailed client gets the generic 403 ("Access denied.") for every request that reaches the jail row; earlier rows still act first (local/trusted clients pass, the unlock URL stays reachable, and a disallowed method is answered by the method filter's 405). A request is refused but not counted when the browser marks it as cross-site (`Sec-Fetch-Site` other than `none`/`same-origin`) or when `Referer` or `Origin` names another host. That covers a lure in a modern browser over HTTPS, and some pages and webmail that send a `Referer`. Mail clients that send none of those headers can still jail your address if they load two tripwire URLs. A scanner can also avoid the jail by sending `Sec-Fetch-Site: cross-site` itself. Jail entries are stored in `.storage/ha_firewall.jail` and survive restarts. **Recovery:** unlock with your TOTP URL (this also releases the address), or call `ha_firewall.jail_release` (`ip` or `all: true`) from another network; `ha_firewall.jail_list` shows the entries. **Known risk:** a shared address (CGNAT, NAT64/464XLAT on IPv6-only mobile networks, hotel Wi-Fi) is jailed for everyone behind it; the two-hit corroboration, the unlock exemption and the cross-site check limit this but cannot remove it.
- **Threat lists** — opt-in and off until you select a list: nothing is downloaded before that. Up to three downloaded lists of recently reported attacking addresses; a listed, identified, global client gets the generic 403 ("Access denied.") when it reaches the list row (after the jail and tripwire rows, before the login lock). Local, trusted and unlocked clients, unidentified clients and non-global addresses are never matched. Lookups are in-memory dictionary lookups; the middleware does no I/O. The sources:
  - **AbuseIPDB** (abuseipdb.com) — needs your own free API key (personal use under AbuseIPDB's terms); the top 10 000 addresses of the highest-confidence recent reports.
  - **IPsum** (github.com/stamparm/ipsum) — public domain (Unlicense); an aggregate of public blocklists; you choose a minimum score of 1–8 (the number of lists an address must be on, default 2; 1 is aggressive, about four times as many addresses and more false positives).
  - **blocklist.de** — a free voluntary service; its terms are silent on automated downloads except for "too large volume"; this integration refreshes at most every 6 hours with conditional requests and a generic `User-Agent`. IP data courtesy of blocklist.de.

  Each installation contacts only the hosts of the lists you select: `api.abuseipdb.com`, `raw.githubusercontent.com` and `lists.blocklist.de`. The switch `switch.ha_firewall_threat_lists` ("Threat lists", default on) turns the rule off instantly; it only matters once a list is selected. The AbuseIPDB key is stored in the integration options (so also in backups, see Privacy), is never shown again and is sent only as a header to `api.abuseipdb.com` (a redirect there is treated as a failed download). A list that cannot be downloaded or fails validation keeps the previous version. A download that changes more than half of the addresses is held once and taken over when the next download again differs that much from the version in use (the two need not be identical); with no version at all the lists fail open, and Repairs issues report unavailable lists, lists older than 3 days and a refused key. **Recovery:** unlock with your TOTP URL, or use another network. **Coverage, honestly:** on 2026-12-13 none of the free lists held the three cloud scanners from the owner's block log at the default thresholds (the free AbuseIPDB list of 9 999 addresses held none, although all three scored 100 at AbuseIPDB; IPsum level 1 held two of them). Lists catch recently reported attackers; scanners that rotate cloud addresses are caught by the jail, not by lists.
- **Front door** — off by default (`switch.ha_firewall_front_door`, shown as "Nabu Casa gatekeeper"; the entity id keeps its original name). When it is on, Nabu Casa Remote UI connections are checked *before* Home Assistant's TLS handshake. Direct connections are not checked here; they still go through the HTTP rules above. The door only applies rules that do not need the request path: a trusted network, a non-global or unspecified address, and an active unlock grant are allowed; with the tripwire on, a jailed address is blocked; an address on Home Assistant's native ban list is blocked; with threat lists on, an address on a door-safe list is blocked; and, only when the option below is on, a known country that is not allowed is blocked (an unknown country is left to the HTTP country filter). The login lock, the method filter and tripwire paths are not checked at the door. **Only AbuseIPDB is door-safe.** A list whose last successful download is older than 3 days is not used at the door, and neither is a list with no recorded success. A door block is recorded as `door:jailed`, `door:ip_ban`, `door:threat_list` or `door:country` (method and path `-`) on the blocked-today sensor, in `ha_firewall_blocked` events and in the blocked-requests file. If Remote UI's internal structure is not the one this integration expects, Repairs raises `front_door_unavailable` and the door does not attach; HTTP filtering continues. Turning the switch off does not remove a policy that is already installed: that policy stays and allows the TLS handshake until the integration's lifetime ends (disable or remove). The HTTP rules, including the jail, still apply after the handshake. **Recovery:** see the table below. A block at the door happens before TLS, so the unlock page is not reachable over Nabu Casa for that address.
- **Switches** — `switch.ha_firewall_login_lock`, `switch.ha_firewall_country_filter`, `switch.ha_firewall_method_filter`, `switch.ha_firewall_callbacks_bypass_country_filter`, `switch.ha_firewall_tripwire`, `switch.ha_firewall_threat_lists` and `switch.ha_firewall_front_door` turn each rule (or, for the callbacks switch, the callback exemption) off instantly (emergency off). They are configuration entities and **only administrators** may switch them: a call by a non-admin user (or a long-lived token of a non-admin user) is rejected with "Unauthorized". Calls without a user, such as automations triggered by an event, are allowed (only administrators can create or edit automations); a script started by a non-admin user runs as that user and is rejected as well. Anyone who controls these switches controls the firewall. If the request hook could not be installed (see Repairs), the switches are *unavailable*, because nothing is enforced.
- **Blocked-requests file** — `switch.ha_firewall_log_blocked_requests`, off by default. Like the other switches it is a configuration entity that only administrators (and automations) may switch, and its state survives restarts. When on, every blocked request gets one line in `ha_firewall/blocked.log` in the configuration folder: local time, rule (`login`, `country`, `method`, `jailed`, `tripwire`, `threat_list`, or a door rule `door:jailed`, `door:ip_ban`, `door:threat_list` or `door:country`), `remote_ui` or `direct` (whether the request came in through Nabu Casa Remote UI; always `remote_ui` for a door block), IP address, country, method and path (without the query string), for example `2026-12-01T12:00:05+01:00 country remote_ui 203.0.113.5 US GET /api/states`. A door block uses method and path `-`. The `remote_ui`/`direct` column is new: parsers of older files must account for it. Unlike the Home Assistant log and the events this file is **not** rate-limited. It is rotated at 5 MB with two older files kept (`blocked.log.1`, `blocked.log.2`), so it uses at most about 15 MB. The files are readable by the Home Assistant user only (an existing file with wider permissions is tightened), can end up in backups of the configuration folder, and stay in place when the switch is turned off or the integration is removed.
- **TOTP unlock** — a secret, unguessable URL (`/api/ha_firewall/unlock/<id>`) protected by a 6-digit TOTP code allowlists your IP for a configurable duration (5–1440 minutes), from anywhere in the world.
- **Visibility** — a `sensor.ha_firewall_blocked_today` counter, `ha_firewall_blocked` / `ha_firewall_unlocked` / `ha_firewall_jailed` events (`ha_firewall_blocked` carries a `source` with the list id for a `threat_list` or `door:threat_list` block, otherwise none; `ha_firewall_jailed` with the client address, country, tripwire category and jail expiry, never the request path), and Repairs issues for unsafe configuration. `ha_firewall_blocked` also carries `via`: `remote_ui` or `direct` (display only, no decision depends on it).

Brute-force protection itself is Home Assistant's built-in `http: ip_ban_enabled` / `login_attempts_threshold`; native bans stay Home Assistant's (failed unlock attempts feed HA's own counter/ban mechanism). The jail above is the integration's own, separate list for scanners.

## How it works with Nabu Casa

Remote UI connections arrive at the same aiohttp application with the real client IP set as the peer address by the snitun tunnel, so the country filter and login lock apply to Remote UI traffic as well once the tunnel is up. The optional front door (off by default) checks the path-independent rules before that TLS handshake, and only for Nabu Casa. Direct connections are not checked there.

Not filtered by design: **cloudhooks, Alexa and Google Assistant** traffic — these arrive over the outbound cloud websocket and never pass through the HTTP server. Integrations that receive webhooks on the Remote UI or external URL *without* a cloudhook (for example Telegram) do pass through the firewall; the callback exemption above lets the known routes through the country filter. Callbacks on routes not in that list still go through the country filter; the workaround is an AS allowlist entry for the sender's network.

## Installation

### Option 1: HACS (recommended)

Add the repository to HACS as a custom repository, then install the integration from there:

1. In Home Assistant, open **HACS → (search icon) → Custom repositories**.
2. Add `https://github.com/schellevis/ha-firewall` with category **Integration**.
3. Find **HA Firewall** in HACS and click **Download**.
4. Restart Home Assistant once (to load the custom integration code). No restart is needed afterwards; configuration changes are applied in place.
5. In Home Assistant: **Settings → Devices & services → Add integration → "HA Firewall"**.

Note: HACS needs access to the repository. While it is private, only GitHub accounts that can read it can install it this way.

### Option 2: manual

1. Copy `custom_components/ha_firewall` into your `config/custom_components/` directory.
2. Restart Home Assistant once (to load the custom integration code). No restart is needed afterwards; configuration changes are applied in place.
3. In Home Assistant: **Settings → Devices & services → Add integration → "HA Firewall"**.

Requires Home Assistant 2026.10.0 or newer.

## Required `http:` settings

HA Firewall relies on Home Assistant's built-in login attempt threshold. Add to `configuration.yaml`:

```yaml
http:
  ip_ban_enabled: true
  login_attempts_threshold: 5
```

If the threshold is disabled, a Repairs issue is shown. Failed unlock attempts then are counted only by the integration's own per-IP/global limiter, not banned by Home Assistant.

At startup HA Firewall also checks the private Home Assistant and aiohttp internals that the emergency unlock relies on. If a Home Assistant update changed one of them, a `compat_changed` Repairs issue names it. The firewall rules keep working; wrong unlock codes may then not be counted towards Home Assistant's own login ban (the unlock's own limits still apply), or the unlock page only accepts form submissions that declare their size. Update HA Firewall when you see this issue.

## Configuration

- **Allowed countries** — ISO country codes whose IPs may reach Home Assistant (default: `NL`). Unknown/unresolved IPs are treated as not allowed. May be left empty when at least one AS number is set below: the country filter then lets only those networks through (plus local, trusted and unlocked addresses). While the country database is loaded but the AS database is not (yet), every other address is then blocked by the country filter.
- **Trusted networks** — additional CIDR/IP ranges that always pass (in addition to all private/loopback/link-local space, see trust boundary).
- **Allowed networks (AS numbers)** — optional autonomous system (AS) numbers whose addresses bypass the country filter. Enter each as a number such as `1136` or `AS1136`. This affects only the **country filter**; the **login lock** and the unlock flow are unchanged, so an allowlisted AS never makes the login page reachable. **Every customer of an allowlisted network passes the country filter** — a mobile carrier, but equally any hosting provider — so add only networks you trust in full. If an allowlisted number belongs to a recognised cloud or hosting network, a Repairs warning (`hosting_asn_allowed`) lists it; the warning covers well-known providers only and **no warning is not a safety claim** — an unrecognised network can still host third parties.
- **Jail days** — how long a jailed client stays jailed (default 30, 0 = permanent). Applies to new entries only.
- **Apply the country filter at the Nabu Casa front door** (`front_door_country`, default off) — with the front door and the country filter on, and the country database loaded, Remote UI connections from a known country that is not allowed are blocked before Home Assistant's TLS handshake. An unknown country is not blocked at the door. Warning: from abroad the unlock page is then unreachable over Nabu Casa; use a direct connection or another network.
- **Unlock minutes** — how long a successful TOTP unlock lasts (default 60).
- **Threat lists** (own options step) — the lists to use (none by default), your AbuseIPDB API key (required when AbuseIPDB is selected; checked once against AbuseIPDB when you save; the field is never pre-filled, leave it empty to keep the current key) and the IPsum minimum score (1–8, default 2).

Options can be changed at any time and take effect with the next request; existing unlocks keep their expiry.

**Finding your AS number:** while connected through the carrier you want to allow (e.g. on mobile data), look up your own public address with an external whois / ASN lookup service and add the AS number it reports. Do **not** add an arbitrary AS number just to make the AS database load or to experiment — every allowlisted AS is an immediate country-filter exemption for everyone in that network.

### Check my connection (dry run)

**Settings → Devices & services → HA Firewall → Configure → Check my connection** shows, for the browser you are using right now, the IP address Home Assistant sees (after reverse proxy / Docker / Remote UI), its GeoIP country, whether it counts as local, trusted or unlocked, whether it arrived through Nabu Casa Remote UI (display only), and whether the login lock and the country filter would block it. It also shows whether the tripwire is on and whether your address is currently jailed (category, since, until). It also shows whether threat lists are on and which selected lists hold your address. It uses the same decision logic as the request hook for those rules, with the live switches and settings, on a GET (the method filter is not part of this check), changes nothing and logs nothing. A country of `—` means the database does not know the address (e.g. Tailscale/CGNAT `100.64.0.0/10`); add such networks to **Trusted networks** if they are yours. It also shows a **Network** line: the AS number and organisation of your address, the month of the AS database, and whether the address is on your AS allowlist; a `—` there means the AS is unknown (the address is not in the database, the client is unidentified, or the AS database is not loaded — it is only downloaded while the AS allowlist is not empty).

## Recovery per layer

| Blocked by | Direct connection | Nabu Casa | Way out |
|---|---|---|---|
| Jail | 403, unlock URL reachable | blocked before TLS | unlock (releases), or other network + `jail_release` |
| Threat list | 403, unlock URL reachable | blocked if door-safe | unlock, or other network |
| Country | 403, unlock URL reachable | blocked if `front_door_country` | unlock (direct), or other network |
| HA native ban | blocked by HA before the firewall, also the unlock URL | blocked | edit `ip_bans.yaml` locally + restart |

## Emergency access procedure

1. If you have the switches exposed and reachable (e.g. via a local network), turn off **Login lock** / **Country filter**.
2. Otherwise open your **emergency unlock URL** (shown once during setup — store it offline, e.g. in a password manager):
   `/api/ha_firewall/unlock/<secret-id>`
3. Enter the 6-digit code from your authenticator app. Your IP is allowlisted for the configured duration; a persistent notification shows the IP, country and expiry.

Protections on the unlock URL:

- a 256-bit random path; a wrong path is answered like any unknown URL (404) and is **not** counted anywhere, so nobody without the URL can get an address banned or rate-limited through it;
- TOTP with replay protection (each code works at most once);
- per source (an IPv4 address or an IPv6 `/64`): 5 wrong codes per hour and 10 per day, after which that source gets HTTP 429 (form included);
- globally: after 10 wrong codes in an hour only sources *without* a wrong code in that hour may still try (one attempt each), so a few attackers who know the URL cannot lock you out; after 20 wrong codes in an hour nobody can try, and a lockout starts at 1 hour and doubles on each repeat (up to 24 hours) until 24 hours pass without another hard-cap hit; after 40 wrong codes in 24 hours nobody can try until older ones leave that window. A persistent notification warns that the URL may have leaked at 10 wrong codes in an hour or in a day, again each time that count doubles, and at least once a day while it continues. These counters live in memory and start again after a restart of Home Assistant;
- wrong codes also count towards Home Assistant's own login-attempt ban (both the IPv4 and the IPv4-mapped IPv6 spelling of an address are banned). Banned IPs are rejected by Home Assistant before reaching the page.

If you lose the URL or secret, or suspect it leaked, use **Reset emergency unlock** in the integration options (you must be logged in to Home Assistant; it shows a new URL, secret and QR code and asks for a code from the *new* secret). All current unlocks are revoked and the old URL stops working *before* the reset is confirmed. A reset also repairs an unreadable unlock record.

An unlock applies to an **IP address, not to a person**: everyone behind the same public address (mobile carrier CGNAT, hotel or office Wi-Fi) passes the rules for the unlock duration. Prefer a short duration if you unlock from shared networks.

## Companion app

- **Log in at home first**, using the internal URL, so the app stores its tokens before the rules are active.
- The app needs **location permission "Always"** (and Wi-Fi SSID/bSSID access) so it can detect the home network and switch to the internal URL automatically; otherwise it may route home traffic through the external/Remote UI path and get blocked or prompt for login it cannot complete (the login flow is blocked for foreign IPs — unlock with your emergency URL if needed).
- **Token refresh is not blocked**: `/auth/token` is not part of the login flow, so the app keeps refreshing tokens from allowed countries/networks. The same endpoint also exchanges the one-time authorization code that a completed login returns; that code is only valid for 10 minutes and only exists after a login from an allowed network.
- You only need to log in again after the refresh token expires (**90 days without any use** — every use extends it), after revoking it, or after reinstalling the app. Do that at home, or unlock first with the emergency URL.
- Abroad, the country filter blocks the app too. Before travelling, turn the **Country filter** switch off (the login lock can stay on), or use the emergency unlock URL while away. If **Apply the country filter at the Nabu Casa front door** is on, that block happens before TLS and the unlock page is not reachable over Remote UI; use a direct connection or another network.

## Limitations

- Cloudhooks, Alexa and Google Assistant requests are not filtered (they arrive over the cloud websocket).
- Already-open websocket connections are not closed when a grant expires or a switch is turned on; the rule applies to new requests.
- Behind a reverse proxy you must set `http: use_x_forwarded_for: true` and `trusted_proxies`, otherwise every request looks like it comes from the proxy (local) and always passes. A proxy that passes the client's `X-Forwarded-For` through unchanged lets clients choose their own address, including one in an allowlisted AS (see trust boundary).
- The country filter fails open if the GeoIP database cannot be loaded (a Repairs issue is raised); the login lock keeps working. A reload keeps the database that is already loaded in memory. The "database unavailable" Repairs issues (country and AS database) appear only after a download attempt has completed since the database was (re)started, so they do not flash during the first installation or startup; an attempt can try two candidate months, so no fixed delay is promised.
- A `compat_changed` Repairs issue means a Home Assistant update changed internals the emergency unlock uses (see the Repairs paragraph under the brute-force settings above); the firewall rules are unaffected.
- Method names the HTTP parser does not recognise (for example `TRACK`, or a lower-case method) are rejected with HTTP 400 before HA Firewall runs, so they are not counted and do not appear in the blocked-requests file. Methods the parser does accept but Home Assistant's own pages do not use (for example `TRACE`, `PROPFIND`, `CONNECT`) are counted when the method filter is on.
- Country accuracy depends on DB-IP: the downloaded database is checked for size, format, type and two known addresses, but DB-IP publishes no checksum or signature for the Lite files, so a valid-looking but wrong database (served by DB-IP or a TLS-intercepting middlebox) would misclassify countries. The AS database is the same: DB-IP publishes no checksum or signature for it either, so a valid-looking but wrong AS file could wrongly admit or refuse an AS.
- The optional blocked-requests file is written by a background thread. If requests are blocked faster than the disk can keep up (more than 10,000 lines waiting), the excess lines are dropped and a line with their number is written once the backlog is gone. When Home Assistant stops normally the waiting lines are still written (it waits at most 5 seconds); after a crash or a kill they are lost. If the writer thread cannot be started or the file cannot be written, a warning is logged and the firewall keeps working without the file.
- Blocked-request events and log lines are rate-limited: one per recorded client and rule per hour, and at most 30 per minute in total (a summary line counts the rest). The recorded client is the resolved address; an unidentified client is recorded as `unidentified via` plus the peer address when that peer parses, otherwise `unknown`. The blocked-today sensor counts every block. Paths in events, logs and the sensor attributes have control characters escaped and are cut to 200 characters. The sensor's last IP/path are visible to every user who can read the sensor.
- Threat lists lag behind attackers and are small: the free AbuseIPDB list holds the top 10 000 addresses; blocklist.de's terms are silent on volume, so at many installations its operator might object; IPsum level 1 can list innocent shared addresses. A list is refreshed every 6 hours (IPsum every 24 hours); AbuseIPDB's free key allows 5 downloads a day and the integration uses at most 4. The lists fail open (a Repairs issue is raised) and never apply to unidentified or non-global clients. See `docs/DESIGN.md` "Threat lists".
- Startup: Home Assistant opens its HTTP server before custom integrations load. Until HA Firewall's setup starts, the login form is reachable without the login lock and the country filter (Nabu Casa Remote UI connects only after startup completes). In recovery mode and safe mode custom integrations are not loaded at all, so HA Firewall does not run. Use multi-factor authentication and, where possible, network-level filtering as additional layers.
- If HA Firewall's setup fails after its request hook was installed, the login lock keeps enforcing. If the failure happens before the unlock manager is ready, the emergency unlock is unavailable; if it happens later (while setting up the switches and sensor), the emergency unlock keeps working but the switches are unavailable. Fix the problem or disable the integration.
- If disabling HA Firewall fails while its switches and sensor are being removed, blocking stops (requests are allowed). Previously the previous rules kept blocking.
- On Home Assistant 2026.10.x, disabling an entry that is already unloaded stops blocking immediately, but an emergency-unlock grant is only revoked when the integration is removed or Home Assistant restarts. Turning the integration back on before that makes the old grant valid again until it expires; the switches come back as they were. The same applies on 2026.10.x when the entry was already stuck failing to unload or failing a config migration: blocking stops at once, and the grant is revoked only on removal or restart. On Home Assistant 2026.11 and newer the grant is revoked as soon as you disable the integration.
- An unlock duration stored outside the settings screen that cannot be read (a value so large it overflows, or a value that is not a number) no longer stops HA Firewall from starting. The duration falls back to 60 minutes and the login lock still applies. The settings screen only accepts 5 to 1440 minutes.
- Add-ons that log in with Home Assistant credentials (for example Mosquitto) check passwords through the Supervisor (`/api/hassio_auth`) from a local address; the login lock and country filter do not apply to those add-ons' own ports.
- If inbound connections reach Home Assistant with a private source address (source NAT on the router, Docker's userland proxy, rootless Podman), every visitor looks local and passes. Use "Check my connection" from outside to verify.

## Privacy

- **No visitor IP ever leaves the host.** All country and AS lookups are fully local. The only outbound requests are the monthly database downloads and, only when you select threat lists, the list downloads (to `api.abuseipdb.com`, `raw.githubusercontent.com`, `lists.blocklist.de`), all sent with the generic `User-Agent: Mozilla/5.0` and no other identifying headers (AbuseIPDB additionally gets your key as its `Key` header). The database downloads: the country database, and — only while your AS allowlist is not empty — the AS database (`dbip-asn-lite-YYYY-MM.mmdb.gz`). The downloaded AS file stays on disk afterwards, even if you later empty the allowlist.
- The GeoIP database is refreshed at most once a month (once per day check; downloads only when the month changes); the AS database follows the same cadence while the AS allowlist is not empty.
- **Treat backups as sensitive.** The AbuseIPDB key (when you use it), the TOTP secret and the unlock id are stored in plain text in the config entry (`.storage/core.config_entries`) and therefore in every Home Assistant backup. Anyone who can read a (decrypted) backup can open the unlock URL and generate valid codes. Protect backups and their encryption key, and **reset the emergency unlock** after a backup may have been exposed (and after restoring an old backup, which brings back the old secret).
- **The blocked-requests file contains visitor IP addresses** and the paths they requested. It is only written while you have the switch on, never leaves the host, and holds no unlock path, code, secret or `User-Agent`.
- **Treat debug/access logs as sensitive.** Home Assistant core itself logs the request path — including the secret unlock path `/api/ha_firewall/unlock/<id>` — at DEBUG level under the `homeassistant.helpers.http` logger, and in the `aiohttp.access` log (INFO) when access logging is enabled. The integration cannot suppress this and never logs the unlock code or secret itself. Disable debug/access logging if the unlock path must not appear in logs.

## Attribution

Threat-list data, when you select it: AbuseIPDB (abuseipdb.com), IPsum (github.com/stamparm/ipsum) and blocklist.de (data courtesy of blocklist.de).

This product uses IP data from DB-IP: [IP Geolocation by DB-IP](https://db-ip.com) and [IP to ASN Lite by DB-IP](https://db-ip.com), both licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Documentation

- [`docs/DESIGN.md`](docs/DESIGN.md) — design decisions, verified Home Assistant/aiohttp/Nabu Casa facts, the request-hook technique, known limitations.
- [`docs/TESTING.md`](docs/TESTING.md) — test suite, test-harness pitfalls, and the end-to-end test against a real Home Assistant container (`scripts/e2e/`).

## Development

Set up a development environment with [uv](https://docs.astral.sh/uv/) and Python 3.14:

```bash
uv venv --python 3.14 .venv
uv pip install --python .venv/bin/python -r requirements_test.txt
```

Run the test suite from the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q
```

CI: `.github/workflows/validate.yaml` runs hassfest, HACS validation and the test suite on every push and pull request.

## Publishing notes

The `documentation` and `issue_tracker` URLs in `custom_components/ha_firewall/manifest.json` point to this repository (`https://github.com/schellevis/ha-firewall`). Update them if the repository moves. The repository is private; to install it through HACS as a custom repository, HACS needs access to it.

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

## What it does

- **Login lock** — the login flow (`/auth/authorize`, `/auth/login_flow`, `/auth/providers`) is only reachable from local/trusted networks and temporarily unlocked IPs. A foreign IP sees "Access denied"; brute-forcing the login form from abroad is impossible.
- **Country filter** — every HTTP request from an IP whose country is not in your allowed list (or cannot be resolved) is refused with HTTP 403. Local, trusted and unlocked IPs always pass.
- **Switches** — `switch.ha_firewall_login_lock` and `switch.ha_firewall_country_filter` turn each rule off instantly (emergency off).
- **TOTP unlock** — a secret, unguessable URL (`/api/ha_firewall/unlock/<id>`) protected by a 6-digit TOTP code allowlists your IP for a configurable duration (5–1440 minutes), from anywhere in the world.
- **Visibility** — a `sensor.ha_firewall_blocked_today` counter, `ha_firewall_blocked` / `ha_firewall_unlocked` events, and Repairs issues for unsafe configuration.

Brute-force protection itself is Home Assistant's built-in `http: ip_ban_enabled` / `login_attempts_threshold`; this integration does not keep its own ban list (it feeds failed unlock attempts into HA's native counter/ban mechanism).

## How it works with Nabu Casa

Remote UI connections arrive at the same aiohttp application with the real client IP set as the peer address by the snitun tunnel, so the country filter and login lock apply to Remote UI traffic as well. Only the **login flow** and normal HTTP requests are filtered; the Remote UI tunnel handshake itself and the cloud connection are not.

Not filtered by design: **cloudhooks, Alexa and Google Assistant** traffic — these arrive over the outbound cloud websocket and never pass through the HTTP server.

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

## Configuration

- **Allowed countries** — ISO country codes whose IPs may reach Home Assistant (default: `NL`). Unknown/unresolved IPs are treated as not allowed.
- **Trusted networks** — additional CIDR/IP ranges that always pass (in addition to all private/loopback/link-local space, see trust boundary).
- **Unlock minutes** — how long a successful TOTP unlock lasts (default 60).

Options can be changed at any time and take effect with the next request; existing unlocks keep their expiry.

### Check my connection (dry run)

**Settings → Devices & services → HA Firewall → Configure → Check my connection** shows, for the browser you are using right now, the IP address Home Assistant sees (after reverse proxy / Docker / Remote UI), its GeoIP country, whether it counts as local, trusted or unlocked, and whether the login lock and the country filter would block it. It uses the same decision logic as the request hook with the live switches and settings, changes nothing and logs nothing. A country of `—` means the database does not know the address (e.g. Tailscale/CGNAT `100.64.0.0/10`); add such networks to **Trusted networks** if they are yours.

## Emergency access procedure

1. If you have the switches exposed and reachable (e.g. via a local network), turn off **Login lock** / **Country filter**.
2. Otherwise open your **emergency unlock URL** (shown once during setup — store it offline, e.g. in a password manager):
   `/api/ha_firewall/unlock/<secret-id>`
3. Enter the 6-digit code from your authenticator app. Your IP is allowlisted for the configured duration; a persistent notification shows the IP, country and expiry.

Protections on the unlock URL: a 256-bit random path, TOTP with replay protection (each code works at most once), a per-IP limiter (5 wrong attempts/hour) and a global wrong-code limiter (20/hour). Banned IPs are rejected by Home Assistant before reaching it. If you lose the URL or secret, or suspect it leaked, use **Reset emergency unlock** in the integration options (you must be logged in to Home Assistant; it shows a new URL, secret and QR code and asks for a code from the *new* secret). This revokes all current unlocks and invalidates the old URL.

## Companion app

- **Log in at home first**, using the internal URL, so the app stores its tokens before the rules are active.
- The app needs **location permission "Always"** (and Wi-Fi SSID/bSSID access) so it can detect the home network and switch to the internal URL automatically; otherwise it may route home traffic through the external/Remote UI path and get blocked or prompt for login it cannot complete (the login flow is blocked for foreign IPs — unlock with your emergency URL if needed).
- **Token refresh is not blocked**: `/auth/token` is not part of the login flow, so the app keeps refreshing tokens from allowed countries/networks.
- You only need to log in again after the refresh token expires (**90 days without any use** — every use extends it), after revoking it, or after reinstalling the app. Do that at home, or unlock first with the emergency URL.
- Abroad, the country filter blocks the app too. Before travelling, turn the **Country filter** switch off (the login lock can stay on), or use the emergency unlock URL while away.

## Limitations

- Cloudhooks, Alexa and Google Assistant requests are not filtered (they arrive over the cloud websocket).
- Already-open websocket connections are not closed when a grant expires or a switch is turned on; the rule applies to new requests.
- Behind a reverse proxy you must set `http: use_x_forwarded_for: true` and `trusted_proxies`, otherwise every request looks like it comes from the proxy (local) and always passes.
- The country filter fails open if the GeoIP database cannot be loaded (a Repairs issue is raised); the login lock keeps working.

## Privacy

- **No visitor IP ever leaves the host.** GeoIP lookups are fully local. The only outbound request is the monthly download of the country database, sent with the generic `User-Agent: Mozilla/5.0` and no other identifying headers.
- The GeoIP database is refreshed at most once a month (once per day check; downloads only when the month changes).
- **Treat debug/access logs as sensitive.** Home Assistant core itself logs the request path — including the secret unlock path `/api/ha_firewall/unlock/<id>` — at DEBUG level under the `homeassistant.helpers.http` logger, and in the `aiohttp.access` log (INFO) when access logging is enabled. The integration cannot suppress this and never logs the unlock code or secret itself. Disable debug/access logging if the unlock path must not appear in logs.

## Attribution

This product uses IP geolocation data from DB-IP: [IP Geolocation by DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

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

## Publishing notes

The `documentation` and `issue_tracker` URLs in `custom_components/ha_firewall/manifest.json` point to this repository (`https://github.com/schellevis/ha-firewall`). Update them if the repository moves. The repository is private; to install it through HACS as a custom repository, HACS needs access to it.

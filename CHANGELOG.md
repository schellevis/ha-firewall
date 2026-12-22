# Changelog

## 0.2.4 — 2026-12-22

- A renamed Home Assistant internal (`KEY_BAN_MANAGER`, `KEY_HASS` or `is_supervisor_unix_socket_request`) no longer prevents HA Firewall from loading. The front door skips only its own IP-ban row when the ban-manager key is missing; a missing Supervisor helper treats those requests as ordinary clients; the unlock view receives Home Assistant at registration. Repairs `compat_changed` names a missing Supervisor helper.
- Unlock limiter: 10 wrong codes per day per source (IPv4 or IPv6 `/64`); the soft global cap is 10 per hour and the hard cap 20 per hour. After the hard cap a lockout starts at 1 hour and doubles on each repeat (up to 24 hours); 24 hours of rest reset it. A global cap of 40 wrong codes per 24 hours holds a guesser who stays just under the hourly cap. The leak notification appears at 10 wrong codes in an hour or in a day, repeats each time that count doubles, and at least once a day while the guessing continues.
- Tripwire: a request whose `Referer` or `Origin` names another host is refused but not counted toward the jail, in addition to the existing `Sec-Fetch-Site` check. Mail clients that send none of those headers can still jail an address.

## 0.2.3 — 2026-12-21

- Fix: a threat list that changed by more than half was only accepted once two consecutive downloads were *identical*. AbuseIPDB's free list never repeats itself between downloads, so it could stay on an old copy indefinitely (log: `list abuseipdb changed by more than half; waiting for confirmation`), and after 3 days the Nabu Casa gatekeeper stopped using it. Now the next consecutive download that again differs by more than half from the accepted copy confirms the change and is stored. An installation that is stuck now recovers on the first download after the update (for AbuseIPDB within 6 hours).
- Development: the test requirements pin `habluetooth==7.1.2` (as Home Assistant 2026.11.3 does); a newer release made every test fail at setup.

## 0.2.2 — 2026-12-14

- The allowed-countries list may now be empty when at least one AS number is allowed; the country filter then passes only those networks. Previously the form demanded a country even with an AS allowlist. With neither, the form still refuses (message now mentions the AS option).

## 0.2.1 — 2026-12-13

- The front-door switch is now named "Nabu Casa gatekeeper" (Dutch: "Nabu Casa-poortwachter"). Its entity id stays `switch.ha_firewall_front_door`, also on new installs.
- The callback switch is now named "Country filter ignores webhooks and assistants" (Dutch: "Landenfilter negeert webhooks en assistenten"). Its entity id stays `switch.ha_firewall_callbacks_bypass_country_filter`, also on new installs.

## 0.2.0 — 2026-12-13

- New **tripwire and jail** (`switch.ha_firewall_tripwire`, default off). Two requests within 10 minutes for paths Home Assistant never serves (for example `/.env`, `/.git/HEAD`, `*.php`, `wp-*`) jail the client for `jail_days` days (new option, default 30, 0 = permanent); IPv6 per /64. Local, trusted, unlocked and non-global clients are never jailed, and cross-site requests (`Sec-Fetch-Site`) are not counted. Jail entries survive restarts. A TOTP unlock releases the address; new admin services `ha_firewall.jail_list` and `ha_firewall.jail_release`. New event `ha_firewall_jailed`. **Known risk:** a shared address (CGNAT, hotel Wi-Fi) is jailed for everyone behind it.
- New opt-in **threat lists**: AbuseIPDB (own free API key), IPsum (`ipsum_min_score`, default 2) and blocklist.de. Nothing is downloaded until a list is selected in the options. A listed client gets the generic 403. New switch `switch.ha_firewall_threat_lists` (default on; it only matters once a list is selected). New Repairs issues `threat_list_unavailable`, `threat_list_stale` and `abuseipdb_key_invalid`. The AbuseIPDB key is stored in the integration options (and therefore in backups).
- New **Nabu Casa front door** (`switch.ha_firewall_front_door`, default off): path-independent rules (jail, Home Assistant's own IP bans, the AbuseIPDB list and, with the new `front_door_country` option, the country filter) are applied to Remote UI connections before the TLS handshake. A blocked address then cannot reach the unlock page over Nabu Casa. New Repairs issue `front_door_unavailable` when Remote UI's internal structure is not the expected one.
- New block rules in events, the sensor and `blocked.log`: `jailed`, `tripwire`, `threat_list`, and for the front door `door:jailed`, `door:ip_ban`, `door:threat_list` and `door:country` (method and path `-`, `via` always `remote_ui`). `ha_firewall_blocked` gains `source` (the list id for a list block, otherwise none).
- Check my connection also shows the tripwire and jail state and the threat lists that hold your address.
- Nabu Casa Remote UI is now recognised for display only: the `ha_firewall_blocked` event gains `via` (`remote_ui` or `direct`), and Check my connection shows "Via Nabu Casa Remote UI". No decision depends on it.
- **Block-log format change:** `blocked.log` lines get a new column after the rule: `<stamp> <rule> <via> <ip> <country> <method> <path>`, e.g. `... country remote_ui 203.0.113.5 US GET /api/states`. Update any parser of the file.
- New switch `switch.ha_firewall_callbacks_bypass_country_filter` (default on): known machine-to-machine callback routes (`/api/webhook/<id>`, `/api/telegram_webhooks_<bot id>`, `/api/alexa`, `/api/alexa/smart_home`, `/api/alexa/flash_briefings/<id>`, `/api/google_assistant`, `/api/notify.html5/callback`) bypass the country filter only.
- **Behaviour change:** after updating, foreign requests to these routes are no longer blocked by the country filter unless the switch is turned off.
- New Repairs issue `compat_changed`: at startup HA Firewall checks the private Home Assistant / aiohttp internals the emergency unlock uses. When one is missing the unlock degrades (native ban accounting skipped, or a size-declared body required) instead of failing with HTTP 500; the firewall rules keep working.
- The requirements `pyotp` and `PyQRCode` are now minimum versions (`>=`), so they follow Home Assistant. The integration is now MIT licensed.
- The `geoip_unavailable` and `asn_database_unavailable` Repairs issues now appear only after a download attempt has completed, so they no longer flash during the first installation or startup.

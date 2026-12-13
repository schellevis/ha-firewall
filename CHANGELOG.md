# Changelog

## Unreleased

- Nabu Casa Remote UI is now recognised for display only: the `ha_firewall_blocked` event gains `via` (`remote_ui` or `direct`), and Check my connection shows "Via Nabu Casa Remote UI". No decision depends on it.
- **Block-log format change:** `blocked.log` lines get a new column after the rule: `<stamp> <rule> <via> <ip> <country> <method> <path>`, e.g. `... country remote_ui 203.0.113.5 US GET /api/states`. Update any parser of the file.
- New switch `switch.ha_firewall_callbacks_bypass_country_filter` (default on): known machine-to-machine callback routes (`/api/webhook/<id>`, `/api/telegram_webhooks_<bot id>`, `/api/alexa`, `/api/alexa/smart_home`, `/api/alexa/flash_briefings/<id>`, `/api/google_assistant`, `/api/notify.html5/callback`) bypass the country filter only.
- **Behaviour change:** after updating, foreign requests to these routes are no longer blocked by the country filter unless the switch is turned off.
- New Repairs issue `compat_changed`: at startup HA Firewall checks the private Home Assistant / aiohttp internals the emergency unlock uses. When one is missing the unlock degrades (native ban accounting skipped, or a size-declared body required) instead of failing with HTTP 500; the firewall rules keep working.
- The `geoip_unavailable` and `asn_database_unavailable` Repairs issues now appear only after a download attempt has completed, so they no longer flash during the first installation or startup.

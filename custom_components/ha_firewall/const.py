"""Constants for HA Firewall."""

from datetime import timedelta

DOMAIN = "ha_firewall"
CONF_ALLOWED_COUNTRIES = "allowed_countries"
DEFAULT_ALLOWED_COUNTRIES = ["NL"]
CONF_TRUSTED_NETWORKS = "trusted_networks"
DEFAULT_TRUSTED_NETWORKS: list[str] = []
CONF_UNLOCK_MINUTES = "unlock_minutes"
DEFAULT_UNLOCK_MINUTES = 60
MIN_UNLOCK_MINUTES = 5
MAX_UNLOCK_MINUTES = 1440
CONF_UNLOCK_ID = "unlock_id"
CONF_TOTP_SECRET = "totp_secret"
CONF_ENROLLED_COUNTER = "enrolled_counter"
UNLOCK_PATH_PREFIX = "/api/ha_firewall/unlock/"
LOGIN_PATHS_EXACT = frozenset({"/auth/authorize", "/auth/login_flow", "/auth/providers"})
LOGIN_PATH_PREFIXES = ("/auth/login_flow/",)
EVENT_BLOCKED = "ha_firewall_blocked"
EVENT_UNLOCKED = "ha_firewall_unlocked"
ISSUE_THRESHOLD = "login_attempts_threshold_disabled"
ISSUE_HOOK = "hook_failed"
ISSUE_GEOIP = "geoip_unavailable"
GEOIP_DIR = "ha_firewall"
GEOIP_FILE = "dbip-country-lite.mmdb"
GEOIP_META = "meta.json"
GEOIP_URL = "https://download.db-ip.com/free/dbip-country-lite-{year:04d}-{month:02d}.mmdb.gz"
GEOIP_USER_AGENT = "Mozilla/5.0"
HOOK_INSTALLED_KEY = "ha_firewall_hook_installed"
BLOCK_LOG_INTERVAL = timedelta(hours=1)
# Global budget for block events/log lines, independent of the source IP.
BLOCK_EMIT_LIMIT = 30
BLOCK_EMIT_WINDOW = timedelta(minutes=1)
# Unlock limiter (wrong TOTP codes on the valid unlock id).
LIMIT_PER_IP = 5  # per source (IPv4 address or IPv6 /64)
LIMIT_GLOBAL = 20  # soft: afterwards only sources without failures may try
LIMIT_GLOBAL_HARD = 60  # hard: absolute cap on wrong codes per window
LIMIT_WINDOW = timedelta(hours=1)

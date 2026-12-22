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
# Machine-to-machine callback routes of core integrations (verified against
# HA 2026.11.3). The callback-exemption switch lets them bypass the country
# filter only; each route authenticates its caller itself.
CALLBACK_PATHS_EXACT = frozenset(
    {
        "/api/alexa",
        "/api/alexa/smart_home",
        "/api/google_assistant",
        "/api/notify.html5/callback",
    }
)
# Prefix routes: the remainder must be exactly one non-empty path segment.
CALLBACK_PATH_PREFIXES = ("/api/webhook/", "/api/alexa/flash_briefings/")
# Telegram registers `/api/telegram_webhooks_<bot id>` (telegram_bot/webhooks.py
# `_get_webhook_url`: f"{TELEGRAM_WEBHOOK_URL}_{bot.id}"); the remainder is the
# numeric bot id.
TELEGRAM_CALLBACK_PREFIX = "/api/telegram_webhooks_"
# Methods every Home Assistant view registers. Order is the Allow header.
ALLOWED_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)
ALLOW_HEADER = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
EVENT_JAILED = "ha_firewall_jailed"
SERVICE_JAIL_RELEASE = "jail_release"
SERVICE_JAIL_LIST = "jail_list"
NOTIFICATION_JAIL = "ha_firewall_jail"
CONF_JAIL_DAYS = "jail_days"
DEFAULT_JAIL_DAYS = 30
MAX_JAIL_DAYS = 3650  # 0 = permanent
EVENT_BLOCKED = "ha_firewall_blocked"
EVENT_UNLOCKED = "ha_firewall_unlocked"
ISSUE_THRESHOLD = "login_attempts_threshold_disabled"
ISSUE_HOOK = "hook_failed"
ISSUE_COMPAT = "compat_changed"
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
LIMIT_PER_IP = 5  # per source (IPv4 address or IPv6 /64) per hour
LIMIT_PER_IP_DAY = 10  # per source per day
LIMIT_GLOBAL = 10  # soft: afterwards only sources without failures may try
LIMIT_GLOBAL_HARD = 20  # hard: absolute cap on wrong codes per hour
LIMIT_GLOBAL_DAY = 40  # hard: absolute cap on wrong codes per day
LIMIT_WINDOW = timedelta(hours=1)
LIMIT_DAY = timedelta(hours=24)
LIMIT_LOCKOUT = timedelta(hours=1)  # first lockout after the hard cap
LIMIT_LOCKOUT_MAX = timedelta(hours=24)
LIMIT_ALERT_DAY = 10  # daily global failures that trigger the leak notification
CONF_ALLOWED_ASNS = "allowed_asns"
DEFAULT_ALLOWED_ASNS: list[int] = []
# Former option, now the log_blocked switch; removed from options at setup.
CONF_LOG_BLOCKED = "log_blocked"
# Opt-in file (in GEOIP_DIR) with one line per blocked request.
BLOCK_LOG_FILE = "blocked.log"
MIN_ASN = 1
MAX_ASN = 4_294_967_295
ASN_FILE = "dbip-asn-lite.mmdb"
ASN_META = "asn-meta.json"
ASN_URL = "https://download.db-ip.com/free/dbip-asn-lite-{year:04d}-{month:02d}.mmdb.gz"
ISSUE_ASN = "asn_database_unavailable"
ISSUE_HOSTING_ASN = "hosting_asn_allowed"
# Recognised cloud/hosting networks (numbers verified against DB-IP ASN Lite
# 2026-11): allowlisting one admits anyone renting a server there. Advisory
# only (Repairs warning); not exhaustive.
HOSTING_ASNS: dict[int, str] = {
    8075: "Microsoft Azure",
    9009: "M247",
    12876: "Scaleway",
    13335: "Cloudflare",
    14061: "DigitalOcean",
    14618: "Amazon AWS",
    15169: "Google",
    16276: "OVH",
    16509: "Amazon AWS",
    20473: "Vultr",
    24940: "Hetzner",
    31898: "Oracle Cloud",
    45102: "Alibaba Cloud",
    51167: "Contabo",
    63949: "Akamai Linode",
    132203: "Tencent Cloud",
    213230: "Hetzner",
    396982: "Google Cloud",
}

# Threat-intel lists (phase 2)
CONF_THREAT_LISTS = "threat_lists"
CONF_ABUSEIPDB_KEY = "abuseipdb_key"
CONF_IPSUM_MIN_SCORE = "ipsum_min_score"
DEFAULT_IPSUM_MIN_SCORE = 2
MIN_IPSUM_SCORE = 1
MAX_IPSUM_SCORE = 8
ISSUE_THREAT_LIST_UNAVAILABLE = "threat_list_unavailable"
ISSUE_THREAT_LIST_STALE = "threat_list_stale"
ISSUE_ABUSEIPDB_KEY = "abuseipdb_key_invalid"

# Front door (phase 3): path-independent rules on the Nabu Casa connector.
CONF_FRONT_DOOR_COUNTRY = "front_door_country"
DEFAULT_FRONT_DOOR_COUNTRY = False
ISSUE_FRONT_DOOR_UNAVAILABLE = "front_door_unavailable"
# HA cloud's DISPATCHER_REMOTE_UPDATE, pinned by the contract test.
SIGNAL_CLOUD_REMOTE_UPDATE = "cloud_remote_update"

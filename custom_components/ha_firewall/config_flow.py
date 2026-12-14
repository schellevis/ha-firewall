"""Config flow and options flow for HA Firewall."""

from __future__ import annotations

from collections.abc import Mapping
from io import BytesIO
import logging
import secrets
import time
from typing import Any

import aiohttp
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.generated.countries import COUNTRIES
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.http import current_request
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from homeassistant.util import dt as dt_util
import probatio
import pyotp

from .const import (
    CONF_ABUSEIPDB_KEY,
    CONF_ALLOWED_ASNS,
    CONF_ALLOWED_COUNTRIES,
    CONF_ENROLLED_COUNTER,
    CONF_FRONT_DOOR_COUNTRY,
    CONF_IPSUM_MIN_SCORE,
    CONF_JAIL_DAYS,
    CONF_THREAT_LISTS,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DEFAULT_ALLOWED_ASNS,
    DEFAULT_ALLOWED_COUNTRIES,
    DEFAULT_FRONT_DOOR_COUNTRY,
    DEFAULT_IPSUM_MIN_SCORE,
    DEFAULT_JAIL_DAYS,
    DEFAULT_TRUSTED_NETWORKS,
    DEFAULT_UNLOCK_MINUTES,
    DOMAIN,
    GEOIP_USER_AGENT,
    MAX_IPSUM_SCORE,
    MAX_JAIL_DAYS,
    MAX_UNLOCK_MINUTES,
    MIN_IPSUM_SCORE,
    MIN_UNLOCK_MINUTES,
    UNLOCK_PATH_PREFIX,
)
from .hook import forwarded_for, is_remote_ui_request
from .rules import (
    AsnInfo,
    check,
    clamp_jail_days,
    clamp_minutes,
    format_asn,
    parse_asns,
    parse_networks,
    sanitize,
)
from .runtime import FirewallRuntime, active
from .threatlists import CATALOGUE, clamp_ipsum_score, clean_selection
from .unlock import (
    UNLOCK_MANAGER_KEY,
    UnlockManager,
    async_write_fresh_record,
    verify_totp,
)

_LOGGER = logging.getLogger(__name__)

CONF_CODE = "code"

# Language-neutral markers for the connection check (placeholder values are
# not translated; the surrounding text is).
_YES, _NO = "\u2705", "\u274c"
_BLOCKED = "\u26d4"
_NONE = "\u2014"

# Characters removed from an AS organisation before it reaches the dry-run
# page (Markdown safety, after `rules.sanitize`).
_ASN_MARKDOWN = frozenset("[]()<>`*_\\")


def _asn_default(stored: object) -> list[str]:
    """Render stored AS numbers as form defaults (``AS1136`` strings)."""
    if not isinstance(stored, (list, tuple)):
        return []
    return [format_asn(n) if type(n) is int else str(n) for n in stored]


def _asn_text(info: AsnInfo | None) -> str:
    """Return ``AS1136 KPN B.V.`` for the dry run, Markdown-safe; — unknown."""
    if info is None:
        return _NONE
    org = sanitize(info.organization, 64)
    if org:
        org = "".join(ch for ch in org if ch not in _ASN_MARKDOWN).strip()
    return f"{format_asn(info.number)} {org}" if org else format_asn(info.number)


def _settings_schema(defaults: Mapping[str, Any]) -> probatio.Schema:
    """Schema shared by the user and settings steps."""
    return probatio.Schema(
        {
            probatio.Required(
                CONF_ALLOWED_COUNTRIES,
                default=list(
                    defaults.get(CONF_ALLOWED_COUNTRIES, DEFAULT_ALLOWED_COUNTRIES)
                ),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=sorted(COUNTRIES),
                    multiple=True,
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            probatio.Required(
                CONF_ALLOWED_ASNS,
                default=_asn_default(defaults.get(CONF_ALLOWED_ASNS, DEFAULT_ALLOWED_ASNS)),
            ): TextSelector(TextSelectorConfig(multiple=True)),
            probatio.Required(
                CONF_TRUSTED_NETWORKS,
                default=list(
                    defaults.get(CONF_TRUSTED_NETWORKS, DEFAULT_TRUSTED_NETWORKS)
                ),
            ): TextSelector(TextSelectorConfig(multiple=True)),
            probatio.Required(
                CONF_UNLOCK_MINUTES,
                default=defaults.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES),
            ): NumberSelector(
                NumberSelectorConfig(
                    min=MIN_UNLOCK_MINUTES,
                    max=MAX_UNLOCK_MINUTES,
                    step=1,
                    mode=NumberSelectorMode.BOX,
                )
            ),
            probatio.Required(
                CONF_JAIL_DAYS,
                default=defaults.get(CONF_JAIL_DAYS, DEFAULT_JAIL_DAYS),
            ): NumberSelector(
                NumberSelectorConfig(
                    min=0, max=MAX_JAIL_DAYS, step=1, mode=NumberSelectorMode.BOX
                )
            ),
            probatio.Required(
                CONF_FRONT_DOOR_COUNTRY,
                default=bool(
                    defaults.get(CONF_FRONT_DOOR_COUNTRY, DEFAULT_FRONT_DOOR_COUNTRY)
                ),
            ): BooleanSelector(),
        }
    )


def _lists_schema(defaults: Mapping[str, Any]) -> probatio.Schema:
    """Schema of the threat lists step; the AbuseIPDB key is never pre-filled."""
    return probatio.Schema(
        {
            probatio.Required(
                CONF_THREAT_LISTS,
                default=sorted(clean_selection(defaults.get(CONF_THREAT_LISTS, []))),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=list(CATALOGUE),
                    multiple=True,
                    mode=SelectSelectorMode.LIST,
                    translation_key="threat_list",
                )
            ),
            probatio.Optional(CONF_ABUSEIPDB_KEY, default=""): TextSelector(
                TextSelectorConfig(type=TextSelectorType.PASSWORD)
            ),
            probatio.Required(
                CONF_IPSUM_MIN_SCORE,
                default=defaults.get(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE),
            ): NumberSelector(
                NumberSelectorConfig(
                    min=MIN_IPSUM_SCORE, max=MAX_IPSUM_SCORE, step=1, mode=NumberSelectorMode.BOX
                )
            ),
        }
    )


_ABUSEIPDB_CHECK = "https://api.abuseipdb.com/api/v2/check"


async def async_validate_abuseipdb_key(hass: HomeAssistant, key: str) -> str:
    """One `check` call (not the 5-per-day blacklist budget): ok, invalid or unreachable."""
    try:
        async with async_get_clientsession(hass).get(
            _ABUSEIPDB_CHECK,
            params={"ipAddress": "8.8.8.8", "maxAgeInDays": "1"},
            headers={"Key": key, "Accept": "application/json", "User-Agent": GEOIP_USER_AGENT},
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            if resp.status == 200:
                return "ok"
            if resp.status in (401, 403):
                return "invalid"
            return "unreachable"
    except (aiohttp.ClientError, TimeoutError):
        return "unreachable"


def _validate_settings(
    user_input: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Return (cleaned options, errors)."""
    errors: dict[str, str] = {}
    countries = [str(c).upper() for c in user_input.get(CONF_ALLOWED_COUNTRIES, [])]
    networks = [
        str(n).strip() for n in user_input.get(CONF_TRUSTED_NETWORKS, []) if str(n).strip()
    ]
    asns: list[int] = []
    asns_ok = True
    try:
        asns = parse_asns(user_input.get(CONF_ALLOWED_ASNS, []))
    except ValueError:
        asns_ok = False
    # An AS allowlist alone is a valid country-filter allowlist: with no
    # countries only those networks (plus local/trusted/unlocked) pass.
    if not countries and asns_ok and not asns:
        errors["base"] = "no_countries"
    try:
        parse_networks(networks)
    except ValueError:
        errors["base"] = "invalid_network"
    if not asns_ok:
        errors["base"] = "invalid_asn"
    try:
        # The selector limits the UI; clamp for API writes as well.
        minutes = clamp_minutes(
            user_input.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES)
        )
    except ValueError:
        minutes = DEFAULT_UNLOCK_MINUTES
    try:
        jail_days = clamp_jail_days(user_input.get(CONF_JAIL_DAYS, DEFAULT_JAIL_DAYS))
    except ValueError:
        jail_days = DEFAULT_JAIL_DAYS
    cleaned = {
        CONF_ALLOWED_COUNTRIES: countries,
        CONF_TRUSTED_NETWORKS: networks,
        CONF_UNLOCK_MINUTES: minutes,
        CONF_JAIL_DAYS: jail_days,
        CONF_ALLOWED_ASNS: asns,
        CONF_FRONT_DOOR_COUNTRY: user_input.get(CONF_FRONT_DOOR_COUNTRY) is True,
    }
    return cleaned, errors


def _generate_qr_code(data: str) -> str:
    """Return an inline SVG QR code for data (same approach as HA core's TOTP)."""
    import pyqrcode  # noqa: PLC0415

    qr_code = pyqrcode.create(data)
    with BytesIO() as buffer:
        qr_code.svg(file=buffer, scale=4)
        return str(
            buffer.getvalue()
            .decode("ascii")
            .replace("\n", "")
            .replace(
                (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<svg xmlns="http://www.w3.org/2000/svg"'
                ),
                "<svg",
            )
        )


_CHECK_KEYS = (
    "ip",
    "country",
    "geoip",
    "allowed",
    "asn",
    "asn_db",
    "asn_allowed",
    "local",
    "trusted",
    "unlocked",
    "remote_ui",
    "login_lock",
    "country_filter",
    "login_result",
    "access_result",
    "tripwire",
    "jailed",
    "jail_category",
    "jail_since",
    "jail_until",
    "threat_lists",
    "listed",
)


class _TotpStepMixin:
    """Secret generation, placeholders and code verification (config + options)."""

    _unlock_id: str | None = None
    _totp_secret: str | None = None

    async def _async_totp_form(
        self, step_id: str, errors: dict[str, str] | None = None
    ) -> ConfigFlowResult:
        if self._unlock_id is None or self._totp_secret is None:
            self._unlock_id = secrets.token_urlsafe(32)
            self._totp_secret = pyotp.random_base32()
        unlock_path = f"{UNLOCK_PATH_PREFIX}{self._unlock_id}"
        try:
            unlock_url = (
                get_url(self.hass, allow_internal=False, prefer_cloud=True)  # type: ignore[attr-defined]
                + unlock_path
            )
        except NoURLAvailableError:
            unlock_url = "(no external URL configured)"
        uri = pyotp.TOTP(self._totp_secret).provisioning_uri(
            name="Home Assistant", issuer_name="HA Firewall"
        )
        qr_code = await self.hass.async_add_executor_job(_generate_qr_code, uri)  # type: ignore[attr-defined]
        return self.async_show_form(  # type: ignore[attr-defined]
            step_id=step_id,
            data_schema=probatio.Schema({probatio.Required(CONF_CODE): str}),
            errors=errors or {},
            description_placeholders={
                "unlock_path": unlock_path,
                "unlock_url": unlock_url,
                "secret": self._totp_secret,
                "qr_code": qr_code,
            },
        )

    def _verify_code(self, code: str) -> int | None:
        """Return the matching counter, or None."""
        assert self._totp_secret is not None
        return verify_totp(self._totp_secret, code, time.time(), -1)


class FirewallConfigFlow(_TotpStepMixin, ConfigFlow, domain=DOMAIN):
    """Config flow: settings, then TOTP enrollment."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the flow."""
        self._options: dict[str, Any] = {}

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> FirewallOptionsFlow:
        """Return the options flow."""
        return FirewallOptionsFlow()

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the settings."""
        errors: dict[str, str] = {}
        if user_input is not None:
            cleaned, errors = _validate_settings(user_input)
            if not errors:
                self._options = cleaned
                return await self.async_step_totp()
        return self.async_show_form(
            step_id="user",
            data_schema=_settings_schema(user_input or {}),
            errors=errors,
        )

    async def async_step_totp(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show the secret and confirm it with a code."""
        errors: dict[str, str] = {}
        if user_input is not None:
            counter = self._verify_code(user_input[CONF_CODE])
            if counter is not None:
                return self.async_create_entry(
                    title="HA Firewall",
                    data={
                        CONF_UNLOCK_ID: self._unlock_id,
                        CONF_TOTP_SECRET: self._totp_secret,
                        CONF_ENROLLED_COUNTER: counter,
                    },
                    options=self._options,
                )
            errors["base"] = "invalid_code"
        return await self._async_totp_form("totp", errors)


class FirewallOptionsFlow(_TotpStepMixin, OptionsFlow):
    """Options: change settings or reset the emergency unlock."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show the menu."""
        return self.async_show_menu(
            step_id="init",
            menu_options=["settings", "threat_lists", "check_connection", "reset_unlock"],
        )

    async def async_step_check_connection(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show what the firewall would do with the current client (dry run)."""
        if user_input is not None:
            return await self.async_step_init()
        return self.async_show_form(
            step_id="check_connection",
            data_schema=probatio.Schema({}),
            description_placeholders=self._connection_placeholders(),
        )

    def _connection_placeholders(self) -> dict[str, str]:
        """Evaluate the requesting client with the live runtime; no side effects."""
        found = active(self.hass)
        request = current_request.get()
        remote = request.remote if request is not None else None
        chain = forwarded_for(request) if request is not None else []
        if found is None:
            return dict.fromkeys(_CHECK_KEYS, _NONE)
        rt: FirewallRuntime = found[0]
        mgr = self.hass.data.get(UNLOCK_MANAGER_KEY)
        geoip = rt.geoip
        loaded = geoip is not None and geoip.loaded
        asn_db = rt.asn_db
        asn_loaded = asn_db is not None and asn_db.loaded
        s = rt.settings
        result = check(
            remote=remote,
            trusted=s.trusted,
            is_unlocked=mgr.is_unlocked if mgr is not None else (lambda _ip: False),
            login_lock=rt.login_lock,
            country_filter=rt.country_filter,
            lookup_country=geoip.lookup if loaded else None,
            allowed_countries=s.allowed_countries,
            forwarded_for=chain,
            lookup_asn=asn_db.lookup if asn_loaded else None,
            allowed_asns=s.allowed_asns,
            tripwire=rt.tripwire,
            is_jailed=lambda ip: rt.jail.peek(ip) is not None,
            threat_lists=rt.threat_lists,
            lookup_lists=rt.threat.lookup_id if rt.threat is not None else None,
            listed_in=rt.threat.listed_ids if rt.threat is not None else None,
        )
        entry = (
            rt.jail.peek(result.ip)
            if result.ip is not None and result.ip.is_global
            else None
        )
        if entry is None:
            jail_until = jail_since = jail_category = _NONE
        else:
            jail_since = dt_util.as_local(entry.since).strftime("%Y-%m-%d %H:%M")
            # A fixed string: stored entries with any other category are
            # rejected on load (rules.TRIPWIRE_CATEGORIES).
            jail_category = entry.category
            jail_until = (
                "∞"
                if entry.until is None
                else dt_util.as_local(entry.until).strftime("%Y-%m-%d %H:%M")
            )

        def mark(value: bool) -> str:
            return _YES if value else _NO

        return {
            "ip": str(result.ip) if result.ip is not None else _NONE,
            "country": result.country or _NONE,
            "geoip": (geoip.month if loaded else None) or _NONE,
            "allowed": ", ".join(sorted(s.allowed_countries)) or _NONE,
            "asn": _asn_text(result.asn),
            "asn_db": (asn_db.month if asn_loaded else None) or _NONE,
            "asn_allowed": _NONE if result.asn_allowed is None else mark(result.asn_allowed),
            "local": mark(result.local),
            "trusted": mark(result.trusted),
            "unlocked": mark(result.unlocked),
            "remote_ui": mark(is_remote_ui_request()),
            "login_lock": mark(rt.login_lock),
            "country_filter": mark(rt.country_filter),
            "login_result": _YES if result.login.allowed else _BLOCKED,
            "access_result": _YES if result.access.allowed else _BLOCKED,
            "tripwire": mark(rt.tripwire),
            "jailed": mark(entry is not None),
            "jail_category": jail_category,
            "jail_since": jail_since,
            "jail_until": jail_until,
            "threat_lists": mark(rt.threat_lists),
            "listed": ", ".join(result.listed) or _NONE,
        }

    async def async_step_settings(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Edit the settings (applied in place, no reload)."""
        errors: dict[str, str] = {}
        if user_input is not None:
            cleaned, errors = _validate_settings(user_input)
            if not errors:
                return self.async_create_entry(data={**self.config_entry.options, **cleaned})
        return self.async_show_form(
            step_id="settings",
            data_schema=_settings_schema(user_input or self.config_entry.options),
            errors=errors,
        )

    async def async_step_threat_lists(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose threat lists, the AbuseIPDB key and the IPsum minimum score."""
        errors: dict[str, str] = {}
        stored = self.config_entry.options
        if user_input is not None:
            selection = sorted(clean_selection(user_input.get(CONF_THREAT_LISTS, [])))
            new_key = str(user_input.get(CONF_ABUSEIPDB_KEY) or "").strip()
            key = new_key or str(stored.get(CONF_ABUSEIPDB_KEY) or "")
            try:
                score = clamp_ipsum_score(
                    user_input.get(CONF_IPSUM_MIN_SCORE, DEFAULT_IPSUM_MIN_SCORE)
                )
            except ValueError:
                score = DEFAULT_IPSUM_MIN_SCORE
            if "abuseipdb" in selection and not key:
                errors["base"] = "abuseipdb_key_required"
            elif "abuseipdb" in selection and new_key:
                outcome = await async_validate_abuseipdb_key(self.hass, new_key)
                if outcome == "invalid":
                    errors["base"] = "invalid_api_key"
                elif outcome == "unreachable":
                    errors["base"] = "abuseipdb_unreachable"
            if not errors:
                return self.async_create_entry(
                    data={
                        **stored,
                        CONF_THREAT_LISTS: selection,
                        CONF_ABUSEIPDB_KEY: key,
                        CONF_IPSUM_MIN_SCORE: score,
                    }
                )
        defaults = {k: v for k, v in (user_input or stored).items() if k != CONF_ABUSEIPDB_KEY}
        return self.async_show_form(
            step_id="threat_lists", data_schema=_lists_schema(defaults), errors=errors
        )

    async def async_step_reset_unlock(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Rotate the unlock id and secret, then reload the entry.

        The running unlock manager is retired (old URL stops working, all
        grants are revoked) *before* the reset is acknowledged; the reload only
        installs the manager for the new secret.
        """
        errors: dict[str, str] = {}
        if user_input is not None:
            counter = self._verify_code(user_input[CONF_CODE])
            if counter is not None:
                assert self._totp_secret is not None
                old: UnlockManager | None = self.hass.data.get(UNLOCK_MANAGER_KEY)
                if old is not None:
                    await old.async_retire()
                try:
                    # New record generation; also recovers a corrupt record.
                    await async_write_fresh_record(
                        self.hass, self._totp_secret, counter
                    )
                except (HomeAssistantError, OSError) as err:
                    _LOGGER.warning(
                        "HA Firewall: could not write a fresh unlock record (%s)",
                        type(err).__name__,
                    )
                entry = self.config_entry
                self.hass.config_entries.async_update_entry(
                    entry,
                    data={
                        **entry.data,
                        CONF_UNLOCK_ID: self._unlock_id,
                        CONF_TOTP_SECRET: self._totp_secret,
                        CONF_ENROLLED_COUNTER: counter,
                    },
                )
                self.hass.async_create_task(
                    self.hass.config_entries.async_reload(entry.entry_id),
                    "ha_firewall reload after unlock reset",
                )
                return self.async_create_entry(data=dict(entry.options))
            errors["base"] = "invalid_code"
        return await self._async_totp_form("reset_unlock", errors)

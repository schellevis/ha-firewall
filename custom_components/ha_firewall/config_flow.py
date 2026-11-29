"""Config flow and options flow for HA Firewall."""

from __future__ import annotations

from collections.abc import Mapping
from io import BytesIO
import secrets
import time
from typing import Any

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.generated.countries import COUNTRIES
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
)
import probatio
import pyotp

from .const import (
    CONF_ALLOWED_COUNTRIES,
    CONF_TOTP_SECRET,
    CONF_TRUSTED_NETWORKS,
    CONF_UNLOCK_ID,
    CONF_UNLOCK_MINUTES,
    DEFAULT_ALLOWED_COUNTRIES,
    DEFAULT_TRUSTED_NETWORKS,
    DEFAULT_UNLOCK_MINUTES,
    DOMAIN,
    MAX_UNLOCK_MINUTES,
    MIN_UNLOCK_MINUTES,
    UNLOCK_PATH_PREFIX,
)
from .rules import parse_networks
from .unlock import verify_totp

CONF_CODE = "code"
CONF_ENROLLED_COUNTER = "enrolled_counter"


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
        }
    )


def _validate_settings(
    user_input: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Return (cleaned options, errors)."""
    errors: dict[str, str] = {}
    countries = [str(c).upper() for c in user_input.get(CONF_ALLOWED_COUNTRIES, [])]
    networks = [
        str(n).strip() for n in user_input.get(CONF_TRUSTED_NETWORKS, []) if str(n).strip()
    ]
    if not countries:
        errors["base"] = "no_countries"
    try:
        parse_networks(networks)
    except ValueError:
        errors["base"] = "invalid_network"
    cleaned = {
        CONF_ALLOWED_COUNTRIES: countries,
        CONF_TRUSTED_NETWORKS: networks,
        CONF_UNLOCK_MINUTES: int(
            user_input.get(CONF_UNLOCK_MINUTES, DEFAULT_UNLOCK_MINUTES)
        ),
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
            step_id="init", menu_options=["settings", "reset_unlock"]
        )

    async def async_step_settings(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Edit the settings (applied in place, no reload)."""
        errors: dict[str, str] = {}
        if user_input is not None:
            cleaned, errors = _validate_settings(user_input)
            if not errors:
                return self.async_create_entry(data=cleaned)
        return self.async_show_form(
            step_id="settings",
            data_schema=_settings_schema(user_input or self.config_entry.options),
            errors=errors,
        )

    async def async_step_reset_unlock(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Rotate the unlock id and secret, then reload the entry."""
        errors: dict[str, str] = {}
        if user_input is not None:
            counter = self._verify_code(user_input[CONF_CODE])
            if counter is not None:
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

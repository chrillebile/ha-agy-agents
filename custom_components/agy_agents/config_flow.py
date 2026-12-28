"""Config flow, reauth flow, and options flow for Antigravity Agents."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import (
    AgyAgentsApiClient,
    AgyAgentsAuthError,
    AgyAgentsConnectionError,
    AgyAgentsError,
)
from .const import (
    CONF_DEFAULT_TIMEOUT,
    CONF_SCAN_INTERVAL,
    CONF_TOKEN,
    CONF_URL,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_TIMEOUT,
    DEFAULT_URL,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)


async def _validate_connection(
    hass: Any,
    base_url: str,
    token: str,
) -> dict[str, Any]:
    session = async_get_clientsession(hass)
    client = AgyAgentsApiClient(base_url=base_url, token=token, session=session)
    await client.async_health()
    return await client.async_get_status()


class AgyAgentsConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle config flow for Antigravity Agents."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            url = str(user_input[CONF_URL]).strip().rstrip("/")
            token = str(user_input[CONF_TOKEN]).strip()
            await self.async_set_unique_id(url.lower())
            self._abort_if_unique_id_configured()
            try:
                await _validate_connection(self.hass, url, token)
            except AgyAgentsAuthError:
                errors["base"] = "invalid_auth"
            except AgyAgentsConnectionError:
                errors["base"] = "cannot_connect"
            except AgyAgentsError:
                errors["base"] = "unknown"
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Unexpected error validating Antigravity Agents connection")
                errors["base"] = "unknown"
            else:
                return self.async_create_entry(
                    title=f"Antigravity Agents ({url})",
                    data={CONF_URL: url, CONF_TOKEN: token},
                )

        schema = vol.Schema(
            {
                vol.Required(CONF_URL, default=DEFAULT_URL): str,
                vol.Required(CONF_TOKEN): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.PASSWORD)
                ),
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        reauth_entry = self._get_reauth_entry()
        if user_input is not None:
            token = str(user_input[CONF_TOKEN]).strip()
            url = str(reauth_entry.data[CONF_URL]).strip().rstrip("/")
            try:
                await _validate_connection(self.hass, url, token)
            except AgyAgentsAuthError:
                errors["base"] = "invalid_auth"
            except AgyAgentsConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Unexpected error reauthenticating Antigravity Agents")
                errors["base"] = "unknown"
            else:
                return self.async_update_reload_and_abort(
                    reauth_entry,
                    data_updates={CONF_TOKEN: token},
                )

        schema = vol.Schema(
            {
                vol.Required(CONF_TOKEN): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.PASSWORD)
                ),
            }
        )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=schema,
            errors=errors,
            description_placeholders={"url": str(reauth_entry.data[CONF_URL])},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> AgyAgentsOptionsFlow:
        return AgyAgentsOptionsFlow()


class AgyAgentsOptionsFlow(OptionsFlow):
    """Handle options flow for polling interval and default request timeout."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data={
                    CONF_SCAN_INTERVAL: int(user_input[CONF_SCAN_INTERVAL]),
                    CONF_DEFAULT_TIMEOUT: int(user_input[CONF_DEFAULT_TIMEOUT]),
                },
            )

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_SCAN_INTERVAL,
                    default=self.config_entry.options.get(
                        CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
                    ),
                ): NumberSelector(
                    NumberSelectorConfig(min=10, max=300, step=5, mode=NumberSelectorMode.BOX)
                ),
                vol.Required(
                    CONF_DEFAULT_TIMEOUT,
                    default=self.config_entry.options.get(CONF_DEFAULT_TIMEOUT, DEFAULT_TIMEOUT),
                ): NumberSelector(
                    NumberSelectorConfig(min=30, max=900, step=15, mode=NumberSelectorMode.BOX)
                ),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)

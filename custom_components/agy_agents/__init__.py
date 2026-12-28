"""The Antigravity Agents Home Assistant custom integration."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import Event, HomeAssistant, ServiceCall, SupportsResponse
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import AgyAgentsApiClient, AgyAgentsError
from .const import (
    AGENT_DEVICE_PREFIX,
    ATTR_AGENT_DEVICE,
    ATTR_AGENT_ID,
    ATTR_ASYNC,
    ATTR_DRY_RUN_NOTIFY,
    ATTR_PAYLOAD,
    ATTR_PROMPT,
    ATTR_TIMEOUT,
    CONF_DEFAULT_TIMEOUT,
    CONF_SCAN_INTERVAL,
    CONF_TOKEN,
    CONF_URL,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_TIMEOUT,
    DOMAIN,
    EVENT_AGENT_COMPLETED,
    PLATFORMS,
    SERVICE_REFRESH,
    SERVICE_RUN,
    SERVICE_WEBHOOK,
)
from .coordinator import AgyAgentsCoordinator

_LOGGER = logging.getLogger(__name__)


@dataclass
class AgyAgentsRuntimeData:
    """Runtime objects stored on each loaded config entry."""

    client: AgyAgentsApiClient
    coordinator: AgyAgentsCoordinator


type AgyAgentsConfigEntry = ConfigEntry[AgyAgentsRuntimeData]

SERVICE_RUN_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_AGENT_DEVICE): str,
        vol.Optional(ATTR_AGENT_ID): str,
        vol.Required(ATTR_PROMPT): str,
        vol.Optional(ATTR_ASYNC, default=False): bool,
        vol.Optional(ATTR_DRY_RUN_NOTIFY, default=False): bool,
        vol.Optional(ATTR_TIMEOUT): vol.All(vol.Coerce(int), vol.Range(min=15, max=900)),
    }
)

SERVICE_WEBHOOK_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_AGENT_DEVICE): str,
        vol.Optional(ATTR_AGENT_ID): str,
        vol.Required(ATTR_PAYLOAD): dict,
    }
)


def _loaded_runtimes(hass: HomeAssistant) -> list[AgyAgentsRuntimeData]:
    entries = hass.config_entries.async_loaded_entries(DOMAIN)
    return [entry.runtime_data for entry in entries if hasattr(entry, "runtime_data")]


def _resolve_target(
    hass: HomeAssistant,
    call: ServiceCall,
) -> tuple[AgyAgentsRuntimeData, str]:
    runtimes = _loaded_runtimes(hass)
    if not runtimes:
        raise ServiceValidationError(
            "No Antigravity Agents hub is configured or loaded.",
            translation_domain=DOMAIN,
            translation_key="no_hub_configured",
        )

    agent_device_id = call.data.get(ATTR_AGENT_DEVICE)
    if agent_device_id:
        dev_reg = dr.async_get(hass)
        device = dev_reg.async_get(str(agent_device_id))
        if device is None:
            raise ServiceValidationError(
                f"Unknown agent device: {agent_device_id}",
                translation_domain=DOMAIN,
                translation_key="agent_not_found",
            )
        for domain, ident in device.identifiers:
            if domain != DOMAIN or f":{AGENT_DEVICE_PREFIX}" not in ident:
                continue
            entry_id, agent_id = ident.split(f":{AGENT_DEVICE_PREFIX}", 1)
            for rt in runtimes:
                if rt.coordinator.entry.entry_id == entry_id:
                    return rt, agent_id
        raise ServiceValidationError(
            f"Device {agent_device_id} is not an Antigravity Agent device.",
            translation_domain=DOMAIN,
            translation_key="agent_not_found",
        )

    explicit_id = str(call.data.get(ATTR_AGENT_ID) or "").strip()
    if explicit_id:
        for rt in runtimes:
            if rt.coordinator.get_agent(explicit_id) is not None:
                return rt, explicit_id
        raise ServiceValidationError(
            f"Agent '{explicit_id}' was not found on any configured hub.",
            translation_domain=DOMAIN,
            translation_key="agent_not_found",
        )

    for rt in runtimes:
        selected = rt.coordinator.selected_agent_id
        if selected:
            return rt, selected

    raise ServiceValidationError(
        "No agent specified and no active agent is currently selected.",
        translation_domain=DOMAIN,
        translation_key="agent_not_found",
    )


def _format_run_response(result: dict[str, Any], fallback_agent_id: str) -> dict[str, Any]:
    if result.get("accepted"):
        return {
            "accepted": True,
            "run_id": result.get("run_id"),
            "agent_id": result.get("agent_id") or fallback_agent_id,
            "status": result.get("status", "QUEUED"),
        }
    verdict = result.get("structured_output")
    severity: str | None = None
    if isinstance(verdict, dict) and verdict.get("severity") is not None:
        severity = str(verdict["severity"]).lower().strip()
    return {
        "accepted": False,
        "run_id": result.get("id") or result.get("run_id"),
        "agent_id": result.get("agent_id") or fallback_agent_id,
        "status": result.get("status"),
        "severity": severity,
        "verdict": verdict if isinstance(verdict, dict) else None,
        "response_text": result.get("response_text", ""),
        "duration_seconds": result.get("duration_seconds"),
        "error": result.get("error"),
    }


def _register_services(hass: HomeAssistant) -> None:
    if not hass.services.has_service(DOMAIN, SERVICE_RUN):

        async def _handle_run(call: ServiceCall) -> dict[str, Any]:
            runtime, agent_id = _resolve_target(hass, call)
            try:
                result = await runtime.client.async_run_agent(
                    agent_id=agent_id,
                    prompt=str(call.data[ATTR_PROMPT]),
                    run_async=bool(call.data.get(ATTR_ASYNC, False)),
                    dry_run_notify=bool(call.data.get(ATTR_DRY_RUN_NOTIFY, False)),
                    timeout=call.data.get(ATTR_TIMEOUT),
                )
            except AgyAgentsError as err:
                raise HomeAssistantError(f"Failed to run agent '{agent_id}': {err}") from err
            await runtime.coordinator.async_request_refresh()
            return _format_run_response(result, agent_id)

        hass.services.async_register(
            DOMAIN,
            SERVICE_RUN,
            _handle_run,
            schema=SERVICE_RUN_SCHEMA,
            supports_response=SupportsResponse.OPTIONAL,
        )

    if not hass.services.has_service(DOMAIN, SERVICE_WEBHOOK):

        async def _handle_webhook(call: ServiceCall) -> dict[str, Any]:
            runtime, agent_id = _resolve_target(hass, call)
            try:
                result = await runtime.client.async_send_webhook(
                    agent_id=agent_id,
                    payload=dict(call.data[ATTR_PAYLOAD]),
                )
            except AgyAgentsError as err:
                raise HomeAssistantError(
                    f"Failed to send webhook to agent '{agent_id}': {err}"
                ) from err
            await runtime.coordinator.async_request_refresh()
            return dict(result)

        hass.services.async_register(
            DOMAIN,
            SERVICE_WEBHOOK,
            _handle_webhook,
            schema=SERVICE_WEBHOOK_SCHEMA,
            supports_response=SupportsResponse.OPTIONAL,
        )

    if not hass.services.has_service(DOMAIN, SERVICE_REFRESH):

        async def _handle_refresh(call: ServiceCall) -> None:
            for runtime in _loaded_runtimes(hass):
                try:
                    await runtime.coordinator.async_force_refresh()
                except Exception as err:  # noqa: BLE001
                    _LOGGER.warning("Failed refreshing Antigravity Agents hub: %s", err)

        hass.services.async_register(DOMAIN, SERVICE_REFRESH, _handle_refresh)


async def _async_update_listener(hass: HomeAssistant, entry: AgyAgentsConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_setup_entry(hass: HomeAssistant, entry: AgyAgentsConfigEntry) -> bool:
    """Set up Antigravity Agents from a config entry."""
    scan_interval = int(entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
    default_timeout = int(entry.options.get(CONF_DEFAULT_TIMEOUT, DEFAULT_TIMEOUT))
    session = async_get_clientsession(hass)
    client = AgyAgentsApiClient(
        base_url=str(entry.data[CONF_URL]),
        token=str(entry.data[CONF_TOKEN]),
        session=session,
        default_timeout=default_timeout,
    )
    coordinator = AgyAgentsCoordinator(
        hass=hass,
        entry=entry,
        client=client,
        scan_interval_seconds=scan_interval,
    )
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = AgyAgentsRuntimeData(client=client, coordinator=coordinator)

    def _on_agent_completed(event: Event) -> None:
        hass.async_create_task(coordinator.async_request_refresh())

    entry.async_on_unload(hass.bus.async_listen(EVENT_AGENT_COMPLETED, _on_agent_completed))
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    _register_services(hass)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: AgyAgentsConfigEntry) -> bool:
    """Unload a config entry and remove domain services when no entries remain."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok and not [
        e for e in hass.config_entries.async_loaded_entries(DOMAIN) if e.entry_id != entry.entry_id
    ]:
        for svc in (SERVICE_RUN, SERVICE_WEBHOOK, SERVICE_REFRESH):
            if hass.services.has_service(DOMAIN, svc):
                hass.services.async_remove(DOMAIN, svc)
    return unload_ok

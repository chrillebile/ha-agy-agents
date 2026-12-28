"""DataUpdateCoordinator managing live hub status, agents, and dynamic devices."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import AgyAgentsApiClient, AgyAgentsAuthError, AgyAgentsError
from .const import (
    AGENT_DEVICE_PREFIX,
    AGENT_MODEL,
    DOMAIN,
    HUB_DEVICE_KEY,
    HUB_MODEL,
    MANUFACTURER,
)

_LOGGER = logging.getLogger(__name__)


@dataclass
class AgyHubData:
    """Snapshot polled from the add-on Trigger API (:8120)."""

    status: dict[str, Any] = field(default_factory=dict)
    agents: dict[str, dict[str, Any]] = field(default_factory=dict)


class AgyAgentsCoordinator(DataUpdateCoordinator[AgyHubData]):
    """Polls read-only status/agents endpoints and tracks dynamic agent devices."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        client: AgyAgentsApiClient,
        scan_interval_seconds: int,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=timedelta(seconds=max(10, scan_interval_seconds)),
        )
        self.entry = entry
        self.client = client
        self.selected_agent_id: str | None = None
        self._known_agent_ids: set[str] = set()
        self._new_agent_callbacks: list[Callable[[list[str]], None]] = []

    def hub_identifier(self) -> tuple[str, str]:
        return (DOMAIN, f"{self.entry.entry_id}:{HUB_DEVICE_KEY}")

    def agent_identifier(self, agent_id: str) -> tuple[str, str]:
        return (DOMAIN, f"{self.entry.entry_id}:{AGENT_DEVICE_PREFIX}{agent_id}")

    def hub_device_info(self) -> DeviceInfo:
        version = ""
        if self.data and self.data.status:
            version = str(self.data.status.get("agy_version") or "")
        return DeviceInfo(
            identifiers={self.hub_identifier()},
            name="Antigravity Hub",
            manufacturer=MANUFACTURER,
            model=HUB_MODEL,
            sw_version=version or None,
            entry_type=DeviceEntryType.SERVICE,
            configuration_url=self.client.base_url,
        )

    def agent_device_info(self, agent_id: str) -> DeviceInfo:
        agent = self.get_agent(agent_id) or {}
        name = str(agent.get("name") or agent_id)
        tier = str(agent.get("trust_tier") or "restricted")
        return DeviceInfo(
            identifiers={self.agent_identifier(agent_id)},
            name=name,
            manufacturer=MANUFACTURER,
            model=AGENT_MODEL,
            model_id=tier,
            via_device=self.hub_identifier(),
        )

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        if not self.data:
            return None
        return self.data.agents.get(agent_id)

    def enabled_agent_ids(self) -> list[str]:
        if not self.data:
            return []
        enabled = sorted(aid for aid, info in self.data.agents.items() if info.get("enabled", True))
        return enabled or sorted(self.data.agents.keys())

    def register_new_agents_callback(self, callback: Callable[[list[str]], None]) -> None:
        """Register a platform listener invoked when new agent IDs are discovered."""
        self._new_agent_callbacks.append(callback)

    def _reconcile_selection(self, agents_map: dict[str, dict[str, Any]]) -> None:
        enabled = sorted(aid for aid, info in agents_map.items() if info.get("enabled", True))
        choices = enabled or sorted(agents_map.keys())
        if self.selected_agent_id not in choices:
            self.selected_agent_id = choices[0] if choices else None

    def _remove_stale_devices(self, current_ids: set[str]) -> None:
        registry = dr.async_get(self.hass)
        prefix = f"{self.entry.entry_id}:{AGENT_DEVICE_PREFIX}"
        for device in dr.async_entries_for_config_entry(registry, self.entry.entry_id):
            for domain, ident in device.identifiers:
                if domain == DOMAIN and ident.startswith(prefix):
                    agent_id = ident[len(prefix) :]
                    if agent_id not in current_ids:
                        _LOGGER.info("Removing stale agent device %s", agent_id)
                        registry.async_remove_device(device.id)
                    break

    def _process_snapshot(self, hub_data: AgyHubData) -> AgyHubData:
        self._reconcile_selection(hub_data.agents)
        current_ids = set(hub_data.agents.keys())
        new_ids = sorted(current_ids - self._known_agent_ids)

        self._remove_stale_devices(current_ids)

        first_load = not self._known_agent_ids
        self._known_agent_ids = current_ids
        if not first_load and new_ids:
            for callback in self._new_agent_callbacks:
                callback(new_ids)
        return hub_data

    async def _fetch(self, *, refresh_status: bool = False) -> AgyHubData:
        try:
            status, agents_list = await asyncio.gather(
                self.client.async_get_status(refresh=refresh_status),
                self.client.async_get_agents(),
            )
        except AgyAgentsAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except AgyAgentsError as err:
            raise UpdateFailed(str(err)) from err

        agents_map = {str(item["id"]): item for item in agents_list if item.get("id")}
        return self._process_snapshot(AgyHubData(status=status, agents=agents_map))

    async def _async_update_data(self) -> AgyHubData:
        return await self._fetch(refresh_status=False)

    async def async_force_refresh(self) -> None:
        """Bypass add-on status TTL cache and immediately push refreshed data to entities."""
        data = await self._fetch(refresh_status=True)
        self.async_set_updated_data(data)

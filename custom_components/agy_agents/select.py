"""Select platform allowing users to pick the active Antigravity agent from dashboards."""

from __future__ import annotations

from typing import Any

from homeassistant.components.select import SelectEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import AgyAgentsConfigEntry
from .coordinator import AgyAgentsCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: AgyAgentsConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up active agent select entity."""
    async_add_entities([AgyActiveAgentSelect(entry.runtime_data.coordinator)])


class AgyActiveAgentSelect(CoordinatorEntity[AgyAgentsCoordinator], SelectEntity):
    """Select entity picking the default agent for dashboard actions and Assist routing."""

    _attr_has_entity_name = True
    _attr_translation_key = "active_agent"

    def __init__(self, coordinator: AgyAgentsCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_active_agent"
        self._attr_device_info = coordinator.hub_device_info()

    @property
    def options(self) -> list[str]:
        return self.coordinator.enabled_agent_ids()

    @property
    def current_option(self) -> str | None:
        opts = self.options
        if not opts:
            return None
        if self.coordinator.selected_agent_id in opts:
            return self.coordinator.selected_agent_id
        return opts[0]

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        labels: dict[str, str] = {}
        if self.coordinator.data:
            for aid in self.options:
                info = self.coordinator.data.agents.get(aid) or {}
                labels[aid] = str(info.get("name") or aid)
        selected = self.current_option
        return {
            "agent_labels": labels,
            "selected_agent_name": labels.get(selected, "") if selected else "",
        }

    async def async_select_option(self, option: str) -> None:
        if option not in self.options:
            raise ValueError(f"Agent '{option}' is not an available option")
        self.coordinator.selected_agent_id = option
        self.async_write_ha_state()

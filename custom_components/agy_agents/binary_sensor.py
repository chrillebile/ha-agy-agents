"""Binary sensor platform for Antigravity Agents."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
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
    """Set up hub connectivity binary sensor."""
    async_add_entities([AgyHubAuthBinarySensor(entry.runtime_data.coordinator)])


class AgyHubAuthBinarySensor(CoordinatorEntity[AgyAgentsCoordinator], BinarySensorEntity):
    """Reports whether the add-on's Antigravity CLI subscription auth is connected."""

    _attr_has_entity_name = True
    _attr_translation_key = "auth_connected"
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, coordinator: AgyAgentsCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_auth_connected"
        self._attr_device_info = coordinator.hub_device_info()

    @property
    def is_on(self) -> bool | None:
        if not self.coordinator.data:
            return None
        return bool(self.coordinator.data.status.get("authenticated", False))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        status = self.coordinator.data.status if self.coordinator.data else {}
        return {
            "agy_available": status.get("agy_available"),
            "agy_version": status.get("agy_version"),
            "detail": status.get("auth_detail"),
        }

"""Sensor platform for Antigravity Agents hub metrics and per-agent run state."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import AgyAgentsConfigEntry
from .coordinator import AgyAgentsCoordinator


def _parse_iso_datetime(raw: Any) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _agent_sensors(coordinator: AgyAgentsCoordinator, agent_id: str) -> list[SensorEntity]:
    return [
        AgyAgentLastStatusSensor(coordinator, agent_id),
        AgyAgentLastSeveritySensor(coordinator, agent_id),
        AgyAgentLastRunSensor(coordinator, agent_id),
    ]


async def async_setup_entry(
    hass: HomeAssistant,
    entry: AgyAgentsConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up hub sensors and dynamic per-agent sensors."""
    coordinator = entry.runtime_data.coordinator
    entities: list[SensorEntity] = [
        AgyHubActiveRunsSensor(coordinator),
        AgyHubAgentCountSensor(coordinator),
        AgyHubQuotaRemainingSensor(coordinator),
    ]
    if coordinator.data:
        for agent_id in sorted(coordinator.data.agents.keys()):
            entities.extend(_agent_sensors(coordinator, agent_id))
    async_add_entities(entities)

    def _on_new_agents(new_ids: list[str]) -> None:
        added: list[SensorEntity] = []
        for agent_id in new_ids:
            added.extend(_agent_sensors(coordinator, agent_id))
        if added:
            async_add_entities(added)

    coordinator.register_new_agents_callback(_on_new_agents)


class _HubBaseSensor(CoordinatorEntity[AgyAgentsCoordinator], SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator: AgyAgentsCoordinator, key: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_{key}"
        self._attr_translation_key = key
        self._attr_device_info = coordinator.hub_device_info()


class AgyHubActiveRunsSensor(_HubBaseSensor):
    """Number of currently running agent executions."""

    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: AgyAgentsCoordinator) -> None:
        super().__init__(coordinator, "active_runs")

    @property
    def native_value(self) -> int | None:
        if not self.coordinator.data:
            return None
        return int(self.coordinator.data.status.get("active_runs", 0))


class AgyHubAgentCountSensor(_HubBaseSensor):
    """Total number of agents configured on the add-on."""

    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: AgyAgentsCoordinator) -> None:
        super().__init__(coordinator, "agent_count")

    @property
    def native_value(self) -> int | None:
        if not self.coordinator.data:
            return None
        return int(
            self.coordinator.data.status.get("agent_count", len(self.coordinator.data.agents))
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        if not self.coordinator.data:
            return {}
        return {
            "enabled_agent_count": self.coordinator.data.status.get("enabled_agent_count", 0),
            "agent_ids": sorted(self.coordinator.data.agents.keys()),
        }


class AgyHubQuotaRemainingSensor(_HubBaseSensor):
    """Minimum remaining Antigravity subscription quota percentage."""

    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = PERCENTAGE

    def __init__(self, coordinator: AgyAgentsCoordinator) -> None:
        super().__init__(coordinator, "quota_remaining")

    @property
    def native_value(self) -> float | None:
        if not self.coordinator.data:
            return None
        quota = self.coordinator.data.status.get("quota") or {}
        val = quota.get("min_remaining_percent")
        return float(val) if isinstance(val, (int, float)) else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        quota = self.coordinator.data.status.get("quota") or {} if self.coordinator.data else {}
        return {
            "available": quota.get("available", False),
            "items": quota.get("items", []),
            "error": quota.get("error"),
        }


class _AgentBaseSensor(CoordinatorEntity[AgyAgentsCoordinator], SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator: AgyAgentsCoordinator, agent_id: str, key: str) -> None:
        super().__init__(coordinator)
        self._agent_id = agent_id
        self._attr_unique_id = f"{coordinator.entry.entry_id}_agent_{agent_id}_{key}"
        self._attr_translation_key = key
        self._attr_device_info = coordinator.agent_device_info(agent_id)

    @property
    def available(self) -> bool:
        return super().available and self.coordinator.get_agent(self._agent_id) is not None

    def _agent(self) -> dict[str, Any]:
        return self.coordinator.get_agent(self._agent_id) or {}

    def _last_run(self) -> dict[str, Any]:
        last = self._agent().get("last_run")
        return last if isinstance(last, dict) else {}


class AgyAgentLastStatusSensor(_AgentBaseSensor):
    """Last run execution status for an agent."""

    def __init__(self, coordinator: AgyAgentsCoordinator, agent_id: str) -> None:
        super().__init__(coordinator, agent_id, "last_status")

    @property
    def native_value(self) -> str | None:
        return self._last_run().get("status")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        agent = self._agent()
        lr = self._last_run()
        return {
            "agent_id": self._agent_id,
            "trust_tier": agent.get("trust_tier"),
            "model": agent.get("model"),
            "effort": agent.get("effort"),
            "enabled": agent.get("enabled"),
            "webhook_enabled": agent.get("webhook_enabled"),
            "run_id": lr.get("id"),
            "trigger_type": lr.get("trigger_type"),
            "duration_seconds": lr.get("duration_seconds"),
            "error": lr.get("error"),
        }


class AgyAgentLastSeveritySensor(_AgentBaseSensor):
    """Last structured verdict severity and summary for an agent."""

    def __init__(self, coordinator: AgyAgentsCoordinator, agent_id: str) -> None:
        super().__init__(coordinator, agent_id, "last_severity")

    @property
    def native_value(self) -> str | None:
        return self._last_run().get("severity")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        lr = self._last_run()
        return {
            "likely_false_positive": lr.get("likely_false_positive"),
            "summary": lr.get("summary"),
            "verdict": lr.get("verdict"),
        }


class AgyAgentLastRunSensor(_AgentBaseSensor):
    """Timestamp of the last run for an agent."""

    _attr_device_class = SensorDeviceClass.TIMESTAMP

    def __init__(self, coordinator: AgyAgentsCoordinator, agent_id: str) -> None:
        super().__init__(coordinator, agent_id, "last_run")

    @property
    def native_value(self) -> datetime | None:
        lr = self._last_run()
        return _parse_iso_datetime(lr.get("finished_at") or lr.get("created_at"))

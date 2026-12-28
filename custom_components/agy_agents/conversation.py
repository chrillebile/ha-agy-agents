"""Home Assistant Assist ConversationEntity platform for Antigravity Agents."""

from __future__ import annotations

from typing import Any, Literal

from homeassistant.components import conversation
from homeassistant.const import MATCH_ALL
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import AgyAgentsConfigEntry
from .api import AgyAgentsError
from .coordinator import AgyAgentsCoordinator


def build_conversation_prompt(
    user_text: str,
    chat_log: Any,
    extra_system_prompt: str | None = None,
    max_history_turns: int = 6,
) -> str:
    """Build a single prompt string preserving recent multi-turn ChatLog context."""
    sections: list[str] = []
    if extra_system_prompt and extra_system_prompt.strip():
        sections.append(f"Additional instructions:\n{extra_system_prompt.strip()}")

    history_lines: list[str] = []
    content = getattr(chat_log, "content", None) or []
    prior = content[:-1] if len(content) > 1 else []
    for item in prior[-max_history_turns:]:
        role = getattr(item, "role", "")
        text = getattr(item, "content", None)
        if role not in ("user", "assistant") or not text:
            continue
        label = "User" if role == "user" else "Assistant"
        history_lines.append(f"{label}: {str(text).strip()}")

    if history_lines:
        sections.append("Recent conversation context:\n" + "\n".join(history_lines))

    sections.append(user_text.strip())
    return "\n\n".join(sections)


def format_agent_reply(result: dict[str, Any]) -> str:
    """Format an agent run response cleanly for Assist chat."""
    verdict = result.get("structured_output")
    if isinstance(verdict, dict) and verdict:
        lines: list[str] = []
        severity = verdict.get("severity")
        summary = verdict.get("summary")
        if severity and summary:
            lines.append(f"[{str(severity).upper()}] {summary}")
        elif summary:
            lines.append(str(summary))
        if verdict.get("recommended_action"):
            lines.append(f"Recommended action: {verdict['recommended_action']}")
        if verdict.get("vt_summary"):
            lines.append(f"VirusTotal: {verdict['vt_summary']}")
        if lines:
            return "\n".join(lines)

    resp_text = str(result.get("response_text") or "").strip()
    if resp_text:
        return resp_text
    err = result.get("error")
    if err:
        return f"Agent run failed: {err}"
    status = result.get("status") or "UNKNOWN"
    return f"Agent finished with status {status}."


async def async_setup_entry(
    hass: HomeAssistant,
    entry: AgyAgentsConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Assist conversation entities for the active selector and every agent."""
    coordinator = entry.runtime_data.coordinator
    entities: list[conversation.ConversationEntity] = [
        AgyActiveAgentConversationEntity(coordinator)
    ]
    if coordinator.data:
        for agent_id in sorted(coordinator.data.agents.keys()):
            entities.append(AgyAgentConversationEntity(coordinator, agent_id))
    async_add_entities(entities)

    def _on_new_agents(new_ids: list[str]) -> None:
        async_add_entities([AgyAgentConversationEntity(coordinator, aid) for aid in new_ids])

    coordinator.register_new_agents_callback(_on_new_agents)


class _BaseAgyConversationEntity(
    CoordinatorEntity[AgyAgentsCoordinator], conversation.ConversationEntity
):
    @property
    def supported_languages(self) -> list[str] | Literal["*"]:
        return MATCH_ALL

    async def _run_and_reply(
        self,
        agent_id: str | None,
        user_input: conversation.ConversationInput,
        chat_log: conversation.ChatLog,
    ) -> conversation.ConversationResult:
        if not agent_id:
            reply = "No Antigravity agent is available or selected."
        else:
            agent = self.coordinator.get_agent(agent_id)
            if agent is None:
                reply = f"Agent '{agent_id}' was not found on the Antigravity hub."
            elif not agent.get("enabled", True):
                reply = f"Agent '{agent_id}' is currently disabled."
            else:
                prompt = build_conversation_prompt(
                    user_input.text,
                    chat_log,
                    extra_system_prompt=user_input.extra_system_prompt,
                )
                try:
                    result = await self.coordinator.client.async_run_agent(
                        agent_id=agent_id,
                        prompt=prompt,
                        run_async=False,
                        dry_run_notify=True,
                    )
                    reply = format_agent_reply(result)
                except AgyAgentsError as err:
                    reply = f"Could not reach Antigravity agent '{agent_id}': {err}"
                await self.coordinator.async_request_refresh()

        chat_log.async_add_assistant_content_without_tools(
            conversation.AssistantContent(
                agent_id=user_input.agent_id,
                content=reply,
            )
        )
        return conversation.async_get_result_from_chat_log(user_input, chat_log)


class AgyAgentConversationEntity(_BaseAgyConversationEntity):
    """Assist conversation entity bound to a specific Antigravity agent."""

    _attr_has_entity_name = True
    _attr_name = None

    def __init__(self, coordinator: AgyAgentsCoordinator, agent_id: str) -> None:
        super().__init__(coordinator)
        self._agent_id = agent_id
        self._attr_unique_id = f"{coordinator.entry.entry_id}_agent_{agent_id}_conversation"
        self._attr_device_info = coordinator.agent_device_info(agent_id)

    @property
    def available(self) -> bool:
        return super().available and self.coordinator.get_agent(self._agent_id) is not None

    async def _async_handle_message(
        self,
        user_input: conversation.ConversationInput,
        chat_log: conversation.ChatLog,
    ) -> conversation.ConversationResult:
        return await self._run_and_reply(self._agent_id, user_input, chat_log)


class AgyActiveAgentConversationEntity(_BaseAgyConversationEntity):
    """Assist conversation entity routing messages to the active selected agent."""

    _attr_has_entity_name = True
    _attr_translation_key = "active_agent_assistant"

    def __init__(self, coordinator: AgyAgentsCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_active_agent_conversation"
        self._attr_device_info = coordinator.hub_device_info()

    async def _async_handle_message(
        self,
        user_input: conversation.ConversationInput,
        chat_log: conversation.ChatLog,
    ) -> conversation.ConversationResult:
        return await self._run_and_reply(self.coordinator.selected_agent_id, user_input, chat_log)

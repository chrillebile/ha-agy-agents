"""Constants for the Antigravity Agents integration."""

from __future__ import annotations

from homeassistant.const import Platform

DOMAIN = "agy_agents"

MANUFACTURER = "Antigravity"
HUB_MODEL = "Antigravity Hub"
AGENT_MODEL = "Antigravity Agent"
HUB_DEVICE_KEY = "hub"
AGENT_DEVICE_PREFIX = "agent:"

CONF_URL = "url"
CONF_TOKEN = "token"
CONF_SCAN_INTERVAL = "scan_interval"
CONF_DEFAULT_TIMEOUT = "default_timeout"

DEFAULT_URL = "http://local-agy-agents:8120"
DEFAULT_SCAN_INTERVAL = 30
DEFAULT_TIMEOUT = 180

EVENT_AGENT_COMPLETED = "agy_agent_completed"

SERVICE_RUN = "run"
SERVICE_WEBHOOK = "webhook"
SERVICE_REFRESH = "refresh_agents"

ATTR_AGENT_DEVICE = "agent_device"
ATTR_AGENT_ID = "agent_id"
ATTR_PROMPT = "prompt"
ATTR_ASYNC = "async"
ATTR_DRY_RUN_NOTIFY = "dry_run_notify"
ATTR_TIMEOUT = "timeout"
ATTR_PAYLOAD = "payload"

PLATFORMS: tuple[Platform, ...] = (
    Platform.BINARY_SENSOR,
    Platform.SENSOR,
    Platform.SELECT,
    Platform.CONVERSATION,
)

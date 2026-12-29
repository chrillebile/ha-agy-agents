"""Pydantic v2 models and shared constants for ha-agy-agents."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

TrustTier = Literal["restricted", "ha-readonly", "ha-admin"]
Severity = Literal["info", "low", "medium", "high", "critical"]
EffortLevel = Literal["", "low", "medium", "high", "xhigh"]
RunStatus = Literal["QUEUED", "RUNNING", "SUCCESS", "ERROR", "TIMEOUT", "DEDUPLICATED"]
TriggerType = Literal["webhook", "api", "test"]
RemoteControlState = Literal[
    "disabled", "stopped", "starting", "connected", "reconnecting", "error"
]

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
SECRET_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
EVENT_NAME_RE = re.compile(r"^[a-z0-9_]+$")

SECRET_MASK = "••••••••"

KNOWN_TOOLS: tuple[str, ...] = (
    "unifi_readonly",
    "vt_readonly",
    "ha_readonly",
)


def validate_agent_id(agent_id: str) -> str:
    """Validate an agent ID slug to prevent path traversal and injection."""
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        raise ValueError(
            "Agent ID must start with a lowercase letter or digit and contain only "
            "lowercase letters, digits, '-' or '_' (max 63 chars)."
        )
    return agent_id


class PermissionsConfig(BaseModel):
    """Per-agent Antigravity CLI permission rule lists (Deny > Ask > Allow)."""

    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
    ask: list[str] = Field(default_factory=list)


class DedupConfig(BaseModel):
    """SQLite TTL cooldown configuration for noisy webhook alerts."""

    enabled: bool = False
    cooldown_seconds: int = Field(default=1200, ge=0, le=86400)
    keys: list[str] = Field(default_factory=lambda: ["src_ip", "dst_ip", "signature"])


class NotificationConfig(BaseModel):
    """Deterministic post-run Home Assistant notification and event settings."""

    enabled: bool = True
    notify_targets: list[str] = Field(default_factory=list)
    min_notify_severity: Severity = "medium"
    suppress_false_positives: bool = True
    event_name: str = "agy_agent_completed"

    @field_validator("event_name")
    @classmethod
    def _validate_event_name(cls, value: str) -> str:
        if not EVENT_NAME_RE.fullmatch(value):
            raise ValueError("event_name must contain only lowercase letters, digits, and '_'")
        return value

    @field_validator("notify_targets")
    @classmethod
    def _validate_targets(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in values:
            target = item.strip()
            if not target:
                continue
            if not target.startswith("notify."):
                target = f"notify.{target}"
            cleaned.append(target)
        return cleaned


class RemoteControlConfig(BaseModel):
    """Per-agent opt-in Antigravity Remote Control configuration."""

    enabled: bool = False
    auto_start: bool = True


class RemoteControlStatus(BaseModel):
    """Live runtime status for a per-agent PTY-supervised Remote Control session."""

    agent_id: str
    enabled: bool = False
    auto_start: bool = True
    running: bool = False
    status: RemoteControlState = "disabled"
    instance_id: str = ""
    hostname: str = ""
    url: str = ""
    pid: int | None = None
    started_at: str | None = None
    last_error: str | None = None
    restart_count: int = 0


class AgentConfig(BaseModel):
    """Persisted configuration stored in /data/agents/<id>/agent.yaml."""

    id: str
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    trust_tier: TrustTier = "restricted"
    enabled: bool = True
    model: str = ""
    effort: EffortLevel = ""
    timeout_seconds: int = Field(default=180, ge=15, le=900)
    ephemeral: bool = True
    tools: list[str] = Field(default_factory=list)
    extra_dirs: list[str] = Field(default_factory=list)
    permissions: PermissionsConfig = Field(default_factory=PermissionsConfig)
    dedup: DedupConfig = Field(default_factory=DedupConfig)
    notifications: NotificationConfig = Field(default_factory=NotificationConfig)
    remote_control: RemoteControlConfig = Field(default_factory=RemoteControlConfig)
    webhook_enabled: bool = True
    allow_dangerous_ha: bool = False
    sample_payload: dict[str, Any] | None = None
    template_source: str | None = None

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return validate_agent_id(value)

    @field_validator("tools")
    @classmethod
    def _validate_tools(cls, values: list[str]) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        for tool in values:
            name = tool.strip()
            if not name or name in seen:
                continue
            if not re.fullmatch(r"[a-z0-9_]+", name):
                raise ValueError(f"Invalid tool name: {name!r}")
            seen.add(name)
            result.append(name)
        return result


class MaskedSecret(BaseModel):
    """Write-only secret metadata returned to the Ingress UI (never plaintext)."""

    key: str
    masked: str = SECRET_MASK
    length: int


class AgentSummary(BaseModel):
    """Dashboard summary card combining config, secret keys, and last run."""

    config: AgentConfig
    secret_keys: list[MaskedSecret] = Field(default_factory=list)
    last_run: RunRecord | None = None
    remote_control_status: RemoteControlStatus | None = None


class AgentDetail(BaseModel):
    """Full agent representation returned by Ingress CRUD endpoints."""

    config: AgentConfig
    prompt: str = ""
    mcp_config: dict[str, Any] = Field(default_factory=lambda: {"mcpServers": {}})
    json_schema: dict[str, Any] | None = None
    secret_keys: list[MaskedSecret] = Field(default_factory=list)
    last_run: RunRecord | None = None
    remote_control_status: RemoteControlStatus | None = None


class AgentCreateRequest(BaseModel):
    """Payload to create a new agent, optionally seeded from a starter template."""

    config: AgentConfig
    template_id: str | None = None
    prompt: str | None = None
    mcp_config: dict[str, Any] | None = None
    json_schema: dict[str, Any] | None = None


class AgentUpdateRequest(BaseModel):
    """Payload to update an existing agent's config and prompt files."""

    config: AgentConfig
    prompt: str | None = None
    mcp_config: dict[str, Any] | None = None
    json_schema: dict[str, Any] | None = None
    clear_schema: bool = False


class AgentCloneRequest(BaseModel):
    """Payload to clone an existing agent without copying its secret values."""

    new_id: str
    new_name: str = Field(min_length=1, max_length=120)

    @field_validator("new_id")
    @classmethod
    def _validate_new_id(cls, value: str) -> str:
        return validate_agent_id(value)


class SecretsUpdateRequest(BaseModel):
    """Write-only secret update request (plaintext values never returned)."""

    set: dict[str, str] = Field(default_factory=dict)
    delete: list[str] = Field(default_factory=list)


class RunRequest(BaseModel):
    """Trigger API payload for POST /api/agents/{id}/run."""

    prompt: str = Field(min_length=1, max_length=32000)
    run_async: bool = Field(default=False, alias="async")
    dry_run_notify: bool = False
    timeout_seconds: int | None = Field(default=None, ge=15, le=900)

    model_config = {"populate_by_name": True}


class TestRunRequest(BaseModel):
    """Ingress Test Bench request payload."""

    mode: Literal["prompt", "webhook"] = "prompt"
    prompt: str = ""
    payload: dict[str, Any] | None = None
    bypass_cooldown: bool = True
    dry_run_notify: bool = True


class RunRecord(BaseModel):
    """Persisted run history record stored in SQLite."""

    id: str
    agent_id: str
    trigger_type: TriggerType
    status: RunStatus
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    duration_seconds: float | None = None
    model: str = ""
    effort: str = ""
    input_summary: str = ""
    sanitized_input: dict[str, Any] | None = None
    response_text: str = ""
    structured_output: dict[str, Any] | None = None
    usage: dict[str, Any] | None = None
    error: str | None = None
    notified: bool = False
    notify_detail: str | None = None
    dedup_key: str | None = None


class AuthStatus(BaseModel):
    """Authentication status reported by `agy login --status`."""

    authenticated: bool
    detail: str = ""
    agy_available: bool = False
    agy_version: str = ""
    token_file_present: bool = False


class QuotaItem(BaseModel):
    """Single quota meter row parsed from `agy usage --json`."""

    group: str
    limit_name: str
    remaining_percent: float | None = None
    remaining_label: str = ""
    resets_at: str = ""


class UsageReport(BaseModel):
    """Normalized response for GET /api/system/usage."""

    available: bool
    items: list[QuotaItem] = Field(default_factory=list)
    raw: Any = None
    error: str | None = None


class TemplateInfo(BaseModel):
    """Metadata and contents for a built-in starter template."""

    id: str
    name: str
    description: str
    trust_tier: TrustTier
    tools: list[str] = Field(default_factory=list)
    config: AgentConfig
    prompt: str = ""
    mcp_config: dict[str, Any] = Field(default_factory=lambda: {"mcpServers": {}})
    json_schema: dict[str, Any] | None = None


class ModelOption(BaseModel):
    """Model slug and label entry returned by `agy models`."""

    slug: str
    label: str


AgentSummary.model_rebuild()
AgentDetail.model_rebuild()

"""Environment-driven configuration for the bundled add-on `hai-mcp` server."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    """Raised when Home Assistant credentials or URLs are missing or invalid."""


def _strip_trailing_api(url: str) -> str:
    clean = url.strip().rstrip("/")
    if clean.endswith("/api"):
        clean = clean[:-4]
    return clean.rstrip("/")


def _normalize_url(url: str | None) -> str | None:
    if not url:
        return None
    clean = url.strip()
    if not clean:
        return None
    if not clean.startswith(("http://", "https://")):
        clean = f"http://{clean}"
    return _strip_trailing_api(clean)


def _to_ws_url(http_url: str) -> str:
    base = _strip_trailing_api(http_url)
    if base.startswith("https://"):
        ws_base = "wss://" + base[len("https://") :]
    elif base.startswith("http://"):
        ws_base = "ws://" + base[len("http://") :]
    else:
        ws_base = f"ws://{base}"
    # Home Assistant Supervisor Core proxy serves WebSocket at /core/websocket
    if ws_base.endswith("/core"):
        return f"{ws_base}/websocket"
    return f"{ws_base}/api/websocket"


@dataclass(frozen=True)
class HAConfig:
    """Resolved Home Assistant REST and WebSocket connection parameters."""

    url: str
    token: str
    fallback_url: str | None = None
    ws_url_override: str | None = None
    verify_ssl: bool = True
    source: str = "env"

    @property
    def base_url(self) -> str:
        return _strip_trailing_api(self.url)

    @property
    def fallback_base_url(self) -> str | None:
        return _strip_trailing_api(self.fallback_url) if self.fallback_url else None

    @property
    def ws_url(self) -> str:
        if self.ws_url_override:
            return self.ws_url_override.strip()
        return _to_ws_url(self.base_url)

    @property
    def fallback_ws_url(self) -> str | None:
        if not self.fallback_base_url:
            return None
        return _to_ws_url(self.fallback_base_url)


def get_backups_dir() -> Path:
    """Return backup directory path dynamically from the current environment."""
    explicit = os.environ.get("AGY_BACKUP_DIR", "").strip()
    if explicit:
        return Path(explicit)
    workspace = os.environ.get("AGY_AGENT_WORKSPACE", "").strip()
    if workspace:
        return Path(workspace) / ".backups"
    return Path("/data/backups")


def get_context_dir() -> Path:
    """Return topology context directory path dynamically from the current environment."""
    explicit = os.environ.get("AGY_HAI_CONTEXT_DIR", "").strip()
    if explicit:
        return Path(explicit)
    workspace = os.environ.get("AGY_AGENT_WORKSPACE", "").strip()
    if workspace:
        return Path(workspace) / "context"
    return Path("/data/agents/ha-admin/workspace/context")


def load_config() -> HAConfig:
    """Load HA URL and token from env vars (preferring explicit HA_* then Supervisor)."""
    sources: list[str] = []

    raw_token = os.environ.get("HA_TOKEN", "").strip()
    token = raw_token
    if token:
        sources.append("HA_TOKEN")
    else:
        sup_token = os.environ.get("SUPERVISOR_TOKEN", "").strip()
        if sup_token:
            token = sup_token
            sources.append("supervisor")

    raw_url = os.environ.get("HA_URL", "").strip()
    url = _normalize_url(raw_url)
    if url:
        sources.append("HA_URL")
    else:
        api_url = os.environ.get("HA_API_URL", "").strip()
        url = _normalize_url(api_url)
        if url:
            sources.append("HA_API_URL")
        elif os.environ.get("SUPERVISOR_TOKEN", "").strip():
            url = "http://supervisor/core"
            sources.append("supervisor_default")

    fallback_url = _normalize_url(os.environ.get("HA_FALLBACK_URL"))
    ws_override = os.environ.get("HA_WS_URL", "").strip() or None
    verify_raw = os.environ.get("HA_VERIFY_SSL", "true").strip().lower()
    verify_ssl = verify_raw not in {"0", "false", "no", "off"}

    if not url or not token:
        raise ConfigError(
            "Home Assistant connection is not configured. Provide SUPERVISOR_TOKEN "
            "(via the ha-admin trust tier) or set HA_URL and HA_TOKEN."
        )

    return HAConfig(
        url=url,
        token=token,
        fallback_url=fallback_url,
        ws_url_override=ws_override,
        verify_ssl=verify_ssl,
        source=",".join(sources) if sources else "env",
    )

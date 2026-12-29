"""Disk store for isolated agents, secrets, bearer token, templates, and SQLite run history."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from app.models import (
    SECRET_KEY_RE,
    SECRET_MASK,
    AgentConfig,
    AgentDetail,
    AgentSummary,
    MaskedSecret,
    RemoteControlConfig,
    RunRecord,
    RunStatus,
    TemplateInfo,
    TriggerType,
    validate_agent_id,
)

AUTH_ENV_SSH = "127.0.0.1 1 127.0.0.1 22"
AUTH_LEGACY_TOKEN_REL_PATH = ".gemini/antigravity-cli/antigravity-oauth-token"
AUTH_UNIFIED_TOKEN_REL_PATH = ".gemini/antigravity-cli/antigravity-oauth-token-unified"
AUTH_CREDENTIAL_REL_PATHS: tuple[str, ...] = (
    AUTH_UNIFIED_TOKEN_REL_PATH,
    ".gemini/antigravity-cli/antigravity-oauth-token-unified-session",
    AUTH_LEGACY_TOKEN_REL_PATH,
    ".gemini/antigravity-unified-session",
    ".config/antigravity/credential-user-scope",
)
AUTH_NON_EMPTY_TOKEN_REL_PATHS: frozenset[str] = frozenset(
    {
        AUTH_UNIFIED_TOKEN_REL_PATH,
        AUTH_LEGACY_TOKEN_REL_PATH,
    }
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


@dataclass(frozen=True)
class AppConfig:
    """Runtime configuration loaded from environment variables."""

    data_dir: Path
    templates_dir: Path
    tools_dir: Path
    ha_config_dir: Path
    media_dir: Path
    backup_dir: Path
    agy_bin: str
    ingress_host: str
    ingress_port: int
    trigger_host: str
    trigger_port: int
    ttyd_host: str
    ttyd_port: int
    max_concurrent_runs: int
    default_timeout_seconds: int
    default_model: str
    ha_api_url: str
    supervisor_token: str
    ingress_allow_all: bool
    python_bin: str
    max_remote_control_agents: int = 3

    @classmethod
    def from_env(cls) -> AppConfig:
        base_opt = Path(__file__).resolve().parent.parent
        data_dir = Path(os.environ.get("DATA_DIR", "/data"))
        return cls(
            data_dir=data_dir,
            templates_dir=Path(os.environ.get("TEMPLATES_DIR", str(base_opt / "templates"))),
            tools_dir=Path(os.environ.get("TOOLS_DIR", str(base_opt / "tools"))),
            ha_config_dir=Path(os.environ.get("HA_CONFIG_DIR", "/homeassistant")),
            media_dir=Path(os.environ.get("MEDIA_DIR", "/media")),
            backup_dir=Path(os.environ.get("AGY_BACKUP_DIR", str(data_dir / "backups"))),
            agy_bin=os.environ.get("AGY_BIN", "agy"),
            ingress_host=os.environ.get("INGRESS_HOST", "0.0.0.0"),
            ingress_port=int(os.environ.get("INGRESS_PORT", "8099")),
            trigger_host=os.environ.get("TRIGGER_HOST", "0.0.0.0"),
            trigger_port=int(os.environ.get("TRIGGER_PORT", "8120")),
            ttyd_host=os.environ.get("TTYD_HOST", "127.0.0.1"),
            ttyd_port=int(os.environ.get("TTYD_PORT", "7681")),
            max_concurrent_runs=max(1, int(os.environ.get("MAX_CONCURRENT_RUNS", "2"))),
            default_timeout_seconds=max(15, int(os.environ.get("DEFAULT_TIMEOUT_SECONDS", "180"))),
            default_model=os.environ.get("DEFAULT_MODEL", "").strip(),
            ha_api_url=os.environ.get("HA_API_URL", "http://supervisor/core/api").rstrip("/"),
            supervisor_token=os.environ.get("SUPERVISOR_TOKEN", "").strip(),
            ingress_allow_all=os.environ.get("INGRESS_ALLOW_ALL", "").lower()
            in {"1", "true", "yes"},
            python_bin=os.environ.get("AGY_PYTHON_BIN", "") or _default_python_bin(),
            max_remote_control_agents=max(
                0, min(10, int(os.environ.get("MAX_REMOTE_CONTROL_AGENTS", "3")))
            ),
        )


def _default_python_bin() -> str:
    import sys

    return sys.executable or "python3"


def parse_env_file(text: str) -> dict[str, str]:
    """Parse simple KEY=VALUE lines (with optional quoting) without shell execution."""
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not SECRET_KEY_RE.fullmatch(key):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
            quote = val[0]
            val = val[1:-1]
            if quote == '"':
                val = val.replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n")
        result[key] = val
    return result


def serialize_env_file(values: dict[str, str]) -> str:
    """Serialize env mapping safely into KEY="value" lines."""
    lines: list[str] = []
    for key in sorted(values):
        if not SECRET_KEY_RE.fullmatch(key):
            continue
        escaped = values[key].replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        lines.append(f'{key}="{escaped}"')
    return ("\n".join(lines) + "\n") if lines else ""


class AgentStore:
    """Filesystem + SQLite store managing agents, secrets, templates, tokens, and run history."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.data_dir = config.data_dir.resolve()
        self.agents_dir = self.data_dir / "agents"
        self.auth_home = self.data_dir / ".auth" / "home"
        self.auth_token_path = self.auth_home / AUTH_LEGACY_TOKEN_REL_PATH
        self.auth_unified_token_path = self.auth_home / AUTH_UNIFIED_TOKEN_REL_PATH
        self.bearer_token_path = self.data_dir / "bearer_token"
        self.templates_marker = self.data_dir / ".templates_initialized"
        self.db_path = self.data_dir / "agy_agents.db"
        self._db_lock = threading.RLock()
        self.ensure_layout()
        self._init_db()

    def has_auth_token_file(self) -> bool:
        """Return True if either unified or legacy agy OAuth token file exists."""
        return self.auth_unified_token_path.is_file() or self.auth_token_path.is_file()

    def ensure_layout(self) -> None:
        """Create required base directories with restrictive permissions."""
        for directory, mode in (
            (self.data_dir, 0o700),
            (self.agents_dir, 0o700),
            (self.auth_home / ".gemini" / "antigravity-cli", 0o700),
            (self.auth_home / ".gemini" / "config", 0o700),
            (self.auth_home / ".config", 0o700),
            (self.auth_home / ".config" / "antigravity", 0o700),
            (self.config.backup_dir, 0o700),
        ):
            directory.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(directory, mode)

    def connect_db(self) -> sqlite3.Connection:
        """Open a SQLite connection configured with WAL mode and Row factory."""
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._db_lock, self.connect_db() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    trigger_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    duration_seconds REAL,
                    model TEXT NOT NULL DEFAULT '',
                    effort TEXT NOT NULL DEFAULT '',
                    input_summary TEXT NOT NULL DEFAULT '',
                    sanitized_input_json TEXT,
                    response_text TEXT NOT NULL DEFAULT '',
                    structured_output_json TEXT,
                    usage_json TEXT,
                    error TEXT,
                    notified INTEGER NOT NULL DEFAULT 0,
                    notify_detail TEXT,
                    dedup_key TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_runs_agent_created "
                "ON runs(agent_id, created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_runs_status_created "
                "ON runs(status, created_at DESC)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_cache (
                    agent_id TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (agent_id, dedup_key)
                )
                """
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Bearer token management
    # ------------------------------------------------------------------

    def ensure_bearer_token(self) -> str:
        """Create a cryptographically strong bearer token on first start."""
        if self.bearer_token_path.exists():
            token = self.bearer_token_path.read_text(encoding="utf-8").strip()
            if len(token) >= 24:
                return token
        return self.rotate_bearer_token()

    def get_bearer_token(self) -> str:
        """Return the current bearer token (creating one if missing)."""
        return self.ensure_bearer_token()

    def rotate_bearer_token(self) -> str:
        """Generate and atomically persist a new bearer token (mode 0600)."""
        token = f"agy_{secrets.token_urlsafe(32)}"
        _atomic_write_text(self.bearer_token_path, token + "\n", mode=0o600)
        return token

    def verify_bearer_token(self, candidate: str | None) -> bool:
        """Constant-time verification of a Trigger API bearer token."""
        if not candidate:
            return False
        expected = self.get_bearer_token()
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))

    # ------------------------------------------------------------------
    # Path helpers
    # ------------------------------------------------------------------

    def agent_dir(self, agent_id: str) -> Path:
        """Resolve an agent's isolated directory safely inside agents_dir."""
        safe_id = validate_agent_id(agent_id)
        candidate = (self.agents_dir / safe_id).resolve()
        if candidate.parent != self.agents_dir.resolve():
            raise ValueError(f"Invalid agent path for {agent_id!r}")
        return candidate

    def agent_exists(self, agent_id: str) -> bool:
        try:
            return (self.agent_dir(agent_id) / "agent.yaml").is_file()
        except ValueError:
            return False

    # ------------------------------------------------------------------
    # Templates
    # ------------------------------------------------------------------

    def list_templates(self) -> list[TemplateInfo]:
        """Load built-in starter templates from TEMPLATES_DIR."""
        templates: list[TemplateInfo] = []
        if not self.config.templates_dir.is_dir():
            return templates
        for entry in sorted(self.config.templates_dir.iterdir()):
            if not entry.is_dir():
                continue
            cfg_path = entry / "agent.yaml"
            if not cfg_path.is_file():
                continue
            raw_cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            raw_cfg.setdefault("id", entry.name)
            cfg = AgentConfig.model_validate(raw_cfg)
            prompt = (
                (entry / "GEMINI.md").read_text(encoding="utf-8")
                if (entry / "GEMINI.md").is_file()
                else ""
            )
            mcp_cfg: dict[str, Any] = {"mcpServers": {}}
            if (entry / "mcp_config.json").is_file():
                mcp_cfg = json.loads((entry / "mcp_config.json").read_text(encoding="utf-8"))
            schema: dict[str, Any] | None = None
            if (entry / "schema.json").is_file():
                schema = json.loads((entry / "schema.json").read_text(encoding="utf-8"))
            templates.append(
                TemplateInfo(
                    id=entry.name,
                    name=cfg.name,
                    description=cfg.description,
                    trust_tier=cfg.trust_tier,
                    tools=list(cfg.tools),
                    config=cfg,
                    prompt=prompt,
                    mcp_config=mcp_cfg,
                    json_schema=schema,
                )
            )
        return templates

    def get_template(self, template_id: str) -> TemplateInfo:
        safe_id = validate_agent_id(template_id)
        for tpl in self.list_templates():
            if tpl.id == safe_id:
                return tpl
        raise FileNotFoundError(f"Template {template_id!r} not found")

    def _copy_skills_dir(self, src_skills: Path, dst_skills: Path) -> None:
        if not src_skills.is_dir():
            return
        if dst_skills.exists():
            shutil.rmtree(dst_skills)
        dst_skills.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(dst_skills, 0o700)
        for entry in sorted(src_skills.iterdir()):
            if not entry.is_dir() or entry.name.startswith(".") or entry.name == "__pycache__":
                continue
            if not (entry / "SKILL.md").is_file():
                continue
            target_skill = dst_skills / entry.name
            shutil.copytree(entry, target_skill)
            with contextlib.suppress(OSError):
                os.chmod(target_skill, 0o700)
            for child in target_skill.rglob("*"):
                with contextlib.suppress(OSError):
                    os.chmod(child, 0o700 if child.is_dir() else 0o640)

    def sync_default_templates(self) -> list[str]:
        """Seed built-in starter agents once on first boot; never overwrite user edits."""
        if self.templates_marker.exists():
            return []
        created: list[str] = []
        for tpl in self.list_templates():
            if self.agent_exists(tpl.id):
                continue
            cfg = tpl.config.model_copy(
                update={
                    "id": tpl.id,
                    "template_source": tpl.id,
                    "model": tpl.config.model or self.config.default_model,
                    "timeout_seconds": tpl.config.timeout_seconds
                    or self.config.default_timeout_seconds,
                }
            )
            self._write_agent_files(
                cfg=cfg,
                prompt=tpl.prompt,
                mcp_config=tpl.mcp_config,
                json_schema=tpl.json_schema,
                secrets_text="",
            )
            self._copy_skills_dir(
                self.config.templates_dir / tpl.id / "skills",
                self.agent_dir(tpl.id) / "skills",
            )
            created.append(tpl.id)
        _atomic_write_text(self.templates_marker, utc_now_iso() + "\n", mode=0o600)
        return created

    # ------------------------------------------------------------------
    # Agent CRUD
    # ------------------------------------------------------------------

    def _ensure_agent_dirs(self, target: Path) -> None:
        for sub in (
            target,
            target / "workspace",
            target / "home" / ".gemini" / "antigravity-cli",
            target / "home" / ".gemini" / "config",
            target / "tmp",
        ):
            sub.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(sub, 0o700)

    def _write_agent_files(
        self,
        cfg: AgentConfig,
        prompt: str,
        mcp_config: dict[str, Any] | None,
        json_schema: dict[str, Any] | None,
        secrets_text: str | None = None,
        clear_schema: bool = False,
    ) -> None:
        target = self.agent_dir(cfg.id)
        self._ensure_agent_dirs(target)
        yaml_text = yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False, allow_unicode=True)
        _atomic_write_text(target / "agent.yaml", yaml_text, mode=0o640)
        _atomic_write_text(target / "GEMINI.md", prompt, mode=0o640)
        if mcp_config is not None:
            _atomic_write_text(
                target / "mcp_config.json",
                json.dumps(mcp_config, indent=2) + "\n",
                mode=0o600,
            )
        elif not (target / "mcp_config.json").exists():
            _atomic_write_text(
                target / "mcp_config.json",
                json.dumps({"mcpServers": {}}, indent=2) + "\n",
                mode=0o600,
            )
        schema_path = target / "schema.json"
        if clear_schema:
            if schema_path.exists():
                schema_path.unlink()
        elif json_schema is not None:
            _atomic_write_text(schema_path, json.dumps(json_schema, indent=2) + "\n", mode=0o640)
        secrets_path = target / "secrets.env"
        if secrets_text is not None:
            _atomic_write_text(secrets_path, secrets_text, mode=0o600)
        elif not secrets_path.exists():
            _atomic_write_text(secrets_path, "", mode=0o600)

    def list_agents(self) -> list[AgentSummary]:
        last_runs = self.get_last_runs_by_agent()
        summaries: list[AgentSummary] = []
        if not self.agents_dir.is_dir():
            return summaries
        for entry in sorted(self.agents_dir.iterdir()):
            if not entry.is_dir() or not (entry / "agent.yaml").is_file():
                continue
            try:
                cfg = self.get_agent_config(entry.name)
            except (ValueError, yaml.YAMLError):
                continue
            summaries.append(
                AgentSummary(
                    config=cfg,
                    secret_keys=self.get_secrets_masked(entry.name),
                    last_run=last_runs.get(entry.name),
                )
            )
        return summaries

    def get_agent_config(self, agent_id: str) -> AgentConfig:
        target = self.agent_dir(agent_id)
        cfg_path = target / "agent.yaml"
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Agent {agent_id!r} not found")
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        raw["id"] = validate_agent_id(agent_id)
        return AgentConfig.model_validate(raw)

    def get_agent_detail(self, agent_id: str) -> AgentDetail:
        target = self.agent_dir(agent_id)
        cfg = self.get_agent_config(agent_id)
        prompt = (
            (target / "GEMINI.md").read_text(encoding="utf-8")
            if (target / "GEMINI.md").is_file()
            else ""
        )
        mcp_config: dict[str, Any] = {"mcpServers": {}}
        if (target / "mcp_config.json").is_file():
            mcp_config = json.loads((target / "mcp_config.json").read_text(encoding="utf-8"))
        schema: dict[str, Any] | None = None
        if (target / "schema.json").is_file():
            schema = json.loads((target / "schema.json").read_text(encoding="utf-8"))
        last_runs = self.get_last_runs_by_agent()
        return AgentDetail(
            config=cfg,
            prompt=prompt,
            mcp_config=mcp_config,
            json_schema=schema,
            secret_keys=self.get_secrets_masked(agent_id),
            last_run=last_runs.get(agent_id),
        )

    def create_agent(
        self,
        config: AgentConfig,
        template_id: str | None = None,
        prompt: str | None = None,
        mcp_config: dict[str, Any] | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> AgentDetail:
        validate_agent_id(config.id)
        if self.agent_exists(config.id):
            raise FileExistsError(f"Agent {config.id!r} already exists")
        tpl_prompt = ""
        tpl_mcp: dict[str, Any] = {"mcpServers": {}}
        tpl_schema: dict[str, Any] | None = None
        tpl_skills_src: Path | None = None
        if template_id:
            tpl = self.get_template(template_id)
            tpl_prompt = tpl.prompt
            tpl_mcp = tpl.mcp_config
            tpl_schema = tpl.json_schema
            tpl_skills_src = self.config.templates_dir / tpl.id / "skills"
            if not config.template_source:
                config = config.model_copy(update={"template_source": tpl.id})
        self._write_agent_files(
            cfg=config,
            prompt=prompt if prompt is not None else tpl_prompt,
            mcp_config=mcp_config if mcp_config is not None else tpl_mcp,
            json_schema=json_schema if json_schema is not None else tpl_schema,
            secrets_text="",
        )
        if tpl_skills_src is not None:
            self._copy_skills_dir(tpl_skills_src, self.agent_dir(config.id) / "skills")
        return self.get_agent_detail(config.id)

    def update_agent(
        self,
        agent_id: str,
        config: AgentConfig,
        prompt: str | None = None,
        mcp_config: dict[str, Any] | None = None,
        json_schema: dict[str, Any] | None = None,
        clear_schema: bool = False,
    ) -> AgentDetail:
        safe_id = validate_agent_id(agent_id)
        if not self.agent_exists(safe_id):
            raise FileNotFoundError(f"Agent {safe_id!r} not found")
        if config.id != safe_id:
            config = config.model_copy(update={"id": safe_id})
        target = self.agent_dir(safe_id)
        current_prompt = (
            (target / "GEMINI.md").read_text(encoding="utf-8")
            if (target / "GEMINI.md").is_file()
            else ""
        )
        self._write_agent_files(
            cfg=config,
            prompt=prompt if prompt is not None else current_prompt,
            mcp_config=mcp_config,
            json_schema=json_schema,
            secrets_text=None,
            clear_schema=clear_schema,
        )
        return self.get_agent_detail(safe_id)

    def clone_agent(self, source_id: str, new_id: str, new_name: str) -> AgentDetail:
        src = self.get_agent_detail(source_id)
        validate_agent_id(new_id)
        if self.agent_exists(new_id):
            raise FileExistsError(f"Agent {new_id!r} already exists")
        cloned_cfg = src.config.model_copy(
            update={
                "id": new_id,
                "name": new_name,
                "template_source": source_id,
                "remote_control": RemoteControlConfig(enabled=False, auto_start=True),
            }
        )
        self._write_agent_files(
            cfg=cloned_cfg,
            prompt=src.prompt,
            mcp_config=src.mcp_config,
            json_schema=src.json_schema,
            secrets_text="",  # Never copy secrets to a cloned agent
        )
        self._copy_skills_dir(
            self.agent_dir(src.config.id) / "skills",
            self.agent_dir(new_id) / "skills",
        )
        return self.get_agent_detail(new_id)

    def delete_agent(self, agent_id: str) -> None:
        target = self.agent_dir(agent_id)
        if not target.exists():
            raise FileNotFoundError(f"Agent {agent_id!r} not found")
        shutil.rmtree(target)

    # ------------------------------------------------------------------
    # Write-only secrets (0600)
    # ------------------------------------------------------------------

    def read_secrets_raw(self, agent_id: str) -> dict[str, str]:
        """Internal-only reader for runtime env injection; never expose over HTTP."""
        secrets_path = self.agent_dir(agent_id) / "secrets.env"
        if not secrets_path.is_file():
            return {}
        return parse_env_file(secrets_path.read_text(encoding="utf-8"))

    def get_secrets_masked(self, agent_id: str) -> list[MaskedSecret]:
        """Return masked metadata for all stored secret keys (never plaintext)."""
        raw = self.read_secrets_raw(agent_id)
        return [
            MaskedSecret(key=k, masked=SECRET_MASK, length=len(v)) for k, v in sorted(raw.items())
        ]

    def update_secrets(
        self,
        agent_id: str,
        set_map: dict[str, str],
        delete_keys: list[str] | None = None,
    ) -> list[MaskedSecret]:
        """Update agent secrets atomically, ignoring empty/mask placeholders."""
        if not self.agent_exists(agent_id):
            raise FileNotFoundError(f"Agent {agent_id!r} not found")
        current = self.read_secrets_raw(agent_id)
        for raw_key in delete_keys or []:
            key = raw_key.strip()
            if key in current:
                del current[key]
        for raw_key, value in set_map.items():
            key = raw_key.strip()
            if not SECRET_KEY_RE.fullmatch(key):
                raise ValueError(
                    f"Invalid secret key {key!r}; use UPPER_SNAKE_CASE (e.g. UNIFI_API_KEY)"
                )
            if value == "" or value == SECRET_MASK:
                continue
            current[key] = value
        secrets_path = self.agent_dir(agent_id) / "secrets.env"
        _atomic_write_text(secrets_path, serialize_env_file(current), mode=0o600)
        return self.get_secrets_masked(agent_id)

    # ------------------------------------------------------------------
    # SQLite run history
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> RunRecord:
        sanitized = json.loads(row["sanitized_input_json"]) if row["sanitized_input_json"] else None
        structured = (
            json.loads(row["structured_output_json"]) if row["structured_output_json"] else None
        )
        usage = json.loads(row["usage_json"]) if row["usage_json"] else None
        return RunRecord(
            id=row["id"],
            agent_id=row["agent_id"],
            trigger_type=row["trigger_type"],
            status=row["status"],
            created_at=row["created_at"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            duration_seconds=row["duration_seconds"],
            model=row["model"] or "",
            effort=row["effort"] or "",
            input_summary=row["input_summary"] or "",
            sanitized_input=sanitized,
            response_text=row["response_text"] or "",
            structured_output=structured,
            usage=usage,
            error=row["error"],
            notified=bool(row["notified"]),
            notify_detail=row["notify_detail"],
            dedup_key=row["dedup_key"],
        )

    def create_run(
        self,
        run_id: str,
        agent_id: str,
        trigger_type: TriggerType,
        status: RunStatus = "QUEUED",
        model: str = "",
        effort: str = "",
        input_summary: str = "",
        sanitized_input: dict[str, Any] | None = None,
        dedup_key: str | None = None,
        notify_detail: str | None = None,
        finished: bool = False,
    ) -> RunRecord:
        now = utc_now_iso()
        with self._db_lock, self.connect_db() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    id, agent_id, trigger_type, status, created_at, finished_at,
                    model, effort, input_summary, sanitized_input_json,
                    dedup_key, notify_detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    agent_id,
                    trigger_type,
                    status,
                    now,
                    now if finished else None,
                    model,
                    effort,
                    input_summary[:500],
                    json.dumps(sanitized_input) if sanitized_input is not None else None,
                    dedup_key,
                    notify_detail,
                ),
            )
            conn.commit()
        return self.get_run(run_id)  # type: ignore[return-value]

    def update_run(self, run_id: str, **fields: Any) -> RunRecord:
        column_map = {
            "status": "status",
            "started_at": "started_at",
            "finished_at": "finished_at",
            "duration_seconds": "duration_seconds",
            "model": "model",
            "effort": "effort",
            "input_summary": "input_summary",
            "response_text": "response_text",
            "error": "error",
            "notify_detail": "notify_detail",
            "dedup_key": "dedup_key",
        }
        assignments: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            if key in column_map:
                assignments.append(f"{column_map[key]} = ?")
                params.append(value)
            elif key == "sanitized_input":
                assignments.append("sanitized_input_json = ?")
                params.append(json.dumps(value) if value is not None else None)
            elif key == "structured_output":
                assignments.append("structured_output_json = ?")
                params.append(json.dumps(value) if value is not None else None)
            elif key == "usage":
                assignments.append("usage_json = ?")
                params.append(json.dumps(value) if value is not None else None)
            elif key == "notified":
                assignments.append("notified = ?")
                params.append(1 if value else 0)
            else:
                raise ValueError(f"Unknown run field: {key!r}")
        if not assignments:
            existing = self.get_run(run_id)
            if existing is None:
                raise FileNotFoundError(f"Run {run_id!r} not found")
            return existing
        params.append(run_id)
        with self._db_lock, self.connect_db() as conn:
            conn.execute(
                f"UPDATE runs SET {', '.join(assignments)} WHERE id = ?",  # noqa: S608
                params,
            )
            conn.commit()
        updated = self.get_run(run_id)
        if updated is None:
            raise FileNotFoundError(f"Run {run_id!r} not found")
        return updated

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._db_lock, self.connect_db() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_run(row) if row else None

    def list_runs(
        self,
        agent_id: str | None = None,
        status: str | None = None,
        trigger_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RunRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if trigger_type:
            clauses.append("trigger_type = ?")
            params.append(trigger_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(limit, 500))
        safe_offset = max(0, offset)
        params.extend([safe_limit, safe_offset])
        with self._db_lock, self.connect_db() as conn:
            rows = conn.execute(
                f"SELECT * FROM runs {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",  # noqa: S608
                params,
            ).fetchall()
        return [self._row_to_run(row) for row in rows]

    def get_last_runs_by_agent(self) -> dict[str, RunRecord]:
        with self._db_lock, self.connect_db() as conn:
            rows = conn.execute(
                """
                SELECT r.* FROM runs r
                INNER JOIN (
                    SELECT agent_id, MAX(rowid) AS max_rowid
                    FROM runs
                    GROUP BY agent_id
                ) latest ON r.agent_id = latest.agent_id AND r.rowid = latest.max_rowid
                """
            ).fetchall()
        return {row["agent_id"]: self._row_to_run(row) for row in rows}

    def get_stats(self) -> dict[str, int]:
        with self._db_lock, self.connect_db() as conn:
            total = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            dedup = conn.execute(
                "SELECT COUNT(*) FROM runs WHERE status = 'DEDUPLICATED'"
            ).fetchone()[0]
            errors = conn.execute(
                "SELECT COUNT(*) FROM runs WHERE status IN ('ERROR', 'TIMEOUT')"
            ).fetchone()[0]
        return {
            "total_runs": int(total),
            "deduplicated_runs": int(dedup),
            "error_runs": int(errors),
        }

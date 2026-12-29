"""Per-agent isolated `agy -p` runner with semaphore, token sync-back, and ephemeral cleanup."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.ha_client import HAClient
from app.models import (
    AgentConfig,
    AuthStatus,
    ModelOption,
    QuotaItem,
    RunRecord,
    TriggerType,
    UsageReport,
)
from app.security import SAFE_PATH_ENV, prepare_agent_runtime, summarize_input
from app.store import (
    AUTH_CREDENTIAL_REL_PATHS,
    AUTH_ENV_SSH,
    AUTH_NON_EMPTY_TOKEN_REL_PATHS,
    AgentStore,
    AppConfig,
    _atomic_write_bytes,
    utc_now_iso,
)

FALLBACK_MODELS: tuple[ModelOption, ...] = (
    ModelOption(slug="", label="Account Default"),
    ModelOption(slug="gemini-4-neon-high", label="Gemini Neon (High)"),
    ModelOption(slug="gemini-4-neon-medium", label="Gemini Neon (Medium)"),
    ModelOption(slug="gemini-4-carbon-high", label="Gemini Carbon (High)"),
    ModelOption(slug="gemini-helium-high", label="Gemini Helium (High)"),
    ModelOption(slug="gemini-helium-medium", label="Gemini Helium (Medium)"),
    ModelOption(slug="gemini-4-hydrogen-medium", label="Gemini Hydrogen (Medium)"),
    ModelOption(slug="gemini-4-hydrogen-low", label="Gemini Hydrogen (Low)"),
)

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def _auth_cli_env(config: AppConfig, auth_home: Path) -> dict[str, str]:
    agy_path_dir = str(Path(config.agy_bin).parent) if "/" in config.agy_bin else ""
    path_env = SAFE_PATH_ENV
    if agy_path_dir and agy_path_dir not in path_env.split(":"):
        path_env = f"{agy_path_dir}:{path_env}"
    return {
        "HOME": str(auth_home),
        "PATH": path_env,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "xterm-256color",
        "SSH_CONNECTION": AUTH_ENV_SSH,
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "true",
        "AGY_CLI_DISABLE_AUTO_UPDATE": "true",
    }


def _parse_json_envelope(stdout_text: str) -> dict[str, Any] | None:
    stripped = stdout_text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    # Fallback: scan lines in reverse for the last JSON object envelope
    for line in reversed(stripped.splitlines()):
        candidate = line.strip()
        if candidate.startswith("{") and candidate.endswith("}"):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None


_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    """Extract the last valid JSON object from pure JSON, fenced blocks, or inline prose."""
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    for block in reversed(_FENCED_JSON_RE.findall(stripped)):
        candidate = block.strip()
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    window = stripped[-32768:]
    decoder = json.JSONDecoder()
    last_obj: dict[str, Any] | None = None
    pos = 0
    failures = 0
    max_failures = 200
    while pos < len(window) and failures < max_failures:
        idx = window.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end = decoder.raw_decode(window, idx)
        except json.JSONDecodeError:
            failures += 1
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            last_obj = obj
        pos = max(end, idx + 1)
    return last_obj


def sync_back_oauth_token(store: AgentStore, agent_home: Path) -> None:
    """If `agy` refreshed any OAuth file via atomic rename, sync it back and relink."""
    for rel in AUTH_CREDENTIAL_REL_PATHS:
        link_path = agent_home / rel
        canonical = (store.auth_home / rel).resolve(strict=False)
        if link_path.exists() and not link_path.is_symlink():
            refreshed = link_path.read_bytes()
            if refreshed or rel not in AUTH_NON_EMPTY_TOKEN_REL_PATHS:
                _atomic_write_bytes(canonical, refreshed, mode=0o600)
            link_path.unlink()
            if canonical.exists():
                os.symlink(str(canonical), str(link_path))


class AgentRunner:
    """Executes Antigravity CLI runs with strict per-agent isolation and concurrency caps."""

    def __init__(
        self,
        config: AppConfig,
        store: AgentStore,
        ha_client: HAClient,
    ) -> None:
        self.config = config
        self.store = store
        self.ha_client = ha_client
        self._semaphore = asyncio.Semaphore(config.max_concurrent_runs)
        self._auth_sync_lock = asyncio.Lock()
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._active_runs = 0
        self._status_cache_lock = asyncio.Lock()
        self._status_cache: tuple[float, AuthStatus, UsageReport] | None = None
        self._is_remote_control_active: Callable[[str], bool] | None = None

    def set_remote_control_checker(self, checker: Callable[[str], bool] | None) -> None:
        """Register callback returning True if an agent has an active Remote Control session."""
        self._is_remote_control_active = checker

    @property
    def active_runs(self) -> int:
        """Number of `agy` subprocess runs currently holding a semaphore slot."""
        return self._active_runs

    def build_agy_command(
        self,
        agent: AgentConfig,
        prompt: str,
        settings_path: Path,
        schema_path: Path | None,
    ) -> list[str]:
        """Build `agy` headless argv (never passes --dangerously-skip-permissions)."""
        cmd: list[str] = [self.config.agy_bin, "--no-server"]
        if agent.trust_tier in {"restricted", "ha-readonly"}:
            cmd.append("--sandbox")
            cmd.append("--disable-slash-commands")
        if agent.trust_tier == "ha-readonly":
            if self.config.media_dir.exists():
                cmd.extend(["--add-dir", str(self.config.media_dir.resolve())])
            for extra in agent.extra_dirs:
                extra_path = Path(extra.strip())
                if extra.strip() and extra_path.exists():
                    cmd.extend(["--add-dir", str(extra_path.resolve())])
        if agent.model:
            cmd.extend(["--model", agent.model])
        if agent.effort:
            cmd.extend(["--effort", agent.effort])
        cmd.extend(
            [
                "--settings",
                str(settings_path),
                "--output-format",
                "json",
                "--print-timeout",
                f"{agent.timeout_seconds}s",
            ]
        )
        if schema_path is not None and schema_path.is_file():
            cmd.extend(["--json-schema", str(schema_path)])
        cmd.extend(["-p", prompt])
        return cmd

    async def _sync_back_oauth_token(self, agent_home: Path) -> None:
        """If `agy` refreshed any OAuth file via atomic rename, sync it back and relink."""
        async with self._auth_sync_lock:
            sync_back_oauth_token(self.store, agent_home)

    @staticmethod
    def _cleanup_ephemeral(
        agent_home: Path,
        tmp_dir: Path,
        workspace_dir: Path | None = None,
        *,
        preserve_brain: bool = False,
    ) -> None:
        if not preserve_brain:
            brain_dir = agent_home / ".gemini" / "antigravity-cli" / "brain"
            if brain_dir.exists():
                shutil.rmtree(brain_dir, ignore_errors=True)
        if tmp_dir.exists():
            for child in tmp_dir.iterdir():
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    with contextlib.suppress(OSError):
                        child.unlink()
        if workspace_dir is not None:
            snapshots_dir = workspace_dir / ".snapshots"
            if snapshots_dir.exists():
                shutil.rmtree(snapshots_dir, ignore_errors=True)

    def schedule_background_run(
        self,
        *,
        run_id: str,
        agent_id: str,
        prompt: str,
        trigger_type: TriggerType,
        sanitized_input: dict[str, Any] | None = None,
        dry_run_notify: bool = False,
        dedup_key: str | None = None,
        timeout_override: int | None = None,
    ) -> asyncio.Task[RunRecord]:
        """Track an async background execution so shutdown/tests can await or inspect it."""
        task = asyncio.create_task(
            self.run_agent(
                agent_id=agent_id,
                prompt=prompt,
                trigger_type=trigger_type,
                sanitized_input=sanitized_input,
                dry_run_notify=dry_run_notify,
                run_id=run_id,
                dedup_key=dedup_key,
                timeout_override=timeout_override,
            )
        )
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        return task

    async def wait_for_background(self, timeout: float = 30.0) -> None:
        if not self._background_tasks:
            return
        await asyncio.wait(list(self._background_tasks), timeout=timeout)

    async def run_agent(
        self,
        agent_id: str,
        prompt: str,
        trigger_type: TriggerType = "api",
        sanitized_input: dict[str, Any] | None = None,
        dry_run_notify: bool = False,
        run_id: str | None = None,
        dedup_key: str | None = None,
        timeout_override: int | None = None,
    ) -> RunRecord:
        """Execute an isolated headless `agy -p` run and persist results + notifications."""
        agent = self.store.get_agent_config(agent_id)
        if not agent.enabled and trigger_type != "test":
            raise RuntimeError(f"Agent {agent_id!r} is disabled")

        effective_agent = agent
        if timeout_override is not None:
            clamped = max(15, min(900, int(timeout_override)))
            effective_agent = agent.model_copy(update={"timeout_seconds": clamped})

        rid = run_id or uuid.uuid4().hex
        existing = self.store.get_run(rid)
        if existing is None:
            self.store.create_run(
                run_id=rid,
                agent_id=agent.id,
                trigger_type=trigger_type,
                status="QUEUED",
                model=agent.model,
                effort=agent.effort,
                input_summary=summarize_input(sanitized_input, prompt),
                sanitized_input=sanitized_input,
                dedup_key=dedup_key,
            )

        async with self._semaphore:
            self._active_runs += 1
            started_iso = utc_now_iso()
            t0 = time.monotonic()
            self.store.update_run(rid, status="RUNNING", started_at=started_iso)
            runtime = None
            status = "ERROR"
            response_text = ""
            structured_output: dict[str, Any] | None = None
            usage: dict[str, Any] | None = None
            error_msg: str | None = None
            duration = 0.0

            try:
                runtime = prepare_agent_runtime(effective_agent, self.store)
                cmd = self.build_agy_command(
                    agent=effective_agent,
                    prompt=prompt,
                    settings_path=runtime.settings_path,
                    schema_path=runtime.schema_path,
                )
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=str(runtime.cwd),
                    env=runtime.env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                hard_timeout = effective_agent.timeout_seconds + 15
                try:
                    stdout_b, stderr_b = await asyncio.wait_for(
                        proc.communicate(), timeout=hard_timeout
                    )
                except TimeoutError:
                    proc.kill()
                    await proc.wait()
                    status = "TIMEOUT"
                    error_msg = f"Timed out after {hard_timeout}s"
                    duration = round(time.monotonic() - t0, 3)
                else:
                    duration = round(time.monotonic() - t0, 3)
                    stdout_text = stdout_b.decode("utf-8", errors="replace")
                    stderr_text = stderr_b.decode("utf-8", errors="replace").strip()
                    envelope = _parse_json_envelope(stdout_text)
                    if envelope is not None:
                        env_status = str(envelope.get("status") or "").upper()
                        response_text = str(envelope.get("response") or "")
                        raw_struct = envelope.get("structured_output")
                        if isinstance(raw_struct, dict):
                            structured_output = raw_struct
                        elif schema_path_has_obj(runtime.schema_path) and response_text.strip():
                            structured_output = _extract_json_object(response_text)
                        raw_usage = envelope.get("usage")
                        if isinstance(raw_usage, dict):
                            usage = raw_usage
                        env_dur = envelope.get("duration_seconds")
                        if (
                            isinstance(env_dur, (int, float))
                            and not isinstance(env_dur, bool)
                            and env_dur > 0
                        ):
                            duration = round(float(env_dur), 3)
                        if proc.returncode == 0 and env_status in {"", "SUCCESS"}:
                            status = "SUCCESS"
                        else:
                            status = "ERROR"
                            error_msg = str(
                                envelope.get("error")
                                or stderr_text
                                or f"agy exited {proc.returncode} "
                                f"(status={env_status or 'UNKNOWN'})"
                            )
                    else:
                        if proc.returncode == 0:
                            status = "SUCCESS"
                            response_text = stdout_text.strip()
                        else:
                            status = "ERROR"
                            error_msg = (
                                stderr_text
                                or stdout_text.strip()
                                or f"agy exited with code {proc.returncode}"
                            )
            except FileNotFoundError:
                duration = round(time.monotonic() - t0, 3)
                status = "ERROR"
                error_msg = f"agy CLI binary not found ({self.config.agy_bin!r})"
            except Exception as exc:  # noqa: BLE001
                duration = round(time.monotonic() - t0, 3)
                status = "ERROR"
                error_msg = str(exc)
            finally:
                self._active_runs = max(0, self._active_runs - 1)
                if runtime is not None:
                    with contextlib.suppress(OSError):
                        await self._sync_back_oauth_token(runtime.home_dir)
                    if agent.ephemeral:
                        preserve_brain = bool(
                            self._is_remote_control_active
                            and self._is_remote_control_active(agent.id)
                        )
                        self._cleanup_ephemeral(
                            runtime.home_dir,
                            runtime.agent_dir / "tmp",
                            workspace_dir=runtime.agent_dir / "workspace",
                            preserve_brain=preserve_brain,
                        )

            updated = self.store.update_run(
                rid,
                status=status,
                finished_at=utc_now_iso(),
                duration_seconds=duration,
                response_text=response_text,
                structured_output=structured_output,
                usage=usage,
                error=error_msg,
            )

            notified, notify_detail = await self.ha_client.dispatch_verdict(
                agent,
                updated,
                dry_run=dry_run_notify,
            )
            final = self.store.update_run(
                rid,
                notified=notified,
                notify_detail=notify_detail,
            )
            return final

    # ------------------------------------------------------------------
    # CLI Status / Discovery helpers (uses canonical /data/.auth/home)
    # ------------------------------------------------------------------

    async def _run_cli_query(self, args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        env = _auth_cli_env(self.config, self.store.auth_home)
        proc = await asyncio.create_subprocess_exec(
            self.config.agy_bin,
            *args,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return 124, "", "Command timed out"
        return (
            proc.returncode or 0,
            _strip_ansi(stdout_b.decode("utf-8", errors="replace")).strip(),
            _strip_ansi(stderr_b.decode("utf-8", errors="replace")).strip(),
        )

    async def get_agy_version(self) -> tuple[bool, str]:
        try:
            code, out, err = await self._run_cli_query(["--version"], timeout=10.0)
        except FileNotFoundError:
            return False, ""
        except OSError as exc:
            return False, str(exc)
        if code == 0 and out:
            return True, out.splitlines()[0].strip()
        return False, (err or out)

    async def get_auth_status(self) -> AuthStatus:
        token_present = self.store.has_auth_token_file()
        available, version = await self.get_agy_version()
        if not available:
            return AuthStatus(
                authenticated=False,
                detail="agy CLI is not installed or not executable in this environment.",
                agy_available=False,
                agy_version="",
                token_file_present=token_present,
            )
        try:
            code, out, err = await self._run_cli_query(["login", "--status"], timeout=10.0)
        except OSError as exc:
            return AuthStatus(
                authenticated=False,
                detail=str(exc),
                agy_available=True,
                agy_version=version,
                token_file_present=token_present,
            )
        return AuthStatus(
            authenticated=(code == 0),
            detail=(out or err or ("Signed in" if code == 0 else "Not signed in")),
            agy_available=True,
            agy_version=version,
            token_file_present=token_present,
        )

    async def list_models(self) -> list[ModelOption]:
        try:
            code, out, _ = await self._run_cli_query(["models"], timeout=15.0)
        except (FileNotFoundError, OSError):
            return list(FALLBACK_MODELS)
        if code != 0 or not out:
            return list(FALLBACK_MODELS)
        parsed: list[ModelOption] = [ModelOption(slug="", label="Account Default")]
        seen: set[str] = {""}
        for line in out.splitlines():
            clean = line.strip()
            if not clean or clean.startswith(("Available", "Model", "---")):
                continue
            parts = re.split(r"\s{2,}|\t+", clean, maxsplit=1)
            slug = parts[0].strip()
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]*", slug) or slug in seen:
                continue
            label = parts[1].strip() if len(parts) > 1 else slug
            seen.add(slug)
            parsed.append(ModelOption(slug=slug, label=label))
        return parsed if len(parsed) > 1 else list(FALLBACK_MODELS)

    async def get_usage(self) -> UsageReport:
        try:
            code, out, err = await self._run_cli_query(["usage", "--json"], timeout=15.0)
        except FileNotFoundError:
            return UsageReport(available=False, error="agy CLI not found")
        except OSError as exc:
            return UsageReport(available=False, error=str(exc))
        if code != 0:
            return UsageReport(available=False, error=err or out or f"agy usage exited {code}")
        raw: Any = None
        items: list[QuotaItem] = []
        try:
            raw = json.loads(out)
        except json.JSONDecodeError:
            raw = out
            for line in out.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                pct_match = re.search(r"(\d+(?:\.\d+)?)\s*%", stripped)
                pct = float(pct_match.group(1)) if pct_match else None
                items.append(
                    QuotaItem(
                        group=stripped.split()[0],
                        limit_name=stripped,
                        remaining_percent=pct,
                        remaining_label=f"{pct:.0f}%" if pct is not None else stripped,
                    )
                )
            return UsageReport(available=bool(items), items=items, raw=raw)

        # Normalize flexible JSON schemas returned across agy versions
        candidates: list[Any] = []
        if isinstance(raw, list):
            candidates = raw
        elif isinstance(raw, dict):
            for key in ("quotas", "limits", "items", "models", "usage"):
                val = raw.get(key)
                if isinstance(val, list):
                    candidates = val
                    break
            if not candidates and any(
                k in raw for k in ("remaining_percent", "remainingPercent", "percent_remaining")
            ):
                candidates = [raw]
        for entry in candidates:
            if not isinstance(entry, dict):
                continue
            group = str(
                entry.get("group") or entry.get("model_group") or entry.get("model") or "Quota"
            )
            limit_name = str(
                entry.get("limit") or entry.get("limit_name") or entry.get("window") or "limit"
            )
            pct_raw = (
                entry.get("remaining_percent")
                if "remaining_percent" in entry
                else entry.get("remainingPercent", entry.get("percent_remaining"))
            )
            pct = float(pct_raw) if isinstance(pct_raw, (int, float)) else None
            label = str(
                entry.get("remaining_label")
                or entry.get("remaining")
                or (f"{pct:.0f}%" if pct is not None else "")
            )
            resets = str(
                entry.get("resets_at") or entry.get("reset_at") or entry.get("reset") or ""
            )
            items.append(
                QuotaItem(
                    group=group,
                    limit_name=limit_name,
                    remaining_percent=pct,
                    remaining_label=label,
                    resets_at=resets,
                )
            )
        return UsageReport(available=True, items=items, raw=raw)

    async def get_cached_integration_status(
        self,
        *,
        refresh: bool = False,
        ttl_seconds: float = 60.0,
    ) -> dict[str, Any]:
        """Return read-only hub status with TTL-cached auth/usage CLI checks."""
        async with self._status_cache_lock:
            now = time.monotonic()
            if (
                not refresh
                and self._status_cache is not None
                and (now - self._status_cache[0]) < ttl_seconds
            ):
                _, auth, usage = self._status_cache
            else:
                auth, usage = await asyncio.gather(self.get_auth_status(), self.get_usage())
                self._status_cache = (time.monotonic(), auth, usage)

        pcts = [
            float(item.remaining_percent)
            for item in usage.items
            if item.remaining_percent is not None
        ]
        min_pct = min(pcts) if pcts else None
        agents = self.store.list_agents()
        return {
            "status": "ok",
            "authenticated": auth.authenticated,
            "auth_detail": auth.detail,
            "agy_available": auth.agy_available,
            "agy_version": auth.agy_version,
            "active_runs": self.active_runs,
            "max_concurrent_runs": self.config.max_concurrent_runs,
            "agent_count": len(agents),
            "enabled_agent_count": sum(1 for a in agents if a.config.enabled),
            "quota": {
                "available": usage.available,
                "min_remaining_percent": min_pct,
                "error": usage.error,
                "items": [item.model_dump(mode="json") for item in usage.items],
            },
        }


def schema_path_has_obj(path: Path | None) -> bool:
    return path is not None and path.is_file()

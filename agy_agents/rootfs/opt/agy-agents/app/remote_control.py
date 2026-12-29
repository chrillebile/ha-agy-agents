"""PTY-supervised per-agent Antigravity Remote Control manager."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import logging
import os
import pty
import re
import signal
import struct
import subprocess
import termios
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.models import AgentConfig, RemoteControlState, RemoteControlStatus
from app.runner import ANSI_ESCAPE_RE, sync_back_oauth_token
from app.security import PreparedRuntime, prepare_agent_runtime
from app.store import AgentStore, AppConfig, utc_now_iso

logger = logging.getLogger("ha_agy_agents.remote_control")

REMOTE_URL_PREFIX = "https://antigravity.google.com/r/"
REMOTE_URL_RE = re.compile(r"https://antigravity\.google\.com/r/[A-Za-z0-9._/?=&%-]+")
INSTANCE_FROM_URL_RE = re.compile(r"https://antigravity\.google\.com/r/([^/?#\s]+)")
HOSTNAME_RE = re.compile(r"Hostname:\s*([A-Za-z0-9][A-Za-z0-9._-]{0,127})")
INSTANCE_LOG_RE = re.compile(r"\[remote-control-([a-f0-9-]{8,64})-v\d+\]")
CONNECTED_RE = re.compile(r"Connection status:\s*Connected\b", re.IGNORECASE)
DISCONNECTED_RE = re.compile(r"Connection status:\s*(?:Reconnecting|Disconnected)\b", re.IGNORECASE)

FATAL_MARKERS: tuple[tuple[str, str], ...] = (
    (
        "you are not logged into antigravity",
        "Not signed in to Antigravity (sign in via System & Auth)",
    ),
    (
        "authentication failed",
        "Antigravity authentication failed (re-authenticate in System & Auth)",
    ),
    (
        "remote control is not enabled for your account",
        "Remote Control is not enabled for your Antigravity account",
    ),
    (
        "not enabled for your account",
        "Remote Control is not enabled for your Antigravity account",
    ),
)

_MAX_PTY_TAIL = 8192
_MAX_RESTART_ATTEMPTS = 5
_STABLE_RESET_SECONDS = 60.0
_FATAL_CONNECT_GRACE_SECONDS = 20.0
_TERMINATE_TIMEOUT_SECONDS = 5.0


class RemoteControlError(Exception):
    """Typed error raised when Remote Control start/restart cannot proceed."""

    def __init__(self, detail: str, status_code: int = 409) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


def _is_safe_remote_url(url: str) -> bool:
    return url.startswith(REMOTE_URL_PREFIX)


def _strip_terminal_noise(text: str) -> str:
    cleaned = ANSI_ESCAPE_RE.sub("", text)
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def _make_ctty_preexec(slave_fd: int) -> Callable[[], None]:
    """Create a minimal preexec hook attaching the PTY slave as controlling terminal."""

    def _setup() -> None:
        os.setsid()
        with contextlib.suppress(OSError):
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    return _setup


@dataclass
class _SessionState:
    agent_id: str
    auto_start: bool = True
    enabled: bool = False
    running: bool = False
    status: RemoteControlState = "disabled"
    instance_id: str = ""
    hostname: str = ""
    url: str = ""
    pid: int | None = None
    started_at: str | None = None
    last_error: str | None = None
    pending_fatal_error: str | None = None
    restart_count: int = 0
    stop_requested: bool = False
    proc: subprocess.Popen[bytes] | None = None
    master_fd: int | None = None
    agent_home: Path | None = None
    log_path: Path | None = None
    log_offset: int = 0
    pty_tail: str = ""
    launch_monotonic: float = 0.0
    connected_monotonic: float | None = None
    task: asyncio.Task[None] | None = None


def parse_output_chunk(session: _SessionState, raw_text: str) -> None:
    """Update session metadata from a PTY or log chunk (ANSI-stripped)."""
    if not raw_text:
        return
    clean = _strip_terminal_noise(raw_text)
    combined = (session.pty_tail + clean)[-_MAX_PTY_TAIL:]
    session.pty_tail = combined

    url_matches = REMOTE_URL_RE.findall(clean)
    if not url_matches:
        url_matches = REMOTE_URL_RE.findall(combined)
    for candidate in reversed(url_matches):
        if _is_safe_remote_url(candidate):
            session.url = candidate
            inst_match = INSTANCE_FROM_URL_RE.match(candidate)
            if inst_match and not session.instance_id:
                session.instance_id = inst_match.group(1)
            break

    host_match = HOSTNAME_RE.search(clean) or HOSTNAME_RE.search(combined)
    if host_match:
        session.hostname = host_match.group(1)

    inst_log_match = INSTANCE_LOG_RE.search(clean)
    if inst_log_match:
        session.instance_id = inst_log_match.group(1)
        if not session.url:
            session.url = f"{REMOTE_URL_PREFIX}{session.instance_id}"

    # Check connection status lines chronologically within the new chunk
    for line in clean.splitlines():
        if CONNECTED_RE.search(line):
            session.status = "connected"
            session.last_error = None
            session.pending_fatal_error = None
            if session.connected_monotonic is None:
                session.connected_monotonic = time.monotonic()
        elif DISCONNECTED_RE.search(line):
            if session.status == "connected":
                session.status = "reconnecting"
                session.connected_monotonic = None
        else:
            lowered = line.lower()
            for marker, friendly in FATAL_MARKERS:
                if marker in lowered:
                    # Do NOT abort immediately on early transient auth messages;
                    # real `agy 1.6.5` may log auth warnings before loading token files.
                    session.pending_fatal_error = friendly
                    break


class RemoteControlManager:
    """Supervises PTY-managed `agy --remote-control` sessions per enabled agent."""

    def __init__(
        self,
        config: AppConfig,
        store: AgentStore,
        auth_sync_lock: asyncio.Lock | None = None,
        *,
        backoff_base_seconds: float = 5.0,
        fatal_grace_seconds: float = _FATAL_CONNECT_GRACE_SECONDS,
    ) -> None:
        self.config = config
        self.store = store
        self._auth_sync_lock = auth_sync_lock or asyncio.Lock()
        self._backoff_base_seconds = max(0.01, backoff_base_seconds)
        self._fatal_grace_seconds = max(0.2, fatal_grace_seconds)
        self._sessions: dict[str, _SessionState] = {}
        self._agent_locks: dict[str, asyncio.Lock] = {}
        self._cap_lock = asyncio.Lock()

    def _get_agent_lock(self, agent_id: str) -> asyncio.Lock:
        lock = self._agent_locks.get(agent_id)
        if lock is None:
            lock = asyncio.Lock()
            self._agent_locks[agent_id] = lock
        return lock

    @property
    def active_count(self) -> int:
        """Number of currently active/supervised Remote Control sessions."""
        return sum(1 for s in self._sessions.values() if s.running and not s.stop_requested)

    def is_running(self, agent_id: str) -> bool:
        """Return True if the agent currently has an active Remote Control session."""
        session = self._sessions.get(agent_id)
        return bool(session and session.running and not session.stop_requested)

    def build_remote_control_command(
        self,
        agent: AgentConfig,
        runtime: PreparedRuntime,
        log_path: Path,
    ) -> list[str]:
        """Build interactive `agy --remote-control` argv respecting trust-tier boundaries."""
        cmd: list[str] = [self.config.agy_bin, "--remote-control"]
        if agent.trust_tier in {"restricted", "ha-readonly"}:
            cmd.append("--sandbox")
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
        cmd.extend(["--settings", str(runtime.settings_path), "--log-file", str(log_path)])
        return cmd

    def _to_status(self, agent: AgentConfig, session: _SessionState | None) -> RemoteControlStatus:
        if not agent.remote_control.enabled:
            return RemoteControlStatus(
                agent_id=agent.id,
                enabled=False,
                auto_start=agent.remote_control.auto_start,
                running=False,
                status="disabled",
                last_error=session.last_error if session and not session.running else None,
            )
        if session is None:
            return RemoteControlStatus(
                agent_id=agent.id,
                enabled=True,
                auto_start=agent.remote_control.auto_start,
                running=False,
                status="stopped",
            )
        return RemoteControlStatus(
            agent_id=agent.id,
            enabled=True,
            auto_start=agent.remote_control.auto_start,
            running=session.running,
            status=session.status,
            instance_id=session.instance_id,
            hostname=session.hostname,
            url=session.url if _is_safe_remote_url(session.url) else "",
            pid=session.pid,
            started_at=session.started_at,
            last_error=session.last_error,
            restart_count=session.restart_count,
        )

    def get_status(self, agent: AgentConfig) -> RemoteControlStatus:
        """Return live Remote Control status for a given agent config."""
        return self._to_status(agent, self._sessions.get(agent.id))

    def list_statuses(self) -> list[RemoteControlStatus]:
        """Return Remote Control status for all configured agents."""
        return [self.get_status(summary.config) for summary in self.store.list_agents()]

    def _spawn_pty_process(
        self,
        agent: AgentConfig,
        session: _SessionState,
    ) -> tuple[subprocess.Popen[bytes], int, Path, Path]:
        runtime = prepare_agent_runtime(agent, self.store)
        log_path = runtime.agent_dir / "remote_control.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        # Truncate log on every start so stale entries never pollute live status.
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        with contextlib.suppress(OSError):
            os.chmod(log_path, 0o600)

        cmd = self.build_remote_control_command(agent, runtime, log_path)
        master_fd, slave_fd = pty.openpty()
        try:
            with contextlib.suppress(OSError):
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
            os.set_blocking(master_fd, False)
            proc = subprocess.Popen(
                cmd,
                cwd=str(runtime.cwd),
                env=runtime.env,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                close_fds=True,
                preexec_fn=_make_ctty_preexec(slave_fd),
            )
        except Exception:
            with contextlib.suppress(OSError):
                os.close(master_fd)
            raise
        finally:
            with contextlib.suppress(OSError):
                os.close(slave_fd)

        session.proc = proc
        session.master_fd = master_fd
        session.agent_home = runtime.home_dir
        session.log_path = log_path
        session.log_offset = 0
        session.pty_tail = ""
        session.pid = proc.pid
        session.started_at = utc_now_iso()
        session.launch_monotonic = time.monotonic()
        session.connected_monotonic = None
        session.instance_id = ""
        session.hostname = ""
        session.url = ""
        session.pending_fatal_error = None
        session.last_error = None
        session.status = "starting"
        session.running = True
        return proc, master_fd, runtime.home_dir, log_path

    @staticmethod
    def _drain_pty_fd(session: _SessionState) -> None:
        fd = session.master_fd
        if fd is None:
            return
        chunks: list[bytes] = []
        while True:
            try:
                data = os.read(fd, 4096)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                # Linux raises EIO when the slave side closes.
                with contextlib.suppress(OSError):
                    os.close(fd)
                session.master_fd = None
                break
            if not data:
                with contextlib.suppress(OSError):
                    os.close(fd)
                session.master_fd = None
                break
            chunks.append(data)
        if chunks:
            text = b"".join(chunks).decode("utf-8", errors="replace")
            parse_output_chunk(session, text)

    @staticmethod
    def _tail_log_file(session: _SessionState) -> None:
        log_path = session.log_path
        if log_path is None or not log_path.is_file():
            return
        try:
            with log_path.open("rb") as fh:
                fh.seek(session.log_offset)
                data = fh.read(65536)
                if data:
                    session.log_offset += len(data)
        except OSError:
            return
        if data:
            parse_output_chunk(session, data.decode("utf-8", errors="replace"))

    async def _terminate_session_process(self, session: _SessionState) -> None:
        proc = session.proc
        session.proc = None
        session.pid = None
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(proc.pid, signal.SIGTERM)
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    proc.terminate()
            deadline = time.monotonic() + _TERMINATE_TIMEOUT_SECONDS
            while proc.poll() is None and time.monotonic() < deadline:
                self._drain_pty_fd(session)
                await asyncio.sleep(0.1)
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    proc.kill()
            await asyncio.to_thread(proc.wait)
        elif proc is not None:
            with contextlib.suppress(OSError):
                proc.wait(timeout=0.5)

        self._drain_pty_fd(session)
        self._tail_log_file(session)

        if session.master_fd is not None:
            with contextlib.suppress(OSError):
                os.close(session.master_fd)
            session.master_fd = None

        if session.agent_home is not None:
            async with self._auth_sync_lock:
                with contextlib.suppress(OSError):
                    sync_back_oauth_token(self.store, session.agent_home)

    async def _monitor_loop(self, session: _SessionState) -> None:
        agent_id = session.agent_id
        try:
            while not session.stop_requested:
                if session.proc is None:
                    break
                poll_start = time.monotonic()
                while not session.stop_requested:
                    self._drain_pty_fd(session)
                    self._tail_log_file(session)

                    now = time.monotonic()
                    if (
                        session.status == "connected"
                        and session.connected_monotonic is not None
                        and (now - session.connected_monotonic) >= _STABLE_RESET_SECONDS
                    ):
                        session.restart_count = 0

                    rc = session.proc.poll()
                    if rc is not None:
                        break

                    if (
                        session.status != "connected"
                        and session.pending_fatal_error
                        and (now - session.launch_monotonic) >= self._fatal_grace_seconds
                    ):
                        logger.warning(
                            "Remote Control for agent %s failed auth/policy check: %s",
                            agent_id,
                            session.pending_fatal_error,
                        )
                        session.last_error = session.pending_fatal_error
                        session.status = "error"
                        session.running = False
                        await self._terminate_session_process(session)
                        return

                    elapsed = now - poll_start
                    interval = 0.2 if (elapsed < 5.0 or session.status == "starting") else 0.5
                    await asyncio.sleep(interval)

                if session.stop_requested:
                    return

                exit_code = session.proc.poll()
                await self._terminate_session_process(session)

                # Stop retrying immediately on fatal auth/policy error.
                if session.pending_fatal_error:
                    session.last_error = session.pending_fatal_error
                    session.status = "error"
                    session.running = False
                    logger.warning(
                        "Remote Control for agent %s exited (%s): %s",
                        agent_id,
                        exit_code,
                        session.last_error,
                    )
                    return

                if session.restart_count >= _MAX_RESTART_ATTEMPTS:
                    session.last_error = (
                        f"Exited unexpectedly (code {exit_code}) after "
                        f"{_MAX_RESTART_ATTEMPTS} retries"
                    )
                    session.status = "error"
                    session.running = False
                    logger.warning(
                        "Remote Control for agent %s gave up: %s",
                        agent_id,
                        session.last_error,
                    )
                    return

                delay = min(60.0, self._backoff_base_seconds * (2 ** min(session.restart_count, 4)))
                session.restart_count += 1
                session.status = "reconnecting"
                session.last_error = f"Exited (code {exit_code}); restarting in {delay:.1f}s"
                logger.info(
                    "Remote Control for agent %s exited (code=%s); retry %d/%d in %.1fs",
                    agent_id,
                    exit_code,
                    session.restart_count,
                    _MAX_RESTART_ATTEMPTS,
                    delay,
                )
                await asyncio.sleep(delay)
                if session.stop_requested:
                    return

                try:
                    agent = self.store.get_agent_config(agent_id)
                except (FileNotFoundError, ValueError):
                    session.running = False
                    session.status = "disabled"
                    return
                if not agent.enabled or not agent.remote_control.enabled:
                    session.running = False
                    session.status = "disabled" if not agent.remote_control.enabled else "stopped"
                    session.last_error = None
                    return

                try:
                    self._spawn_pty_process(agent, session)
                except Exception as exc:  # noqa: BLE001
                    session.last_error = f"Failed to restart Remote Control: {exc}"
                    session.status = "error"
                    session.running = False
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unexpected error in Remote Control monitor for %s", agent_id)
            session.last_error = str(exc)
            session.status = "error"
            session.running = False
            await self._terminate_session_process(session)

    async def start(self, agent_id: str) -> RemoteControlStatus:
        """Start a PTY-supervised Remote Control session for an enabled agent."""
        agent = self.store.get_agent_config(agent_id)
        async with self._get_agent_lock(agent.id):
            if not agent.enabled:
                raise RemoteControlError(f"Agent {agent.id!r} is disabled", status_code=409)
            if not agent.remote_control.enabled:
                raise RemoteControlError(
                    f"Remote Control is not enabled for agent {agent.id!r}",
                    status_code=409,
                )
            if self.config.max_remote_control_agents <= 0:
                raise RemoteControlError(
                    "Remote Control is disabled (max_remote_control_agents=0)",
                    status_code=409,
                )

            existing = self._sessions.get(agent.id)
            if existing is not None and existing.running and not existing.stop_requested:
                return self._to_status(agent, existing)

            async with self._cap_lock:
                other_active = sum(
                    1
                    for aid, s in self._sessions.items()
                    if aid != agent.id and s.running and not s.stop_requested
                )
                if other_active >= self.config.max_remote_control_agents:
                    msg = (
                        f"Remote Control limit reached "
                        f"({self.config.max_remote_control_agents} max concurrent sessions)"
                    )
                    session = existing or _SessionState(agent_id=agent.id)
                    session.enabled = True
                    session.auto_start = agent.remote_control.auto_start
                    session.running = False
                    session.status = "error"
                    session.last_error = msg
                    self._sessions[agent.id] = session
                    raise RemoteControlError(msg, status_code=409)

                session = _SessionState(
                    agent_id=agent.id,
                    enabled=True,
                    auto_start=agent.remote_control.auto_start,
                )
                self._sessions[agent.id] = session
                try:
                    self._spawn_pty_process(agent, session)
                except FileNotFoundError as exc:
                    session.running = False
                    session.status = "error"
                    session.last_error = f"agy CLI binary not found ({self.config.agy_bin!r})"
                    raise RemoteControlError(session.last_error, status_code=409) from exc
                except Exception as exc:  # noqa: BLE001
                    session.running = False
                    session.status = "error"
                    session.last_error = str(exc)
                    raise RemoteControlError(session.last_error, status_code=500) from exc

                session.task = asyncio.create_task(
                    self._monitor_loop(session),
                    name=f"agy-rc-{agent.id}",
                )
                logger.info("Started Remote Control for agent %s (pid=%s)", agent.id, session.pid)
                return self._to_status(agent, session)

    async def stop(self, agent_id: str) -> RemoteControlStatus:
        """Stop a running Remote Control session cleanly and sync refreshed OAuth tokens."""
        async with self._get_agent_lock(agent_id):
            session = self._sessions.get(agent_id)
            if session is not None:
                session.stop_requested = True
                session.running = False
                task = session.task
                session.task = None
                if task is not None and not task.done():
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                await self._terminate_session_process(session)
                session.instance_id = ""
                session.hostname = ""
                session.url = ""
                session.started_at = None
                session.last_error = None
                session.pending_fatal_error = None
                session.restart_count = 0

            try:
                agent = self.store.get_agent_config(agent_id)
            except FileNotFoundError:
                self._sessions.pop(agent_id, None)
                return RemoteControlStatus(
                    agent_id=agent_id,
                    enabled=False,
                    running=False,
                    status="disabled",
                )

            if session is not None:
                session.enabled = agent.remote_control.enabled
                session.auto_start = agent.remote_control.auto_start
                session.status = "stopped" if agent.remote_control.enabled else "disabled"
            return self._to_status(agent, session)

    async def restart(self, agent_id: str) -> RemoteControlStatus:
        """Restart an agent's Remote Control session."""
        await self.stop(agent_id)
        return await self.start(agent_id)

    async def sync_agent(
        self, agent: AgentConfig, *, force_restart: bool = False
    ) -> RemoteControlStatus:
        """Reconcile a single agent's Remote Control session after create or update."""
        if not agent.enabled or not agent.remote_control.enabled:
            if self.is_running(agent.id):
                await self.stop(agent.id)
            elif agent.id in self._sessions:
                self._sessions[agent.id].enabled = agent.remote_control.enabled
                self._sessions[agent.id].auto_start = agent.remote_control.auto_start
                self._sessions[agent.id].status = (
                    "stopped" if agent.remote_control.enabled else "disabled"
                )
                self._sessions[agent.id].last_error = None
            return self.get_status(agent)

        if self.is_running(agent.id):
            if force_restart:
                try:
                    return await self.restart(agent.id)
                except RemoteControlError as exc:
                    logger.warning(
                        "Failed to restart Remote Control for %s: %s", agent.id, exc.detail
                    )
            return self.get_status(agent)

        if agent.remote_control.auto_start:
            try:
                return await self.start(agent.id)
            except RemoteControlError as exc:
                logger.warning(
                    "Could not auto-start Remote Control for %s: %s", agent.id, exc.detail
                )
        return self.get_status(agent)

    async def reconcile_startup(self) -> None:
        """Auto-start all enabled Remote Control agents with auto_start=True."""
        for summary in self.store.list_agents():
            cfg = summary.config
            if not (cfg.enabled and cfg.remote_control.enabled and cfg.remote_control.auto_start):
                continue
            if self.config.max_remote_control_agents <= 0:
                self._sessions[cfg.id] = _SessionState(
                    agent_id=cfg.id,
                    enabled=True,
                    auto_start=True,
                    running=False,
                    status="stopped",
                    last_error="Remote Control disabled (max_remote_control_agents=0)",
                )
                continue
            if not self.store.has_auth_token_file():
                self._sessions[cfg.id] = _SessionState(
                    agent_id=cfg.id,
                    enabled=True,
                    auto_start=True,
                    running=False,
                    status="stopped",
                    last_error="Sign in to Antigravity in System & Auth first",
                )
                continue
            if self.active_count >= self.config.max_remote_control_agents:
                self._sessions[cfg.id] = _SessionState(
                    agent_id=cfg.id,
                    enabled=True,
                    auto_start=True,
                    running=False,
                    status="error",
                    last_error=(
                        f"Remote Control limit reached "
                        f"({self.config.max_remote_control_agents} max)"
                    ),
                )
                continue
            try:
                await self.start(cfg.id)
            except RemoteControlError as exc:
                logger.warning("Startup Remote Control skipped for %s: %s", cfg.id, exc.detail)

    async def stop_all(self) -> None:
        """Stop all active Remote Control sessions concurrently on shutdown."""
        agent_ids = list(self._sessions.keys())
        if not agent_ids:
            return
        await asyncio.gather(
            *(self.stop(aid) for aid in agent_ids),
            return_exceptions=True,
        )

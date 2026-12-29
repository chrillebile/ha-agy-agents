"""Tests for per-agent opt-in PTY-supervised Antigravity Remote Control."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from app.ha_client import HAClient
from app.models import AgentConfig, RemoteControlConfig
from app.remote_control import RemoteControlError, RemoteControlManager
from app.runner import AgentRunner
from app.security import prepare_agent_runtime
from app.store import AgentStore, AppConfig


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        return err.code, json.loads(raw) if raw else {}


def _read_trace(trace_path: Path) -> list[dict[str, Any]]:
    if not trace_path.is_file():
        return []
    return [
        json.loads(line)
        for line in trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _write_fake_token(store: AgentStore, content: str = "initial-token") -> None:
    store.auth_unified_token_path.parent.mkdir(parents=True, exist_ok=True)
    store.auth_unified_token_path.write_text(content, encoding="utf-8")


async def _wait_for_status(
    mgr: RemoteControlManager,
    agent_cfg: AgentConfig,
    target_status: str,
    timeout: float = 5.0,
) -> Any:
    deadline = asyncio.get_running_loop().time() + timeout
    last = None
    while asyncio.get_running_loop().time() < deadline:
        last = mgr.get_status(agent_cfg)
        if last.status == target_status:
            return last
        await asyncio.sleep(0.05)
    raise AssertionError(f"Expected status {target_status!r}, got {last!r}")


def test_model_defaults_and_backward_compat() -> None:
    cfg = AgentConfig(id="legacy", name="Legacy Agent")
    assert cfg.remote_control.enabled is False
    assert cfg.remote_control.auto_start is True

    parsed = AgentConfig.model_validate({"id": "legacy2", "name": "Legacy 2"})
    assert parsed.remote_control == RemoteControlConfig(enabled=False, auto_start=True)


def test_build_remote_control_command_per_tier(temp_env: AppConfig) -> None:
    store = AgentStore(temp_env)
    store.sync_default_templates()
    mgr = RemoteControlManager(temp_env, store)

    # restricted
    sec = store.get_agent_config("security").model_copy(
        update={
            "model": "gemini-4-neon-high",
            "effort": "medium",
            "remote_control": RemoteControlConfig(enabled=True),
        }
    )
    sec_rt = prepare_agent_runtime(sec, store)
    sec_log = sec_rt.agent_dir / "remote_control.log"
    sec_cmd = mgr.build_remote_control_command(sec, sec_rt, sec_log)
    assert sec_cmd[0] == temp_env.agy_bin
    assert "--remote-control" in sec_cmd
    assert "--sandbox" in sec_cmd
    assert "--settings" in sec_cmd
    assert "--log-file" in sec_cmd
    assert "--model" in sec_cmd and "gemini-4-neon-high" in sec_cmd
    assert "--effort" in sec_cmd and "medium" in sec_cmd
    for forbidden in (
        "--dangerously-skip-permissions",
        "--disable-slash-commands",
        "--server",
        "--no-server",
        "-p",
        "--json-schema",
        "--output-format",
        "--print-timeout",
    ):
        assert forbidden not in sec_cmd

    # ha-readonly includes --sandbox and --add-dir /media + extra_dirs
    extra = temp_env.data_dir.parent / "extra-cam"
    extra.mkdir(parents=True, exist_ok=True)
    cam = store.get_agent_config("camera-vision").model_copy(
        update={
            "extra_dirs": [str(extra)],
            "remote_control": RemoteControlConfig(enabled=True),
        }
    )
    cam_rt = prepare_agent_runtime(cam, store)
    cam_cmd = mgr.build_remote_control_command(cam, cam_rt, cam_rt.agent_dir / "remote_control.log")
    assert "--sandbox" in cam_cmd
    assert str(temp_env.media_dir.resolve()) in cam_cmd
    assert str(extra.resolve()) in cam_cmd

    # ha-admin omits --sandbox and keeps /homeassistant cwd
    admin = store.get_agent_config("ha-admin").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True)}
    )
    admin_rt = prepare_agent_runtime(admin, store)
    admin_cmd = mgr.build_remote_control_command(
        admin, admin_rt, admin_rt.agent_dir / "remote_control.log"
    )
    assert "--sandbox" not in admin_cmd
    assert admin_rt.cwd == temp_env.ha_config_dir.resolve()


def test_pty_session_connects_ignores_early_auth_warning_and_syncs_token(
    temp_env: AppConfig, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    trace_path = tmp_path / "rc-trace.jsonl"
    monkeypatch.setenv("FAKE_AGY_TRACE", str(trace_path))
    monkeypatch.setenv("FAKE_AGY_REFRESH_UNIFIED_TOKEN", "refreshed-unified-token-xyz")
    monkeypatch.setenv("FAKE_AGY_RC_INSTANCE_ID", "a8fe6ed9-f060-476b-a479-015282c657be")

    # Note: _build_scrubbed_env strips arbitrary test env vars, so wrap fake_agy via a tiny shim.
    shim = tmp_path / "agy_shim.sh"
    shim.write_text(
        f"#!/usr/bin/env bash\n"
        f"export FAKE_AGY_TRACE='{trace_path}'\n"
        f"export FAKE_AGY_REFRESH_UNIFIED_TOKEN='refreshed-unified-token-xyz'\n"
        f"export FAKE_AGY_RC_INSTANCE_ID='a8fe6ed9-f060-476b-a479-015282c657be'\n"
        f"exec '{temp_env.agy_bin}' \"$@\"\n",
        encoding="utf-8",
    )
    shim.chmod(0o755)
    cfg = AppConfig(**{**temp_env.__dict__, "agy_bin": str(shim)})

    store = AgentStore(cfg)
    store.sync_default_templates()
    _write_fake_token(store, "initial-unified-token")
    sec_cfg = store.get_agent_config("security").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True, auto_start=True)}
    )
    store.update_agent("security", sec_cfg)

    mgr = RemoteControlManager(cfg, store, backoff_base_seconds=0.05)

    async def _run() -> None:
        started = await mgr.start("security")
        assert started.running is True
        connected = await _wait_for_status(mgr, sec_cfg, "connected", timeout=5.0)
        assert connected.hostname == "ha-addon-security-falcon"
        assert connected.instance_id == "a8fe6ed9-f060-476b-a479-015282c657be"
        assert connected.url.startswith(
            "https://antigravity.google.com/r/a8fe6ed9-f060-476b-a479-015282c657be"
        )
        assert connected.last_error is None

        stopped = await mgr.stop("security")
        assert stopped.running is False
        assert stopped.status == "stopped"

    asyncio.run(_run())

    traces = _read_trace(trace_path)
    assert len(traces) == 1
    assert traces[0]["mode"] == "remote-control"
    assert traces[0]["has_ctty"] is True
    assert traces[0]["isatty"] is True
    assert "SUPERVISOR_TOKEN" not in traces[0]["env"]
    assert (
        store.auth_unified_token_path.read_text(encoding="utf-8") == "refreshed-unified-token-xyz"
    )


def test_reconcile_startup_respects_token_autostart_and_cap(
    temp_env: AppConfig,
) -> None:
    cfg = AppConfig(**{**temp_env.__dict__, "max_remote_control_agents": 1})
    store = AgentStore(cfg)
    store.sync_default_templates()

    sec = store.get_agent_config("security").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True, auto_start=True)}
    )
    cam = store.get_agent_config("camera-vision").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True, auto_start=True)}
    )
    blank = store.get_agent_config("blank").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True, auto_start=False)}
    )
    store.update_agent("security", sec)
    store.update_agent("camera-vision", cam)
    store.update_agent("blank", blank)

    async def _run_no_token() -> None:
        mgr = RemoteControlManager(cfg, store, backoff_base_seconds=0.05)
        await mgr.reconcile_startup()
        assert mgr.active_count == 0
        st = mgr.get_status(sec)
        assert st.status == "stopped"
        assert "Sign in" in (st.last_error or "")

    asyncio.run(_run_no_token())

    _write_fake_token(store)

    async def _run_with_token() -> None:
        mgr = RemoteControlManager(cfg, store, backoff_base_seconds=0.05)
        try:
            await mgr.reconcile_startup()
            assert mgr.active_count == 1
            assert mgr.is_running("camera-vision") is True
            assert mgr.is_running("security") is False
            assert mgr.is_running("blank") is False
            sec_status = mgr.get_status(sec)
            assert sec_status.status == "error"
            assert "limit" in (sec_status.last_error or "").lower()
            with pytest.raises(RemoteControlError) as exc_info:
                await mgr.start("security")
            assert exc_info.value.status_code == 409
        finally:
            await mgr.stop_all()

    asyncio.run(_run_with_token())


def test_fatal_auth_error_stops_retrying(temp_env: AppConfig, tmp_path: Path) -> None:
    shim = tmp_path / "agy_fail_auth.sh"
    shim.write_text(
        f"#!/usr/bin/env bash\nexport FAKE_AGY_RC_FAIL_AUTH=1\nexec '{temp_env.agy_bin}' \"$@\"\n",
        encoding="utf-8",
    )
    shim.chmod(0o755)
    cfg = AppConfig(**{**temp_env.__dict__, "agy_bin": str(shim)})
    store = AgentStore(cfg)
    store.sync_default_templates()
    _write_fake_token(store)
    sec = store.get_agent_config("security").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True, auto_start=False)}
    )
    store.update_agent("security", sec)

    mgr = RemoteControlManager(cfg, store, backoff_base_seconds=0.05)

    async def _run() -> None:
        await mgr.start("security")
        err_status = await _wait_for_status(mgr, sec, "error", timeout=5.0)
        assert err_status.running is False
        assert "not signed in" in (err_status.last_error or "").lower()
        assert err_status.restart_count == 0
        await mgr.stop_all()

    asyncio.run(_run())


def test_ephemeral_cleanup_preserves_brain_when_rc_active(temp_env: AppConfig) -> None:
    store = AgentStore(temp_env)
    store.sync_default_templates()
    _write_fake_token(store)
    ha_client = HAClient(temp_env)
    runner = AgentRunner(temp_env, store, ha_client)
    rc_mgr = RemoteControlManager(temp_env, store, auth_sync_lock=runner._auth_sync_lock)
    runner.set_remote_control_checker(rc_mgr.is_running)

    sec = store.get_agent_config("security").model_copy(
        update={"ephemeral": True, "remote_control": RemoteControlConfig(enabled=True)}
    )
    store.update_agent("security", sec)

    async def _run() -> None:
        await rc_mgr.start("security")
        try:
            agent_dir = store.agent_dir("security")
            log_path = agent_dir / "remote_control.log"
            brain_marker = (
                agent_dir / "home" / ".gemini" / "antigravity-cli" / "brain" / "rc-keep" / "note.md"
            )
            brain_marker.parent.mkdir(parents=True, exist_ok=True)
            brain_marker.write_text("keep me", encoding="utf-8")

            tmp_file = agent_dir / "tmp" / "scratch.tmp"
            tmp_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file.write_text("remove me", encoding="utf-8")

            await runner.run_agent("security", "hello", trigger_type="test", dry_run_notify=True)
            assert brain_marker.exists()
            assert log_path.exists()
            assert not tmp_file.exists()
        finally:
            await rc_mgr.stop_all()

    asyncio.run(_run())


def test_ingress_lifecycle_clone_and_dual_port_isolation(dual_servers: dict[str, Any]) -> None:
    ingress_url = dual_servers["ingress_url"]
    trigger_url = dual_servers["trigger_url"]
    bearer_hdr = {"Authorization": f"Bearer {dual_servers['token']}"}
    store: AgentStore = dual_servers["store"]
    _write_fake_token(store)

    # Fetch ha-admin and enable Remote Control via PUT /api/agents/{id}
    code, detail = _http_json("GET", f"{ingress_url}/api/agents/ha-admin")
    assert code == 200
    assert detail["remote_control_status"]["status"] == "disabled"

    updated_cfg = detail["config"]
    updated_cfg["remote_control"] = {"enabled": True, "auto_start": True}
    code, put_resp = _http_json(
        "PUT",
        f"{ingress_url}/api/agents/ha-admin",
        body={"config": updated_cfg},
    )
    assert code == 200
    assert put_resp["remote_control_status"]["running"] is True

    # GET /api/remote-control lists active session
    code, rc_list = _http_json("GET", f"{ingress_url}/api/remote-control")
    assert code == 200
    assert rc_list["active_count"] == 1
    assert rc_list["max_remote_control_agents"] == 3

    # Trigger API (:8120) must NEVER expose Remote Control management routes
    for path in (
        "/api/remote-control",
        "/api/agents/ha-admin/remote-control/start",
        "/api/agents/ha-admin/remote-control/stop",
        "/api/agents/ha-admin/remote-control/restart",
    ):
        method = "GET" if path == "/api/remote-control" else "POST"
        code, _ = _http_json(method, f"{trigger_url}{path}", headers=bearer_hdr)
        assert code == 404, f"Unexpected status {code} for {method} {path} on trigger API"

    # Read-only metadata flag is safe on /api/integration/agents
    code, int_agents = _http_json(
        "GET", f"{trigger_url}/api/integration/agents", headers=bearer_hdr
    )
    assert code == 200
    ha_admin_meta = next(a for a in int_agents["agents"] if a["id"] == "ha-admin")
    assert ha_admin_meta["remote_control_enabled"] is True

    # Cloning resets remote_control.enabled to False
    code, cloned = _http_json(
        "POST",
        f"{ingress_url}/api/agents/ha-admin/clone",
        body={"new_id": "ha-admin-clone", "new_name": "HA Admin Clone"},
    )
    assert code == 201
    assert cloned["config"]["remote_control"]["enabled"] is False
    assert cloned["remote_control_status"]["running"] is False

    # Restart / Stop via Ingress API
    code, restarted = _http_json(
        "POST", f"{ingress_url}/api/agents/ha-admin/remote-control/restart"
    )
    assert code == 200
    assert restarted["running"] is True

    code, stopped = _http_json("POST", f"{ingress_url}/api/agents/ha-admin/remote-control/stop")
    assert code == 200
    assert stopped["running"] is False
    assert stopped["status"] == "stopped"

    # Delete stops active session before deleting directory
    code, _ = _http_json("POST", f"{ingress_url}/api/agents/ha-admin/remote-control/start")
    assert code == 200
    code, deleted = _http_json("DELETE", f"{ingress_url}/api/agents/ha-admin")
    assert code == 200 and deleted["deleted"] is True
    assert not dual_servers["remote_control"].is_running("ha-admin")
    assert not store.agent_dir("ha-admin").exists()


def test_max_remote_control_agents_zero_kill_switch(temp_env: AppConfig) -> None:
    cfg = AppConfig(**{**temp_env.__dict__, "max_remote_control_agents": 0})
    store = AgentStore(cfg)
    store.sync_default_templates()
    _write_fake_token(store)
    sec = store.get_agent_config("security").model_copy(
        update={"remote_control": RemoteControlConfig(enabled=True, auto_start=True)}
    )
    store.update_agent("security", sec)
    mgr = RemoteControlManager(cfg, store)

    async def _run() -> None:
        await mgr.reconcile_startup()
        assert mgr.active_count == 0
        with pytest.raises(RemoteControlError) as exc_info:
            await mgr.start("security")
        assert exc_info.value.status_code == 409

    asyncio.run(_run())

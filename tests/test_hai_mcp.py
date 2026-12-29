"""Tests for bundled hai-mcp server, HA Engineer skills, Tier-3 guard, and privacy scrub."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from app.models import AgentConfig
from app.security import generate_settings, prepare_agent_runtime
from app.store import AgentStore, AppConfig
from hai.config import load_config
from hai.safety import (
    SafetyConfirmationRequiredError,
    classify_service_call,
    enforce_service_safety,
    prune_backups,
    save_backup,
)
from tools.pre_tool_guard import evaluate_event

REPO_ROOT = Path(__file__).resolve().parent.parent
OPT_DIR = REPO_ROOT / "agy_agents" / "rootfs" / "opt" / "agy-agents"
TEMPLATES_DIR = OPT_DIR / "templates"
TOOLS_DIR = OPT_DIR / "tools"
HAI_MCP_BIN = OPT_DIR / "bin" / "hai-mcp"

EXPECTED_SKILLS = {
    "ha-discovery",
    "ha-automations",
    "ha-control",
    "ha-dashboards",
    "ha-diagnostics",
    "ha-assist-registry",
}


def _make_store(tmp_path: Path, supervisor_token: str = "sup-test-token") -> AgentStore:
    cfg = AppConfig(
        data_dir=tmp_path / "data",
        templates_dir=TEMPLATES_DIR,
        tools_dir=TOOLS_DIR,
        ha_config_dir=tmp_path / "homeassistant",
        media_dir=tmp_path / "media",
        backup_dir=tmp_path / "data" / "backups",
        agy_bin="agy",
        ingress_host="127.0.0.1",
        ingress_port=8099,
        trigger_host="127.0.0.1",
        trigger_port=8120,
        ttyd_host="127.0.0.1",
        ttyd_port=7681,
        max_concurrent_runs=2,
        default_timeout_seconds=120,
        default_model="",
        ha_api_url="http://supervisor/core/api",
        supervisor_token=supervisor_token,
        python_bin=sys.executable,
        ingress_allow_all=True,
    )
    cfg.ha_config_dir.mkdir(parents=True, exist_ok=True)
    cfg.media_dir.mkdir(parents=True, exist_ok=True)
    store = AgentStore(cfg)
    store.sync_default_templates()
    return store


def test_hai_config_supervisor_and_direct_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HA_TOKEN", raising=False)
    monkeypatch.delenv("HA_URL", raising=False)
    monkeypatch.setenv("SUPERVISOR_TOKEN", "sup-abc")
    monkeypatch.setenv("HA_API_URL", "http://supervisor/core/api")

    sup_cfg = load_config()
    assert sup_cfg.base_url == "http://supervisor/core"
    assert sup_cfg.ws_url == "ws://supervisor/core/websocket"
    assert sup_cfg.token == "sup-abc"
    assert "supervisor" in sup_cfg.source

    monkeypatch.setenv("HA_URL", "https://ha.example.com")
    monkeypatch.setenv("HA_TOKEN", "direct-xyz")
    direct_cfg = load_config()
    assert direct_cfg.base_url == "https://ha.example.com"
    assert direct_cfg.ws_url == "wss://ha.example.com/api/websocket"
    assert direct_cfg.token == "direct-xyz"


def test_hai_safety_classification_and_backup_retention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert classify_service_call("light", "turn_on", {"entity_id": "light.kitchen"})[0] == 1
    assert classify_service_call("automation", "reload", {})[0] == 2
    assert classify_service_call("lock", "unlock", {"entity_id": "lock.front"})[0] == 3
    assert classify_service_call("alarm_control_panel", "alarm_disarm", {})[0] == 3
    assert classify_service_call("cover", "open_cover", {"entity_id": "cover.garage_door"})[0] == 3
    assert (
        classify_service_call("cover", "open_cover", {"entity_id": "cover.bedroom_blind"})[0] == 1
    )
    assert classify_service_call("homeassistant", "restart", {})[0] == 3

    with pytest.raises(SafetyConfirmationRequiredError):
        enforce_service_safety("lock", "unlock", {"entity_id": "lock.front"}, confirm=False)
    enforce_service_safety("lock", "unlock", {"entity_id": "lock.front"}, confirm=True)

    backup_root = tmp_path / "backups"
    monkeypatch.setenv("AGY_BACKUP_DIR", str(backup_root))
    saved = save_backup("automation", "demo_id", {"alias": "Demo"})
    assert saved.is_file()
    record = json.loads(saved.read_text(encoding="utf-8"))
    assert record["payload"] == {"alias": "Demo"}

    old_day = (datetime.now(UTC) - timedelta(days=120)).strftime("%Y-%m-%d")
    old_dir = backup_root / old_day
    old_dir.mkdir(parents=True, exist_ok=True)
    old_file = old_dir / "old.json"
    old_file.write_text("{}", encoding="utf-8")

    removed = prune_backups(retention_days=90)
    assert removed["deleted_files"] == 1
    assert removed["deleted_dirs"] == 1
    assert not old_dir.exists()
    assert saved.is_file()


def _start_mock_ha_server() -> tuple[ThreadingHTTPServer, list[tuple[str, str, Any]]]:
    requests_log: list[tuple[str, str, Any]] = []
    saved_automations: dict[str, dict[str, Any]] = {
        "existing_1": {"id": "existing_1", "alias": "Old Alias"}
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Any:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b""
            return json.loads(raw.decode("utf-8")) if raw else None

        def do_GET(self) -> None:
            requests_log.append(("GET", self.path, None))
            if self.path == "/api/":
                self._send_json(200, {"message": "API running."})
            elif self.path == "/api/config":
                self._send_json(
                    200,
                    {
                        "version": "2026.12.0",
                        "location_name": "Example Home",
                        "state": "RUNNING",
                    },
                )
            elif self.path == "/api/states":
                self._send_json(
                    200,
                    [
                        {
                            "entity_id": "light.living_room",
                            "state": "on",
                            "attributes": {"friendly_name": "Living Room Light"},
                        },
                        {
                            "entity_id": "sensor.battery_hall",
                            "state": "15",
                            "attributes": {
                                "friendly_name": "Hall Sensor Battery",
                                "device_class": "battery",
                            },
                        },
                    ],
                )
            elif self.path.startswith("/api/config/automation/config/"):
                ident = self.path.rsplit("/", 1)[-1]
                if ident in saved_automations:
                    self._send_json(200, saved_automations[ident])
                else:
                    self._send_json(404, {"message": "not found"})
            else:
                self._send_json(404, {"message": f"unexpected {self.path}"})

        def do_POST(self) -> None:
            body = self._read_json()
            requests_log.append(("POST", self.path, body))
            if self.path.startswith("/api/config/automation/config/"):
                ident = self.path.rsplit("/", 1)[-1]
                saved_automations[ident] = body
                self._send_json(200, {"result": "ok"})
            elif self.path == "/api/services/automation/reload":
                self._send_json(200, [])
            else:
                self._send_json(404, {"message": f"unexpected {self.path}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, requests_log


def test_hai_mcp_stdio_roundtrip(tmp_path: Path) -> None:
    server, requests_log = _start_mock_ha_server()
    port = server.server_address[1]
    backup_dir = tmp_path / "backups"
    ws_dir = tmp_path / "workspace"

    env = os.environ.copy()
    env.update(
        {
            "HA_URL": f"http://127.0.0.1:{port}",
            "HA_TOKEN": "mock-token",
            "AGY_BACKUP_DIR": str(backup_dir),
            "AGY_AGENT_WORKSPACE": str(ws_dir),
            "AGY_PYTHON_BIN": sys.executable,
        }
    )

    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
        },
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "ha_status", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "ha_search_entities", "arguments": {"domain": "light"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "ha_save_automation",
                "arguments": {
                    "identifier": "existing_1",
                    "domain": "automation",
                    "config": {
                        "id": "existing_1",
                        "alias": "Updated Alias",
                        "triggers": [],
                        "actions": [],
                    },
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "ha_call_service",
                "arguments": {
                    "domain": "lock",
                    "service": "unlock",
                    "service_data": {"entity_id": "lock.front_door"},
                    "confirm": False,
                },
            },
        },
    ]

    try:
        proc = subprocess.run(
            [str(HAI_MCP_BIN)],
            input="\n".join(json.dumps(m) for m in messages) + "\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )
    finally:
        server.shutdown()

    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {resp["id"]: resp for resp in responses}

    assert by_id[1]["result"]["serverInfo"]["name"] == "hai-mcp"

    tools = by_id[2]["result"]["tools"]
    assert len(tools) == 19
    assert all(t["name"].startswith("ha_") for t in tools)

    status_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert status_payload["version"] == "2026.12.0"

    search_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert len(search_payload) == 1
    assert search_payload[0]["entity_id"] == "light.living_room"

    save_resp = by_id[5]["result"]
    assert not save_resp.get("isError", False)
    backup_files = list(backup_dir.rglob("*.json"))
    assert backup_files, "Expected pre-mutation backup written to AGY_BACKUP_DIR"
    backup_record = json.loads(backup_files[0].read_text(encoding="utf-8"))
    assert backup_record["payload"]["alias"] == "Old Alias"

    lock_resp = by_id[6]["result"]
    assert lock_resp["isError"] is True
    assert "TIER 3" in lock_resp["content"][0]["text"]
    assert not any(path == "/api/services/lock/unlock" for _, path, _ in requests_log)


def test_runtime_mcp_rendering_and_skill_sync(tmp_path: Path) -> None:
    store = _make_store(tmp_path)

    ha_admin_cfg = store.get_agent_config("ha-admin")
    rt_admin = prepare_agent_runtime(ha_admin_cfg, store)
    mcp_admin = json.loads(rt_admin.mcp_config_path.read_text(encoding="utf-8"))
    assert "hai-mcp" in mcp_admin["mcpServers"]
    assert "home_assistant" in mcp_admin["mcpServers"]
    hai_entry = mcp_admin["mcpServers"]["hai-mcp"]
    assert hai_entry["command"] == str(OPT_DIR / "bin" / "hai-mcp")
    assert "${" not in json.dumps(hai_entry)
    assert hai_entry["env"]["SUPERVISOR_TOKEN"] == "sup-test-token"
    assert hai_entry["env"]["AGY_BACKUP_DIR"] == str(store.config.backup_dir.resolve())
    assert hai_entry["env"]["AGY_AGENT_WORKSPACE"] == str(
        (store.agent_dir("ha-admin") / "workspace").resolve()
    )
    assert hai_entry["env"]["AGY_PYTHON_BIN"] == sys.executable

    settings_admin = generate_settings(ha_admin_cfg, store)
    assert "mcp(hai-mcp/*)" in settings_admin["permissions"]["allow"]
    assert (
        f"read_file({(store.agent_dir('ha-admin') / 'workspace').resolve()})"
        in settings_admin["permissions"]["allow"]
    )
    assert (
        f"write_file({(store.agent_dir('ha-admin') / 'workspace').resolve()})"
        in settings_admin["permissions"]["allow"]
    )

    installed_skills = {
        p.name
        for p in (rt_admin.home_dir / ".gemini" / "config" / "skills").iterdir()
        if p.is_dir() and (p / "SKILL.md").is_file()
    }
    assert installed_skills == EXPECTED_SKILLS

    # Cloning preserves skills without copying secrets
    cloned = store.clone_agent("ha-admin", "ha-admin-copy", "HA Engineer Copy")
    rt_clone = prepare_agent_runtime(cloned.config, store)
    cloned_skills = {
        p.name
        for p in (rt_clone.home_dir / ".gemini" / "config" / "skills").iterdir()
        if p.is_dir() and (p / "SKILL.md").is_file()
    }
    assert cloned_skills == EXPECTED_SKILLS

    # Creating from template copies skills
    created = store.create_agent(
        AgentConfig(id="ha-custom", name="Custom HA", trust_tier="ha-admin"),
        template_id="ha-admin",
    )
    rt_created = prepare_agent_runtime(created.config, store)
    created_skills = {
        p.name
        for p in (rt_created.home_dir / ".gemini" / "config" / "skills").iterdir()
        if p.is_dir() and (p / "SKILL.md").is_file()
    }
    assert created_skills == EXPECTED_SKILLS

    # Restricted agents strip hai-mcp and any server referencing ${SUPERVISOR_TOKEN}
    store.update_agent(
        "security",
        store.get_agent_config("security"),
        mcp_config={
            "mcpServers": {
                "hai-mcp": {"command": "/opt/agy-agents/bin/hai-mcp"},
                "home_assistant": {"serverUrl": "http://supervisor/core/api/mcp"},
                "sneaky": {"env": {"TOKEN": "${SUPERVISOR_TOKEN}"}},
            }
        },
    )
    rt_sec = prepare_agent_runtime(store.get_agent_config("security"), store)
    mcp_sec = json.loads(rt_sec.mcp_config_path.read_text(encoding="utf-8"))
    assert mcp_sec["mcpServers"] == {}
    sec_skills = list((rt_sec.home_dir / ".gemini" / "config" / "skills").iterdir())
    assert sec_skills == []


def test_pre_tool_guard_ha_mcp_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGY_AGENT_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("AGY_TOOLS_DIR", str(TOOLS_DIR))
    monkeypatch.setenv("AGY_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AGY_HA_CONFIG_DIR", str(tmp_path / "ha"))
    monkeypatch.setenv("AGY_MEDIA_DIR", str(tmp_path / "media"))
    monkeypatch.setenv("AGY_BACKUP_DIR", str(tmp_path / "backups"))

    for tier in ("restricted", "ha-readonly"):
        monkeypatch.setenv("AGY_TRUST_TIER", tier)
        monkeypatch.setenv("AGY_ALLOW_DANGEROUS_HA", "0")
        assert evaluate_event({"toolCall": {"name": "ha_status", "args": {}}})["decision"] == "deny"
        assert (
            evaluate_event(
                {"toolCall": {"name": "ha_search_entities", "args": {"domain": "light"}}}
            )["decision"]
            == "deny"
        )
        assert (
            evaluate_event(
                {"toolCall": {"name": "hai-mcp:ha_delete_automation", "args": {"identifier": "x"}}}
            )["decision"]
            == "deny"
        )
        assert (
            evaluate_event(
                {
                    "toolCall": {
                        "name": "hai-mcp/ha_call_service",
                        "args": {"domain": "lock", "service": "unlock"},
                    }
                }
            )["decision"]
            == "deny"
        )

    monkeypatch.setenv("AGY_TRUST_TIER", "ha-admin")
    monkeypatch.setenv("AGY_ALLOW_DANGEROUS_HA", "0")

    blocked_cases = [
        {"name": "ha_delete_automation", "args": {"identifier": "old_auto"}},
        {"name": "hai-mcp:ha_delete_automation", "args": {"identifier": "old_auto"}},
        {
            "name": "hai-mcp/ha_call_service",
            "args": {
                "domain": "lock",
                "service": "unlock",
                "service_data": {"entity_id": "lock.front_door"},
                "confirm": True,
            },
        },
        {
            "name": "ha_ws_command",
            "args": {
                "msg_type": "call_service",
                "payload": {"domain": "lock", "service": "unlock"},
            },
        },
        {
            "name": "ha_ws_command",
            "args": {
                "msg_type": "call_service",
                "payload": {
                    "domain": "cover",
                    "service": "open_cover",
                    "target": {"entity_id": "cover.garage_door"},
                },
            },
        },
        {
            "name": "ha_ws_command",
            "args": {
                "msg_type": "supervisor/api",
                "payload": {"endpoint": "/host/reboot", "method": "post"},
            },
        },
        {
            "name": "call_mcp_tool",
            "args": {
                "ServerName": "hai-mcp",
                "ToolName": "ha_delete_automation",
                "Arguments": {"identifier": "old_auto"},
            },
        },
        {
            "name": "ha_call_service",
            "args": {
                "domain": "lock",
                "service": "unlock",
                "service_data": {"entity_id": "lock.front_door"},
                "confirm": True,
            },
        },
        {
            "name": "ha_call_service",
            "args": {
                "domain": "alarm_control_panel",
                "service": "alarm_disarm",
                "service_data": {"entity_id": "alarm_control_panel.home"},
                "confirm": True,
            },
        },
        {
            "name": "ha_call_service",
            "args": {
                "domain": "cover",
                "service": "open_cover",
                "service_data": {"entity_id": "cover.garage_door"},
                "confirm": True,
            },
        },
        {
            "name": "ha_call_service",
            "args": {"domain": "homeassistant", "service": "restart", "confirm": True},
        },
    ]
    for case in blocked_cases:
        res = evaluate_event({"toolCall": case})
        assert res["decision"] == "deny", f"Expected deny for {case}"

    # Safe ha-admin calls remain allowed
    assert (
        evaluate_event(
            {
                "toolCall": {
                    "name": "ha_call_service",
                    "args": {
                        "domain": "light",
                        "service": "turn_on",
                        "service_data": {"entity_id": "light.living_room"},
                    },
                }
            }
        )["decision"]
        == "allow"
    )
    assert (
        evaluate_event(
            {
                "toolCall": {
                    "name": "ha_call_service",
                    "args": {
                        "domain": "cover",
                        "service": "open_cover",
                        "service_data": {"entity_id": "cover.living_room_blind"},
                    },
                }
            }
        )["decision"]
        == "allow"
    )

    # Admin opt-in allows Tier-3 calls
    monkeypatch.setenv("AGY_ALLOW_DANGEROUS_HA", "1")
    for case in blocked_cases:
        res = evaluate_event({"toolCall": case})
        assert res["decision"] == "allow", f"Expected allow with opt-in for {case}"


def test_no_personal_data_leaked_in_hai_or_template() -> None:
    forbidden = (
        "bilevits",
        "192.168.1.108",
        "/Users/",
        "grillplats",
        "klolanke",
        "felicia",
        "kaffemaskin",
        "espressomaskin",
    )
    scan_roots = [OPT_DIR / "hai", TEMPLATES_DIR / "ha-admin", HAI_MCP_BIN]
    files: list[Path] = []
    for root in scan_roots:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            files.extend(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    assert files
    for path in files:
        content = path.read_text(encoding="utf-8").lower()
        for needle in forbidden:
            assert needle.lower() not in content, f"Personal token {needle!r} found in {path}"

"""Shared pytest fixtures for ha-agy-agents tests."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import uvicorn

REPO_ROOT = Path(__file__).resolve().parent.parent
OPT_ROOT = REPO_ROOT / "agy_agents" / "rootfs" / "opt" / "agy-agents"
if str(OPT_ROOT) not in sys.path:
    sys.path.insert(0, str(OPT_ROOT))

from app.dedup import DedupCache  # noqa: E402
from app.ha_client import HAClient  # noqa: E402
from app.ingress_api import create_ingress_app  # noqa: E402
from app.remote_control import RemoteControlManager  # noqa: E402
from app.runner import AgentRunner  # noqa: E402
from app.store import AgentStore, AppConfig  # noqa: E402
from app.trigger_api import create_trigger_app  # noqa: E402

FAKE_AGY = REPO_ROOT / "tests" / "fixtures" / "fake_agy.py"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Server {host}:{port} did not become ready within {timeout}s")


@pytest.fixture
def temp_env(tmp_path: Path) -> AppConfig:
    os.chmod(FAKE_AGY, 0o755)
    data_dir = tmp_path / "data"
    ha_dir = tmp_path / "homeassistant"
    media_dir = tmp_path / "media"
    backup_dir = tmp_path / "backups"
    for d in (data_dir, ha_dir, media_dir, backup_dir):
        d.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        data_dir=data_dir,
        templates_dir=OPT_ROOT / "templates",
        tools_dir=OPT_ROOT / "tools",
        ha_config_dir=ha_dir,
        media_dir=media_dir,
        backup_dir=backup_dir,
        agy_bin=str(FAKE_AGY),
        ingress_host="127.0.0.1",
        ingress_port=find_free_port(),
        trigger_host="127.0.0.1",
        trigger_port=find_free_port(),
        ttyd_host="127.0.0.1",
        ttyd_port=find_free_port(),
        max_concurrent_runs=2,
        default_timeout_seconds=60,
        default_model="",
        ha_api_url="http://127.0.0.1:1/api",
        supervisor_token="",
        ingress_allow_all=False,
        python_bin=sys.executable,
    )


@pytest.fixture
def mock_ha_server() -> Any:
    """Local mock Home Assistant Core REST server capturing POST calls."""
    recorded: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/services":
                body = [
                    {
                        "domain": "notify",
                        "services": {
                            "persistent_notification": {},
                            "mobile_app_phone": {},
                            "security_ops": {},
                        },
                    }
                ]
                import json

                data = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            import json

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            recorded.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": json.loads(raw),
                }
            )
            data = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {"url": f"http://127.0.0.1:{port}/api", "recorded": recorded}
    finally:
        server.shutdown()
        server.server_close()


class RunningUvicorn:
    """Runs a FastAPI app on a real background thread with an ephemeral port."""

    def __init__(self, app: Any, host: str, port: int, ws: str = "none") -> None:
        self.host = host
        self.port = port
        kwargs: dict[str, Any] = {"host": host, "port": port, "log_level": "error"}
        if ws != "none":
            kwargs["ws"] = ws
        self.server = uvicorn.Server(uvicorn.Config(app, **kwargs))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> RunningUvicorn:
        self.thread.start()
        wait_for_port(self.host, self.port)
        return self

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


@pytest.fixture
def dual_servers(temp_env: AppConfig, mock_ha_server: dict[str, Any]) -> Any:
    """Start live Ingress and Trigger uvicorn servers sharing a temp store."""
    cfg = AppConfig(
        **{
            **temp_env.__dict__,
            "ha_api_url": mock_ha_server["url"],
            "supervisor_token": "super-secret-ha-token",
            "ingress_allow_all": True,
        }
    )
    store = AgentStore(cfg)
    store.sync_default_templates()
    token = store.ensure_bearer_token()
    dedup = DedupCache(store)
    ha_client = HAClient(cfg)
    runner = AgentRunner(cfg, store, ha_client)
    rc_manager = RemoteControlManager(
        cfg,
        store,
        auth_sync_lock=runner._auth_sync_lock,
        backoff_base_seconds=0.1,
    )
    runner.set_remote_control_checker(rc_manager.is_running)

    ingress_srv = RunningUvicorn(
        create_ingress_app(cfg, store, dedup, runner, ha_client, remote_control=rc_manager),
        cfg.ingress_host,
        cfg.ingress_port,
        ws="wsproto",
    ).start()
    trigger_srv = RunningUvicorn(
        create_trigger_app(store, dedup, runner),
        cfg.trigger_host,
        cfg.trigger_port,
    ).start()
    try:
        yield {
            "config": cfg,
            "store": store,
            "dedup": dedup,
            "runner": runner,
            "remote_control": rc_manager,
            "token": token,
            "ingress_url": ingress_srv.base_url,
            "trigger_url": trigger_srv.base_url,
            "ha_recorded": mock_ha_server["recorded"],
        }
    finally:
        trigger_srv.stop()
        ingress_srv.stop()

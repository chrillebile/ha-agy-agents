"""Tests for security and camera-vision agent, tool, guard, and plumbing upgrades."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from app.ha_client import HAClient
from app.models import AgentConfig, RunRecord
from app.runner import AgentRunner
from app.security import (
    build_untrusted_prompt,
    sanitize_webhook_payload,
)
from app.store import AgentStore, AppConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "agy_agents" / "rootfs" / "opt" / "agy-agents" / "tools"
UNIFI_CLI = TOOLS_DIR / "unifi_readonly.py"
VT_CLI = TOOLS_DIR / "vt_readonly.py"
HA_CLI = TOOLS_DIR / "ha_readonly.py"
GUARD_CLI = TOOLS_DIR / "pre_tool_guard.py"


def _run_tool(
    script: Path, args: list[str], env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _invoke_guard(payload: dict[str, Any], env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(GUARD_CLI)],
        input=json.dumps(payload),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    return json.loads(proc.stdout)


def test_unifi_bare_hex_mac_network_ids_device_fallback_and_fw_403(tmp_path: Path) -> None:
    api_key = "test-unifi-key"
    fw_status = {"code": 200}

    sites = [{"id": "site-1", "internalReference": "default", "name": "Home"}]
    clients = [
        {
            "id": "client-1",
            "name": "Living Room TV",
            "ipAddress": "192.168.30.50",
            "macAddress": "74:AC:B9:9F:4E:24",
            "networkId": "net-iot",
            "uplinkDeviceId": "dev-ap-1",
        }
    ]
    devices = [
        {
            "id": "dev-ap-1",
            "name": "U6-Pro Hall",
            "model": "U6-Pro",
            "ipAddress": "192.168.10.2",
            "macAddress": "AA:BB:CC:11:22:33",
            "state": "ONLINE",
        }
    ]
    networks = [
        {
            "id": "net-iot",
            "name": "IoT VLAN",
            "vlanId": 30,
            "ipv4Configuration": {"hostIpAddress": "192.168.30.1", "prefixLength": 24},
        },
        {
            "id": "net-mgmt",
            "name": "Mgmt LAN",
            "vlanId": 10,
            "ipv4Configuration": {"hostIpAddress": "192.168.10.1", "prefixLength": 24},
        },
    ]
    # UniFi v1 mapping via zone.networkIds (no zoneId on network object)
    zones = [
        {"id": "zone-iot", "name": "IoT", "networkIds": ["net-iot"]},
        {"id": "zone-internal", "name": "Internal", "networkIds": ["net-mgmt"]},
    ]
    policies = [
        {
            "id": "pol-1",
            "name": "Block IoT",
            "enabled": True,
            "action": {"type": "BLOCK"},
            "source": {"zoneId": "zone-iot"},
            "destination": {"zoneId": "zone-internal"},
            "noisyExtraField": "should-be-dropped",
        }
    ]

    class Handler(BaseHTTPRequestHandler):
        def _json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if self.headers.get("X-API-KEY") != api_key:
                self._json(401, {"error": "unauthorized"})
                return
            prefix = "/proxy/network/integration/v1"
            if parsed.path == f"{prefix}/sites":
                self._json(200, {"data": sites, "totalCount": len(sites)})
            elif parsed.path == f"{prefix}/sites/site-1/clients":
                self._json(200, {"data": clients, "totalCount": len(clients)})
            elif parsed.path == f"{prefix}/sites/site-1/devices":
                self._json(200, {"data": devices, "totalCount": len(devices)})
            elif parsed.path == f"{prefix}/sites/site-1/networks":
                self._json(200, {"data": networks, "totalCount": len(networks)})
            elif parsed.path == f"{prefix}/sites/site-1/firewall/zones":
                if fw_status["code"] != 200:
                    self._json(fw_status["code"], {"error": "forbidden"})
                else:
                    self._json(200, {"data": zones, "totalCount": len(zones)})
            elif parsed.path == f"{prefix}/sites/site-1/firewall/policies":
                if fw_status["code"] != 200:
                    self._json(fw_status["code"], {"error": "forbidden"})
                else:
                    self._json(200, {"data": policies, "totalCount": len(policies)})
            else:
                self._json(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "TMPDIR": str(tmp_path),
            "UNIFI_BASE_URL": f"http://127.0.0.1:{port}/proxy/network/integration/v1",
            "UNIFI_API_KEY": api_key,
            "UNIFI_VERIFY_SSL": "false",
        }

        # Bare-hex MAC matches colon-formatted client record
        r_mac = _run_tool(UNIFI_CLI, ["client", "--mac", "74ACB99F4E24"], env)
        assert r_mac.returncode == 0
        assert json.loads(r_mac.stdout)["client"]["name"] == "Living Room TV"

        # summary --mac resolves client + zone via networkIds + compacted policy
        r_sum_mac = _run_tool(UNIFI_CLI, ["summary", "--mac", "74ACB99F4E24"], env)
        assert r_sum_mac.returncode == 0
        sum_mac = json.loads(r_sum_mac.stdout)
        assert sum_mac["client"]["name"] == "Living Room TV"
        assert sum_mac["firewall_zone"]["id"] == "zone-iot"
        assert sum_mac["firewall_policies"][0]["id"] == "pol-1"
        assert "noisyExtraField" not in sum_mac["firewall_policies"][0]
        assert sum_mac["warnings"] == []

        # summary --ip falls back to MAC when IP is stale
        r_stale = _run_tool(
            UNIFI_CLI,
            ["summary", "--ip", "192.168.30.99", "--mac", "74ACB99F4E24"],
            env,
        )
        assert r_stale.returncode == 0
        assert json.loads(r_stale.stdout)["client"]["name"] == "Living Room TV"

        # Adopted UniFi infrastructure device fallback
        r_infra = _run_tool(UNIFI_CLI, ["summary", "--ip", "192.168.10.2"], env)
        assert r_infra.returncode == 0
        infra = json.loads(r_infra.stdout)
        assert infra["client"] is None
        assert infra["infrastructure_device"]["name"] == "U6-Pro Hall"
        assert infra["network"]["name"] == "Mgmt LAN"
        assert infra["firewall_zone"]["id"] == "zone-internal"

        # Firewall 403 produces partial summary with warnings instead of crashing
        fw_status["code"] = 403
        r_fw403 = _run_tool(UNIFI_CLI, ["summary", "--ip", "192.168.30.50"], env)
        assert r_fw403.returncode == 0
        partial = json.loads(r_fw403.stdout)
        assert partial["client"]["name"] == "Living Room TV"
        assert partial["network"]["name"] == "IoT VLAN"
        assert len(partial["warnings"]) == 2

        # Missing both --ip and --mac exits 2
        r_missing = _run_tool(UNIFI_CLI, ["summary"], env)
        assert r_missing.returncode == 2
    finally:
        server.shutdown()
        server.server_close()


def test_vt_404_429_enrichment_and_rdap_fallback() -> None:
    mode = {"vt": 200}

    class VTHandler(BaseHTTPRequestHandler):
        def _json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if mode["vt"] == 404:
                self._json(404, {"error": {"message": "NotFoundError"}})
                return
            if mode["vt"] == 429:
                self._json(429, {"error": {"message": "QuotaExceededError"}})
                return
            self._json(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 4,
                                "suspicious": 1,
                                "harmless": 10,
                                "undetected": 5,
                            },
                            "reputation": -12,
                            "asn": 64500,
                            "as_owner": "Example Host",
                            "country": "DE",
                            "network": "185.220.101.0/24",
                            "tags": ["tor", "scanner"],
                            "last_analysis_date": 1767000000,
                            "last_analysis_results": {
                                "Fortinet": {"category": "malicious"},
                                "CleanVendor": {"category": "harmless"},
                                "VendorB": {"category": "suspicious"},
                            },
                        }
                    }
                },
            )

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    class RDAPHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "name": "EXAMPLE-NET",
                    "handle": "NET-198-51-100-0-1",
                    "country": "SE",
                    "cidr0_cidrs": [{"v4prefix": "185.220.101.0", "length": 24}],
                    "entities": [
                        {
                            "vcardArray": [
                                "vcard",
                                [["fn", {}, "text", "Example Hosting AB"]],
                            ]
                        }
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/rdap+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    vt_srv = HTTPServer(("127.0.0.1", 0), VTHandler)
    rdap_srv = HTTPServer(("127.0.0.1", 0), RDAPHandler)
    vt_thread = threading.Thread(target=vt_srv.serve_forever, daemon=True)
    rdap_thread = threading.Thread(target=rdap_srv.serve_forever, daemon=True)
    vt_thread.start()
    rdap_thread.start()
    try:
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "VT_BASE_URL": f"http://127.0.0.1:{vt_srv.server_address[1]}/api/v3",
            "VT_RDAP_BASE_URL": f"http://127.0.0.1:{rdap_srv.server_address[1]}",
            "VT_ENABLE_PTR": "false",
        }

        # Enriched 200 response
        r_ok = _run_tool(VT_CLI, ["ip", "185.220.101.42"], {**base_env, "VT_API_KEY": "k"})
        assert r_ok.returncode == 0
        ok = json.loads(r_ok.stdout)
        assert ok["found"] is True
        assert ok["network"] == "185.220.101.0/24"
        assert ok["tags"] == ["tor", "scanner"]
        assert ok["flagged_by"] == ["Fortinet (malicious)", "VendorB (suspicious)"]

        # 404 returns structured JSON with exit 0 + RDAP intel
        mode["vt"] = 404
        r_404 = _run_tool(VT_CLI, ["ip", "185.220.101.42"], {**base_env, "VT_API_KEY": "k"})
        assert r_404.returncode == 0
        not_found = json.loads(r_404.stdout)
        assert not_found["available"] is True
        assert not_found["found"] is False
        assert not_found["ip_intel"]["org"] == "Example Hosting AB"
        assert not_found["ip_intel"]["cidr"] == "185.220.101.0/24"

        # 429 returns structured JSON with exit 0 + rate_limited
        mode["vt"] = 429
        r_429 = _run_tool(VT_CLI, ["ip", "185.220.101.42"], {**base_env, "VT_API_KEY": "k"})
        assert r_429.returncode == 0
        limited = json.loads(r_429.stdout)
        assert limited["available"] is False
        assert limited["rate_limited"] is True
        assert limited["ip_intel"]["country"] == "SE"

        # No API key still enriches with RDAP fallback
        r_nokey = _run_tool(VT_CLI, ["ip", "185.220.101.42"], base_env)
        assert r_nokey.returncode == 0
        nokey = json.loads(r_nokey.stdout)
        assert nokey["available"] is False
        assert nokey["ip_intel"]["org"] == "Example Hosting AB"
    finally:
        vt_srv.shutdown()
        vt_srv.server_close()
        rdap_srv.shutdown()
        rdap_srv.server_close()


def test_ha_readonly_media_snapshot_context_history_and_states(tmp_path: Path) -> None:
    media_dir = tmp_path / "media"
    extra_dir = tmp_path / "share_snaps"
    secret_dir = tmp_path / "homeassistant"
    ws_dir = tmp_path / "workspace"
    for d in (media_dir, extra_dir, secret_dir, ws_dir):
        d.mkdir(parents=True, exist_ok=True)

    older = media_dir / "old.jpg"
    older.write_bytes(b"old-jpg")
    os.utime(older, (1700000000, 1700000000))
    newer = extra_dir / "new.mp4"
    newer.write_bytes(b"new-mp4")
    os.utime(newer, (1700000100, 1700000100))
    (media_dir / "ignore.txt").write_text("nope", encoding="utf-8")
    outside_img = secret_dir / "escape.jpg"
    outside_img.write_bytes(b"secret")
    os.symlink(str(outside_img), str(media_dir / "escape_link.jpg"))

    class HAHandler(BaseHTTPRequestHandler):
        def _json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/states":
                self._json(
                    200,
                    [
                        {
                            "entity_id": "person.alex",
                            "state": "home",
                            "last_changed": "2026-12-29T08:00:00Z",
                            "attributes": {"friendly_name": "Alex"},
                        },
                        {
                            "entity_id": "alarm_control_panel.home",
                            "state": "disarmed",
                            "last_changed": "2026-12-29T07:00:00Z",
                            "attributes": {"friendly_name": "Home Alarm"},
                        },
                        {
                            "entity_id": "sun.sun",
                            "state": "above_horizon",
                            "attributes": {
                                "elevation": 18.5,
                                "next_rising": "2026-12-30T07:00:00Z",
                                "next_setting": "2026-12-29T16:00:00Z",
                            },
                        },
                        {
                            "entity_id": "weather.home",
                            "state": "rainy",
                            "attributes": {
                                "friendly_name": "Home Weather",
                                "temperature": 4,
                                "wind_speed": 12,
                            },
                        },
                        {
                            "entity_id": "camera.front_door",
                            "state": "idle",
                            "attributes": {"friendly_name": "Front Door Camera"},
                        },
                        {
                            "entity_id": "binary_sensor.front_motion",
                            "state": "on",
                            "last_changed": "2026-12-29T09:00:00Z",
                            "attributes": {
                                "friendly_name": "Front Motion",
                                "device_class": "motion",
                            },
                        },
                        {
                            "entity_id": "binary_sensor.back_door",
                            "state": "off",
                            "last_changed": "2026-12-29T06:00:00Z",
                            "attributes": {
                                "friendly_name": "Back Door",
                                "device_class": "door",
                            },
                        },
                    ],
                )
            elif parsed.path.startswith("/api/history/period/"):
                self._json(
                    200,
                    [
                        [
                            {"state": "off", "last_changed": "2026-12-29T08:00:00Z"},
                            {"state": "on", "last_changed": "2026-12-29T09:00:00Z"},
                        ]
                    ],
                )
            elif parsed.path == "/api/camera_proxy/camera.front_door":
                data = b"\xff\xd8\xff\xe0MOCKJPEG"
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._json(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), HAHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HA_API_URL": f"http://127.0.0.1:{server.server_address[1]}/api",
            "SUPERVISOR_TOKEN": "tok-ro",
            "AGY_MEDIA_DIR": str(media_dir),
            "AGY_EXTRA_DIRS": os.pathsep.join([str(extra_dir), str(secret_dir)]),
            "AGY_HA_CONFIG_DIR": str(secret_dir),
            "AGY_DATA_DIR": str(tmp_path / "data"),
            "AGY_AGENT_WORKSPACE": str(ws_dir),
        }

        # media works without SUPERVISOR_TOKEN, newest-first, blocks symlink escape and traversal
        media_env = {k: v for k, v in env.items() if k != "SUPERVISOR_TOKEN"}
        r_media = _run_tool(HA_CLI, ["media", "--limit", "10"], media_env)
        assert r_media.returncode == 0
        media_out = json.loads(r_media.stdout)
        paths = [f["path"] for f in media_out["files"]]
        assert paths == [str(newer.resolve()), str(older.resolve())]
        assert str(secret_dir.resolve()) not in media_out["roots"]

        r_trav = _run_tool(HA_CLI, ["media", "--subdir", "../homeassistant"], media_env)
        assert r_trav.returncode == 1
        assert "escapes" in json.loads(r_trav.stdout)["error"]

        # states --compact --domain --query --limit
        r_states = _run_tool(
            HA_CLI,
            [
                "states",
                "--domain",
                "binary_sensor",
                "--query",
                "front",
                "--compact",
                "--limit",
                "1",
            ],
            env,
        )
        assert r_states.returncode == 0
        st = json.loads(r_states.stdout)
        assert len(st) == 1
        assert st[0]["entity_id"] == "binary_sensor.front_motion"
        assert "attributes" not in st[0]

        # context
        r_ctx = _run_tool(HA_CLI, ["context"], env)
        assert r_ctx.returncode == 0
        ctx = json.loads(r_ctx.stdout)
        assert ctx["people"][0]["state"] == "home"
        assert ctx["alarms"][0]["state"] == "disarmed"
        assert ctx["sun"]["state"] == "above_horizon"
        assert ctx["weather"][0]["state"] == "rainy"
        assert ctx["cameras"][0]["entity_id"] == "camera.front_door"
        assert ctx["active_sensors"][0]["entity_id"] == "binary_sensor.front_motion"

        # history
        r_hist = _run_tool(HA_CLI, ["history", "binary_sensor.front_motion", "--hours", "2"], env)
        assert r_hist.returncode == 0
        hist = json.loads(r_hist.stdout)
        assert len(hist["transitions"]) == 2

        # snapshot
        r_snap = _run_tool(HA_CLI, ["snapshot", "camera.front_door"], env)
        assert r_snap.returncode == 0
        snap = json.loads(r_snap.stdout)
        snap_path = Path(snap["path"])
        assert snap_path.is_file()
        assert snap_path.parent == ws_dir / ".snapshots"
        assert snap_path.read_bytes().startswith(b"\xff\xd8\xff\xe0")

        # reject non-camera entity_id
        r_bad_snap = _run_tool(HA_CLI, ["snapshot", "light.kitchen"], env)
        assert r_bad_snap.returncode == 1
    finally:
        server.shutdown()
        server.server_close()


def test_guard_ha_readonly_extra_dirs_and_list_tools(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    media = tmp_path / "media"
    extra = tmp_path / "share_snaps"
    ha_dir = tmp_path / "homeassistant"
    data_dir = tmp_path / "data"
    for d in (ws, media, extra, ha_dir, data_dir / "agents"):
        d.mkdir(parents=True, exist_ok=True)
    snap = extra / "frame.jpg"
    snap.write_bytes(b"jpg")

    ro_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "AGY_TRUST_TIER": "ha-readonly",
        "AGY_AGENT_WORKSPACE": str(ws),
        "AGY_TOOLS_DIR": str(TOOLS_DIR),
        "AGY_DATA_DIR": str(data_dir),
        "AGY_HA_CONFIG_DIR": str(ha_dir),
        "AGY_MEDIA_DIR": str(media),
        "AGY_BACKUP_DIR": str(data_dir / "backups"),
        "AGY_EXTRA_DIRS": os.pathsep.join([str(extra), str(ha_dir), str(data_dir)]),
    }

    assert (
        _invoke_guard({"toolCall": {"name": "read_file", "args": {"Path": str(snap)}}}, ro_env)[
            "decision"
        ]
        == "allow"
    )
    assert (
        _invoke_guard(
            {"toolCall": {"name": "list_dir", "args": {"DirectoryPath": str(media)}}}, ro_env
        )["decision"]
        == "allow"
    )
    assert (
        _invoke_guard(
            {"toolCall": {"name": "list_dir", "args": {"DirectoryPath": str(extra)}}}, ro_env
        )["decision"]
        == "allow"
    )
    assert (
        _invoke_guard(
            {"toolCall": {"name": "list_dir", "args": {"DirectoryPath": str(ha_dir)}}}, ro_env
        )["decision"]
        == "deny"
    )
    assert (
        _invoke_guard(
            {"toolCall": {"name": "read_file", "args": {"Path": str(ha_dir / "secrets.yaml")}}},
            ro_env,
        )["decision"]
        == "deny"
    )
    assert (
        _invoke_guard(
            {"toolCall": {"name": "list_dir", "args": {"DirectoryPath": str(data_dir / "agents")}}},
            ro_env,
        )["decision"]
        == "deny"
    )

    # restricted tier still denies list_dir
    r_env = {**ro_env, "AGY_TRUST_TIER": "restricted"}
    assert (
        _invoke_guard(
            {"toolCall": {"name": "list_dir", "args": {"DirectoryPath": str(ws)}}}, r_env
        )["decision"]
        == "deny"
    )


def test_sanitizer_prompt_cleanup_and_notification_formatting(
    temp_env: AppConfig, tmp_path: Path
) -> None:
    raw = {
        "inner_alert_signature": "ET SCAN Nmap",
        "inner_alert_category": "Attempted Information Leak",
        "inner_alert_action": "blocked",
        "app_proto": "TCP",
        "hostname": "laptop-1",
        "domain": "bad.example",
        "camera_entity_id": "camera.front_door",
        "media_path": "/media/front/snap.jpg",
    }
    san = sanitize_webhook_payload(raw)
    assert san["signature"] == "ET SCAN Nmap"
    assert san["category"] == "Attempted Information Leak"
    assert san["action"] == "blocked"
    assert san["protocol"] == "TCP"
    assert san["hostname"] == "laptop-1"
    assert san["domain"] == "bad.example"
    assert san["camera_entity_id"] == "camera.front_door"
    assert san["media_path"] == "/media/front/snap.jpg"

    cam_agent = AgentConfig(id="cam", name="Camera Vision", trust_tier="ha-readonly")
    cam_prompt = build_untrusted_prompt(san, agent=cam_agent)
    assert "permitted media directories" in cam_prompt
    sec_prompt = build_untrusted_prompt(san)
    assert "webhook security alert" in sec_prompt

    # Notification formatter includes Camera, Subjects, and Media
    run = RunRecord(
        id="r1",
        agent_id="cam",
        trigger_type="webhook",
        status="SUCCESS",
        created_at="2026-12-29T10:00:00Z",
        structured_output={
            "severity": "medium",
            "camera": "camera.front_door",
            "subjects": ["person", "package"],
            "media_analyzed": "front_20261229.jpg",
            "summary": "Courier placed a package by the door.",
            "recommended_action": "Check porch when convenient.",
        },
    )
    sev, title, msg = HAClient.format_verdict_notification(cam_agent, run)
    assert sev == "medium"
    assert title == "[MEDIUM] Camera Vision"
    assert "Camera: camera.front_door" in msg
    assert "Subjects: person, package" in msg
    assert "Media: front_20261229.jpg" in msg

    # Ephemeral cleanup removes workspace/.snapshots
    store = AgentStore(temp_env)
    store.create_agent(cam_agent, prompt="cam")
    home_dir = tmp_path / "home"
    tmp_dir = tmp_path / "tmp"
    ws_dir = tmp_path / "ws"
    snap_dir = ws_dir / ".snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    (snap_dir / "shot.jpg").write_bytes(b"jpg")
    AgentRunner._cleanup_ephemeral(home_dir, tmp_dir, workspace_dir=ws_dir)
    assert not snap_dir.exists()


@pytest.mark.parametrize("template_id", ["security", "camera-vision"])
def test_upgraded_templates_load_cleanly(temp_env: AppConfig, template_id: str) -> None:
    store = AgentStore(temp_env)
    tpl = store.get_template(template_id)
    assert tpl.json_schema is not None
    if template_id == "camera-vision":
        assert "camera" in tpl.json_schema["properties"]
        assert "media_analyzed" in tpl.json_schema["properties"]
        assert "camera_entity_id" in (tpl.config.sample_payload or {})
    else:
        assert "severity" in tpl.json_schema["required"]

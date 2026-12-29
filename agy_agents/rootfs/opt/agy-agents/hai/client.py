"""Zero-dependency Home Assistant REST + WebSocket API client (`hai`)."""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import json
import os
import re
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from typing import Any

from .config import HAConfig, load_config
from .safety import enforce_service_safety, save_backup


class HAAPIError(RuntimeError):
    """Raised when Home Assistant returns an HTTP or WebSocket error."""


class _WebSocketSession:
    """Lightweight RFC 6455 WebSocket client for Home Assistant REST/Supervisor WS proxies."""

    def __init__(self, config: HAConfig, timeout: float = 15.0) -> None:
        self.config = config
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._buffer = bytearray()
        self._msg_id = 0
        self.ha_version: str | None = None

    def __enter__(self) -> _WebSocketSession:
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if self.config.verify_ssl:
            if os.path.isfile("/etc/ssl/cert.pem"):
                ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
            env_ca = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
            if env_ca and os.path.isfile(env_ca):
                ctx.load_verify_locations(cafile=env_ca)
            return ctx
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _open_raw_socket(self, host: str, port: int) -> socket.socket:
        proxy_url = (
            os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY")
            or os.environ.get("http_proxy")
        )
        if not proxy_url:
            return socket.create_connection((host, port), timeout=self.timeout)

        p = urllib.parse.urlparse(proxy_url)
        proxy_host = p.hostname or "127.0.0.1"
        proxy_port = p.port or 8080
        sock = socket.create_connection((proxy_host, proxy_port), timeout=self.timeout)
        connect_req = (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Proxy-Connection: Keep-Alive\r\n\r\n"
        )
        sock.sendall(connect_req.encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise HAAPIError("Proxy closed connection during CONNECT tunnel setup.")
            buf.extend(chunk)
        status_line = bytes(buf.splitlines()[0]).decode("latin1", errors="replace")
        if " 200 " not in status_line:
            sock.close()
            raise HAAPIError(f"Proxy CONNECT failed: {status_line}")
        return sock

    def connect(self) -> None:
        ws_urls = [self.config.ws_url]
        if self.config.fallback_ws_url and self.config.fallback_ws_url not in ws_urls:
            ws_urls.append(self.config.fallback_ws_url)

        last_err: Exception | None = None
        for ws_url in ws_urls:
            try:
                self._connect_to(ws_url)
                return
            except (HAAPIError, OSError) as exc:
                self.close()
                self._buffer.clear()
                last_err = exc
        raise last_err or HAAPIError("Unable to establish WebSocket connection to Home Assistant.")

    def _connect_to(self, ws_url: str) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        is_tls = parsed.scheme == "wss"
        host = parsed.hostname or "localhost"
        port = parsed.port or (443 if is_tls else 80)
        path = parsed.path or "/api/websocket"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        raw_sock = self._open_raw_socket(host, port)
        if is_tls:
            self._sock = self._ssl_context().wrap_socket(raw_sock, server_hostname=host)
        else:
            self._sock = raw_sock

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_header = f"{host}:{port}" if parsed.port else host
        # Include Authorization header for Supervisor `/core/websocket` proxy authentication.
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Authorization: Bearer {self.config.token}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self._sock.sendall(handshake.encode("ascii"))

        header_end = -1
        while header_end == -1:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise HAAPIError("Connection closed during WebSocket HTTP upgrade.")
            self._buffer.extend(chunk)
            header_end = self._buffer.find(b"\r\n\r\n")

        header_bytes = bytes(self._buffer[:header_end])
        del self._buffer[: header_end + 4]
        status_line = header_bytes.splitlines()[0].decode("latin1", errors="replace")
        if " 101 " not in status_line:
            raise HAAPIError(f"WebSocket handshake failed on {ws_url}: {status_line}")

        greeting = self._recv_json()
        if greeting.get("type") != "auth_required":
            raise HAAPIError(f"Unexpected initial WebSocket message: {greeting}")
        self.ha_version = greeting.get("ha_version")

        self._send_json({"type": "auth", "access_token": self.config.token})

        auth_resp = self._recv_json()
        if auth_resp.get("type") != "auth_ok":
            raise HAAPIError(f"WebSocket authentication failed: {auth_resp}")

    def close(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None

    def _require_sock(self) -> socket.socket:
        if self._sock is None:
            raise HAAPIError("WebSocket socket is not connected.")
        return self._sock

    def _recv_exact(self, n: int) -> bytes:
        sock = self._require_sock()
        while len(self._buffer) < n:
            chunk = sock.recv(max(4096, n - len(self._buffer)))
            if not chunk:
                raise HAAPIError("WebSocket connection closed unexpectedly by Home Assistant.")
            self._buffer.extend(chunk)
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        sock = self._require_sock()
        first_byte = 0x80 | (opcode & 0x0F)
        mask_key = os.urandom(4)
        length = len(payload)

        header = bytearray([first_byte])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))

        header.extend(mask_key)
        masked = bytearray(length)
        for i, b in enumerate(payload):
            masked[i] = b ^ mask_key[i & 3]

        sock.sendall(header + masked)

    def _recv_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F

            if length == 126:
                (length,) = struct.unpack("!H", self._recv_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._recv_exact(8))

            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                unmasked = bytearray(length)
                for i, b in enumerate(payload):
                    unmasked[i] = b ^ mask_key[i & 3]
                payload = bytes(unmasked)

            if opcode == 0x8:
                raise HAAPIError("WebSocket closed by server.")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")

    def _send_json(self, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_frame(0x1, raw)

    def _recv_json(self) -> dict[str, Any]:
        return json.loads(self._recv_message())

    def command(self, msg_type: str, **kwargs: Any) -> Any:
        self._msg_id += 1
        req_id = self._msg_id
        payload: dict[str, Any] = {"id": req_id, "type": msg_type}
        payload.update(kwargs)
        self._send_json(payload)

        while True:
            resp = self._recv_json()
            if resp.get("id") == req_id:
                if not resp.get("success", False):
                    err = resp.get("error") or {}
                    raise HAAPIError(
                        f"WebSocket command '{msg_type}' failed "
                        f"[{err.get('code')}]: {err.get('message')}"
                    )
                return resp.get("result")


class HAClient:
    """High-level client for Home Assistant REST and WebSocket APIs."""

    def __init__(self, config: HAConfig | None = None, timeout: float = 15.0) -> None:
        self.config = config or load_config()
        self.timeout = timeout
        self.active_base_url: str = self.config.base_url

    def _ssl_context_for(self, base_url: str) -> ssl.SSLContext | None:
        if not base_url.startswith("https://"):
            return None
        ctx = ssl.create_default_context()
        if self.config.verify_ssl:
            if os.path.isfile("/etc/ssl/cert.pem"):
                ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
            env_ca = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
            if env_ca and os.path.isfile(env_ca):
                ctx.load_verify_locations(cafile=env_ca)
            return ctx
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def rest(
        self,
        method: str,
        path: str,
        body: Any | None = None,
        query: dict[str, str] | None = None,
        expect_json: bool = True,
    ) -> Any:
        """Perform an authenticated HTTP REST API call against Home Assistant."""
        if not path.startswith("/"):
            path = f"/{path}"

        candidate_bases = [self.active_base_url]
        for base in (self.config.base_url, self.config.fallback_base_url):
            if base and base not in candidate_bases:
                candidate_bases.append(base)

        headers = {
            "Authorization": f"Bearer {self.config.token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        data_bytes: bytes | None = None
        if body is not None:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")

        last_err: Exception | None = None
        for idx, base in enumerate(candidate_bases):
            url = f"{base}{path}"
            if query:
                qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
                if qs:
                    url = f"{url}?{qs}"
            req = urllib.request.Request(
                url=url, data=data_bytes, headers=headers, method=method.upper()
            )
            try:
                with urllib.request.urlopen(
                    req, timeout=self.timeout, context=self._ssl_context_for(base)
                ) as resp:
                    self.active_base_url = base
                    raw = resp.read().decode("utf-8", errors="replace")
                    if not expect_json:
                        return raw
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as e:
                err_body = ""
                with contextlib.suppress(Exception):
                    err_body = e.read().decode("utf-8", errors="replace")
                err = HAAPIError(
                    f"HTTP {e.code} on {method.upper()} {path} ({base}): {err_body or e.reason}"
                )
                if e.code in {502, 503, 504, 520, 521, 522, 523, 524, 530} and idx + 1 < len(
                    candidate_bases
                ):
                    last_err = err
                    continue
                raise err from e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                reason = getattr(e, "reason", str(e))
                last_err = HAAPIError(f"Connection failed for {url}: {reason}")
                if idx + 1 < len(candidate_bases):
                    continue
                raise last_err from e

        raise last_err or HAAPIError("REST request failed against all configured endpoints.")

    def ws_command(self, msg_type: str, **kwargs: Any) -> Any:
        """Execute a single WebSocket command and return its result."""
        with _WebSocketSession(self.config, timeout=self.timeout) as ws:
            return ws.command(msg_type, **kwargs)

    def ws_batch(self, commands: list[tuple[str, dict[str, Any]]]) -> list[Any]:
        """Execute multiple WebSocket commands over a single session."""
        results: list[Any] = []
        with _WebSocketSession(self.config, timeout=self.timeout) as ws:
            for msg_type, kwargs in commands:
                results.append(ws.command(msg_type, **kwargs))
        return results

    # ------------------------------------------------------------------
    # Status & Config
    # ------------------------------------------------------------------

    def get_status(self) -> dict[str, Any]:
        """Return API status, core config, and credential source."""
        api_ping = self.rest("GET", "/api/")
        core_cfg = self.rest("GET", "/api/config")
        return {
            "message": api_ping.get("message", "OK"),
            "version": core_cfg.get("version"),
            "location_name": core_cfg.get("location_name"),
            "time_zone": core_cfg.get("time_zone"),
            "state": core_cfg.get("state"),
            "unit_system": core_cfg.get("unit_system"),
            "components_count": len(core_cfg.get("components", [])),
            "ha_url": self.config.base_url,
            "fallback_url": self.config.fallback_base_url,
            "active_url": self.active_base_url,
            "credential_source": self.config.source,
        }

    def check_config(self) -> dict[str, Any]:
        """Run Home Assistant configuration check."""
        return self.rest("POST", "/api/config/core/check_config")

    # ------------------------------------------------------------------
    # States & Search
    # ------------------------------------------------------------------

    def get_states(self) -> list[dict[str, Any]]:
        """Fetch all entity states."""
        return self.rest("GET", "/api/states")

    def get_state(self, entity_id: str) -> dict[str, Any]:
        """Fetch state and attributes for a single entity_id."""
        return self.rest("GET", f"/api/states/{urllib.parse.quote(entity_id)}")

    def search_entities(
        self,
        query: str | None = None,
        domain: str | None = None,
        state: str | None = None,
        area: str | None = None,
        device_class: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Search entities across domain, friendly name, state, device_class, and area."""
        states = self.get_states()
        area_lookup = self._build_entity_area_lookup() if area else {}

        pattern = re.compile(query, re.IGNORECASE) if query else None
        area_pat = re.compile(area, re.IGNORECASE) if area else None
        matched: list[dict[str, Any]] = []

        for item in states:
            eid = item.get("entity_id", "")
            ent_domain = eid.split(".", 1)[0] if "." in eid else ""
            attrs = item.get("attributes") or {}
            friendly = str(attrs.get("friendly_name", ""))
            ent_state = str(item.get("state", ""))
            ent_dclass = str(attrs.get("device_class", ""))

            if domain and ent_domain.lower() != domain.lower():
                continue
            if state and ent_state.lower() != state.lower():
                continue
            if device_class and ent_dclass.lower() != device_class.lower():
                continue
            if area_pat and not area_pat.search(area_lookup.get(eid, "")):
                continue
            if pattern and not (pattern.search(eid) or pattern.search(friendly)):
                continue

            entry: dict[str, Any] = {
                "entity_id": eid,
                "state": ent_state,
                "friendly_name": friendly,
                "last_changed": item.get("last_changed"),
            }
            if ent_dclass:
                entry["device_class"] = ent_dclass
            if "unit_of_measurement" in attrs:
                entry["unit"] = attrs["unit_of_measurement"]
            if eid in area_lookup:
                entry["area"] = area_lookup[eid]
            matched.append(entry)
            if len(matched) >= limit:
                break

        return matched

    def _build_entity_area_lookup(self) -> dict[str, str]:
        """Map entity_id -> area_name using WebSocket registries."""
        try:
            areas, devices, entities = self.ws_batch(
                [
                    ("config/area_registry/list", {}),
                    ("config/device_registry/list", {}),
                    ("config/entity_registry/list", {}),
                ]
            )
            area_names = {a["area_id"]: a.get("name", a["area_id"]) for a in (areas or [])}
            device_areas = {
                d["id"]: area_names.get(d.get("area_id"), "")
                for d in (devices or [])
                if d.get("area_id")
            }
            lookup: dict[str, str] = {}
            for e in entities or []:
                eid = e.get("entity_id")
                aid = e.get("area_id")
                did = e.get("device_id")
                if eid:
                    if aid and aid in area_names:
                        lookup[eid] = area_names[aid]
                    elif did and did in device_areas:
                        lookup[eid] = device_areas[did]
            return lookup
        except Exception:  # noqa: BLE001
            return {}

    # ------------------------------------------------------------------
    # Service Calls & Templates
    # ------------------------------------------------------------------

    def call_service(
        self,
        domain: str,
        service: str,
        service_data: dict[str, Any] | None = None,
        return_response: bool = False,
        confirm: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Call a Home Assistant service with Tier-3 safety enforcement."""
        payload = dict(service_data or {})
        tier = enforce_service_safety(domain, service, payload, confirm=confirm)

        if dry_run:
            return {
                "dry_run": True,
                "safety_tier": tier,
                "service": f"{domain}.{service}",
                "service_data": payload,
            }

        query = {"return_response": "true"} if return_response else None
        result = self.rest("POST", f"/api/services/{domain}/{service}", body=payload, query=query)
        return {
            "success": True,
            "safety_tier": tier,
            "service": f"{domain}.{service}",
            "changed_states": result,
        }

    def eval_template(self, template: str) -> str:
        """Render a Jinja2 template string against live Home Assistant state."""
        res = self.rest("POST", "/api/template", body={"template": template}, expect_json=False)
        return str(res)

    # ------------------------------------------------------------------
    # UI/API Automations, Scripts & Scenes
    # ------------------------------------------------------------------

    def resolve_config_id(self, domain: str, identifier: str) -> str:
        """Resolve an entity_id or config ID to its internal UI/API config ID."""
        if identifier.startswith(f"{domain}."):
            st = self.get_state(identifier)
            attrs = st.get("attributes") or {}
            cfg_id = attrs.get("id")
            if cfg_id:
                return str(cfg_id)
            if domain == "script":
                return identifier.split(".", 1)[1]
            raise HAAPIError(
                f"Entity '{identifier}' does not expose an internal config 'id' attribute."
            )
        return identifier

    def list_automations(self, domain: str = "automation") -> list[dict[str, Any]]:
        """List automations, scripts, or scenes with entity_id, config_id, and state."""
        states = self.get_states()
        items: list[dict[str, Any]] = []
        prefix = f"{domain}."
        for st in states:
            eid = st.get("entity_id", "")
            if not eid.startswith(prefix):
                continue
            attrs = st.get("attributes") or {}
            items.append(
                {
                    "entity_id": eid,
                    "config_id": attrs.get("id")
                    or (eid.split(".", 1)[1] if domain == "script" else None),
                    "friendly_name": attrs.get("friendly_name", eid),
                    "state": st.get("state"),
                    "last_triggered": attrs.get("last_triggered"),
                    "mode": attrs.get("mode"),
                }
            )
        return items

    def get_item_config(self, domain: str, identifier: str) -> dict[str, Any]:
        """Fetch the UI/API JSON configuration for an automation, script, or scene."""
        if domain not in {"automation", "script", "scene"}:
            raise ValueError("domain must be one of: automation, script, scene")
        cfg_id = self.resolve_config_id(domain, identifier)
        return self.rest("GET", f"/api/config/{domain}/config/{urllib.parse.quote(cfg_id)}")

    def save_item_config(
        self,
        domain: str,
        identifier: str,
        config_payload: Any,
        reload_after: bool = True,
    ) -> dict[str, Any]:
        """Backup existing config, save updated UI/API JSON config, and reload domain."""
        if domain not in {"automation", "script", "scene"}:
            raise ValueError("domain must be one of: automation, script, scene")
        if isinstance(config_payload, str):
            config_payload = json.loads(config_payload)
        cfg_id = self.resolve_config_id(domain, identifier)

        backup_path: str | None = None
        with contextlib.suppress(HAAPIError):
            existing = self.rest("GET", f"/api/config/{domain}/config/{urllib.parse.quote(cfg_id)}")
            if existing:
                backup_path = str(save_backup(domain, cfg_id, existing))

        resp = self.rest(
            "POST",
            f"/api/config/{domain}/config/{urllib.parse.quote(cfg_id)}",
            body=config_payload,
        )
        if reload_after:
            with contextlib.suppress(HAAPIError):
                self.rest("POST", f"/api/services/{domain}/reload", body={})

        return {
            "success": True,
            "domain": domain,
            "config_id": cfg_id,
            "backup_path": backup_path,
            "response": resp,
        }

    def delete_item_config(
        self,
        domain: str,
        identifier: str,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Backup and delete an automation, script, or scene via the UI/API endpoint."""
        if not confirm:
            raise HAAPIError(
                f"Deleting {domain} '{identifier}' is a destructive Tier 3 action. "
                "Ask the user for confirmation and re-run with confirm=True."
            )
        cfg_id = self.resolve_config_id(domain, identifier)
        existing = self.rest("GET", f"/api/config/{domain}/config/{urllib.parse.quote(cfg_id)}")
        backup_path = str(save_backup(f"{domain}_deleted", cfg_id, existing))
        resp = self.rest("DELETE", f"/api/config/{domain}/config/{urllib.parse.quote(cfg_id)}")
        return {
            "success": True,
            "deleted_config_id": cfg_id,
            "backup_path": backup_path,
            "response": resp,
        }

    # ------------------------------------------------------------------
    # Execution Traces, History, Logs & Lovelace Dashboards
    # ------------------------------------------------------------------

    def list_traces(
        self, domain: str = "automation", item_id: str | None = None
    ) -> list[dict[str, Any]]:
        """List recent automation or script execution traces via WebSocket."""
        kwargs: dict[str, Any] = {"domain": domain}
        if item_id:
            kwargs["item_id"] = self.resolve_config_id(domain, item_id)
        return self.ws_command("trace/list", **kwargs) or []

    def get_trace(self, domain: str, item_id: str, run_id: str) -> dict[str, Any]:
        """Get full step-by-step execution trace details via WebSocket."""
        cfg_id = self.resolve_config_id(domain, item_id)
        return self.ws_command("trace/get", domain=domain, item_id=cfg_id, run_id=run_id)

    def get_history(
        self,
        entity_ids: str | list[str],
        hours: float = 24.0,
        minimal_response: bool = True,
    ) -> Any:
        """Fetch entity state history over the last N hours."""
        filter_ids = ",".join(entity_ids) if isinstance(entity_ids, list) else entity_ids
        start = (dt.datetime.now(dt.UTC) - dt.timedelta(hours=hours)).isoformat()
        query: dict[str, str] = {"filter_entity_id": filter_ids}
        if minimal_response:
            query["minimal_response"] = "true"
        return self.rest("GET", f"/api/history/period/{urllib.parse.quote(start)}", query=query)

    def get_system_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        """Fetch structured system error/warning logs via WebSocket or error_log fallback."""
        try:
            logs = self.ws_command("system_log/list") or []
            return logs[:limit]
        except Exception:  # noqa: BLE001
            raw_text = self.rest("GET", "/api/error_log", expect_json=False)
            return [{"raw_error_log": raw_text[-8000:]}]

    def list_dashboards(self) -> list[dict[str, Any]]:
        """List Lovelace dashboards via WebSocket."""
        return self.ws_command("lovelace/dashboards/list") or []

    def get_dashboard_config(self, url_path: str | None = None) -> dict[str, Any]:
        """Get Lovelace dashboard configuration."""
        kwargs: dict[str, Any] = {}
        if url_path:
            kwargs["url_path"] = url_path
        return self.ws_command("lovelace/config", **kwargs)

    def save_dashboard_config(
        self,
        config_payload: dict[str, Any],
        url_path: str | None = None,
    ) -> dict[str, Any]:
        """Backup current Lovelace dashboard config and save new config."""
        dash_id = url_path or "default"
        backup_path: str | None = None
        with contextlib.suppress(Exception):
            current = self.get_dashboard_config(url_path=url_path)
            backup_path = str(save_backup("lovelace", dash_id, current))

        kwargs: dict[str, Any] = {"config": config_payload}
        if url_path:
            kwargs["url_path"] = url_path
        self.ws_command("lovelace/config/save", **kwargs)
        return {
            "success": True,
            "dashboard": dash_id,
            "backup_path": backup_path,
        }

    # ------------------------------------------------------------------
    # Registry, Assist/MCP Exposure & Setup Engineering Audits
    # ------------------------------------------------------------------

    def get_entity_registry_entry(self, entity_id: str) -> dict[str, Any]:
        """Get a single entity's registry metadata."""
        return self.ws_command("config/entity_registry/get", entity_id=entity_id)

    def update_entity_registry(self, entity_id: str, **updates: Any) -> dict[str, Any]:
        """Backup and update an entity registry entry."""
        backup_path: str | None = None
        with contextlib.suppress(Exception):
            existing = self.get_entity_registry_entry(entity_id)
            backup_path = str(save_backup("entity_registry", entity_id, existing))

        res = self.ws_command("config/entity_registry/update", entity_id=entity_id, **updates)
        return {
            "success": True,
            "entity_id": entity_id,
            "backup_path": backup_path,
            "entity_entry": res.get("entity_entry", res) if isinstance(res, dict) else res,
        }

    def list_exposed_entities(self) -> dict[str, Any]:
        """List explicit entity exposure settings for Assist / built-in MCP."""
        return self.ws_command("homeassistant/expose_entity/list") or {}

    def set_entity_exposure(
        self,
        entity_ids: list[str],
        should_expose: bool,
        assistants: list[str] | None = None,
    ) -> dict[str, Any]:
        """Expose or unexpose entities to Home Assistant Assist / built-in MCP."""
        target_assistants = assistants or ["conversation"]
        self.ws_command(
            "homeassistant/expose_entity",
            assistants=target_assistants,
            entity_ids=entity_ids,
            should_expose=should_expose,
        )
        return {
            "success": True,
            "assistants": target_assistants,
            "should_expose": should_expose,
            "entity_ids": entity_ids,
        }

    def audit_setup(self) -> dict[str, Any]:
        """Audit entity bloat, unavailable devices by integration, and Assist exposure."""
        areas, devices, entities = self.ws_batch(
            [
                ("config/area_registry/list", {}),
                ("config/device_registry/list", {}),
                ("config/entity_registry/list", {}),
            ]
        )
        states = self.get_states()
        exposed_cfg: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            exposed_cfg = self.list_exposed_entities().get("exposed_entities", {})

        ent_reg_by_id = {e["entity_id"]: e for e in (entities or []) if "entity_id" in e}
        platform_counts: Counter[str] = Counter()
        domain_by_platform: dict[str, Counter[str]] = defaultdict(Counter)
        disabled_count = 0

        for e in entities or []:
            plat = e.get("platform", "unknown")
            dom = e.get("entity_id", "").split(".", 1)[0]
            if e.get("disabled_by"):
                disabled_count += 1
            else:
                platform_counts[plat] += 1
                domain_by_platform[plat][dom] += 1

        unavail_by_platform: Counter[str] = Counter()
        unavail_samples_by_platform: dict[str, list[str]] = defaultdict(list)
        low_batteries: list[dict[str, Any]] = []

        for s in states:
            eid = s.get("entity_id", "")
            val = s.get("state", "")
            attrs = s.get("attributes") or {}
            reg = ent_reg_by_id.get(eid, {})
            plat = reg.get("platform", "unregistered_or_yaml")

            if val in {"unavailable", "unknown"}:
                unavail_by_platform[plat] += 1
                if len(unavail_samples_by_platform[plat]) < 5:
                    unavail_samples_by_platform[plat].append(f"{eid} ({val})")

            if attrs.get("device_class") == "battery":
                try:
                    bval = float(val)
                except (ValueError, TypeError):
                    continue
                if bval <= 25.0:
                    low_batteries.append(
                        {
                            "entity_id": eid,
                            "friendly_name": attrs.get("friendly_name", eid),
                            "battery_pct": bval,
                        }
                    )

        explicitly_exposed_conversation = [
            eid
            for eid, cfg in exposed_cfg.items()
            if isinstance(cfg, dict) and cfg.get("conversation") is True
        ]

        return {
            "totals": {
                "active_state_entities": len(states),
                "registered_entities": len(entities or []),
                "disabled_entities": disabled_count,
                "devices": len(devices or []),
                "areas": len(areas or []),
                "explicitly_exposed_to_assist_conversation": len(explicitly_exposed_conversation),
            },
            "top_integrations_by_entity_count": [
                {
                    "platform": plat,
                    "active_entities": count,
                    "domains": dict(domain_by_platform[plat].most_common(5)),
                }
                for plat, count in platform_counts.most_common(15)
            ],
            "unavailable_or_unknown_by_integration": [
                {
                    "platform": plat,
                    "count": count,
                    "sample_entities": unavail_samples_by_platform[plat],
                }
                for plat, count in unavail_by_platform.most_common(15)
            ],
            "low_batteries_under_25_pct": sorted(low_batteries, key=lambda x: x["battery_pct"]),
        }

    def cleanup_unavailable_entities(
        self,
        platform: str,
        disable_non_removable: bool = True,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Backup and remove (or disable) unavailable/unknown entities for an integration."""
        entities = self.ws_command("config/entity_registry/list") or []
        states = {s["entity_id"]: s for s in self.get_states() if "entity_id" in s}

        targets = [
            e
            for e in entities
            if e.get("platform") == platform
            and not e.get("disabled_by")
            and states.get(e["entity_id"], {}).get("state") in {"unavailable", "unknown", None}
        ]

        if dry_run or not targets:
            return {
                "dry_run": dry_run,
                "platform": platform,
                "matched_count": len(targets),
                "sample_entities": [e["entity_id"] for e in targets[:20]],
            }

        backup_path = str(
            save_backup(f"entity_registry_{platform}_cleanup", f"{len(targets)}_entities", targets)
        )
        res = self.remove_or_disable_entities(
            [e["entity_id"] for e in targets],
            disable_non_removable=disable_non_removable,
        )
        res["platform"] = platform
        res["backup_path"] = backup_path
        return res

    def remove_or_disable_entities(
        self,
        entity_ids: list[str],
        disable_non_removable: bool = True,
    ) -> dict[str, Any]:
        """Pipeline removal of entity_ids over WebSocket, disabling non-removable ones."""
        removed: list[str] = []
        disabled: list[str] = []
        errors: list[dict[str, str]] = []

        with _WebSocketSession(self.config, timeout=max(self.timeout, 60.0)) as ws:
            chunk_size = 100
            for start in range(0, len(entity_ids), chunk_size):
                chunk = entity_ids[start : start + chunk_size]
                req_map: dict[int, str] = {}
                for eid in chunk:
                    ws._msg_id += 1
                    rid = ws._msg_id
                    req_map[rid] = eid
                    ws._send_json(
                        {"id": rid, "type": "config/entity_registry/remove", "entity_id": eid}
                    )

                pending = set(req_map.keys())
                to_disable: list[str] = []
                while pending:
                    resp = ws._recv_json()
                    rid = resp.get("id")
                    if rid in pending:
                        pending.remove(rid)
                        eid = req_map[rid]
                        if resp.get("success"):
                            removed.append(eid)
                        elif disable_non_removable:
                            to_disable.append(eid)
                        else:
                            err_msg = (resp.get("error") or {}).get("message", "unknown error")
                            errors.append({"entity_id": eid, "error": err_msg})

                for eid in to_disable:
                    try:
                        ws.command(
                            "config/entity_registry/update",
                            entity_id=eid,
                            disabled_by="user",
                        )
                        disabled.append(eid)
                    except HAAPIError as exc:
                        errors.append({"entity_id": eid, "error": str(exc)})

        return {
            "matched_count": len(entity_ids),
            "removed_count": len(removed),
            "disabled_count": len(disabled),
            "errors_count": len(errors),
            "errors": errors[:20],
        }

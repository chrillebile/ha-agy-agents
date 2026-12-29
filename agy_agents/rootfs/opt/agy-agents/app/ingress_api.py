"""Ingress-only Admin API, static SPA host, and ttyd HTTP/WebSocket proxy (port 8099)."""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import http.client
import json
import logging
import uuid
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from wsproto import ConnectionType, WSConnection
from wsproto.events import (
    AcceptConnection,
    BytesMessage,
    CloseConnection,
    Ping,
    Pong,
    RejectConnection,
    TextMessage,
)
from wsproto.events import (
    Request as WSRequest,
)

from app.dedup import DedupCache
from app.ha_client import HAClient
from app.models import (
    AgentCloneRequest,
    AgentCreateRequest,
    AgentUpdateRequest,
    SecretsUpdateRequest,
    TestRunRequest,
    validate_agent_id,
)
from app.remote_control import RemoteControlError, RemoteControlManager
from app.runner import AgentRunner
from app.security import build_untrusted_prompt, sanitize_webhook_payload, summarize_input
from app.store import AgentStore, AppConfig

logger = logging.getLogger("ha_agy_agents.ingress")

SUPERVISOR_INGRESS_IP = "172.30.32.2"
LOCAL_DEV_IPS = frozenset({"127.0.0.1", "::1", "testclient"})
UI_DIR = Path(__file__).resolve().parent / "ui"

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
        "content-length",
        "host",
    }
)


def _is_ingress_ip_allowed(client_host: str | None, config: AppConfig) -> bool:
    if config.ingress_allow_all:
        return True
    if not client_host:
        return False
    normalized = client_host.removeprefix("::ffff:")
    if config.supervisor_token:
        return normalized == SUPERVISOR_INGRESS_IP
    return normalized in LOCAL_DEV_IPS


def _proxy_ttyd_http_sync(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes | None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=15)
    try:
        forward_headers = {
            k: v
            for k, v in headers.items()
            if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "accept-encoding"
        }
        forward_headers["Accept-Encoding"] = "identity"
        conn.request(method, path, body=body, headers=forward_headers)
        resp = conn.getresponse()
        data = resp.read()
        content_encoding = (resp.getheader("Content-Encoding") or "").strip().lower()
        decompressed = False
        if "gzip" in content_encoding and data:
            try:
                data = gzip.decompress(data)
                decompressed = True
            except OSError:
                decompressed = False
        elif "deflate" in content_encoding and data:
            try:
                data = zlib.decompress(data)
                decompressed = True
            except zlib.error:
                decompressed = False
        resp_headers = []
        for k, v in resp.getheaders():
            kl = k.lower()
            if kl == "content-encoding":
                if not decompressed and content_encoding and content_encoding != "identity":
                    resp_headers.append((k, v))
                continue
            if kl in HOP_BY_HOP_HEADERS:
                continue
            resp_headers.append((k, v))
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _build_snippets(
    agent_id: str, trigger_port: int, sample_payload: dict[str, Any] | None
) -> dict[str, str]:
    sample = json.dumps(
        sample_payload
        or {
            "timestamp": "2026-12-28T12:00:00Z",
            "src_ip": "185.220.101.42",
            "src_port": 51422,
            "dst_ip": "192.168.10.25",
            "dst_port": 443,
            "protocol": "TCP",
            "signature": "ET INFO Potential Suspicious TLS",
            "category": "Misc Activity",
            "action": "alert",
        },
        indent=2,
    )
    webhook_url = f"http://<addon-hostname>:{trigger_port}/api/webhooks/{agent_id}"
    run_url = f"http://<addon-hostname>:{trigger_port}/api/agents/{agent_id}/run"
    curl_cmd = (
        f"curl -X POST '{webhook_url}' \\\n"
        f"  -H 'Authorization: Bearer YOUR_BEARER_TOKEN' \\\n"
        f"  -H 'Content-Type: application/json' \\\n"
        f"  -d '{json.dumps(json.loads(sample))}'"
    )
    ha_yaml = (
        f"# configuration.yaml\n"
        f"rest_command:\n"
        f"  agy_{agent_id.replace('-', '_')}:\n"
        f'    url: "{run_url}"\n'
        f"    method: POST\n"
        f"    headers:\n"
        f"      Authorization: !secret agy_agents_bearer\n"
        f"      Content-Type: application/json\n"
        f"    payload: >-\n"
        f'      {{"prompt": "{{{{ prompt }}}}", "async": true}}\n'
    )
    return {
        "webhook_url": webhook_url,
        "run_url": run_url,
        "curl": curl_cmd,
        "ha_yaml": ha_yaml,
    }


def _mask_token(token: str) -> str:
    if len(token) <= 10:
        return "••••••••"
    return f"{token[:6]}••••••••{token[-4:]}"


def create_ingress_app(
    config: AppConfig,
    store: AgentStore,
    dedup: DedupCache,
    runner: AgentRunner,
    ha_client: HAClient,
    remote_control: RemoteControlManager | None = None,
) -> FastAPI:
    """Create the Ingress-only management UI, CRUD API, and ttyd proxy."""
    rc_manager = remote_control or RemoteControlManager(
        config=config,
        store=store,
        auth_sync_lock=runner._auth_sync_lock,
    )
    if remote_control is None:
        runner.set_remote_control_checker(rc_manager.is_running)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await rc_manager.reconcile_startup()
        try:
            yield
        finally:
            await rc_manager.stop_all()

    app = FastAPI(
        title="ha-agy-agents Ingress UI",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.remote_control = rc_manager

    def _enrich_summary(summary: Any) -> dict[str, Any]:
        payload = summary.model_dump(mode="json")
        payload["remote_control_status"] = rc_manager.get_status(summary.config).model_dump(
            mode="json"
        )
        return payload

    def _enrich_detail(detail: Any) -> dict[str, Any]:
        payload = detail.model_dump(mode="json")
        payload["remote_control_status"] = rc_manager.get_status(detail.config).model_dump(
            mode="json"
        )
        return payload

    @app.middleware("http")
    async def enforce_ingress_source(request: Request, call_next: Any) -> Response:
        client_host = request.client.host if request.client else None
        if not _is_ingress_ip_allowed(client_host, config):
            logger.warning(
                "Rejected non-Ingress HTTP request (%s %s) from peer %s",
                request.method,
                request.url.path,
                client_host,
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: Ingress port only accepts Supervisor proxy"},
            )
        return await call_next(request)

    # ------------------------------------------------------------------
    # Agents CRUD & Templates
    # ------------------------------------------------------------------

    @app.get("/api/templates")
    async def list_templates() -> dict[str, Any]:
        templates = [tpl.model_dump(mode="json") for tpl in store.list_templates()]
        return {"templates": templates}

    @app.get("/api/agents")
    async def list_agents() -> dict[str, Any]:
        agents = [_enrich_summary(a) for a in store.list_agents()]
        return {
            "agents": agents,
            "stats": store.get_stats(),
            "remote_control": {
                "active_count": rc_manager.active_count,
                "max_remote_control_agents": config.max_remote_control_agents,
            },
        }

    @app.get("/api/agents/{agent_id}")
    async def get_agent(agent_id: str) -> dict[str, Any]:
        try:
            detail = store.get_agent_detail(agent_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return _enrich_detail(detail)

    @app.post("/api/agents", status_code=201)
    async def create_agent(body: AgentCreateRequest) -> dict[str, Any]:
        try:
            detail = store.create_agent(
                config=body.config,
                template_id=body.template_id,
                prompt=body.prompt,
                mcp_config=body.mcp_config,
                json_schema=body.json_schema,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await rc_manager.sync_agent(detail.config)
        return _enrich_detail(detail)

    @app.put("/api/agents/{agent_id}")
    async def update_agent(agent_id: str, body: AgentUpdateRequest) -> dict[str, Any]:
        try:
            detail = store.update_agent(
                agent_id=agent_id,
                config=body.config,
                prompt=body.prompt,
                mcp_config=body.mcp_config,
                json_schema=body.json_schema,
                clear_schema=body.clear_schema,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        await rc_manager.sync_agent(
            detail.config,
            force_restart=rc_manager.is_running(detail.config.id),
        )
        return _enrich_detail(detail)

    @app.post("/api/agents/{agent_id}/clone", status_code=201)
    async def clone_agent(agent_id: str, body: AgentCloneRequest) -> dict[str, Any]:
        try:
            detail = store.clone_agent(agent_id, body.new_id, body.new_name)
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _enrich_detail(detail)

    @app.delete("/api/agents/{agent_id}")
    async def delete_agent(agent_id: str) -> dict[str, Any]:
        try:
            safe_id = validate_agent_id(agent_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not store.agent_exists(safe_id):
            raise HTTPException(status_code=404, detail=f"Agent {safe_id!r} not found")
        await rc_manager.stop(safe_id)
        try:
            store.delete_agent(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"deleted": True, "agent_id": safe_id}

    @app.put("/api/agents/{agent_id}/secrets")
    async def update_secrets(agent_id: str, body: SecretsUpdateRequest) -> dict[str, Any]:
        try:
            masked = store.update_secrets(agent_id, body.set, body.delete)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if rc_manager.is_running(agent_id):
            with contextlib.suppress(RemoteControlError):
                await rc_manager.restart(agent_id)
        return {"agent_id": agent_id, "secret_keys": [m.model_dump(mode="json") for m in masked]}

    # ------------------------------------------------------------------
    # Remote Control (Ingress-only; never exposed on Trigger API :8120)
    # ------------------------------------------------------------------

    @app.get("/api/remote-control")
    async def list_remote_control() -> dict[str, Any]:
        return {
            "sessions": [s.model_dump(mode="json") for s in rc_manager.list_statuses()],
            "active_count": rc_manager.active_count,
            "max_remote_control_agents": config.max_remote_control_agents,
        }

    @app.post("/api/agents/{agent_id}/remote-control/start")
    async def start_remote_control(agent_id: str) -> dict[str, Any]:
        try:
            safe_id = validate_agent_id(agent_id)
            rc_status = await rc_manager.start(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RemoteControlError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return rc_status.model_dump(mode="json")

    @app.post("/api/agents/{agent_id}/remote-control/stop")
    async def stop_remote_control(agent_id: str) -> dict[str, Any]:
        try:
            safe_id = validate_agent_id(agent_id)
            if not store.agent_exists(safe_id):
                raise FileNotFoundError(f"Agent {safe_id!r} not found")
            rc_status = await rc_manager.stop(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return rc_status.model_dump(mode="json")

    @app.post("/api/agents/{agent_id}/remote-control/restart")
    async def restart_remote_control(agent_id: str) -> dict[str, Any]:
        try:
            safe_id = validate_agent_id(agent_id)
            rc_status = await rc_manager.restart(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RemoteControlError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return rc_status.model_dump(mode="json")

    @app.get("/api/agents/{agent_id}/snippets")
    async def agent_snippets(agent_id: str) -> dict[str, str]:
        try:
            cfg = store.get_agent_config(agent_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return _build_snippets(cfg.id, config.trigger_port, cfg.sample_payload)

    # ------------------------------------------------------------------
    # Test Bench & Run History
    # ------------------------------------------------------------------

    @app.post("/api/agents/{agent_id}/test")
    async def test_agent(agent_id: str, body: TestRunRequest) -> dict[str, Any]:
        try:
            safe_id = validate_agent_id(agent_id)
            agent = store.get_agent_config(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        sanitized: dict[str, Any] | None = None
        dedup_key: str | None = None
        if body.mode == "webhook":
            payload = body.payload if body.payload is not None else (agent.sample_payload or {})
            sanitized = sanitize_webhook_payload(payload)
            if (
                not body.bypass_cooldown
                and agent.dedup.enabled
                and agent.dedup.cooldown_seconds > 0
            ):
                dedup_key = dedup.compute_key(sanitized, agent.dedup.keys)
                decision = dedup.check_and_record(agent.id, dedup_key, agent.dedup.cooldown_seconds)
                if decision.is_duplicate:
                    run_id = uuid.uuid4().hex
                    rec = store.create_run(
                        run_id=run_id,
                        agent_id=agent.id,
                        trigger_type="test",
                        status="DEDUPLICATED",
                        model=agent.model,
                        effort=agent.effort,
                        input_summary=summarize_input(sanitized),
                        sanitized_input=sanitized,
                        dedup_key=dedup_key,
                        notify_detail=(
                            f"Test duplicate suppressed ({decision.remaining_seconds}s remaining)"
                        ),
                        finished=True,
                    )
                    return rec.model_dump(mode="json")
            prompt = build_untrusted_prompt(sanitized, agent=agent)
        else:
            prompt = body.prompt.strip()
            if not prompt:
                raise HTTPException(status_code=400, detail="Prompt cannot be empty")

        record = await runner.run_agent(
            agent_id=agent.id,
            prompt=prompt,
            trigger_type="test",
            sanitized_input=sanitized,
            dry_run_notify=body.dry_run_notify,
            dedup_key=dedup_key,
        )
        return record.model_dump(mode="json")

    @app.get("/api/runs")
    async def list_runs(
        agent_id: str | None = None,
        status_filter: str | None = None,
        status: str | None = None,
        trigger_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        runs = store.list_runs(
            agent_id=agent_id,
            status=status or status_filter,
            trigger_type=trigger_type,
            limit=limit,
            offset=offset,
        )
        return {"runs": [r.model_dump(mode="json") for r in runs]}

    @app.get("/api/runs/{run_id}")
    async def get_run(run_id: str) -> dict[str, Any]:
        rec = store.get_run(run_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found")
        return rec.model_dump(mode="json")

    # ------------------------------------------------------------------
    # System & Auth
    # ------------------------------------------------------------------

    @app.get("/api/system/status")
    async def system_status() -> dict[str, Any]:
        auth = await runner.get_auth_status()
        token = store.get_bearer_token()
        return {
            "auth": auth.model_dump(mode="json"),
            "stats": store.get_stats(),
            "bearer_token_masked": _mask_token(token),
            "trigger_port": config.trigger_port,
            "max_concurrent_runs": config.max_concurrent_runs,
            "max_remote_control_agents": config.max_remote_control_agents,
            "active_remote_control_count": rc_manager.active_count,
        }

    @app.get("/api/system/models")
    async def system_models() -> dict[str, Any]:
        models = await runner.list_models()
        return {"models": [m.model_dump(mode="json") for m in models]}

    @app.get("/api/system/usage")
    async def system_usage() -> dict[str, Any]:
        usage = await runner.get_usage()
        return usage.model_dump(mode="json")

    @app.get("/api/system/ha/notify-targets")
    async def ha_notify_targets() -> dict[str, Any]:
        targets = await ha_client.list_notify_targets()
        return {"targets": targets, "ha_configured": ha_client.configured}

    @app.get("/api/system/token/reveal")
    async def reveal_token() -> dict[str, str]:
        return {"bearer_token": store.get_bearer_token()}

    @app.post("/api/system/token/rotate")
    async def rotate_token() -> dict[str, str]:
        new_token = store.rotate_bearer_token()
        return {
            "bearer_token": new_token,
            "bearer_token_masked": _mask_token(new_token),
        }

    # ------------------------------------------------------------------
    # ttyd HTTP & WebSocket Proxy (under ./ttyd/)
    # ------------------------------------------------------------------

    @app.websocket("/ttyd/ws")
    async def proxy_ttyd_ws(client_ws: WebSocket) -> None:
        client_host = client_ws.client.host if client_ws.client else None
        if not _is_ingress_ip_allowed(client_host, config):
            logger.warning(
                "Rejected non-Ingress WebSocket request (%s) from peer %s",
                client_ws.url.path,
                client_host,
            )
            await client_ws.close(code=1008)
            return

        scope_protos = client_ws.scope.get("subprotocols") or []
        hdr_protos = [
            p.strip()
            for p in client_ws.headers.get("sec-websocket-protocol", "").split(",")
            if p.strip()
        ]
        requested_protos = list(scope_protos) if scope_protos else hdr_protos
        chosen_proto = (
            "tty"
            if "tty" in requested_protos
            else (requested_protos[0] if requested_protos else None)
        )

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(config.ttyd_host, config.ttyd_port),
                timeout=5.0,
            )
        except OSError:
            await client_ws.close(code=1011, reason="ttyd service unavailable")
            return

        ws_conn = WSConnection(ConnectionType.CLIENT)
        target_path = "/ws"
        if client_ws.url.query:
            target_path = f"/ws?{client_ws.url.query}"
        req_event = WSRequest(
            host=f"{config.ttyd_host}:{config.ttyd_port}",
            target=target_path,
            subprotocols=[chosen_proto] if chosen_proto else [],
        )
        writer.write(ws_conn.send(req_event))
        await writer.drain()

        # Perform upstream HTTP 101 WebSocket handshake
        accepted = False
        negotiated_proto: str | None = chosen_proto
        try:
            while not accepted:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=5.0)
                if not chunk:
                    raise ConnectionError("ttyd closed during WebSocket handshake")
                ws_conn.receive_data(chunk)
                for event in ws_conn.events():
                    if isinstance(event, AcceptConnection):
                        negotiated_proto = event.subprotocol or chosen_proto
                        accepted = True
                    elif isinstance(event, RejectConnection):
                        raise ConnectionError(f"ttyd rejected WebSocket: {event.status_code}")
        except (OSError, TimeoutError, ConnectionError):
            writer.close()
            await client_ws.close(code=1011, reason="ttyd handshake failed")
            return

        await client_ws.accept(subprotocol=negotiated_proto)

        async def client_to_upstream() -> None:
            try:
                while True:
                    message = await client_ws.receive()
                    if message["type"] == "websocket.disconnect":
                        writer.write(ws_conn.send(CloseConnection(code=1000)))
                        await writer.drain()
                        break
                    if message.get("bytes") is not None:
                        writer.write(ws_conn.send(BytesMessage(data=message["bytes"])))
                        await writer.drain()
                    elif message.get("text") is not None:
                        writer.write(ws_conn.send(TextMessage(data=message["text"])))
                        await writer.drain()
            except (WebSocketDisconnect, OSError, RuntimeError):
                pass

        async def upstream_to_client() -> None:
            bytes_buf = bytearray()
            text_buf: list[str] = []
            try:
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    ws_conn.receive_data(chunk)
                    for event in ws_conn.events():
                        if isinstance(event, BytesMessage):
                            bytes_buf.extend(event.data)
                            if event.message_finished:
                                await client_ws.send_bytes(bytes(bytes_buf))
                                bytes_buf.clear()
                        elif isinstance(event, TextMessage):
                            text_buf.append(event.data)
                            if event.message_finished:
                                await client_ws.send_text("".join(text_buf))
                                text_buf.clear()
                        elif isinstance(event, Ping):
                            writer.write(ws_conn.send(Pong(payload=event.payload)))
                            await writer.drain()
                        elif isinstance(event, CloseConnection):
                            with contextlib.suppress(RuntimeError):
                                await client_ws.close(code=event.code or 1000)
                            return
            except (WebSocketDisconnect, OSError, RuntimeError):
                pass

        t_in = asyncio.create_task(client_to_upstream())
        t_out = asyncio.create_task(upstream_to_client())
        done, pending = await asyncio.wait({t_in, t_out}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, *done, return_exceptions=True)
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    @app.api_route("/ttyd", methods=["GET", "POST", "HEAD"])
    @app.api_route("/ttyd/{subpath:path}", methods=["GET", "POST", "HEAD"])
    async def proxy_ttyd_http(request: Request, subpath: str = "") -> Response:
        target_path = f"/{subpath}" if subpath else "/"
        if request.url.query:
            target_path = f"{target_path}?{request.url.query}"
        body = await request.body() if request.method == "POST" else None
        try:
            status_code, resp_headers, data = await asyncio.to_thread(
                _proxy_ttyd_http_sync,
                config.ttyd_host,
                config.ttyd_port,
                request.method,
                target_path,
                dict(request.headers),
                body,
            )
        except OSError as exc:
            return JSONResponse(
                status_code=502,
                content={"detail": f"ttyd service unavailable: {exc}"},
            )
        headers_dict = {k: v for k, v in resp_headers}
        return Response(content=data, status_code=status_code, headers=headers_dict)

    # ------------------------------------------------------------------
    # Static zero-build SPA (relative URLs for HA Ingress compatibility)
    # ------------------------------------------------------------------

    @app.get("/")
    async def ui_index() -> Response:
        index_path = UI_DIR / "index.html"
        if not index_path.is_file():
            return JSONResponse({"status": "ok", "ui": "not installed"})
        return FileResponse(index_path, media_type="text/html; charset=utf-8")

    @app.get("/index.html")
    async def ui_index_html() -> Response:
        return FileResponse(UI_DIR / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/styles.css")
    async def ui_styles() -> Response:
        return FileResponse(UI_DIR / "styles.css", media_type="text/css; charset=utf-8")

    @app.get("/app.js")
    async def ui_script() -> Response:
        return FileResponse(UI_DIR / "app.js", media_type="application/javascript; charset=utf-8")

    return app

"""Bearer-authenticated trigger-only API server (port 8120)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.dedup import DedupCache
from app.models import AgentSummary, RunRequest, validate_agent_id
from app.runner import AgentRunner
from app.security import build_untrusted_prompt, sanitize_webhook_payload, summarize_input
from app.store import AgentStore


def _serialize_integration_agent(summary: AgentSummary) -> dict[str, Any]:
    """Return strictly non-secret agent metadata for the HA integration."""
    cfg = summary.config
    last_payload: dict[str, Any] | None = None
    if summary.last_run is not None:
        lr = summary.last_run
        verdict = lr.structured_output if isinstance(lr.structured_output, dict) else None
        raw_summary = ""
        severity: str | None = None
        likely_fp: bool | None = None
        if verdict is not None:
            if verdict.get("summary") is not None:
                raw_summary = str(verdict["summary"])
            if verdict.get("severity") is not None:
                severity = str(verdict["severity"]).lower().strip()
            if "likely_false_positive" in verdict:
                likely_fp = bool(verdict.get("likely_false_positive"))
        if not raw_summary and lr.response_text:
            raw_summary = lr.response_text[:300]
        last_payload = {
            "id": lr.id,
            "status": lr.status,
            "trigger_type": lr.trigger_type,
            "created_at": lr.created_at,
            "finished_at": lr.finished_at,
            "duration_seconds": lr.duration_seconds,
            "severity": severity,
            "likely_false_positive": likely_fp,
            "summary": raw_summary,
            "verdict": verdict,
            "error": lr.error,
        }
    return {
        "id": cfg.id,
        "name": cfg.name,
        "description": cfg.description,
        "trust_tier": cfg.trust_tier,
        "enabled": cfg.enabled,
        "webhook_enabled": cfg.webhook_enabled,
        "remote_control_enabled": cfg.remote_control.enabled,
        "model": cfg.model,
        "effort": cfg.effort,
        "timeout_seconds": cfg.timeout_seconds,
        "last_run": last_payload,
    }


def create_trigger_app(
    store: AgentStore,
    dedup: DedupCache,
    runner: AgentRunner,
) -> FastAPI:
    """Create the isolated trigger-only API (plus read-only /api/integration/*)."""
    app = FastAPI(title="ha-agy-agents Trigger API", docs_url=None, redoc_url=None)

    def require_bearer(
        authorization: str | None = Header(default=None),
        x_webhook_token: str | None = Header(default=None),
    ) -> None:
        candidate: str | None = None
        if authorization and authorization.lower().startswith("bearer "):
            candidate = authorization[7:].strip()
        elif x_webhook_token:
            candidate = x_webhook_token.strip()
        if not store.verify_bearer_token(candidate):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing Bearer token",
            )

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": "ha-agy-agents-trigger"}

    @app.get("/api/integration/agents", dependencies=[Depends(require_bearer)])
    async def integration_agents() -> dict[str, Any]:
        agents = store.list_agents()
        return {"agents": [_serialize_integration_agent(a) for a in agents]}

    @app.get("/api/integration/status", dependencies=[Depends(require_bearer)])
    async def integration_status(refresh: bool = False) -> dict[str, Any]:
        return await runner.get_cached_integration_status(refresh=refresh)

    @app.post("/api/agents/{agent_id}/run", dependencies=[Depends(require_bearer)])
    async def run_agent(agent_id: str, body: RunRequest) -> JSONResponse:
        try:
            safe_id = validate_agent_id(agent_id)
            agent = store.get_agent_config(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        if not agent.enabled:
            raise HTTPException(status_code=409, detail=f"Agent {safe_id!r} is disabled")

        if body.run_async:
            run_id = uuid.uuid4().hex
            store.create_run(
                run_id=run_id,
                agent_id=agent.id,
                trigger_type="api",
                status="QUEUED",
                model=agent.model,
                effort=agent.effort,
                input_summary=summarize_input(None, body.prompt),
            )
            runner.schedule_background_run(
                run_id=run_id,
                agent_id=agent.id,
                prompt=body.prompt,
                trigger_type="api",
                dry_run_notify=body.dry_run_notify,
                timeout_override=body.timeout_seconds,
            )
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content={
                    "accepted": True,
                    "run_id": run_id,
                    "agent_id": agent.id,
                    "status": "QUEUED",
                },
            )

        record = await runner.run_agent(
            agent_id=agent.id,
            prompt=body.prompt,
            trigger_type="api",
            dry_run_notify=body.dry_run_notify,
            timeout_override=body.timeout_seconds,
        )
        code = 200 if record.status == "SUCCESS" else 502
        return JSONResponse(status_code=code, content=record.model_dump(mode="json"))

    @app.post("/api/webhooks/{agent_id}", dependencies=[Depends(require_bearer)])
    async def webhook(agent_id: str, request: Request) -> JSONResponse:
        try:
            safe_id = validate_agent_id(agent_id)
            agent = store.get_agent_config(safe_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        if not agent.enabled or not agent.webhook_enabled:
            raise HTTPException(
                status_code=403,
                detail=f"Webhook trigger is disabled for agent {safe_id!r}",
            )

        raw_bytes = await request.body()
        if len(raw_bytes) > 256 * 1024:
            raise HTTPException(status_code=413, detail="Webhook payload too large")
        try:
            raw_payload = await request.json() if raw_bytes else {}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

        sanitized = sanitize_webhook_payload(raw_payload)
        dedup_key = ""
        if agent.dedup.enabled and agent.dedup.cooldown_seconds > 0:
            dedup_key = dedup.compute_key(sanitized, agent.dedup.keys)
            decision = dedup.check_and_record(agent.id, dedup_key, agent.dedup.cooldown_seconds)
            if decision.is_duplicate:
                run_id = uuid.uuid4().hex
                store.create_run(
                    run_id=run_id,
                    agent_id=agent.id,
                    trigger_type="webhook",
                    status="DEDUPLICATED",
                    model=agent.model,
                    effort=agent.effort,
                    input_summary=summarize_input(sanitized),
                    sanitized_input=sanitized,
                    dedup_key=dedup_key,
                    notify_detail=(
                        f"Suppressed duplicate (hit #{decision.hit_count}, "
                        f"{decision.remaining_seconds}s cooldown remaining)"
                    ),
                    finished=True,
                )
                return JSONResponse(
                    status_code=status.HTTP_202_ACCEPTED,
                    content={
                        "accepted": True,
                        "deduplicated": True,
                        "run_id": run_id,
                        "agent_id": agent.id,
                        "status": "DEDUPLICATED",
                        "remaining_cooldown_seconds": decision.remaining_seconds,
                        "hit_count": decision.hit_count,
                    },
                )

        prompt = build_untrusted_prompt(sanitized, agent=agent)
        run_id = uuid.uuid4().hex
        store.create_run(
            run_id=run_id,
            agent_id=agent.id,
            trigger_type="webhook",
            status="QUEUED",
            model=agent.model,
            effort=agent.effort,
            input_summary=summarize_input(sanitized),
            sanitized_input=sanitized,
            dedup_key=dedup_key or None,
        )
        runner.schedule_background_run(
            run_id=run_id,
            agent_id=agent.id,
            prompt=prompt,
            trigger_type="webhook",
            sanitized_input=sanitized,
            dedup_key=dedup_key or None,
        )
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "accepted": True,
                "deduplicated": False,
                "run_id": run_id,
                "agent_id": agent.id,
                "status": "QUEUED",
            },
        )

    return app

"""Dual-port FastAPI/uvicorn launcher for ha-agy-agents."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal

import uvicorn

from app.dedup import DedupCache
from app.ha_client import HAClient
from app.ingress_api import create_ingress_app
from app.remote_control import RemoteControlManager
from app.runner import AgentRunner
from app.store import AgentStore, AppConfig
from app.trigger_api import create_trigger_app

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("ha_agy_agents")

VALID_LOG_LEVELS = frozenset({"debug", "info", "warning", "error"})


def resolve_log_level(raw: str | None = None) -> str:
    """Resolve AGY_LOG_LEVEL (or fallback LOG_LEVEL) env var into a safe lowercase level name."""
    if raw is not None:
        value = raw
    else:
        value = os.environ.get("AGY_LOG_LEVEL") or os.environ.get("LOG_LEVEL", "info")
    candidate = value.strip().lower()
    if candidate in VALID_LOG_LEVELS:
        return candidate
    return "info"


def build_apps(config: AppConfig) -> tuple[AgentStore, AgentRunner, object, object]:
    """Initialize store, dedup cache, HA client, runner, and both FastAPI apps."""
    store = AgentStore(config)
    seeded = store.sync_default_templates()
    if seeded:
        logger.info("Seeded default templates: %s", ", ".join(seeded))
    store.ensure_bearer_token()
    dedup = DedupCache(store)
    ha_client = HAClient(config)
    runner = AgentRunner(config=config, store=store, ha_client=ha_client)
    remote_control = RemoteControlManager(
        config=config,
        store=store,
        auth_sync_lock=runner._auth_sync_lock,
    )
    runner.set_remote_control_checker(remote_control.is_running)
    ingress_app = create_ingress_app(
        config,
        store,
        dedup,
        runner,
        ha_client,
        remote_control=remote_control,
    )
    trigger_app = create_trigger_app(store, dedup, runner)
    return store, runner, ingress_app, trigger_app


def build_uvicorn_configs(
    cfg: AppConfig,
    ingress_app: object,
    trigger_app: object,
    log_level: str,
) -> tuple[uvicorn.Config, uvicorn.Config]:
    """Build Uvicorn configs for the Ingress UI and Trigger API servers."""
    # proxy_headers=False preserves the real TCP socket peer IP (172.30.32.2 from HA Supervisor)
    # so Ingress IP enforcement works behind reverse proxies and resists X-Forwarded-For spoofing.
    ingress_cfg = uvicorn.Config(
        ingress_app,  # type: ignore[arg-type]
        host=cfg.ingress_host,
        port=cfg.ingress_port,
        log_level=log_level,
        proxy_headers=False,
        ws="wsproto",
    )
    trigger_cfg = uvicorn.Config(
        trigger_app,  # type: ignore[arg-type]
        host=cfg.trigger_host,
        port=cfg.trigger_port,
        log_level=log_level,
        proxy_headers=False,
    )
    return ingress_cfg, trigger_cfg


async def serve(config: AppConfig | None = None) -> None:
    """Run Ingress UI (:8099) and Trigger API (:8120) concurrently."""
    log_level = resolve_log_level()
    logging.getLogger().setLevel(getattr(logging, log_level.upper()))
    cfg = config or AppConfig.from_env()
    _, runner, ingress_app, trigger_app = build_apps(cfg)

    ingress_cfg, trigger_cfg = build_uvicorn_configs(cfg, ingress_app, trigger_app, log_level)
    ingress_server = uvicorn.Server(ingress_cfg)
    trigger_server = uvicorn.Server(trigger_cfg)

    loop = asyncio.get_running_loop()

    def _request_shutdown() -> None:
        logger.info("Shutdown signal received; stopping servers...")
        ingress_server.should_exit = True
        trigger_server.should_exit = True

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, _request_shutdown)

    logger.info(
        "Starting ha-agy-agents (ingress=%s:%d, trigger=%s:%d)",
        cfg.ingress_host,
        cfg.ingress_port,
        cfg.trigger_host,
        cfg.trigger_port,
    )
    await asyncio.gather(ingress_server.serve(), trigger_server.serve())
    await runner.wait_for_background(timeout=10.0)


def main() -> None:
    asyncio.run(serve())


if __name__ == "__main__":
    main()

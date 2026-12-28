"""Standalone async API client for the ha-agy-agents Trigger API (:8120)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

import aiohttp


class AgyAgentsError(Exception):
    """Base error for ha-agy-agents API communication failures."""


class AgyAgentsAuthError(AgyAgentsError):
    """Raised when the Bearer token is missing, invalid, or rejected."""


class AgyAgentsConnectionError(AgyAgentsError):
    """Raised when the add-on Trigger API cannot be reached or times out."""


class AgyAgentsApiError(AgyAgentsError):
    """Raised on non-auth HTTP error responses from the add-on."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class AgyAgentsApiClient:
    """Async HTTP client talking solely to the Bearer-authenticated Trigger API (:8120)."""

    def __init__(
        self,
        base_url: str,
        token: str,
        session: aiohttp.ClientSession,
        default_timeout: int = 180,
    ) -> None:
        self._base_url = base_url.strip().rstrip("/")
        self._token = token.strip()
        self._session = session
        self._default_timeout = max(15, int(default_timeout))

    @property
    def base_url(self) -> str:
        return self._base_url

    def _headers(self, *, authenticated: bool = True) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if authenticated and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        authenticated: bool = True,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        timeout_seconds: float = 20.0,
    ) -> dict[str, Any]:
        url = f"{self._base_url}/{path.lstrip('/')}"
        headers = self._headers(authenticated=authenticated)
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        try:
            async with self._session.request(
                method,
                url,
                headers=headers,
                json=json_body,
                params=params,
                timeout=timeout,
            ) as resp:
                raw_text = await resp.text()
                status = resp.status
        except TimeoutError as exc:
            raise AgyAgentsConnectionError(f"Request to {url} timed out") from exc
        except (aiohttp.ClientError, OSError) as exc:
            raise AgyAgentsConnectionError(f"Cannot connect to {url}: {exc}") from exc

        parsed: dict[str, Any] = {}
        if raw_text.strip():
            try:
                loaded = json.loads(raw_text)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError:
                parsed = {}

        if status in (401, 403):
            detail = parsed.get("detail") or parsed.get("error") or "Unauthorized"
            raise AgyAgentsAuthError(str(detail))
        if status >= 400:
            detail = (
                parsed.get("detail") or parsed.get("error") or raw_text[:300] or f"HTTP {status}"
            )
            raise AgyAgentsApiError(str(detail), status_code=status)
        return parsed

    async def async_health(self) -> dict[str, Any]:
        """Check Trigger API reachability (no Bearer token required)."""
        return await self._request("GET", "/api/health", authenticated=False, timeout_seconds=10.0)

    async def async_get_status(self, *, refresh: bool = False) -> dict[str, Any]:
        """Fetch read-only hub status, active run counters, and cached quota info."""
        params = {"refresh": "true"} if refresh else None
        return await self._request(
            "GET", "/api/integration/status", params=params, timeout_seconds=20.0
        )

    async def async_get_agents(self) -> list[dict[str, Any]]:
        """Fetch strictly non-secret agent metadata and last run verdict summaries."""
        data = await self._request("GET", "/api/integration/agents", timeout_seconds=15.0)
        agents = data.get("agents")
        if not isinstance(agents, list):
            return []
        return [item for item in agents if isinstance(item, dict) and item.get("id")]

    async def async_run_agent(
        self,
        agent_id: str,
        prompt: str,
        *,
        run_async: bool = False,
        dry_run_notify: bool = False,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Execute an agent synchronously or asynchronously via POST /api/agents/{id}/run."""
        effective_timeout = int(timeout) if timeout is not None else self._default_timeout
        payload: dict[str, Any] = {
            "prompt": prompt,
            "async": run_async,
            "dry_run_notify": dry_run_notify,
            "timeout_seconds": max(15, min(900, effective_timeout)),
        }
        http_timeout = 20.0 if run_async else float(payload["timeout_seconds"] + 30)
        safe_id = quote(agent_id.strip(), safe="")
        return await self._request(
            "POST",
            f"/api/agents/{safe_id}/run",
            json_body=payload,
            timeout_seconds=http_timeout,
        )

    async def async_send_webhook(
        self,
        agent_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Send a structured JSON webhook payload to POST /api/webhooks/{id}."""
        safe_id = quote(agent_id.strip(), safe="")
        return await self._request(
            "POST",
            f"/api/webhooks/{safe_id}",
            json_body=payload,
            timeout_seconds=20.0,
        )

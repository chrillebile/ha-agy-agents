"""Deterministic Home Assistant API client for notifications, events, and notify discovery."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from typing import Any

from app.models import EVENT_NAME_RE, SEVERITY_RANK, AgentConfig, RunRecord
from app.store import AppConfig


class HAClient:
    """Stdlib-only Home Assistant Core API client via Supervisor proxy."""

    def __init__(self, config: AppConfig) -> None:
        self.base_url = config.ha_api_url.rstrip("/")
        self.token = config.supervisor_token

    @property
    def configured(self) -> bool:
        return bool(self.token and self.base_url)

    def _request_sync(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> Any:
        if not self.configured:
            raise RuntimeError("SUPERVISOR_TOKEN is not configured")
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else None

    async def list_notify_targets(self) -> list[str]:
        """Fetch live notify.* services from HA, falling back cleanly when offline."""
        if not self.configured:
            return ["notify.persistent_notification"]
        try:
            services = await asyncio.to_thread(self._request_sync, "GET", "/services")
        except (OSError, urllib.error.HTTPError, ValueError, RuntimeError):
            return ["notify.persistent_notification"]
        targets: set[str] = {"notify.persistent_notification"}
        if isinstance(services, list):
            for entry in services:
                if isinstance(entry, dict) and entry.get("domain") == "notify":
                    svc_map = entry.get("services")
                    if isinstance(svc_map, dict):
                        for svc_name in svc_map:
                            if svc_name:
                                targets.add(f"notify.{svc_name}")
        return sorted(targets)

    async def send_notification(
        self,
        target: str,
        title: str,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        """Call a Home Assistant notify.* service deterministically."""
        clean = target.strip()
        if not clean.startswith("notify."):
            raise ValueError(f"Invalid notify target: {target!r}")
        service_name = clean.split(".", 1)[1]
        if not service_name or "/" in service_name or ".." in service_name:
            raise ValueError(f"Invalid notify service name: {target!r}")
        body: dict[str, Any] = {"title": title[:200], "message": message[:2000]}
        if data:
            body["data"] = data
        await asyncio.to_thread(
            self._request_sync, "POST", f"/services/notify/{service_name}", body
        )

    async def fire_event(self, event_name: str, payload: dict[str, Any]) -> None:
        """Emit a Home Assistant event via POST /events/<event_name>."""
        if not EVENT_NAME_RE.fullmatch(event_name):
            raise ValueError(f"Invalid HA event name: {event_name!r}")
        await asyncio.to_thread(self._request_sync, "POST", f"/events/{event_name}", payload)

    @staticmethod
    def format_verdict_notification(agent: AgentConfig, run: RunRecord) -> tuple[str, str, str]:
        """Return (severity, title, message) from structured output or fallback text."""
        verdict = run.structured_output if isinstance(run.structured_output, dict) else {}
        severity = str(verdict.get("severity") or ("low" if run.status == "SUCCESS" else "high"))
        severity = severity.lower().strip()
        if severity not in SEVERITY_RANK:
            severity = "medium"

        title = f"[{severity.upper()}] {agent.name}"
        lines: list[str] = []
        if verdict:
            if verdict.get("summary"):
                lines.append(str(verdict["summary"]))
            meta_parts: list[str] = []
            if verdict.get("direction"):
                meta_parts.append(f"Direction: {verdict['direction']}")
            if verdict.get("internal_device"):
                meta_parts.append(f"Device: {verdict['internal_device']}")
            if verdict.get("external_target"):
                meta_parts.append(f"Target: {verdict['external_target']}")
            if verdict.get("camera"):
                meta_parts.append(f"Camera: {verdict['camera']}")
            if meta_parts:
                lines.append(" | ".join(meta_parts))
            subjects = verdict.get("subjects")
            if isinstance(subjects, list) and subjects:
                clean_subjects = [str(s).strip() for s in subjects if str(s).strip()]
                if clean_subjects:
                    lines.append(f"Subjects: {', '.join(clean_subjects)}")
            if verdict.get("media_analyzed"):
                lines.append(f"Media: {verdict['media_analyzed']}")
            if verdict.get("vt_summary"):
                lines.append(f"VirusTotal: {verdict['vt_summary']}")
            if verdict.get("recommended_action"):
                lines.append(f"Action: {verdict['recommended_action']}")
        elif run.error:
            lines.append(f"Run failed ({run.status}): {run.error}")
        elif run.response_text:
            lines.append(run.response_text[:800])
        else:
            lines.append(f"Run {run.id} completed with status {run.status}.")

        message = "\n".join(lines)[:1800]
        return severity, title, message

    async def dispatch_verdict(
        self,
        agent: AgentConfig,
        run: RunRecord,
        *,
        dry_run: bool = False,
    ) -> tuple[bool, str]:
        """Filter verdict severity/false-positives, send notify.* calls, and emit HA event."""
        notif = agent.notifications
        verdict = run.structured_output if isinstance(run.structured_output, dict) else {}
        severity, title, message = self.format_verdict_notification(agent, run)
        likely_fp = bool(verdict.get("likely_false_positive", False))

        event_payload: dict[str, Any] = {
            "run_id": run.id,
            "agent_id": agent.id,
            "agent_name": agent.name,
            "trust_tier": agent.trust_tier,
            "trigger_type": run.trigger_type,
            "status": run.status,
            "severity": severity,
            "likely_false_positive": likely_fp,
            "duration_seconds": run.duration_seconds,
            "verdict": verdict or None,
            "response_summary": (run.response_text or "")[:500],
            "error": run.error,
        }

        notes: list[str] = []
        notified = False

        if not notif.enabled:
            notes.append("Notifications disabled")
        elif run.status == "DEDUPLICATED":
            notes.append("Skipped notification for duplicate alert")
        else:
            min_rank = SEVERITY_RANK.get(notif.min_notify_severity, 2)
            cur_rank = SEVERITY_RANK.get(severity, 2)
            if likely_fp and notif.suppress_false_positives:
                notes.append("Suppressed notification (likely false positive)")
            elif cur_rank < min_rank:
                notes.append(f"Below severity threshold ({severity} < {notif.min_notify_severity})")
            elif not notif.notify_targets:
                notes.append("No notify targets configured")
            elif dry_run:
                notes.append(f"Dry-run: would notify {', '.join(notif.notify_targets)}")
            elif not self.configured:
                notes.append("HA API unavailable (no SUPERVISOR_TOKEN)")
            else:
                sent: list[str] = []
                failed: list[str] = []
                for target in notif.notify_targets:
                    try:
                        await self.send_notification(
                            target,
                            title=title,
                            message=message,
                            data={"agent_id": agent.id, "run_id": run.id, "severity": severity},
                        )
                        sent.append(target)
                    except (OSError, urllib.error.HTTPError, ValueError, RuntimeError) as exc:
                        failed.append(f"{target}: {exc}")
                notified = bool(sent)
                if sent:
                    notes.append(f"Notified {', '.join(sent)}")
                if failed:
                    notes.append(f"Failed: {'; '.join(failed)}")

        if dry_run:
            notes.append(f"Dry-run: would emit {notif.event_name}")
        elif not self.configured:
            notes.append("Event skipped (no SUPERVISOR_TOKEN)")
        else:
            try:
                await self.fire_event(notif.event_name, event_payload)
                notes.append(f"Emitted {notif.event_name}")
            except (OSError, urllib.error.HTTPError, ValueError, RuntimeError) as exc:
                notes.append(f"Event {notif.event_name} failed: {exc}")

        return notified, " | ".join(notes)

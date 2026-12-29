"""Safety tiers and automatic 90-day rotating pre-mutation backup manager for `hai`."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .config import get_backups_dir


class SafetyConfirmationRequiredError(RuntimeError):
    """Raised when a Tier 3 security/system operation is attempted without confirm=True."""


TIER_3_DOMAINS: frozenset[str] = frozenset(
    {
        "lock",
        "alarm_control_panel",
    }
)

TIER_3_SERVICES: frozenset[tuple[str, str]] = frozenset(
    {
        ("homeassistant", "stop"),
        ("homeassistant", "restart"),
        ("hassio", "host_reboot"),
        ("hassio", "host_shutdown"),
        ("hassio", "addon_uninstall"),
        ("hassio", "restore_full"),
        ("hassio", "restore_partial"),
    }
)

SECURITY_COVER_KEYWORDS: tuple[str, ...] = (
    "garage",
    "gate",
    "entry",
    "front_door",
    "back_door",
    "carport",
)

DEFAULT_RETENTION_DAYS = 90


def _extract_entity_ids(data: dict[str, Any]) -> list[str]:
    result: list[str] = []
    val = data.get("entity_id")
    if isinstance(val, str):
        result.append(val)
    elif isinstance(val, list):
        result.extend(str(x) for x in val)
    target = data.get("target")
    if isinstance(target, dict):
        tval = target.get("entity_id")
        if isinstance(tval, str):
            result.append(tval)
        elif isinstance(tval, list):
            result.extend(str(x) for x in tval)
    return result


def classify_service_call(
    domain: str,
    service: str,
    service_data: dict[str, Any] | None = None,
) -> tuple[int, str | None]:
    """Return (tier, reason) for a Home Assistant service call."""
    d = domain.lower().strip()
    s = service.lower().strip()
    data = service_data or {}

    if d in TIER_3_DOMAINS:
        return 3, f"Domain '{d}' controls physical security ({d}.{s})."

    if (d, s) in TIER_3_SERVICES:
        return 3, f"Service '{d}.{s}' restarts, stops, or modifies host system state."

    if d == "cover" and s in {"open_cover", "close_cover", "toggle", "set_cover_position"}:
        for eid in _extract_entity_ids(data):
            if any(kw in eid.lower() for kw in SECURITY_COVER_KEYWORDS):
                return 3, (
                    f"Cover entity '{eid}' appears to be a security barrier (garage/gate/door)."
                )

    if s in {"reload", "reload_all", "reload_core_config"}:
        return 2, f"Service '{d}.{s}' reloads configuration."

    return 1, None


def enforce_service_safety(
    domain: str,
    service: str,
    service_data: dict[str, Any] | None = None,
    confirm: bool = False,
) -> int:
    """Verify whether a service call is permitted; raise if Tier 3 and confirm is False."""
    tier, reason = classify_service_call(domain, service, service_data)
    if tier >= 3 and not confirm:
        raise SafetyConfirmationRequiredError(
            f"SAFETY TIER 3 BLOCK: {reason}\n"
            "You MUST ask the user for explicit confirmation before executing this action. "
            "Once confirmed by the user, re-run with confirm=true."
        )
    return tier


def prune_backups(retention_days: int = DEFAULT_RETENTION_DAYS) -> dict[str, Any]:
    """Delete backup JSON snapshots and empty/expired date folders older than `retention_days`."""
    backups_dir = get_backups_dir()
    if not backups_dir.is_dir():
        return {"retention_days": retention_days, "deleted_files": 0, "deleted_dirs": 0}

    now = dt.datetime.now(dt.UTC)
    cutoff_ts = (now - dt.timedelta(days=retention_days)).timestamp()
    cutoff_date_str = (now.date() - dt.timedelta(days=retention_days)).isoformat()
    deleted_files = 0
    deleted_dirs = 0

    for json_file in list(backups_dir.rglob("*.json")):
        try:
            if json_file.stat().st_mtime < cutoff_ts:
                json_file.unlink()
                deleted_files += 1
        except OSError:
            continue

    for sub in sorted(backups_dir.iterdir()):
        if not sub.is_dir():
            continue
        try:
            if re.match(r"^\d{4}-\d{2}-\d{2}$", sub.name) and sub.name < cutoff_date_str:
                for child in list(sub.rglob("*")):
                    if child.is_file():
                        child.unlink()
                        deleted_files += 1
                sub.rmdir()
                deleted_dirs += 1
            elif not any(sub.iterdir()):
                sub.rmdir()
                deleted_dirs += 1
        except OSError:
            continue

    return {
        "retention_days": retention_days,
        "deleted_files": deleted_files,
        "deleted_dirs": deleted_dirs,
    }


def save_backup(
    category: str,
    item_id: str,
    payload: Any,
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> Path:
    """Write a timestamped JSON snapshot prior to mutation and auto-prune expired backups."""
    prune_backups(retention_days=retention_days)
    now = dt.datetime.now(dt.UTC)
    day_dir = get_backups_dir() / now.strftime("%Y-%m-%d")
    day_dir.mkdir(parents=True, exist_ok=True)
    safe_cat = re.sub(r"[^a-zA-Z0-9_-]+", "_", category).strip("_") or "item"
    safe_id = re.sub(r"[^a-zA-Z0-9_.-]+", "_", str(item_id)).strip("_") or "default"
    stamp = now.strftime("%H%M%S")
    backup_path = day_dir / f"{stamp}_{safe_cat}_{safe_id}.json"

    record = {
        "backed_up_at": now.isoformat(),
        "category": category,
        "item_id": item_id,
        "payload": payload,
    }
    backup_path.write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return backup_path


def list_backups(limit: int = 25) -> list[dict[str, Any]]:
    """Return recent JSON backups sorted newest first."""
    backups_dir = get_backups_dir()
    if not backups_dir.is_dir():
        return []
    files = sorted(backups_dir.rglob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    items: list[dict[str, Any]] = []
    for path in files[:limit]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            items.append(
                {
                    "path": str(path),
                    "backed_up_at": data.get("backed_up_at"),
                    "category": data.get("category"),
                    "item_id": data.get("item_id"),
                }
            )
        except (OSError, ValueError):
            items.append({"path": str(path), "error": "unreadable"})
    return items

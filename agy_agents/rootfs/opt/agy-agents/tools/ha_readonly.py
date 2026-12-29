#!/usr/bin/env python3
"""Read-only Home Assistant Core API & media discovery CLI helper (GET-only, stdlib-only)."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

MEDIA_EXTENSIONS = frozenset(
    {".jpg", ".jpeg", ".png", ".webp", ".gif", ".mp4", ".mov", ".mkv", ".webm"}
)
ACTIVE_SENSOR_DEVICE_CLASSES = frozenset(
    {
        "door",
        "window",
        "garage_door",
        "motion",
        "occupancy",
        "presence",
        "person",
        "vehicle",
        "opening",
        "lock",
    }
)
CAMERA_ENTITY_RE = re.compile(r"^camera\.[a-z0-9_]+$", re.IGNORECASE)
MAX_SNAPSHOT_BYTES = 15 * 1024 * 1024


def _resolve_real(path: str | Path) -> Path:
    return Path(os.path.realpath(str(path)))


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _forbidden_roots() -> list[Path]:
    data_dir = _resolve_real(os.environ.get("AGY_DATA_DIR", "/data"))
    ha_dir = _resolve_real(os.environ.get("AGY_HA_CONFIG_DIR", "/homeassistant"))
    backup_dir = _resolve_real(os.environ.get("AGY_BACKUP_DIR", str(data_dir / "backups")))
    return [
        ha_dir,
        Path("/homeassistant"),
        Path("/backup"),
        backup_dir,
        data_dir,
        Path("/etc"),
        Path("/proc"),
    ]


def _allowed_media_roots() -> tuple[Path, list[Path]]:
    forbidden = _forbidden_roots()
    primary = _resolve_real(os.environ.get("AGY_MEDIA_DIR", "/media"))
    roots: list[Path] = []
    if not any(_is_within(primary, fr) for fr in forbidden):
        roots.append(primary)
    raw_extra = os.environ.get("AGY_EXTRA_DIRS", "")
    for item in raw_extra.split(os.pathsep):
        cleaned = item.strip()
        if not cleaned:
            continue
        candidate = _resolve_real(cleaned)
        if any(_is_within(candidate, fr) for fr in forbidden):
            continue
        if candidate not in roots:
            roots.append(candidate)
    return primary, roots


def _ha_get_raw(path: str, *, max_bytes: int | None = None) -> tuple[bytes, str]:
    token = os.environ.get("SUPERVISOR_TOKEN", "").strip()
    if not token:
        raise RuntimeError("SUPERVISOR_TOKEN is not available to this agent")
    base_url = os.environ.get("HA_API_URL", "http://supervisor/core/api").rstrip("/")
    url = f"{base_url}/{path.lstrip('/')}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "*/*"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            ctype = str(resp.headers.get("Content-Type") or "")
            if max_bytes is not None:
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise RuntimeError(f"HA API response exceeded {max_bytes} byte limit")
            else:
                data = resp.read()
            return data, ctype
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:250]
        raise RuntimeError(f"HA API HTTP {exc.code} on GET {path}: {body}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"HA API connection error on GET {path}: {exc}") from None


def _ha_get(path: str) -> Any:
    raw_bytes, _ = _ha_get_raw(path)
    raw = raw_bytes.decode("utf-8", errors="replace")
    return json.loads(raw) if raw.strip() else {}


def _compact_state(entry: dict[str, Any]) -> dict[str, Any]:
    attrs = entry.get("attributes") if isinstance(entry.get("attributes"), dict) else {}
    return {
        "entity_id": entry.get("entity_id"),
        "state": entry.get("state"),
        "friendly_name": attrs.get("friendly_name", ""),
        "device_class": attrs.get("device_class", ""),
        "last_changed": entry.get("last_changed"),
    }


def _cmd_states(args: argparse.Namespace) -> Any:
    states = _ha_get("/states")
    if not isinstance(states, list):
        return states
    domain_prefix = f"{args.domain.strip().lower()}." if args.domain else ""
    state_filter = args.state.strip().lower() if args.state else ""
    query_raw = args.query.strip() if args.query else ""
    query_re: re.Pattern[str] | None = None
    if query_raw:
        try:
            query_re = re.compile(query_raw, re.IGNORECASE)
        except re.error:
            query_re = re.compile(re.escape(query_raw), re.IGNORECASE)

    filtered: list[dict[str, Any]] = []
    for item in states:
        if not isinstance(item, dict):
            continue
        eid = str(item.get("entity_id") or "")
        ent_state = str(item.get("state") or "")
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        friendly = str(attrs.get("friendly_name") or "")
        if domain_prefix and not eid.lower().startswith(domain_prefix):
            continue
        if state_filter and ent_state.lower() != state_filter:
            continue
        if query_re and not (query_re.search(eid) or query_re.search(friendly)):
            continue
        filtered.append(_compact_state(item) if args.compact else item)
        if args.limit and args.limit > 0 and len(filtered) >= args.limit:
            break
    return filtered


def _cmd_context() -> dict[str, Any]:
    states = _ha_get("/states")
    if not isinstance(states, list):
        states = []

    people: list[dict[str, Any]] = []
    alarms: list[dict[str, Any]] = []
    sun: dict[str, Any] | None = None
    weather: list[dict[str, Any]] = []
    cameras: list[dict[str, Any]] = []
    sensors: list[dict[str, Any]] = []

    for item in states:
        if not isinstance(item, dict):
            continue
        eid = str(item.get("entity_id") or "")
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        name = str(attrs.get("friendly_name") or eid)
        state = item.get("state")
        last_changed = item.get("last_changed")

        if eid.startswith("person."):
            people.append(
                {
                    "entity_id": eid,
                    "name": name,
                    "state": state,
                    "last_changed": last_changed,
                }
            )
        elif eid.startswith("alarm_control_panel."):
            alarms.append(
                {
                    "entity_id": eid,
                    "name": name,
                    "state": state,
                    "last_changed": last_changed,
                }
            )
        elif eid == "sun.sun":
            sun = {
                "state": state,
                "elevation": attrs.get("elevation"),
                "next_rising": attrs.get("next_rising"),
                "next_setting": attrs.get("next_setting"),
            }
        elif eid.startswith("weather."):
            weather.append(
                {
                    "entity_id": eid,
                    "name": name,
                    "state": state,
                    "temperature": attrs.get("temperature"),
                    "wind_speed": attrs.get("wind_speed"),
                }
            )
        elif eid.startswith("camera."):
            cameras.append({"entity_id": eid, "name": name, "state": state})
        elif eid.startswith("binary_sensor."):
            dclass = str(attrs.get("device_class") or "").lower()
            if dclass in ACTIVE_SENSOR_DEVICE_CLASSES:
                sensors.append(
                    {
                        "entity_id": eid,
                        "name": name,
                        "device_class": dclass,
                        "state": state,
                        "last_changed": last_changed,
                    }
                )

    # Sort "on" sensors first, newest last_changed first within each group.
    on_sensors = sorted(
        [s for s in sensors if str(s.get("state") or "").lower() == "on"],
        key=lambda s: str(s.get("last_changed") or ""),
        reverse=True,
    )
    other_sensors = sorted(
        [s for s in sensors if str(s.get("state") or "").lower() != "on"],
        key=lambda s: str(s.get("last_changed") or ""),
        reverse=True,
    )

    return {
        "people": people,
        "alarms": alarms,
        "sun": sun,
        "weather": weather,
        "cameras": cameras,
        "active_sensors": (on_sensors + other_sensors)[:30],
    }


def _cmd_history(entity_id: str, hours: float, limit: int) -> dict[str, Any]:
    clean_eid = entity_id.strip()
    start_dt = datetime.now(UTC) - timedelta(hours=max(0.05, hours))
    start_iso = urllib.parse.quote(start_dt.isoformat(), safe="")
    filter_q = urllib.parse.quote(clean_eid, safe=".")
    path = (
        f"/history/period/{start_iso}"
        f"?filter_entity_id={filter_q}&minimal_response=1&no_attributes=1"
    )
    payload = _ha_get(path)
    transitions: list[dict[str, Any]] = []
    if isinstance(payload, list) and payload and isinstance(payload[0], list):
        for entry in payload[0]:
            if isinstance(entry, dict):
                transitions.append(
                    {
                        "state": entry.get("state"),
                        "last_changed": entry.get("last_changed"),
                    }
                )
    if limit > 0:
        transitions = transitions[-limit:]
    return {"entity_id": clean_eid, "hours": hours, "transitions": transitions}


def _cmd_media(subdir: str | None, limit: int) -> dict[str, Any]:
    primary, roots = _allowed_media_roots()
    if not roots:
        raise RuntimeError("No permitted media roots configured")

    scan_roots: list[Path]
    if subdir and subdir.strip():
        raw_sub = Path(subdir.strip())
        candidate = _resolve_real(raw_sub if raw_sub.is_absolute() else primary / raw_sub)
        if not any(_is_within(candidate, root) for root in roots):
            raise RuntimeError(f"Requested subdir {subdir!r} escapes permitted media directories")
        scan_roots = [candidate]
    else:
        scan_roots = roots

    found: list[tuple[float, dict[str, Any]]] = []
    seen_paths: set[Path] = set()
    for scan_root in scan_roots:
        if not scan_root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(scan_root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            cur_dir = Path(dirpath)
            for filename in filenames:
                if filename.startswith("."):
                    continue
                file_path = cur_dir / filename
                real_file = _resolve_real(file_path)
                if not any(_is_within(real_file, root) for root in roots):
                    continue
                if real_file.suffix.lower() not in MEDIA_EXTENSIONS:
                    continue
                if real_file in seen_paths or not real_file.is_file():
                    continue
                try:
                    stat = real_file.stat()
                except OSError:
                    continue
                seen_paths.add(real_file)
                found.append(
                    (
                        stat.st_mtime,
                        {
                            "path": str(real_file),
                            "size_bytes": stat.st_size,
                            "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=UTC)
                            .isoformat()
                            .replace("+00:00", "Z"),
                        },
                    )
                )

    found.sort(key=lambda item: item[0], reverse=True)
    capped = [entry for _, entry in found[: max(1, limit)]]
    return {"roots": [str(r) for r in roots], "count": len(capped), "files": capped}


def _cmd_snapshot(camera_entity_id: str) -> dict[str, Any]:
    eid = camera_entity_id.strip().lower()
    if not CAMERA_ENTITY_RE.fullmatch(eid):
        raise ValueError(f"Invalid camera entity_id: {camera_entity_id!r}")

    data, ctype = _ha_get_raw(
        f"/camera_proxy/{urllib.parse.quote(eid, safe='.')}",
        max_bytes=MAX_SNAPSHOT_BYTES,
    )
    if not data:
        raise RuntimeError(f"Empty snapshot returned by camera_proxy for {eid}")

    ctype_lower = ctype.split(";", 1)[0].strip().lower()
    if ctype_lower == "image/png":
        ext = ".png"
    elif ctype_lower == "image/webp":
        ext = ".webp"
    else:
        ext = ".jpg"

    workspace_raw = os.environ.get("AGY_AGENT_WORKSPACE", "").strip()
    if workspace_raw:
        snap_dir = Path(workspace_raw) / ".snapshots"
    else:
        snap_dir = Path(os.environ.get("TMPDIR") or tempfile.gettempdir()) / "ha_snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    safe_name = eid.replace(".", "_")
    dest = snap_dir / f"{safe_name}_{ts}{ext}"

    fd, tmp_name = tempfile.mkstemp(dir=str(snap_dir), prefix=f".{dest.name}.")
    try:
        os.write(fd, data)
        os.close(fd)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise

    return {
        "entity_id": eid,
        "path": str(dest),
        "content_type": ctype_lower or "image/jpeg",
        "size_bytes": len(data),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GET-only Home Assistant Core API & media CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_states = sub.add_parser("states", help="List entity states")
    p_states.add_argument("--domain", default="", help="Optional domain filter (e.g. camera)")
    p_states.add_argument("--state", default="", help="Optional state filter (e.g. on, home)")
    p_states.add_argument("--query", default="", help="Regex/substring match on entity_id or name")
    p_states.add_argument("--limit", type=int, default=0, help="Max results (0 = unlimited)")
    p_states.add_argument("--compact", action="store_true", help="Return compact summary dicts")

    p_state = sub.add_parser("state", help="Get state for one entity_id")
    p_state.add_argument("entity_id")

    sub.add_parser("config", help="Get HA Core configuration metadata")
    sub.add_parser("services", help="List HA service domains")
    sub.add_parser("context", help="Compact home context (people, alarms, sun, weather, sensors)")

    p_hist = sub.add_parser("history", help="Recent state transitions for an entity")
    p_hist.add_argument("entity_id")
    p_hist.add_argument("--hours", type=float, default=2.0, help="Lookback hours (default 2)")
    p_hist.add_argument("--limit", type=int, default=25, help="Max transitions (default 25)")

    p_media = sub.add_parser("media", help="List newest media files under permitted media roots")
    p_media.add_argument("--subdir", default=None, help="Optional subdirectory under /media")
    p_media.add_argument("--limit", type=int, default=20, help="Max files (default 20)")

    p_snap = sub.add_parser("snapshot", help="Fetch live camera_proxy snapshot into temp workspace")
    p_snap.add_argument("camera_entity_id")

    args = parser.parse_args(argv)
    try:
        if args.command == "states":
            out: Any = _cmd_states(args)
        elif args.command == "state":
            eid = urllib.parse.quote(args.entity_id.strip(), safe=".")
            out = _ha_get(f"/states/{eid}")
        elif args.command == "config":
            out = _ha_get("/config")
        elif args.command == "services":
            out = _ha_get("/services")
        elif args.command == "context":
            out = _cmd_context()
        elif args.command == "history":
            out = _cmd_history(args.entity_id, args.hours, args.limit)
        elif args.command == "media":
            out = _cmd_media(args.subdir, args.limit)
        elif args.command == "snapshot":
            out = _cmd_snapshot(args.camera_entity_id)
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
    except (RuntimeError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

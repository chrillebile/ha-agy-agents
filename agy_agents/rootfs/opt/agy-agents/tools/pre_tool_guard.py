#!/usr/bin/env python3
"""Antigravity PreToolUse safety guard enforcing per-tier boundaries.

CRITICAL: User/workspace PreToolUse hooks in Antigravity fail open on non-zero exit
codes or malformed JSON. This script ALWAYS exits 0 and emits a JSON deny decision
on any parse or runtime error.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "delete_file",
    }
)
READ_TOOLS = frozenset({"read_file", "view_file", "view_file_outline", "view_code_item"})
LIST_TOOLS = frozenset({"list_dir", "find_by_name", "ls", "glob"})
COMMAND_TOOLS = frozenset({"run_command"})
MCP_TOOLS = frozenset({"call_mcp_tool"})
INTERNAL_CONTROL_TOOLS = frozenset({"finish", "update_focus", "update_steps"})

SHELL_META_RE = re.compile(r"[;&|`$><\r\n]")
PATH_ARG_KEYS = ("Path", "AbsolutePath", "TargetFile", "path", "file_path")
LIST_PATH_ARG_KEYS = (
    "DirectoryPath",
    "SearchDirectory",
    "Path",
    "AbsolutePath",
    "path",
    "dir",
    "directory",
)

DANGEROUS_HA_DELETE_TOOLS = frozenset(
    {"delete_automation", "delete_script", "delete_scene", "ha_delete_automation"}
)
DANGEROUS_HA_DOMAINS = frozenset({"lock", "alarm_control_panel"})
DANGEROUS_HA_SERVICES = frozenset(
    {
        ("homeassistant", "restart"),
        ("homeassistant", "stop"),
        ("hassio", "host_reboot"),
        ("hassio", "host_shutdown"),
        ("hassio", "addon_uninstall"),
        ("hassio", "restore_full"),
        ("hassio", "restore_partial"),
    }
)
SECURITY_COVER_SERVICES = frozenset({"open_cover", "close_cover", "toggle", "set_cover_position"})
SECURITY_COVER_KEYWORDS = (
    "garage",
    "gate",
    "entry",
    "front_door",
    "back_door",
    "carport",
)

DANGEROUS_HA_PATTERNS = (
    re.compile(r"\block[./]unlock\b", re.IGNORECASE),
    re.compile(r"\balarm_control_panel[./]alarm_disarm\b", re.IGNORECASE),
    re.compile(r"\balarm_disarm\b", re.IGNORECASE),
    re.compile(r"\bdelete_automation\b", re.IGNORECASE),
    re.compile(r"\bdelete_script\b", re.IGNORECASE),
    re.compile(r"\bdelete_scene\b", re.IGNORECASE),
    re.compile(r"\bhomeassistant[./]restart\b", re.IGNORECASE),
    re.compile(r"\bhassio[./]host_reboot\b", re.IGNORECASE),
    re.compile(r"\bhassio[./]host_shutdown\b", re.IGNORECASE),
)

DANGEROUS_CMD_PATTERNS = (
    re.compile(r"\bha\s+host\s+(reboot|shutdown)\b", re.IGNORECASE),
    re.compile(r"\bha\s+core\s+(restart|stop|rebuild)\b", re.IGNORECASE),
    re.compile(r"\bha\s+os\s+(boot|update|import|config)\b", re.IGNORECASE),
    re.compile(r"\b(reboot|shutdown|poweroff|halt)\b", re.IGNORECASE),
    re.compile(r"\brm\b.*\b(automations|scripts|scenes|configuration)\.ya?ml\b", re.IGNORECASE),
)


def _is_mcp_tool(tool_name: str) -> bool:
    lower = tool_name.lower()
    return (
        tool_name in MCP_TOOLS
        or lower.startswith(("mcp_", "ha_", "hai-mcp", "hai_mcp", "home_assistant"))
        or "/" in tool_name
        or ":" in tool_name
    )


def _extract_entity_ids(payload: dict[str, Any]) -> list[str]:
    found: list[str] = []
    containers: list[dict[str, Any]] = []
    queue: list[dict[str, Any]] = [payload]
    while queue:
        cur = queue.pop(0)
        containers.append(cur)
        for sub_key in ("service_data", "target", "data", "payload"):
            sub = cur.get(sub_key)
            if isinstance(sub, dict):
                queue.append(sub)
    for container in containers:
        raw = container.get("entity_id")
        if isinstance(raw, str) and raw.strip():
            found.append(raw.strip().lower())
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, str) and item.strip():
                    found.append(item.strip().lower())
    return found


def _check_dangerous_ha_tool(tool_name: str, args: dict[str, Any]) -> str | None:
    eff_name = tool_name.strip()
    eff_args: dict[str, Any] = args

    if eff_name in MCP_TOOLS:
        inner_name = args.get("ToolName") or args.get("tool_name")
        if isinstance(inner_name, str) and inner_name.strip():
            eff_name = inner_name.strip()
        raw_inner_args = args.get("Arguments")
        if isinstance(raw_inner_args, dict):
            eff_args = raw_inner_args
        elif isinstance(raw_inner_args, str) and raw_inner_args.strip():
            try:
                parsed = json.loads(raw_inner_args)
                if isinstance(parsed, dict):
                    eff_args = parsed
            except ValueError:
                pass

    lower_name = eff_name.lower()
    short_name = lower_name.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    if short_name in DANGEROUS_HA_DELETE_TOOLS or any(
        short_name.endswith(f"_{d}") for d in DANGEROUS_HA_DELETE_TOOLS
    ):
        return f"Tier-3 safety guard blocked destructive tool {eff_name!r}"

    payload_dict = eff_args.get("payload") if isinstance(eff_args.get("payload"), dict) else {}
    msg_type = str(eff_args.get("msg_type") or "").strip().lower()
    if (short_name == "ha_ws_command" or msg_type) and msg_type == "supervisor/api":
        serialized_payload = json.dumps(payload_dict).lower()
        for kw in ("reboot", "shutdown", "restart", "stop", "uninstall", "restore"):
            if kw in serialized_payload:
                return f"Tier-3 safety guard blocked supervisor/api action mentioning {kw!r}"

    domain = str(eff_args.get("domain") or payload_dict.get("domain") or "").strip().lower()
    service = str(eff_args.get("service") or payload_dict.get("service") or "").strip().lower()
    if "." in service and not domain:
        domain, service = service.split(".", 1)
    if domain in DANGEROUS_HA_DOMAINS:
        return f"Tier-3 safety guard blocked {domain}.{service or '*'} call"
    if (domain, service) in DANGEROUS_HA_SERVICES:
        return f"Tier-3 safety guard blocked {domain}.{service} call"
    if domain == "cover" and service in SECURITY_COVER_SERVICES:
        for entity_id in _extract_entity_ids(eff_args):
            if any(kw in entity_id for kw in SECURITY_COVER_KEYWORDS):
                return f"Tier-3 safety guard blocked security cover {service} on {entity_id!r}"

    combined = json.dumps(args) + " " + tool_name
    for pat in DANGEROUS_HA_PATTERNS:
        if pat.search(combined):
            return f"Tier-3 safety guard blocked dangerous HA action matching {pat.pattern}"
    return None


def _allow(reason: str = "") -> dict[str, str]:
    out = {"decision": "allow"}
    if reason:
        out["reason"] = reason
    return out


def _deny(reason: str) -> dict[str, str]:
    return {"decision": "deny", "reason": reason}


def _resolve_safe(path_str: str, base_dir: Path | None = None) -> Path:
    raw = Path(path_str)
    if not raw.is_absolute() and base_dir is not None:
        raw = base_dir / raw
    return Path(os.path.realpath(str(raw)))


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _extract_path_arg(args: dict[str, Any]) -> str:
    for key in PATH_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_list_path_arg(args: dict[str, Any]) -> str:
    for key in LIST_PATH_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _backup_yaml_if_needed(target: Path, ha_dir: Path, backup_dir: Path) -> None:
    if target.suffix.lower() not in {".yaml", ".yml"}:
        return
    if not target.is_file() or not _is_within(target, ha_dir):
        return
    rel = target.relative_to(ha_dir)
    sanitized_rel = str(rel).replace("/", "__").replace("..", "_")
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup_dir.mkdir(parents=True, exist_ok=True)
    dst = backup_dir / f"{ts}_{sanitized_rel}"
    shutil.copy2(str(target), str(dst))


def _check_allowlisted_tool_command(
    command_line: str,
    allowed_tools: set[str],
    tools_dir: Path,
    forbidden_roots: list[Path],
) -> dict[str, str]:
    if not command_line.strip():
        return _deny("Empty command rejected by guard")
    if SHELL_META_RE.search(command_line):
        return _deny("Shell metacharacters/chaining are forbidden in this trust tier")
    try:
        tokens = shlex.split(command_line)
    except ValueError:
        return _deny("Unparseable shell command rejected by guard")
    if len(tokens) < 2:
        return _deny("Only allowlisted bundled read-only tools may be executed")

    exe = Path(tokens[0]).name
    if not exe.startswith("python3") and exe != "python":
        return _deny(f"Executable {exe!r} is not allowed in this trust tier")

    script_real = _resolve_safe(tokens[1])
    if not _is_within(script_real, tools_dir):
        return _deny("Command target must reside inside the bundled tools directory")

    tool_stem = script_real.stem
    if script_real.suffix != ".py" or tool_stem not in allowed_tools:
        return _deny(f"Tool {tool_stem!r} is not enabled for this agent")

    # Reject any argument pointing into forbidden directories (including symlink targets)
    for arg in tokens[2:]:
        if arg.startswith("-"):
            if "=" in arg:
                _, rhs = arg.split("=", 1)
                if "/" in rhs or rhs.startswith("~"):
                    resolved_rhs = _resolve_safe(rhs)
                    if any(_is_within(resolved_rhs, fr) for fr in forbidden_roots):
                        return _deny(f"Argument path {rhs!r} targets a forbidden directory")
            continue
        if "/" in arg or arg.startswith("~") or "secrets.env" in arg:
            resolved_arg = _resolve_safe(arg)
            if any(_is_within(resolved_arg, fr) for fr in forbidden_roots):
                return _deny(f"Argument path {arg!r} targets a forbidden directory")
        if "secrets.env" in arg or "bearer_token" in arg or ".auth" in arg:
            return _deny("Argument references protected credential files")

    return _allow()


def evaluate_event(event: dict[str, Any]) -> dict[str, str]:
    """Evaluate a PreToolUse hook event against the agent's trust tier."""
    tier = os.environ.get("AGY_TRUST_TIER", "restricted").strip().lower()
    workspace_raw = os.environ.get("AGY_AGENT_WORKSPACE", "")
    workspace_dir = _resolve_safe(workspace_raw) if workspace_raw else Path("/nonexistent")
    tools_dir = _resolve_safe(os.environ.get("AGY_TOOLS_DIR", "/opt/agy-agents/tools"))
    data_dir = _resolve_safe(os.environ.get("AGY_DATA_DIR", "/data"))
    ha_dir = _resolve_safe(os.environ.get("AGY_HA_CONFIG_DIR", "/homeassistant"))
    media_dir = _resolve_safe(os.environ.get("AGY_MEDIA_DIR", "/media"))
    backup_dir = _resolve_safe(os.environ.get("AGY_BACKUP_DIR", str(data_dir / "backups")))
    allow_dangerous_ha = os.environ.get("AGY_ALLOW_DANGEROUS_HA", "0") == "1"
    allowed_tools = {
        t.strip() for t in os.environ.get("AGY_ALLOWED_TOOLS", "").split(",") if t.strip()
    }

    tool_call = event.get("toolCall")
    if not isinstance(tool_call, dict):
        return _deny("Missing toolCall object in PreToolUse payload")
    tool_name = str(tool_call.get("name") or "").strip()
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    cwd_raw = str(event.get("cwd") or "")
    cwd_path = _resolve_safe(cwd_raw) if cwd_raw else workspace_dir

    always_forbidden = [
        data_dir / ".auth",
        data_dir / "bearer_token",
    ]
    restricted_forbidden = [
        ha_dir,
        Path("/homeassistant"),
        Path("/backup"),
        backup_dir,
        data_dir / "agents",
        data_dir / ".auth",
        data_dir / "bearer_token",
        Path("/etc"),
        Path("/proc"),
    ]
    extra_dirs: list[Path] = []
    for raw_extra in os.environ.get("AGY_EXTRA_DIRS", "").split(os.pathsep):
        cleaned = raw_extra.strip()
        if not cleaned:
            continue
        candidate = _resolve_safe(cleaned)
        if any(_is_within(candidate, fr) for fr in restricted_forbidden):
            continue
        extra_dirs.append(candidate)

    # ------------------------------------------------------------------
    # Tier: restricted
    # ------------------------------------------------------------------
    if tier == "restricted":
        if tool_name in INTERNAL_CONTROL_TOOLS:
            return _allow()
        if tool_name in WRITE_TOOLS:
            return _deny("File writes are forbidden for restricted agents")
        if tool_name in READ_TOOLS:
            p = _extract_path_arg(args)
            if not p:
                return _deny("Missing path argument in read tool call")
            target = _resolve_safe(p, cwd_path)
            if target.name == "secrets.env":
                return _deny("Reading secrets.env is forbidden")
            if any(_is_within(target, fr) for fr in restricted_forbidden):
                return _deny(f"Access to {target} is forbidden for restricted agents")
            if not _is_within(target, workspace_dir):
                return _deny("Restricted agents may only read files inside their own workspace")
            return _allow()
        if tool_name in COMMAND_TOOLS:
            cmd = str(args.get("CommandLine") or "")
            return _check_allowlisted_tool_command(
                cmd, allowed_tools, tools_dir, restricted_forbidden
            )
        if _is_mcp_tool(tool_name):
            return _deny("MCP tool calls are forbidden for restricted agents")
        return _deny(f"Tool {tool_name!r} is not permitted for restricted agents")

    # ------------------------------------------------------------------
    # Tier: ha-readonly
    # ------------------------------------------------------------------
    if tier == "ha-readonly":
        if tool_name in INTERNAL_CONTROL_TOOLS:
            return _allow()
        if tool_name in WRITE_TOOLS:
            return _deny("File writes are forbidden for ha-readonly agents")
        if tool_name in READ_TOOLS:
            p = _extract_path_arg(args)
            if not p:
                return _deny("Missing path argument in read tool call")
            target = _resolve_safe(p, cwd_path)
            if target.name == "secrets.env" or target.name == "secrets.yaml":
                return _deny("Reading secrets files is forbidden")
            if any(_is_within(target, fr) for fr in restricted_forbidden):
                return _deny(f"Access to {target} is forbidden for ha-readonly agents")
            if not (
                _is_within(target, workspace_dir)
                or _is_within(target, media_dir)
                or any(_is_within(target, ed) for ed in extra_dirs)
            ):
                return _deny(
                    "ha-readonly agents may only read inside workspace, /media, or extra_dirs"
                )
            return _allow()
        if tool_name in LIST_TOOLS:
            p = _extract_list_path_arg(args)
            if not p:
                return _deny("Missing directory path argument in list tool call")
            target = _resolve_safe(p, cwd_path)
            if any(_is_within(target, fr) for fr in restricted_forbidden):
                return _deny(f"Listing {target} is forbidden for ha-readonly agents")
            if not (
                _is_within(target, workspace_dir)
                or _is_within(target, media_dir)
                or any(_is_within(target, ed) for ed in extra_dirs)
            ):
                return _deny(
                    "ha-readonly agents may only list inside workspace, /media, or extra_dirs"
                )
            return _allow()
        if tool_name in COMMAND_TOOLS:
            cmd = str(args.get("CommandLine") or "")
            return _check_allowlisted_tool_command(
                cmd, allowed_tools, tools_dir, restricted_forbidden
            )
        if _is_mcp_tool(tool_name):
            return _deny("MCP tool calls are forbidden for ha-readonly agents")
        return _deny(f"Tool {tool_name!r} is not permitted for ha-readonly agents")

    # ------------------------------------------------------------------
    # Tier: ha-admin
    # ------------------------------------------------------------------
    if tier == "ha-admin":
        if tool_name in READ_TOOLS or tool_name in WRITE_TOOLS:
            p = _extract_path_arg(args)
            if p:
                target = _resolve_safe(p, cwd_path)
                if any(_is_within(target, fr) for fr in always_forbidden):
                    return _deny("Access to add-on auth or bearer token files is forbidden")
                if target.name == "secrets.env" and _is_within(target, data_dir / "agents"):
                    return _deny("Access to agent secrets.env files is forbidden")
                if tool_name in WRITE_TOOLS:
                    if (
                        not allow_dangerous_ha
                        and tool_name == "delete_file"
                        and target.name in {"automations.yaml", "scripts.yaml", "scenes.yaml"}
                    ):
                        return _deny("Deleting core HA automation/script/scene files is blocked")
                    _backup_yaml_if_needed(target, ha_dir, backup_dir)
            return _allow()

        if _is_mcp_tool(tool_name):
            if not allow_dangerous_ha:
                blocked_reason = _check_dangerous_ha_tool(tool_name, args)
                if blocked_reason:
                    return _deny(blocked_reason)
            return _allow()

        if tool_name in COMMAND_TOOLS:
            cmd = str(args.get("CommandLine") or "")
            if any(marker in cmd for marker in (".auth", "bearer_token", "secrets.env")):
                return _deny("Command references protected add-on credentials")
            if not allow_dangerous_ha:
                for pat in DANGEROUS_CMD_PATTERNS:
                    if pat.search(cmd):
                        return _deny(
                            f"Tier-3 safety guard blocked dangerous command matching {pat.pattern}"
                        )
            return _allow()

        return _allow()

    return _deny(f"Unknown trust tier {tier!r}")


def main() -> int:
    try:
        raw = sys.stdin.read()
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            decision = _deny("PreToolUse payload must be a JSON object")
        else:
            decision = evaluate_event(event)
    except BaseException as exc:  # noqa: BLE001
        decision = _deny(f"Guard internal error (fail-closed): {exc}")
    sys.stdout.write(json.dumps(decision) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

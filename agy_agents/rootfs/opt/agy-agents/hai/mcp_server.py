"""Model Context Protocol (MCP) stdio server for the bundled `hai-mcp` toolset."""

from __future__ import annotations

import json
import sys
from typing import Any

from .client import HAAPIError, HAClient
from .config import ConfigError
from .safety import SafetyConfirmationRequiredError
from .topology import sync_topology

TOOLS: list[dict[str, Any]] = [
    {
        "name": "ha_status",
        "description": (
            "Check Home Assistant connectivity, version, location, state, and credential source."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_sync_topology",
        "description": (
            "Pull Floors, Areas, Devices, and Entities via WebSocket and regenerate "
            "`context/home_map.md`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_search_entities",
        "description": (
            "Search Home Assistant entities by regex query, domain, area, state, or device_class."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Regex matching entity_id or friendly_name",
                },
                "domain": {
                    "type": "string",
                    "description": "Filter by domain (e.g. light, switch, sensor, climate)",
                },
                "state": {
                    "type": "string",
                    "description": "Filter by state (e.g. on, off, unavailable, unknown)",
                },
                "area": {
                    "type": "string",
                    "description": "Regex matching Area name or area_id",
                },
                "device_class": {
                    "type": "string",
                    "description": "Filter by device_class (e.g. battery, temperature)",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max results (default 100)",
                    "default": 100,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_get_state",
        "description": "Get the full state and attributes for a single Home Assistant entity_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_id": {
                    "type": "string",
                    "description": "Entity ID, e.g. light.living_room",
                },
            },
            "required": ["entity_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_call_service",
        "description": (
            "Call a Home Assistant service (e.g. light.turn_on, climate.set_temperature). "
            "Tier 3 security/system actions (locks, alarm, garage/gate covers, host reboot) "
            "require explicit user confirmation before setting `confirm: true`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Service domain, e.g. light, switch, climate",
                },
                "service": {
                    "type": "string",
                    "description": "Service name, e.g. turn_on, set_temperature",
                },
                "service_data": {
                    "type": "object",
                    "description": (
                        'Service data payload (e.g. {"entity_id": "light.kitchen", '
                        '"brightness_pct": 80})'
                    ),
                },
                "return_response": {"type": "boolean", "default": False},
                "confirm": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Set true ONLY after explicit confirmation on a Tier 3 operation."
                    ),
                },
                "dry_run": {"type": "boolean", "default": False},
            },
            "required": ["domain", "service"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_eval_template",
        "description": "Evaluate a Jinja2 template string against live Home Assistant state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "template": {
                    "type": "string",
                    "description": "Jinja2 template string to evaluate",
                },
            },
            "required": ["template"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_list_automations",
        "description": (
            "List automations, scripts, or scenes with entity_id, internal config_id, "
            "state, and last_triggered."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": ["automation", "script", "scene"],
                    "default": "automation",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_get_automation",
        "description": (
            "Fetch the full UI/API JSON configuration for an automation, script, or scene."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "identifier": {
                    "type": "string",
                    "description": "Entity ID (e.g. automation.morning_routine) or config ID",
                },
                "domain": {
                    "type": "string",
                    "enum": ["automation", "script", "scene"],
                    "default": "automation",
                },
            },
            "required": ["identifier"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_save_automation",
        "description": (
            "Create or update a UI/API automation, script, or scene. Automatically saves a "
            "pre-edit backup snapshot under /data/backups/ and reloads the domain."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "identifier": {
                    "type": "string",
                    "description": "Existing entity_id/config_id or a new unique ID/slug",
                },
                "domain": {
                    "type": "string",
                    "enum": ["automation", "script", "scene"],
                    "default": "automation",
                },
                "config": {
                    "type": "object",
                    "description": "Full automation/script/scene configuration JSON object",
                },
            },
            "required": ["identifier", "config"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_delete_automation",
        "description": (
            "Backup and delete a UI/API automation, script, or scene (requires confirmation)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "identifier": {
                    "type": "string",
                    "description": "Entity ID or internal config ID",
                },
                "domain": {
                    "type": "string",
                    "enum": ["automation", "script", "scene"],
                    "default": "automation",
                },
                "confirm": {"type": "boolean", "default": False},
            },
            "required": ["identifier"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_list_traces",
        "description": (
            "List recent execution traces for automations or scripts via WebSocket (`trace/list`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": ["automation", "script"],
                    "default": "automation",
                },
                "item_id": {
                    "type": "string",
                    "description": "Optional automation/script entity_id or config_id filter",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_get_trace",
        "description": (
            "Fetch full step-by-step execution trace details for an automation or script run."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "item_id": {
                    "type": "string",
                    "description": "Automation/script entity_id or config_id",
                },
                "run_id": {
                    "type": "string",
                    "description": "Run ID obtained from `ha_list_traces`",
                },
                "domain": {
                    "type": "string",
                    "enum": ["automation", "script"],
                    "default": "automation",
                },
            },
            "required": ["item_id", "run_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_get_history",
        "description": "Fetch state history for one or more entity_ids over the past N hours.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of entity_ids to inspect",
                },
                "hours": {
                    "type": "number",
                    "default": 24.0,
                    "description": "Lookback window in hours",
                },
            },
            "required": ["entity_ids"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_get_logs",
        "description": "Fetch recent Home Assistant system warning/error logs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_lovelace_dashboard",
        "description": (
            "List Lovelace dashboards, get a dashboard config, or save an updated config "
            "(with automatic backup)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "get", "save"]},
                "url_path": {
                    "type": "string",
                    "description": "Dashboard url_path (omit for the default overview dashboard)",
                },
                "config": {
                    "type": "object",
                    "description": "Full dashboard config object when action is 'save'",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_ws_command",
        "description": (
            "Send a raw WebSocket command to Home Assistant "
            "(e.g. `config/entity_registry/list`, `input_boolean/list`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "msg_type": {"type": "string", "description": "WebSocket command `type`"},
                "payload": {
                    "type": "object",
                    "description": "Additional key-value fields for the WebSocket command",
                },
            },
            "required": ["msg_type"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_audit_setup",
        "description": (
            "Run an engineering audit of the Home Assistant setup: entity counts by integration, "
            "unavailable/unknown entities grouped by integration, low batteries (<25%), "
            "and Assist/MCP exposure count."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_update_entity_registry",
        "description": (
            "Backup and update an entity in the Home Assistant Entity Registry "
            "(name, area_id, aliases, labels, disabled_by, or new_entity_id)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_id": {"type": "string", "description": "Target entity_id"},
                "updates": {
                    "type": "object",
                    "description": (
                        'Fields to update (e.g. {"name": "...", "area_id": "...", '
                        '"aliases": ["..."], "labels": ["..."], "disabled_by": "user"})'
                    ),
                },
            },
            "required": ["entity_id", "updates"],
            "additionalProperties": False,
        },
    },
    {
        "name": "ha_manage_assist_exposure",
        "description": (
            "List or update which entities are exposed to Home Assistant Assist / built-in MCP "
            "via `homeassistant/expose_entity`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "set"]},
                "entity_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Entity IDs to expose or unexpose when action is 'set'",
                },
                "should_expose": {
                    "type": "boolean",
                    "description": "True to expose, False to unexpose when action is 'set'",
                },
                "assistants": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": 'Target assistants (default: ["conversation"])',
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
]


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    client = HAClient()

    if name == "ha_status":
        return client.get_status()
    if name == "ha_sync_topology":
        return sync_topology(client)
    if name == "ha_search_entities":
        return client.search_entities(
            query=args.get("query"),
            domain=args.get("domain"),
            state=args.get("state"),
            area=args.get("area"),
            device_class=args.get("device_class"),
            limit=int(args.get("limit", 100)),
        )
    if name == "ha_get_state":
        return client.get_state(args["entity_id"])
    if name == "ha_call_service":
        return client.call_service(
            domain=args["domain"],
            service=args["service"],
            service_data=args.get("service_data"),
            return_response=bool(args.get("return_response", False)),
            confirm=bool(args.get("confirm", False)),
            dry_run=bool(args.get("dry_run", False)),
        )
    if name == "ha_eval_template":
        return {"rendered": client.eval_template(args["template"])}
    if name == "ha_list_automations":
        return client.list_automations(domain=args.get("domain", "automation"))
    if name == "ha_get_automation":
        return client.get_item_config(args.get("domain", "automation"), args["identifier"])
    if name == "ha_save_automation":
        return client.save_item_config(
            domain=args.get("domain", "automation"),
            identifier=args["identifier"],
            config_payload=args["config"],
        )
    if name == "ha_delete_automation":
        return client.delete_item_config(
            domain=args.get("domain", "automation"),
            identifier=args["identifier"],
            confirm=bool(args.get("confirm", False)),
        )
    if name == "ha_list_traces":
        return client.list_traces(
            domain=args.get("domain", "automation"), item_id=args.get("item_id")
        )
    if name == "ha_get_trace":
        return client.get_trace(
            domain=args.get("domain", "automation"),
            item_id=args["item_id"],
            run_id=args["run_id"],
        )
    if name == "ha_get_history":
        return client.get_history(
            entity_ids=args["entity_ids"],
            hours=float(args.get("hours", 24.0)),
        )
    if name == "ha_get_logs":
        return client.get_system_logs(limit=int(args.get("limit", 50)))
    if name == "ha_lovelace_dashboard":
        action = args["action"]
        url_path = args.get("url_path")
        if action == "list":
            return client.list_dashboards()
        if action == "get":
            return client.get_dashboard_config(url_path=url_path)
        if action == "save":
            if not args.get("config"):
                raise ValueError("`config` object is required when action is 'save'.")
            return client.save_dashboard_config(args["config"], url_path=url_path)
        raise ValueError(f"Unsupported dashboard action: {action}")
    if name == "ha_ws_command":
        extra = args.get("payload") or {}
        return client.ws_command(args["msg_type"], **extra)
    if name == "ha_audit_setup":
        return client.audit_setup()
    if name == "ha_update_entity_registry":
        return client.update_entity_registry(args["entity_id"], **(args.get("updates") or {}))
    if name == "ha_manage_assist_exposure":
        if args["action"] == "list":
            return client.list_exposed_entities()
        return client.set_entity_exposure(
            entity_ids=args.get("entity_ids") or [],
            should_expose=bool(args.get("should_expose", True)),
            assistants=args.get("assistants"),
        )

    raise ValueError(f"Unknown tool: {name}")


def _send_response(resp: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_request(msg: dict[str, Any]) -> None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        return

    if method == "initialize":
        client_proto = params.get("protocolVersion", "2024-11-05")
        _send_response(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "hai-mcp", "version": "0.1.0"},
                },
            }
        )
        return

    if method == "ping":
        _send_response({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return

    if method == "tools/list":
        _send_response({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        return

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            result = _dispatch_tool(tool_name, tool_args)
            text = json.dumps(result, indent=2, ensure_ascii=False)
            _send_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "isError": False,
                    },
                }
            )
        except (
            ConfigError,
            SafetyConfirmationRequiredError,
            HAAPIError,
            ValueError,
            Exception,
        ) as exc:
            err_text = json.dumps(
                {"error": type(exc).__name__, "message": str(exc)},
                indent=2,
                ensure_ascii=False,
            )
            _send_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": err_text}],
                        "isError": True,
                    },
                }
            )
        return

    _send_response(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    )


def main() -> int:
    """Run the MCP stdio JSON-RPC 2.0 loop."""
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("content-length:"):
            length = int(stripped.split(":", 1)[1].strip())
            sys.stdin.readline()
            body = sys.stdin.read(length)
            msg = json.loads(body)
        else:
            msg = json.loads(stripped)
        _handle_request(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

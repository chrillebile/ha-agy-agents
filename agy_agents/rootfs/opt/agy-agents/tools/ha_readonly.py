#!/usr/bin/env python3
"""Read-only Home Assistant Core API CLI helper (GET-only, stdlib-only)."""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _ha_get(path: str) -> Any:
    token = os.environ.get("SUPERVISOR_TOKEN", "").strip()
    if not token:
        raise RuntimeError("SUPERVISOR_TOKEN is not available to this agent")
    base_url = os.environ.get("HA_API_URL", "http://supervisor/core/api").rstrip("/")
    url = f"{base_url}/{path.lstrip('/')}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:250]
        raise RuntimeError(f"HA API HTTP {exc.code} on GET {path}: {body}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"HA API connection error on GET {path}: {exc}") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GET-only Home Assistant Core API CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_states = sub.add_parser("states", help="List entity states")
    p_states.add_argument("--domain", default="", help="Optional domain filter (e.g. camera)")

    p_state = sub.add_parser("state", help="Get state for one entity_id")
    p_state.add_argument("entity_id")

    sub.add_parser("config", help="Get HA Core configuration metadata")
    sub.add_parser("services", help="List HA service domains")

    args = parser.parse_args(argv)
    try:
        if args.command == "states":
            states = _ha_get("/states")
            if args.domain and isinstance(states, list):
                prefix = f"{args.domain.strip().lower()}."
                states = [
                    s
                    for s in states
                    if isinstance(s, dict) and str(s.get("entity_id", "")).startswith(prefix)
                ]
            out: Any = states
        elif args.command == "state":
            eid = urllib.parse.quote(args.entity_id.strip(), safe=".")
            out = _ha_get(f"/states/{eid}")
        elif args.command == "config":
            out = _ha_get("/config")
        elif args.command == "services":
            out = _ha_get("/services")
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
    except RuntimeError as exc:
        print(json.dumps({"error": str(exc)}))
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

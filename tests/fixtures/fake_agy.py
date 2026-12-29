#!/usr/bin/env python3
"""Faithful fake `agy` 1.6.x CLI binary used by automated tests."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def _record_trace(entry: dict) -> None:
    trace_path = os.environ.get("FAKE_AGY_TRACE", "").strip()
    if not trace_path:
        return
    with open(trace_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _parse_flag(args: list[str], name: str) -> str | None:
    if name in args:
        idx = args.index(name)
        if idx + 1 < len(args):
            return args[idx + 1]
    prefix = f"{name}="
    for arg in args:
        if arg.startswith(prefix):
            return arg[len(prefix) :]
    return None


def main() -> int:
    args = sys.argv[1:]
    if not args:
        print("fake-agy: missing args", file=sys.stderr)
        return 1

    if "--version" in args:
        print("agy 1.6.4 (fake-test)")
        return 0

    if args[0] == "login":
        if "--status" in args:
            cli_dir = Path(os.environ.get("HOME", "")) / ".gemini" / "antigravity-cli"
            token_path = cli_dir / "antigravity-oauth-token"
            unified_token_path = cli_dir / "antigravity-oauth-token-unified"
            if (
                os.environ.get("FAKE_AGY_SIGNED_IN", "1") == "1"
                or unified_token_path.exists()
                or token_path.exists()
            ):
                print("Signed in as test@example.com")
                return 0
            print("Not signed in", file=sys.stderr)
            return 1
        print("OAuth login placeholder")
        return 0

    if args[0] == "models":
        print("gemini-4-neon-high  Gemini Neon (High)")
        print("gemini-helium-medium  Gemini Helium (Medium)")
        print("gemini-4-hydrogen-medium  Gemini Hydrogen (Medium)")
        return 0

    if args[0] == "usage":
        payload = {
            "quotas": [
                {
                    "group": "Gemini Models",
                    "limit_name": "5-hour window",
                    "remaining_percent": 82,
                    "remaining_label": "82%",
                    "resets_at": "2026-12-28T17:00:00Z",
                },
                {
                    "group": "Gemini Models",
                    "limit_name": "Weekly window",
                    "remaining_percent": 64,
                    "remaining_label": "64%",
                    "resets_at": "2027-01-04T00:00:00Z",
                },
            ]
        }
        print(json.dumps(payload))
        return 0

    settings_path = _parse_flag(args, "--settings")
    schema_path = _parse_flag(args, "--json-schema")
    prompt = _parse_flag(args, "-p") or _parse_flag(args, "--print") or ""
    home = os.environ.get("HOME", "")
    hooks_path = Path(home) / ".gemini" / "config" / "hooks.json" if home else None
    mcp_path = Path(home) / ".gemini" / "config" / "mcp_config.json" if home else None

    settings_obj = None
    if settings_path and Path(settings_path).is_file():
        settings_obj = json.loads(Path(settings_path).read_text(encoding="utf-8"))
    hooks_obj = None
    if hooks_path and hooks_path.is_file():
        hooks_obj = json.loads(hooks_path.read_text(encoding="utf-8"))
    mcp_obj = None
    if mcp_path and mcp_path.is_file():
        mcp_obj = json.loads(mcp_path.read_text(encoding="utf-8"))

    _record_trace(
        {
            "argv": args,
            "cwd": os.getcwd(),
            "env": dict(os.environ),
            "settings": settings_obj,
            "hooks": hooks_obj,
            "mcp": mcp_obj,
            "prompt": prompt,
            "ts": time.time(),
        }
    )

    sleep_s = float(os.environ.get("FAKE_AGY_SLEEP", "0"))
    if sleep_s > 0:
        time.sleep(sleep_s)

    # Optional test hook: simulate atomic rename token refresh (replacing symlink)
    if os.environ.get("FAKE_AGY_REFRESH_TOKEN") and home:
        tok_path = Path(home) / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        tmp_tok = tok_path.parent / ".token.refresh.tmp"
        tmp_tok.write_text(os.environ["FAKE_AGY_REFRESH_TOKEN"], encoding="utf-8")
        os.replace(tmp_tok, tok_path)

    if os.environ.get("FAKE_AGY_REFRESH_UNIFIED_TOKEN") and home:
        tok_path = Path(home) / ".gemini" / "antigravity-cli" / "antigravity-oauth-token-unified"
        tmp_tok = tok_path.parent / ".token-unified.refresh.tmp"
        tmp_tok.write_text(os.environ["FAKE_AGY_REFRESH_UNIFIED_TOKEN"], encoding="utf-8")
        os.replace(tmp_tok, tok_path)

    if os.environ.get("FAKE_AGY_TOUCH_UNIFIED_SESSION") == "1" and home:
        marker_path = (
            Path(home) / ".gemini" / "antigravity-cli" / "antigravity-oauth-token-unified-session"
        )
        marker_path.parent.mkdir(parents=True, exist_ok=True)
        marker_path.write_bytes(b"")

    # Optional test hook: write an ephemeral brain artifact
    if home:
        brain_dir = Path(home) / ".gemini" / "antigravity-cli" / "brain" / "conv-test"
        brain_dir.mkdir(parents=True, exist_ok=True)
        (brain_dir / "trace.txt").write_text("ephemeral", encoding="utf-8")

    if os.environ.get("FAKE_AGY_FAIL") == "1":
        err_dur = 0 if os.environ.get("FAKE_AGY_ERROR_ZERO_DURATION") == "1" else 0.12
        envelope = {
            "conversation_id": "conv-fail",
            "status": "ERROR",
            "response": "",
            "error": "Simulated agy failure",
            "duration_seconds": err_dur,
            "num_turns": 1,
            "usage": {"input_tokens": 10, "output_tokens": 0, "total_tokens": 10},
        }
        print(json.dumps(envelope))
        return 1

    severity = os.environ.get("FAKE_AGY_SEVERITY", "high")
    likely_fp = os.environ.get("FAKE_AGY_FP", "0") == "1"
    structured = None
    response_text = f"Processed prompt ({len(prompt)} chars)"

    if schema_path and Path(schema_path).is_file():
        structured = {
            "severity": severity,
            "direction": "outbound",
            "likely_false_positive": likely_fp,
            "internal_device": "Office Laptop (192.168.10.25, VLAN 10 Corp)",
            "external_target": "185.220.101.42:443",
            "vt_summary": "VirusTotal: 12/94 malicious detections (Tor exit node)",
            "summary": "Outbound connection matched suspicious TLS signature from VLAN 10.",
            "recommended_action": "Inspect client processes and consider blocking destination.",
        }
        response_text = json.dumps(structured)

    envelope = {
        "conversation_id": "conv-1234",
        "status": "SUCCESS",
        "response": response_text,
        "duration_seconds": 0.42,
        "num_turns": 1,
        "usage": {
            "input_tokens": 420,
            "output_tokens": 110,
            "thinking_tokens": 40,
            "cache_read_tokens": 100,
            "total_tokens": 570,
        },
    }
    if structured is not None:
        if os.environ.get("FAKE_AGY_PROSE_JSON_ONLY") == "1":
            envelope["response"] = (
                "Investigation complete.\n\n```json\n"
                + json.dumps(structured, indent=2)
                + "\n```\n"
            )
        else:
            envelope["structured_output"] = structured
            envelope["json_schema"] = json.loads(Path(schema_path).read_text(encoding="utf-8"))

    print(json.dumps(envelope))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

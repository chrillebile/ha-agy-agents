#!/usr/bin/env python3
"""Read-only VirusTotal v3 IP/domain/URL reputation CLI helper (stdlib-only)."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _redact(text: str, secret: str) -> str:
    return text.replace(secret, "[REDACTED]") if secret and secret in text else text


def _encode_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _verdict_hint(stats: dict[str, Any]) -> str:
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    if malicious >= 3:
        return "malicious"
    if malicious >= 1 or suspicious >= 2:
        return "suspicious"
    return "clean_or_unknown"


def _summarize_response(kind: str, indicator: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    stats = (
        attrs.get("last_analysis_stats")
        if isinstance(attrs.get("last_analysis_stats"), dict)
        else {}
    )
    return {
        "available": True,
        "type": kind,
        "indicator": indicator,
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "harmless": int(stats.get("harmless") or 0),
        "undetected": int(stats.get("undetected") or 0),
        "reputation": attrs.get("reputation"),
        "asn": attrs.get("asn"),
        "as_owner": attrs.get("as_owner"),
        "country": attrs.get("country"),
        "verdict_hint": _verdict_hint(stats),
    }


def _vt_get(path: str, api_key: str) -> dict[str, Any]:
    base_url = os.environ.get("VT_BASE_URL", "https://www.virustotal.com/api/v3").rstrip("/")
    url = f"{base_url}/{path.lstrip('/')}"
    req = urllib.request.Request(
        url,
        headers={"x-apikey": api_key, "Accept": "application/json"},
        method="GET",
    )
    timeout = float(os.environ.get("VT_TIMEOUT_SECONDS", "15"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            return parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:250]
        raise RuntimeError(f"VirusTotal HTTP {exc.code}: {_redact(body, api_key)}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"VirusTotal connection error: {_redact(str(exc), api_key)}") from None


def lookup(kind: str, indicator: str) -> dict[str, Any]:
    if kind == "ip":
        ip_obj = ipaddress.ip_address(indicator.strip())
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            return {
                "available": False,
                "skipped": True,
                "type": "ip",
                "indicator": str(ip_obj),
                "reason": "Non-public IP address skipped for VirusTotal lookup",
                "verdict_hint": "internal",
            }
        indicator = str(ip_obj)
        api_path = f"/ip_addresses/{urllib.parse.quote(indicator, safe='')}"
    elif kind == "domain":
        indicator = indicator.strip().lower().rstrip(".")
        api_path = f"/domains/{urllib.parse.quote(indicator, safe='')}"
    elif kind == "url":
        indicator = indicator.strip()
        api_path = f"/urls/{_encode_url_id(indicator)}"
    else:
        raise ValueError(f"Unsupported indicator type: {kind!r}")

    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        return {
            "available": False,
            "type": kind,
            "indicator": indicator,
            "reason": "VT_API_KEY is not configured for this agent",
            "verdict_hint": "unknown",
        }

    payload = _vt_get(api_path, api_key)
    return _summarize_response(kind, indicator, payload)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only VirusTotal v3 reputation CLI")
    sub = parser.add_subparsers(dest="kind", required=True)
    sub.add_parser("ip", help="Look up an IPv4/IPv6 address").add_argument("indicator")
    sub.add_parser("domain", help="Look up a domain name").add_argument("indicator")
    sub.add_parser("url", help="Look up a URL").add_argument("indicator")
    args = parser.parse_args(argv)
    try:
        result = lookup(args.kind, args.indicator)
    except (RuntimeError, ValueError) as exc:
        print(json.dumps({"available": False, "error": str(exc)}))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

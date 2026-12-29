#!/usr/bin/env python3
"""Read-only VirusTotal v3 IP/domain/URL reputation CLI helper (stdlib-only)."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class _VTHttpStatusError(RuntimeError):
    """HTTP status error carrying numeric code for structured 404/429 handling."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _env_bool(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _is_loopback_url(url: str) -> bool:
    if not url:
        return False
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    return host in {"127.0.0.1", "localhost", "::1"}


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


def _extract_flagged_by(attrs: dict[str, Any], limit: int = 8) -> list[str]:
    results = attrs.get("last_analysis_results")
    if not isinstance(results, dict):
        return []
    flagged: list[str] = []
    for vendor, entry in results.items():
        if not isinstance(entry, dict):
            continue
        category = str(entry.get("category") or "").strip().lower()
        if category in {"malicious", "suspicious"}:
            flagged.append(f"{vendor} ({category})")
    flagged.sort()
    return flagged[:limit]


def _extract_rdap_org(payload: dict[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        if not (isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list)):
            continue
        for item in vcard[1]:
            if (
                isinstance(item, list)
                and len(item) >= 4
                and str(item[0]).lower() == "fn"
                and isinstance(item[3], str)
                and item[3].strip()
            ):
                return item[3].strip()
    return None


def _extract_rdap_cidr(payload: dict[str, Any]) -> str | None:
    cidrs = payload.get("cidr0_cidrs")
    if isinstance(cidrs, list):
        for entry in cidrs:
            if not isinstance(entry, dict):
                continue
            prefix = entry.get("v4prefix") or entry.get("v6prefix")
            length = entry.get("length")
            if prefix is not None and length is not None:
                return f"{prefix}/{length}"
    start = payload.get("startAddress")
    end = payload.get("endAddress")
    if start and end:
        return f"{start} - {end}"
    return None


def _lookup_ip_intel(ip_str: str) -> dict[str, Any] | None:
    """Best-effort zero-key RDAP + optional reverse DNS enrichment for public IPs."""
    vt_base = os.environ.get("VT_BASE_URL", "").strip()
    rdap_base_raw = os.environ.get("VT_RDAP_BASE_URL", "").strip()
    rdap_enabled = _env_bool("VT_RDAP_FALLBACK", default=True)
    if not rdap_base_raw and _is_loopback_url(vt_base):
        rdap_enabled = False

    intel: dict[str, Any] = {}

    if rdap_enabled:
        rdap_base = (rdap_base_raw or "https://rdap.org").rstrip("/")
        url = f"{rdap_base}/ip/{urllib.parse.quote(ip_str, safe='')}"
        timeout = float(os.environ.get("VT_RDAP_TIMEOUT_SECONDS", "4"))
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/rdap+json, application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw.strip() else {}
            if isinstance(data, dict):
                rdap_info: dict[str, Any] = {}
                for field in ("name", "handle", "country"):
                    val = data.get(field)
                    if isinstance(val, str) and val.strip():
                        rdap_info[field] = val.strip()
                cidr = _extract_rdap_cidr(data)
                if cidr:
                    rdap_info["cidr"] = cidr
                org = _extract_rdap_org(data)
                if org:
                    rdap_info["org"] = org
                if rdap_info:
                    intel.update(rdap_info)
        except (OSError, urllib.error.URLError, ValueError, TimeoutError):
            pass

    ptr_env = os.environ.get("VT_ENABLE_PTR", "").strip().lower()
    if ptr_env in {"1", "true", "yes", "on"}:
        do_ptr = True
    elif ptr_env in {"0", "false", "no", "off"}:
        do_ptr = False
    else:
        do_ptr = not (_is_loopback_url(vt_base) or _is_loopback_url(rdap_base_raw))

    if do_ptr:
        try:
            host, _, _ = socket.gethostbyaddr(ip_str)
            if host:
                intel["ptr"] = host
        except (OSError, socket.herror, socket.gaierror):
            pass

    return intel or None


def _summarize_response(kind: str, indicator: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    stats = (
        attrs.get("last_analysis_stats")
        if isinstance(attrs.get("last_analysis_stats"), dict)
        else {}
    )
    raw_tags = attrs.get("tags")
    tags = [str(t) for t in raw_tags[:10]] if isinstance(raw_tags, list) else []
    return {
        "available": True,
        "found": True,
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
        "network": attrs.get("network"),
        "tags": tags,
        "last_analysis_date": attrs.get("last_analysis_date"),
        "flagged_by": _extract_flagged_by(attrs),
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
        raise _VTHttpStatusError(
            exc.code,
            f"VirusTotal HTTP {exc.code}: {_redact(body, api_key)}",
        ) from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"VirusTotal connection error: {_redact(str(exc), api_key)}") from None


def lookup(kind: str, indicator: str) -> dict[str, Any]:
    is_public_ip = False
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
        is_public_ip = True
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

    def _attach_intel(result: dict[str, Any]) -> dict[str, Any]:
        if is_public_ip:
            intel = _lookup_ip_intel(indicator)
            if intel:
                result["ip_intel"] = intel
        return result

    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        return _attach_intel(
            {
                "available": False,
                "type": kind,
                "indicator": indicator,
                "reason": "VT_API_KEY is not configured for this agent",
                "verdict_hint": "unknown",
            }
        )

    try:
        payload = _vt_get(api_path, api_key)
    except _VTHttpStatusError as exc:
        if exc.status_code == 404:
            return _attach_intel(
                {
                    "available": True,
                    "found": False,
                    "type": kind,
                    "indicator": indicator,
                    "reason": "Indicator not found in VirusTotal",
                    "verdict_hint": "unknown",
                }
            )
        if exc.status_code == 429:
            return _attach_intel(
                {
                    "available": False,
                    "rate_limited": True,
                    "type": kind,
                    "indicator": indicator,
                    "reason": "VirusTotal rate limit exceeded (HTTP 429)",
                    "verdict_hint": "unknown",
                }
            )
        raise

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

#!/usr/bin/env python3
"""GET-only UniFi Network API v11.1.65 (Local Connection) CLI helper.

Stdlib-only. Never executes mutating HTTP methods and never prints UNIFI_API_KEY.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def _env_bool(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _build_base_url() -> str:
    explicit = os.environ.get("UNIFI_BASE_URL", "").strip()
    if explicit:
        return explicit.rstrip("/")
    host = os.environ.get("UNIFI_HOST", "").strip().rstrip("/")
    if not host:
        raise RuntimeError("UNIFI_HOST (or UNIFI_BASE_URL) is not configured")
    if host.startswith(("http://", "https://")):
        return f"{host}/proxy/network/integration/v1"
    return f"https://{host}/proxy/network/integration/v1"


def _build_ssl_context() -> ssl.SSLContext | None:
    verify = _env_bool("UNIFI_VERIFY_SSL", default=True)
    ca_bundle = os.environ.get("UNIFI_CA_BUNDLE", "").strip()
    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def _redact(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _cache_path() -> Path:
    tmp_dir = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    return tmp_dir / "unifi_site_cache.json"


class UniFiReadOnlyClient:
    """Strict GET-only client for the UniFi Network Integration API v1."""

    def __init__(self) -> None:
        self.api_key = os.environ.get("UNIFI_API_KEY", "").strip()
        if not self.api_key:
            raise RuntimeError("UNIFI_API_KEY is not configured")
        self.base_url = _build_base_url()
        self.ssl_ctx = _build_ssl_context()
        self.timeout = float(os.environ.get("UNIFI_TIMEOUT_SECONDS", "15"))

    def _http_get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            clean_params = {k: str(v) for k, v in params.items() if v is not None and v != ""}
            if clean_params:
                url = f"{url}?{urllib.parse.urlencode(clean_params)}"
        headers = {
            "X-API-KEY": self.api_key,
            "Accept": "application/json",
        }
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(
                f"UniFi API HTTP {exc.code} on GET {path}: {_redact(body, self.api_key)}"
            ) from None
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"UniFi API connection failed on GET {path}: {_redact(str(exc), self.api_key)}"
            ) from None

    def get_paginated(
        self,
        path: str,
        *,
        limit: int = 100,
        filter_expr: str | None = None,
        max_pages: int = 20,
    ) -> list[dict[str, Any]]:
        """Fetch all pages from a UniFi Network v1 paginated list endpoint."""
        results: list[dict[str, Any]] = []
        offset = 0
        for _ in range(max_pages):
            params: dict[str, Any] = {"offset": offset, "limit": limit}
            if filter_expr:
                params["filter"] = filter_expr
            payload = self._http_get(path, params)
            if isinstance(payload, list):
                results.extend(item for item in payload if isinstance(item, dict))
                break
            if not isinstance(payload, dict):
                break
            data = payload.get("data")
            if not isinstance(data, list):
                break
            page_items = [item for item in data if isinstance(item, dict)]
            results.extend(page_items)
            total = payload.get("totalCount")
            offset += len(page_items)
            if not page_items or (isinstance(total, int) and offset >= total):
                break
            if len(page_items) < limit and not isinstance(total, int):
                break
        return results

    def list_sites(self) -> list[dict[str, Any]]:
        return self.get_paginated("/sites")

    def resolve_site_id(self, explicit_site_id: str | None = None) -> str:
        env_site = (explicit_site_id or os.environ.get("UNIFI_SITE_ID", "")).strip()
        if env_site:
            return env_site
        cache_file = _cache_path()
        if cache_file.is_file():
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                if (
                    isinstance(cached, dict)
                    and cached.get("base_url") == self.base_url
                    and cached.get("site_id")
                ):
                    return str(cached["site_id"])
            except (OSError, ValueError):
                pass
        sites = self.list_sites()
        if not sites:
            raise RuntimeError("No UniFi sites returned by GET /sites")
        chosen = sites[0]
        for site in sites:
            if str(site.get("internalReference", "")).lower() == "default":
                chosen = site
                break
        site_id = str(chosen.get("id") or "")
        if not site_id:
            raise RuntimeError("UniFi site entry did not contain an 'id' field")
        try:
            cache_file.write_text(
                json.dumps({"base_url": self.base_url, "site_id": site_id}),
                encoding="utf-8",
            )
            os.chmod(cache_file, 0o600)
        except OSError:
            pass
        return site_id

    def list_clients(self, site_id: str, filter_expr: str | None = None) -> list[dict[str, Any]]:
        return self.get_paginated(f"/sites/{site_id}/clients", filter_expr=filter_expr)

    def find_client(
        self,
        site_id: str,
        *,
        ip: str | None = None,
        mac: str | None = None,
    ) -> dict[str, Any] | None:
        if ip:
            normalized_ip = str(ipaddress.ip_address(ip))
            try:
                filtered = self.list_clients(
                    site_id, filter_expr=f"ipAddress.eq('{normalized_ip}')"
                )
                for c in filtered:
                    if str(c.get("ipAddress") or "") == normalized_ip:
                        return c
            except RuntimeError:
                pass
            for c in self.list_clients(site_id):
                if str(c.get("ipAddress") or "") == normalized_ip:
                    return c
            return None

        if mac:
            norm_mac = mac.strip().lower().replace("-", ":")
            try:
                filtered = self.list_clients(site_id, filter_expr=f"macAddress.eq('{mac.strip()}')")
                for c in filtered:
                    cmac = str(c.get("macAddress") or "").lower().replace("-", ":")
                    if cmac == norm_mac:
                        return c
            except RuntimeError:
                pass
            for c in self.list_clients(site_id):
                cmac = str(c.get("macAddress") or "").lower().replace("-", ":")
                if cmac == norm_mac:
                    return c
            return None
        return None

    def list_devices(self, site_id: str) -> list[dict[str, Any]]:
        return self.get_paginated(f"/sites/{site_id}/devices")

    def list_networks(self, site_id: str) -> list[dict[str, Any]]:
        return self.get_paginated(f"/sites/{site_id}/networks")

    def get_firewall(self, site_id: str) -> dict[str, Any]:
        zones = self.get_paginated(f"/sites/{site_id}/firewall/zones")
        policies = self.get_paginated(f"/sites/{site_id}/firewall/policies")
        return {"zones": zones, "policies": policies}

    def build_summary(self, site_id: str, ip: str) -> dict[str, Any]:
        """Combined single-turn lookup: client + VLAN/network + firewall zone + uplink device."""
        normalized_ip = str(ipaddress.ip_address(ip))
        client = self.find_client(site_id, ip=normalized_ip)
        networks = self.list_networks(site_id)
        devices = self.list_devices(site_id)
        fw = self.get_firewall(site_id)

        matched_network = _match_network(client, normalized_ip, networks)
        matched_zone = None
        relevant_policies: list[dict[str, Any]] = []
        zone_id = str(matched_network.get("zoneId") or "") if matched_network else ""
        if zone_id:
            for z in fw["zones"]:
                if str(z.get("id") or "") == zone_id:
                    matched_zone = z
                    break
            for p in fw["policies"]:
                src_z = str((p.get("source") or {}).get("zoneId") or "")
                dst_z = str((p.get("destination") or {}).get("zoneId") or "")
                if zone_id in (src_z, dst_z):
                    relevant_policies.append(p)

        uplink_device = _match_uplink_device(client, devices)
        return {
            "site_id": site_id,
            "query_ip": normalized_ip,
            "client": client,
            "network": matched_network,
            "firewall_zone": matched_zone,
            "firewall_policies": relevant_policies[:30],
            "uplink_device": uplink_device,
        }


def _match_network(
    client: dict[str, Any] | None,
    ip_str: str,
    networks: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if client:
        net_id = str(client.get("networkId") or (client.get("network") or {}).get("id") or "")
        if net_id:
            for net in networks:
                if str(net.get("id") or "") == net_id:
                    return net
    target_ip = ipaddress.ip_address(ip_str)
    for net in networks:
        ipv4_cfg = net.get("ipv4Configuration")
        if not isinstance(ipv4_cfg, dict):
            continue
        gw_ip = ipv4_cfg.get("hostIpAddress")
        prefix = ipv4_cfg.get("prefixLength")
        subnet = ipv4_cfg.get("subnet")
        try:
            if subnet:
                if target_ip in ipaddress.ip_network(str(subnet), strict=False):
                    return net
            elif gw_ip and prefix is not None:
                network_obj = ipaddress.ip_network(f"{gw_ip}/{prefix}", strict=False)
                if target_ip in network_obj:
                    return net
        except ValueError:
            continue
    return None


def _match_uplink_device(
    client: dict[str, Any] | None,
    devices: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if not client:
        return None
    uplink_id = str(client.get("uplinkDeviceId") or client.get("deviceId") or "")
    if uplink_id:
        for dev in devices:
            if str(dev.get("id") or "") == uplink_id:
                return dev
    uplink_mac = str(client.get("uplinkMacAddress") or "").lower().replace("-", ":")
    if uplink_mac:
        for dev in devices:
            dmac = str(dev.get("macAddress") or "").lower().replace("-", ":")
            if dmac == uplink_mac:
                return dev
    return None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GET-only UniFi Network API v11.1.65 CLI")
    parser.add_argument("--site-id", default=None, help="Optional explicit UniFi siteId")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("sites", help="List local sites")

    p_client = sub.add_parser("client", help="Find a connected client by IP or MAC")
    group = p_client.add_mutually_exclusive_group(required=True)
    group.add_argument("--ip", help="Client IP address")
    group.add_argument("--mac", help="Client MAC address")

    sub.add_parser("devices", help="List adopted UniFi devices")
    sub.add_parser("networks", help="List networks/VLANs")
    sub.add_parser("firewall", help="List firewall zones and policies")

    p_summary = sub.add_parser("summary", help="Combined client + VLAN + firewall + uplink lookup")
    p_summary.add_argument("--ip", required=True, help="Internal client IP address")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        client = UniFiReadOnlyClient()
        if args.command == "sites":
            out: Any = {"sites": client.list_sites()}
        else:
            site_id = client.resolve_site_id(args.site_id)
            if args.command == "client":
                found = client.find_client(site_id, ip=args.ip, mac=args.mac)
                out = {"site_id": site_id, "client": found}
            elif args.command == "devices":
                out = {"site_id": site_id, "devices": client.list_devices(site_id)}
            elif args.command == "networks":
                out = {"site_id": site_id, "networks": client.list_networks(site_id)}
            elif args.command == "firewall":
                out = {"site_id": site_id, **client.get_firewall(site_id)}
            elif args.command == "summary":
                out = client.build_summary(site_id, args.ip)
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

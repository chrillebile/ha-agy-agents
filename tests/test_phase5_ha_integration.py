"""Phase 5 tests for read-only integration APIs, HA custom component, and hassfest metadata."""

from __future__ import annotations

import asyncio
import importlib
import json
import re
import sys
import types
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = REPO_ROOT / "custom_components" / "agy_agents"


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw.strip() else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw) if raw.strip() else {"detail": raw}


class _UrllibResponse:
    def __init__(self, status: int, text: str) -> None:
        self.status = status
        self._text = text

    async def text(self) -> str:
        return self._text

    async def __aenter__(self) -> _UrllibResponse:
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False


class _UrllibClientSession:
    """Async aiohttp.ClientSession stand-in backed by real stdlib urllib HTTP requests."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        timeout: Any = None,
    ) -> _UrllibResponse:
        import json as _json

        full_url = url
        if params:
            sep = "&" if "?" in url else "?"
            full_url = f"{url}{sep}{urllib.parse.urlencode(params)}"
        data = _json.dumps(json).encode("utf-8") if json is not None else None
        req = urllib.request.Request(
            full_url, data=data, headers=dict(headers or {}), method=method
        )
        req_timeout = getattr(timeout, "total", None) or 15.0
        try:
            with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                return _UrllibResponse(resp.status, resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return _UrllibResponse(exc.code, exc.read().decode("utf-8"))


def _install_aiohttp_stub(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    mod = types.ModuleType("aiohttp")

    class ClientError(Exception):
        pass

    class ClientTimeout:
        def __init__(self, total: float | None = None) -> None:
            self.total = total

    class ClientSession:
        pass

    mod.ClientError = ClientError  # type: ignore[attr-defined]
    mod.ClientTimeout = ClientTimeout  # type: ignore[attr-defined]
    mod.ClientSession = ClientSession  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "aiohttp", mod)
    return mod


def _install_ha_stubs(
    monkeypatch: pytest.MonkeyPatch, session_instance: _UrllibClientSession
) -> dict[str, Any]:
    """Install lightweight HA + voluptuous stubs so integration modules run real code."""
    _install_aiohttp_stub(monkeypatch)

    # Ensure clean re-import of integration package under stubs
    for key in list(sys.modules):
        if key == "custom_components.agy_agents" or key.startswith("custom_components.agy_agents."):
            monkeypatch.delitem(sys.modules, key, raising=False)

    # Minimal voluptuous stub supporting Schema, Required, Optional, All, Coerce, Range
    vol_mod = types.ModuleType("voluptuous")

    class _Marker:
        def __init__(self, key: str, default: Any = None) -> None:
            self.schema = key
            self.default = default

    class Required(_Marker):
        pass

    class Optional(_Marker):
        pass

    class All:
        def __init__(self, *validators: Any) -> None:
            self.validators = validators

    class Coerce:
        def __init__(self, typ: Any) -> None:
            self.typ = typ

    class Range:
        def __init__(self, min: Any = None, max: Any = None) -> None:
            self.min = min
            self.max = max

    class Schema:
        def __init__(self, schema: Any) -> None:
            self.schema = schema

        def __call__(self, data: Any) -> Any:
            return data

    vol_mod.Required = Required  # type: ignore[attr-defined]
    vol_mod.Optional = Optional  # type: ignore[attr-defined]
    vol_mod.All = All  # type: ignore[attr-defined]
    vol_mod.Coerce = Coerce  # type: ignore[attr-defined]
    vol_mod.Range = Range  # type: ignore[attr-defined]
    vol_mod.Schema = Schema  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "voluptuous", vol_mod)

    def _make_mod(name: str) -> types.ModuleType:
        m = types.ModuleType(name)
        monkeypatch.setitem(sys.modules, name, m)
        return m

    ha = _make_mod("homeassistant")
    ha_const = _make_mod("homeassistant.const")
    ha_exceptions = _make_mod("homeassistant.exceptions")
    ha_core = _make_mod("homeassistant.core")
    ha_ce = _make_mod("homeassistant.config_entries")
    ha_helpers = _make_mod("homeassistant.helpers")
    ha_aiohttp = _make_mod("homeassistant.helpers.aiohttp_client")
    ha_dr = _make_mod("homeassistant.helpers.device_registry")
    ha_ep = _make_mod("homeassistant.helpers.entity_platform")
    ha_sel = _make_mod("homeassistant.helpers.selector")
    ha_uc = _make_mod("homeassistant.helpers.update_coordinator")
    ha_comp = _make_mod("homeassistant.components")
    ha_bs = _make_mod("homeassistant.components.binary_sensor")
    ha_sensor = _make_mod("homeassistant.components.sensor")
    ha_select = _make_mod("homeassistant.components.select")
    ha_conv = _make_mod("homeassistant.components.conversation")

    ha.const = ha_const  # type: ignore[attr-defined]
    ha.helpers = ha_helpers  # type: ignore[attr-defined]
    ha.components = ha_comp  # type: ignore[attr-defined]
    ha_comp.conversation = ha_conv  # type: ignore[attr-defined]

    class Platform:
        BINARY_SENSOR = "binary_sensor"
        SENSOR = "sensor"
        SELECT = "select"
        CONVERSATION = "conversation"

    ha_const.Platform = Platform  # type: ignore[attr-defined]
    ha_const.PERCENTAGE = "%"  # type: ignore[attr-defined]
    ha_const.MATCH_ALL = "*"  # type: ignore[attr-defined]

    class HomeAssistantError(Exception):
        pass

    class ServiceValidationError(HomeAssistantError):
        def __init__(self, msg: str = "", **kwargs: Any) -> None:
            super().__init__(msg)
            self.kwargs = kwargs

    class ConfigEntryAuthFailed(HomeAssistantError):
        pass

    ha_exceptions.HomeAssistantError = HomeAssistantError  # type: ignore[attr-defined]
    ha_exceptions.ServiceValidationError = ServiceValidationError  # type: ignore[attr-defined]
    ha_exceptions.ConfigEntryAuthFailed = ConfigEntryAuthFailed  # type: ignore[attr-defined]

    class SupportsResponse:
        NONE = "none"
        OPTIONAL = "optional"
        ONLY = "only"

    class Event:
        def __init__(self, event_type: str, data: dict[str, Any] | None = None) -> None:
            self.event_type = event_type
            self.data = data or {}

    class ServiceCall:
        def __init__(self, domain: str, service: str, data: dict[str, Any]) -> None:
            self.domain = domain
            self.service = service
            self.data = data

    class _Bus:
        def __init__(self) -> None:
            self.listeners: list[tuple[str, Any]] = []

        def async_listen(self, event_type: str, cb: Any) -> Any:
            pair = (event_type, cb)
            self.listeners.append(pair)
            return lambda: self.listeners.remove(pair) if pair in self.listeners else None

    class _Services:
        def __init__(self) -> None:
            self.registry: dict[tuple[str, str], tuple[Any, Any]] = {}

        def has_service(self, domain: str, service: str) -> bool:
            return (domain, service) in self.registry

        def async_register(
            self,
            domain: str,
            service: str,
            handler: Any,
            schema: Any = None,
            supports_response: str = SupportsResponse.NONE,
        ) -> None:
            self.registry[(domain, service)] = (handler, supports_response)

        def async_remove(self, domain: str, service: str) -> None:
            self.registry.pop((domain, service), None)

        async def async_call(
            self, domain: str, service: str, data: dict[str, Any] | None = None
        ) -> Any:
            handler, _ = self.registry[(domain, service)]
            return await handler(ServiceCall(domain, service, data or {}))

    class _ConfigEntries:
        def __init__(self) -> None:
            self.entries: list[Any] = []
            self.forwarded: list[tuple[str, tuple[str, ...]]] = []

        def async_loaded_entries(self, domain: str) -> list[Any]:
            return [e for e in self.entries if getattr(e, "domain", domain) == domain]

        async def async_forward_entry_setups(self, entry: Any, platforms: tuple[str, ...]) -> None:
            self.forwarded.append((entry.entry_id, platforms))

        async def async_unload_platforms(self, entry: Any, platforms: tuple[str, ...]) -> bool:
            return True

        async def async_reload(self, entry_id: str) -> None:
            pass

    class HomeAssistant:
        def __init__(self) -> None:
            self.bus = _Bus()
            self.services = _Services()
            self.config_entries = _ConfigEntries()
            self.data: dict[str, Any] = {}

        def async_create_task(self, coro: Any) -> asyncio.Task[Any]:
            return asyncio.create_task(coro)

    ha_core.Event = Event  # type: ignore[attr-defined]
    ha_core.HomeAssistant = HomeAssistant  # type: ignore[attr-defined]
    ha_core.ServiceCall = ServiceCall  # type: ignore[attr-defined]
    ha_core.SupportsResponse = SupportsResponse  # type: ignore[attr-defined]
    ha_core.callback = lambda fn: fn  # type: ignore[attr-defined]

    class ConfigEntry:
        def __init__(
            self,
            entry_id: str,
            data: dict[str, Any],
            options: dict[str, Any] | None = None,
            domain: str = "agy_agents",
        ) -> None:
            self.entry_id = entry_id
            self.data = dict(data)
            self.options = dict(options or {})
            self.domain = domain
            self._unloads: list[Any] = []
            self._update_listeners: list[Any] = []

        def __class_getitem__(cls, item: Any) -> Any:
            return cls

        def async_on_unload(self, cb: Any) -> None:
            self._unloads.append(cb)

        def add_update_listener(self, cb: Any) -> Any:
            self._update_listeners.append(cb)
            return lambda: None

    class ConfigFlow:
        def __init_subclass__(cls, domain: str | None = None, **kwargs: Any) -> None:
            super().__init_subclass__(**kwargs)
            cls.domain = domain

        def __init__(self) -> None:
            self.hass: Any = None
            self.unique_id: str | None = None
            self._configured_ids: set[str] = set()
            self._reauth_entry: Any = None

        async def async_set_unique_id(self, uid: str) -> None:
            self.unique_id = uid

        def _abort_if_unique_id_configured(self) -> None:
            if self.unique_id in self._configured_ids:
                raise RuntimeError("already_configured")

        def _get_reauth_entry(self) -> Any:
            return self._reauth_entry

        def async_create_entry(self, *, title: str, data: dict[str, Any]) -> dict[str, Any]:
            return {"type": "create_entry", "title": title, "data": data}

        def async_show_form(
            self,
            *,
            step_id: str,
            data_schema: Any = None,
            errors: dict[str, str] | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "form",
                "step_id": step_id,
                "errors": errors or {},
                "description_placeholders": description_placeholders or {},
            }

        def async_update_reload_and_abort(
            self, entry: Any, *, data_updates: dict[str, Any]
        ) -> dict[str, Any]:
            entry.data.update(data_updates)
            return {"type": "abort", "reason": "reauth_successful", "data": entry.data}

    class OptionsFlow:
        config_entry: Any = None

        def async_create_entry(self, *, title: str, data: dict[str, Any]) -> dict[str, Any]:
            return {"type": "create_entry", "title": title, "data": data}

        def async_show_form(self, *, step_id: str, data_schema: Any = None) -> dict[str, Any]:
            return {"type": "form", "step_id": step_id}

    ha_ce.ConfigEntry = ConfigEntry  # type: ignore[attr-defined]
    ha_ce.ConfigFlow = ConfigFlow  # type: ignore[attr-defined]
    ha_ce.ConfigFlowResult = dict  # type: ignore[attr-defined]
    ha_ce.OptionsFlow = OptionsFlow  # type: ignore[attr-defined]

    ha_aiohttp.async_get_clientsession = lambda hass: session_instance  # type: ignore[attr-defined]

    class DeviceEntryType:
        SERVICE = "service"

    @dataclass
    class _DeviceEntry:
        id: str
        identifiers: set[tuple[str, str]]
        config_entry_id: str
        name: str = ""
        model: str = ""

    class _DeviceRegistry:
        def __init__(self) -> None:
            self.devices: dict[str, _DeviceEntry] = {}

        def add_device(
            self,
            dev_id: str,
            identifiers: set[tuple[str, str]],
            config_entry_id: str,
            name: str = "",
            model: str = "",
        ) -> _DeviceEntry:
            entry = _DeviceEntry(dev_id, identifiers, config_entry_id, name, model)
            self.devices[dev_id] = entry
            return entry

        def async_get(self, device_id: str) -> _DeviceEntry | None:
            return self.devices.get(device_id)

        def async_remove_device(self, device_id: str) -> None:
            self.devices.pop(device_id, None)

    dev_reg = _DeviceRegistry()

    ha_dr.DeviceEntryType = DeviceEntryType  # type: ignore[attr-defined]
    ha_dr.DeviceInfo = lambda **kwargs: dict(kwargs)  # type: ignore[attr-defined]
    ha_dr.async_get = lambda hass: dev_reg  # type: ignore[attr-defined]
    ha_dr.async_entries_for_config_entry = lambda reg, entry_id: [  # type: ignore[attr-defined]
        d for d in list(reg.devices.values()) if d.config_entry_id == entry_id
    ]

    ha_ep.AddEntitiesCallback = Any  # type: ignore[attr-defined]

    class _DummySelector:
        def __init__(self, config: Any = None) -> None:
            self.config = config

    class _DummyConfig:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class NumberSelectorMode:
        BOX = "box"

    class TextSelectorType:
        PASSWORD = "password"

    ha_sel.NumberSelector = _DummySelector  # type: ignore[attr-defined]
    ha_sel.NumberSelectorConfig = _DummyConfig  # type: ignore[attr-defined]
    ha_sel.NumberSelectorMode = NumberSelectorMode  # type: ignore[attr-defined]
    ha_sel.TextSelector = _DummySelector  # type: ignore[attr-defined]
    ha_sel.TextSelectorConfig = _DummyConfig  # type: ignore[attr-defined]
    ha_sel.TextSelectorType = TextSelectorType  # type: ignore[attr-defined]

    class UpdateFailed(Exception):
        pass

    class DataUpdateCoordinator:
        def __init__(
            self,
            hass: Any,
            logger: Any,
            *,
            name: str,
            update_interval: Any = None,
        ) -> None:
            self.hass = hass
            self.logger = logger
            self.name = name
            self.update_interval = update_interval
            self.data: Any = None
            self.refresh_count = 0

        def __class_getitem__(cls, item: Any) -> Any:
            return cls

        async def _async_update_data(self) -> Any:
            raise NotImplementedError

        async def async_config_entry_first_refresh(self) -> None:
            self.data = await self._async_update_data()

        async def async_request_refresh(self) -> None:
            self.refresh_count += 1
            self.data = await self._async_update_data()

        def async_set_updated_data(self, data: Any) -> None:
            self.data = data

    class CoordinatorEntity:
        def __init__(self, coordinator: Any) -> None:
            self.coordinator = coordinator
            self.hass: Any = coordinator.hass

        def __class_getitem__(cls, item: Any) -> Any:
            return cls

        @property
        def available(self) -> bool:
            return self.coordinator.data is not None

        def async_write_ha_state(self) -> None:
            pass

    ha_uc.DataUpdateCoordinator = DataUpdateCoordinator  # type: ignore[attr-defined]
    ha_uc.UpdateFailed = UpdateFailed  # type: ignore[attr-defined]
    ha_uc.CoordinatorEntity = CoordinatorEntity  # type: ignore[attr-defined]

    class BinarySensorDeviceClass:
        CONNECTIVITY = "connectivity"

    class BinarySensorEntity:
        pass

    ha_bs.BinarySensorDeviceClass = BinarySensorDeviceClass  # type: ignore[attr-defined]
    ha_bs.BinarySensorEntity = BinarySensorEntity  # type: ignore[attr-defined]

    class SensorDeviceClass:
        TIMESTAMP = "timestamp"

    class SensorStateClass:
        MEASUREMENT = "measurement"

    class SensorEntity:
        pass

    ha_sensor.SensorDeviceClass = SensorDeviceClass  # type: ignore[attr-defined]
    ha_sensor.SensorStateClass = SensorStateClass  # type: ignore[attr-defined]
    ha_sensor.SensorEntity = SensorEntity  # type: ignore[attr-defined]

    class SelectEntity:
        pass

    ha_select.SelectEntity = SelectEntity  # type: ignore[attr-defined]

    @dataclass
    class ConversationInput:
        text: str
        agent_id: str = "conversation.test"
        conversation_id: str = "conv-1"
        extra_system_prompt: str | None = None
        language: str = "en"

    @dataclass
    class ConversationResult:
        response: dict[str, Any]
        conversation_id: str | None = None

    @dataclass
    class AssistantContent:
        agent_id: str
        content: str | None = None
        role: str = "assistant"

    @dataclass
    class UserContent:
        content: str
        role: str = "user"

    @dataclass
    class ChatLog:
        content: list[Any] = field(default_factory=list)

        def async_add_assistant_content_without_tools(self, item: Any) -> None:
            self.content.append(item)

    def async_get_result_from_chat_log(
        user_input: ConversationInput, chat_log: ChatLog
    ) -> ConversationResult:
        last = chat_log.content[-1]
        return ConversationResult(
            response={"speech": {"plain": {"speech": last.content}}},
            conversation_id=user_input.conversation_id,
        )

    class ConversationEntity:
        pass

    ha_conv.ConversationEntity = ConversationEntity  # type: ignore[attr-defined]
    ha_conv.ConversationInput = ConversationInput  # type: ignore[attr-defined]
    ha_conv.ConversationResult = ConversationResult  # type: ignore[attr-defined]
    ha_conv.AssistantContent = AssistantContent  # type: ignore[attr-defined]
    ha_conv.UserContent = UserContent  # type: ignore[attr-defined]
    ha_conv.ChatLog = ChatLog  # type: ignore[attr-defined]
    ha_conv.async_get_result_from_chat_log = async_get_result_from_chat_log  # type: ignore[attr-defined]

    return {
        "hass": HomeAssistant(),
        "dev_reg": dev_reg,
        "ConfigEntry": ConfigEntry,
        "ConversationInput": ConversationInput,
        "UserContent": UserContent,
        "AssistantContent": AssistantContent,
        "ChatLog": ChatLog,
    }


def test_trigger_api_integration_endpoints_and_security(dual_servers: dict[str, Any]) -> None:
    ingress_url = dual_servers["ingress_url"]
    trigger_url = dual_servers["trigger_url"]
    token = dual_servers["token"]
    auth_hdr = {"Authorization": f"Bearer {token}"}

    # Unauthenticated calls rejected
    code, _ = _http_json("GET", f"{trigger_url}/api/integration/agents")
    assert code == 401
    code, _ = _http_json("GET", f"{trigger_url}/api/integration/status")
    assert code == 401

    # Store a secret and trigger a run on security agent
    code, _ = _http_json(
        "PUT",
        f"{ingress_url}/api/agents/security/secrets",
        {"set": {"UNIFI_API_KEY": "ultra-secret-value-123"}},
    )
    assert code == 200
    code, run_resp = _http_json(
        "POST",
        f"{trigger_url}/api/agents/security/run",
        {"prompt": "Investigate alert", "dry_run_notify": True, "timeout_seconds": 90},
        headers=auth_hdr,
    )
    assert code == 200 and run_resp["status"] == "SUCCESS"

    # Integration agents endpoint exposes safe metadata + verdict, never secrets/prompts
    code, agents_body = _http_json("GET", f"{trigger_url}/api/integration/agents", headers=auth_hdr)
    assert code == 200
    raw_dump = json.dumps(agents_body)
    assert "ultra-secret-value-123" not in raw_dump
    assert "secret_keys" not in raw_dump
    assert "mcp_config" not in raw_dump
    assert "sample_payload" not in raw_dump
    assert '"prompt"' not in raw_dump

    sec = next(a for a in agents_body["agents"] if a["id"] == "security")
    assert sec["trust_tier"] == "restricted"
    assert sec["last_run"]["status"] == "SUCCESS"
    assert sec["last_run"]["severity"] == "high"
    assert isinstance(sec["last_run"]["verdict"], dict)

    # Integration status endpoint returns auth, active_runs, agent_count, quota summary
    code, status_body = _http_json("GET", f"{trigger_url}/api/integration/status", headers=auth_hdr)
    assert code == 200
    assert status_body["authenticated"] is True
    assert status_body["active_runs"] == 0
    assert status_body["agent_count"] == 4
    assert status_body["quota"]["available"] is True
    assert isinstance(status_body["quota"]["min_remaining_percent"], (int, float))

    # Refresh query param works
    code, status_refreshed = _http_json(
        "GET", f"{trigger_url}/api/integration/status?refresh=true", headers=auth_hdr
    )
    assert code == 200 and status_refreshed["status"] == "ok"


def test_api_client_against_live_trigger_server(
    dual_servers: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.util

    _install_aiohttp_stub(monkeypatch)
    spec = importlib.util.spec_from_file_location(
        "agy_agents_api_standalone", INTEGRATION_DIR / "api.py"
    )
    assert spec is not None and spec.loader is not None
    api_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api_mod)

    session = _UrllibClientSession()
    client = api_mod.AgyAgentsApiClient(
        base_url=dual_servers["trigger_url"],
        token=dual_servers["token"],
        session=session,  # type: ignore[arg-type]
    )

    async def _exercise() -> None:
        health = await client.async_health()
        assert health["status"] == "ok"

        status_data = await client.async_get_status(refresh=True)
        assert status_data["authenticated"] is True

        agents = await client.async_get_agents()
        assert any(a["id"] == "security" for a in agents)

        sync_res = await client.async_run_agent(
            "security", "Check status", run_async=False, dry_run_notify=True, timeout=60
        )
        assert sync_res["status"] == "SUCCESS"

        async_res = await client.async_run_agent(
            "security", "Check async", run_async=True, dry_run_notify=True
        )
        assert async_res["accepted"] is True and async_res["status"] == "QUEUED"

        wh_res = await client.async_send_webhook(
            "security",
            {
                "src_ip": "185.220.101.42",
                "dst_ip": "192.168.10.25",
                "signature": "ET INFO Phase 5 Test",
            },
        )
        assert wh_res["accepted"] is True

        bad_client = api_mod.AgyAgentsApiClient(
            base_url=dual_servers["trigger_url"],
            token="invalid-token",
            session=session,  # type: ignore[arg-type]
        )
        with pytest.raises(api_mod.AgyAgentsAuthError):
            await bad_client.async_get_status()

    asyncio.run(_exercise())


def test_ha_integration_end_to_end_with_stubs(
    dual_servers: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _UrllibClientSession()
    env = _install_ha_stubs(monkeypatch, session)
    hass = env["hass"]
    dev_reg = env["dev_reg"]

    integ = importlib.import_module("custom_components.agy_agents")
    cf_mod = importlib.import_module("custom_components.agy_agents.config_flow")
    bs_mod = importlib.import_module("custom_components.agy_agents.binary_sensor")
    sensor_mod = importlib.import_module("custom_components.agy_agents.sensor")
    select_mod = importlib.import_module("custom_components.agy_agents.select")
    conv_mod = importlib.import_module("custom_components.agy_agents.conversation")

    async def _run_all() -> None:
        # 1. Config flow: success, invalid auth, cannot connect, reauth
        flow = cf_mod.AgyAgentsConfigFlow()
        flow.hass = hass
        ok_flow = await flow.async_step_user(
            {"url": dual_servers["trigger_url"], "token": dual_servers["token"]}
        )
        assert ok_flow["type"] == "create_entry"

        bad_auth = await flow.async_step_user(
            {"url": dual_servers["trigger_url"], "token": "wrong-token"}
        )
        assert bad_auth["type"] == "form" and bad_auth["errors"]["base"] == "invalid_auth"

        bad_url = await flow.async_step_user({"url": "http://127.0.0.1:1", "token": "tok"})
        assert bad_url["type"] == "form" and bad_url["errors"]["base"] == "cannot_connect"

        entry = env["ConfigEntry"](
            entry_id="entry-1",
            data={"url": dual_servers["trigger_url"], "token": dual_servers["token"]},
        )
        hass.config_entries.entries.append(entry)
        flow._reauth_entry = entry
        reauth_res = await flow.async_step_reauth_confirm({"token": dual_servers["token"]})
        assert reauth_res["type"] == "abort" and reauth_res["reason"] == "reauth_successful"

        # 2. Setup entry & verify entities created
        assert await integ.async_setup_entry(hass, entry) is True
        coord = entry.runtime_data.coordinator

        bs_entities: list[Any] = []
        await bs_mod.async_setup_entry(hass, entry, bs_entities.extend)
        assert bs_entities[0].is_on is True

        s_entities: list[Any] = []
        await sensor_mod.async_setup_entry(hass, entry, s_entities.extend)
        hub_agent_count = next(e for e in s_entities if e._attr_translation_key == "agent_count")
        assert hub_agent_count.native_value == 4

        sel_entities: list[Any] = []
        await select_mod.async_setup_entry(hass, entry, sel_entities.extend)
        active_select = sel_entities[0]
        assert "security" in active_select.options
        await active_select.async_select_option("security")
        assert active_select.current_option == "security"

        c_entities: list[Any] = []
        await conv_mod.async_setup_entry(hass, entry, c_entities.extend)
        sec_conv = next(e for e in c_entities if getattr(e, "_agent_id", None) == "security")
        active_conv = next(e for e in c_entities if not hasattr(e, "_agent_id"))

        # 3. Multi-turn Assist ChatLog conversation (both per-agent and active router)
        chat_log = env["ChatLog"](
            content=[
                env["UserContent"]("Earlier question"),
                env["AssistantContent"](agent_id="conversation.sec", content="Earlier answer"),
                env["UserContent"]("Investigate 185.220.101.42"),
            ]
        )
        user_input = env["ConversationInput"](
            text="Investigate 185.220.101.42",
            agent_id="conversation.sec",
            extra_system_prompt="Be concise.",
        )
        prompt_built = conv_mod.build_conversation_prompt(
            user_input.text, chat_log, extra_system_prompt=user_input.extra_system_prompt
        )
        assert "Earlier question" in prompt_built
        assert "Be concise." in prompt_built

        conv_res = await sec_conv._async_handle_message(user_input, chat_log)
        speech = conv_res.response["speech"]["plain"]["speech"]
        assert "HIGH" in speech or "alert" in speech.lower()

        active_log = env["ChatLog"](content=[env["UserContent"]("Ping active")])
        active_res = await active_conv._async_handle_message(
            env["ConversationInput"](text="Ping active", agent_id="conversation.active"),
            active_log,
        )
        assert active_res.response["speech"]["plain"]["speech"]

        # 4. Native services: agent_device, explicit agent_id, fallback active selection, webhook
        dev_reg.add_device(
            "dev-sec",
            {coord.agent_identifier("security")},
            entry.entry_id,
            name="Security Analyst",
            model="Antigravity Agent",
        )
        r_dev = await hass.services.async_call(
            "agy_agents", "run", {"agent_device": "dev-sec", "prompt": "Check dev"}
        )
        assert r_dev["status"] == "SUCCESS" and r_dev["agent_id"] == "security"

        r_id = await hass.services.async_call(
            "agy_agents", "run", {"agent_id": "camera-vision", "prompt": "Check id"}
        )
        assert r_id["status"] == "SUCCESS" and r_id["agent_id"] == "camera-vision"

        with pytest.raises(Exception, match="disabled"):
            await hass.services.async_call(
                "agy_agents", "run", {"agent_id": "blank", "prompt": "Should fail"}
            )

        r_sel = await hass.services.async_call("agy_agents", "run", {"prompt": "Check active"})
        assert r_sel["status"] == "SUCCESS" and r_sel["agent_id"] == "security"

        r_wh = await hass.services.async_call(
            "agy_agents",
            "webhook",
            {
                "agent_device": "dev-sec",
                "payload": {"src_ip": "1.2.3.4", "signature": "ET TEST Phase 5"},
            },
        )
        assert r_wh["accepted"] is True

        # 5. Dynamic agent discovery + stale device cleanup
        dev_reg.add_device(
            "dev-stale",
            {coord.agent_identifier("deleted-agent")},
            entry.entry_id,
            name="Deleted Agent",
            model="Antigravity Agent",
        )
        code, _ = _http_json(
            "POST",
            f"{dual_servers['ingress_url']}/api/agents",
            {"config": {"id": "dyn-agent", "name": "Dynamic Agent", "trust_tier": "restricted"}},
        )
        assert code == 201
        await hass.services.async_call("agy_agents", "refresh_agents", {})
        assert any(getattr(e, "_agent_id", None) == "dyn-agent" for e in s_entities)
        assert any(getattr(e, "_agent_id", None) == "dyn-agent" for e in c_entities)
        assert dev_reg.async_get("dev-stale") is None

        # 6. Unload cleans up services
        assert await integ.async_unload_entry(hass, entry) is True
        assert not hass.services.has_service("agy_agents", "run")

    asyncio.run(_run_all())


def test_hacs_and_hassfest_metadata_compliance() -> None:
    hacs = json.loads((REPO_ROOT / "hacs.json").read_text(encoding="utf-8"))
    assert hacs["name"] == "Antigravity Agents"
    assert "homeassistant" in hacs

    manifest = json.loads((INTEGRATION_DIR / "manifest.json").read_text(encoding="utf-8"))
    keys = list(manifest.keys())
    assert keys[:2] == ["domain", "name"]
    assert keys[2:] == sorted(keys[2:])
    assert manifest["domain"] == "agy_agents"
    assert manifest["requirements"] == []
    assert re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"])

    strings = json.loads((INTEGRATION_DIR / "strings.json").read_text(encoding="utf-8"))
    en = json.loads((INTEGRATION_DIR / "translations" / "en.json").read_text(encoding="utf-8"))
    assert strings == en
    for section in ("config", "options", "entity", "services", "exceptions"):
        assert section in strings

    services = yaml.safe_load((INTEGRATION_DIR / "services.yaml").read_text(encoding="utf-8"))
    assert set(services.keys()) == {"run", "webhook", "refresh_agents"}
    for svc_name, svc_def in services.items():
        if svc_def is not None:
            assert "response" not in svc_def, f"hassfest forbids response: in {svc_name}"
    dev_filter = services["run"]["fields"]["agent_device"]["selector"]["device"]["filter"]
    assert dev_filter == [{"integration": "agy_agents", "model": "Antigravity Agent"}]

    icons = json.loads((INTEGRATION_DIR / "icons.json").read_text(encoding="utf-8"))
    assert set(icons["services"].keys()) == {"run", "webhook", "refresh_agents"}
    assert "auth_connected" in icons["entity"]["binary_sensor"]
    assert "active_agent" in icons["entity"]["select"]
    assert "active_agent_assistant" in icons["entity"]["conversation"]

    import struct

    for name, expected_size in (("icon.png", (256, 256)), ("icon@2x.png", (512, 512))):
        img_path = INTEGRATION_DIR / "brand" / name
        raw = img_path.read_bytes()
        assert raw[:8] == b"\x89PNG\r\n\x1a\n", f"Not a valid PNG: {img_path}"
        assert struct.unpack(">II", raw[16:24]) == expected_size

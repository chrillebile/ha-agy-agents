"""Home Assistant topology synchronization and `context/home_map.md` generator."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
from collections import defaultdict
from typing import Any

from .client import HAClient
from .config import get_context_dir

DOMAIN_PRIORITY: dict[str, int] = {
    "light": 1,
    "climate": 2,
    "media_player": 3,
    "vacuum": 4,
    "cover": 5,
    "lock": 6,
    "alarm_control_panel": 7,
    "fan": 8,
    "camera": 9,
    "switch": 10,
    "scene": 11,
    "script": 12,
    "input_boolean": 13,
    "input_select": 14,
    "input_number": 15,
    "binary_sensor": 20,
    "sensor": 21,
}

PRIMARY_DOMAINS: frozenset[str] = frozenset(
    set(DOMAIN_PRIORITY.keys()) - {"binary_sensor", "sensor"}
)

USEFUL_SENSOR_CLASSES: frozenset[str] = frozenset(
    {
        "temperature",
        "humidity",
        "illuminance",
        "motion",
        "occupancy",
        "presence",
        "door",
        "window",
        "opening",
        "moisture",
        "smoke",
        "gas",
        "CO",
        "power",
        "energy",
    }
)

NOISY_ENTITY_SUFFIXES: tuple[str, ...] = (
    "_hardware_faults",
    "_network_faults",
    "_radio_faults",
    "_buzzer_test",
    "_co_test",
    "_humidity_test",
    "_led_test",
    "_pir_test",
    "_smoke_test",
    "_speaker_test",
    "_wifi_test",
)


def sync_topology(client: HAClient | None = None) -> dict[str, Any]:
    """Fetch registries + states and write `home_map.md` and `raw_topology.json`."""
    ha = client or HAClient()
    context_dir = get_context_dir()
    home_map_file = context_dir / "home_map.md"
    raw_topology_file = context_dir / "raw_topology.json"

    floors: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        floors = ha.ws_command("config/floor_registry/list") or []

    areas, devices, entities = ha.ws_batch(
        [
            ("config/area_registry/list", {}),
            ("config/device_registry/list", {}),
            ("config/entity_registry/list", {}),
        ]
    )
    states = ha.get_states()
    status = ha.get_status()

    context_dir.mkdir(parents=True, exist_ok=True)
    raw_payload = {
        "synced_at": dt.datetime.now(dt.UTC).isoformat(),
        "status": status,
        "floors": floors,
        "areas": areas,
        "devices": devices,
        "entities": entities,
        "states": states,
    }
    raw_topology_file.write_text(
        json.dumps(raw_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    md = _render_home_map_markdown(
        status, floors or [], areas or [], devices or [], entities or [], states
    )
    home_map_file.write_text(md, encoding="utf-8")

    unavailable_count = sum(1 for s in states if s.get("state") in {"unavailable", "unknown"})
    return {
        "home_map_path": str(home_map_file),
        "raw_topology_path": str(raw_topology_file),
        "floors_count": len(floors or []),
        "areas_count": len(areas or []),
        "devices_count": len(devices or []),
        "entities_count": len(states),
        "unavailable_or_unknown_count": unavailable_count,
    }


def _is_relevant_area_entity(
    eid: str,
    state_obj: dict[str, Any],
    entity_reg_entry: dict[str, Any] | None,
) -> bool:
    if any(eid.endswith(sfx) for sfx in NOISY_ENTITY_SUFFIXES):
        return False
    dom = eid.split(".", 1)[0]
    if (
        entity_reg_entry
        and entity_reg_entry.get("entity_category") in {"diagnostic", "config"}
        and dom
        not in {
            "light",
            "climate",
            "media_player",
            "vacuum",
            "lock",
            "cover",
            "alarm_control_panel",
        }
    ):
        return False

    if dom in PRIMARY_DOMAINS:
        return True
    if dom in {"sensor", "binary_sensor"}:
        attrs = state_obj.get("attributes") or {}
        dclass = attrs.get("device_class", "")
        if dclass in USEFUL_SENSOR_CLASSES:
            return True
        if any(
            k in eid
            for k in (
                "temperature",
                "humidity",
                "occupancy",
                "presence",
                "motion",
                "door",
                "window",
            )
        ):
            return True
    return False


def _render_home_map_markdown(
    status: dict[str, Any],
    floors: list[dict[str, Any]],
    areas: list[dict[str, Any]],
    devices: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    states: list[dict[str, Any]],
) -> str:
    state_by_eid = {s["entity_id"]: s for s in states if "entity_id" in s}
    area_by_id = {a["area_id"]: a for a in areas if "area_id" in a}
    device_by_id = {d["id"]: d for d in devices if "id" in d}
    ent_reg_by_eid = {e["entity_id"]: e for e in entities if "entity_id" in e}

    entity_area: dict[str, str] = {}
    for ent in entities:
        if ent.get("disabled_by"):
            continue
        eid = ent.get("entity_id")
        if not eid:
            continue
        aid = ent.get("area_id")
        if not aid and ent.get("device_id") in device_by_id:
            aid = device_by_id[ent["device_id"]].get("area_id")
        if aid and aid in area_by_id:
            entity_area[eid] = aid

    entities_by_area: dict[str, list[str]] = defaultdict(list)
    domain_counts: dict[str, int] = defaultdict(int)

    for s in states:
        eid = s.get("entity_id", "")
        if not eid or "." not in eid:
            continue
        dom = eid.split(".", 1)[0]
        domain_counts[dom] += 1
        aid = entity_area.get(eid)
        if aid:
            entities_by_area[aid].append(eid)

    now_str = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: list[str] = [
        f"# Home Map — {status.get('location_name', 'Home Assistant')}",
        "",
        f"- **Last Synced**: `{now_str}`",
        f"- **HA Version**: `{status.get('version')}` | **Time Zone**: `{status.get('time_zone')}`",
        (
            f"- **Summary**: {len(floors)} Floors, {len(areas)} Areas, "
            f"{len(devices)} Devices, {len(states)} Active Entities"
        ),
        "",
        "## Entity Counts by Domain",
        "",
        "| Domain | Count |",
        "| :--- | ---: |",
    ]
    for dom, count in sorted(domain_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| `{dom}` | {count} |")

    lines.extend(["", "## Areas & Key Entities", ""])

    floor_name_by_id = {f.get("floor_id"): f.get("name", f.get("floor_id")) for f in floors}
    sorted_areas = sorted(
        areas,
        key=lambda a: (str(floor_name_by_id.get(a.get("floor_id"), "ZZZ")), a.get("name", "")),
    )

    for area in sorted_areas:
        aid = area["area_id"]
        aname = area.get("name", aid)
        fl_id = area.get("floor_id")
        floor_tag = (
            f" *(Floor: {floor_name_by_id[fl_id]})*" if fl_id and fl_id in floor_name_by_id else ""
        )
        all_eids = entities_by_area.get(aid, [])
        lines.append(f"### {aname} (`{aid}`){floor_tag}")
        if not all_eids:
            lines.append("- *No assigned entities*")
            lines.append("")
            continue

        relevant = [
            eid
            for eid in all_eids
            if _is_relevant_area_entity(eid, state_by_eid.get(eid, {}), ent_reg_by_eid.get(eid))
        ]
        relevant.sort(key=lambda eid: (DOMAIN_PRIORITY.get(eid.split(".", 1)[0], 99), eid))

        for eid in relevant[:45]:
            st = state_by_eid.get(eid, {})
            attrs = st.get("attributes") or {}
            fname = attrs.get("friendly_name", eid)
            val = st.get("state", "?")
            unit = attrs.get("unit_of_measurement", "")
            val_str = f"{val} {unit}".strip()
            lines.append(f"- `{eid}` — {fname} (`{val_str}`)")

        omitted = len(all_eids) - min(len(relevant), 45)
        if omitted > 0:
            lines.append(f"- *...plus {omitted} additional/diagnostic entities in `{aname}`*")
        lines.append("")

    people = [s for s in states if s.get("entity_id", "").startswith("person.")]
    if people:
        lines.extend(["## People & Presence", ""])
        for p in people:
            eid = p["entity_id"]
            fname = (p.get("attributes") or {}).get("friendly_name", eid)
            lines.append(f"- `{eid}` ({fname}): `{p.get('state')}`")
        lines.append("")

    for dom, title in (("automation", "Automations"), ("script", "Scripts"), ("scene", "Scenes")):
        dom_states = [s for s in states if s.get("entity_id", "").startswith(f"{dom}.")]
        if dom_states:
            lines.extend([f"## {title} ({len(dom_states)})", ""])
            for item in sorted(dom_states, key=lambda x: x.get("entity_id", ""))[:60]:
                eid = item["entity_id"]
                attrs = item.get("attributes") or {}
                fname = attrs.get("friendly_name", eid)
                cfg_id = attrs.get("id")
                id_note = f" [id: `{cfg_id}`]" if cfg_id else ""
                lines.append(f"- `{eid}` — {fname} (`{item.get('state')}`){id_note}")
            lines.append("")

    return "\n".join(lines) + "\n"

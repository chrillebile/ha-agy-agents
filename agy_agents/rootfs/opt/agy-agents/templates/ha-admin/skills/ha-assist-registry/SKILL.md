---
name: ha-assist-registry
description: >-
  Use this skill when optimizing Home Assistant for Assist / built-in MCP
  control, managing entity exposure (`homeassistant/expose_entity`), setting
  entity or area aliases, assigning rooms/labels, or cleaning up bloated and
  orphaned entities in the Entity/Device Registry.
---

# Home Assistant Assist, Built-in MCP & Registry Curation Skill (`ha-assist-registry`)

When day-to-day voice or chat control is handled via **Assist or Home Assistant's built-in MCP server**, use this skill to keep responses fast and accurate — and to keep the Entity, Device, and Area registries clean.

## 1. Optimizing What Assist / Built-in MCP Sees (Exposure)

Home Assistant's built-in MCP server only exposes entities that are exposed to the `conversation` assistant.
- **Too many exposed entities** (for example, hundreds of diagnostic sensors or internal switches) slows down tool selection and causes ambiguous matches.
- **Missing exposure or unclear names** prevents the assistant from controlling the right device or running a helpful script.

### Workflow
1. **Inspect Current Exposure**:
   - `ha_manage_assist_exposure(action="list")` (or `ha_ws_command(msg_type="homeassistant/expose_entity/list")`)
2. **Expose Key Entities / Unexpose Noise**:
   - Expose main room lights, climate, media players, vacuums, and high-level scripts/scenes.
   - Unexpose diagnostic sensors, internal helper switches, and duplicate entities:
     - `ha_manage_assist_exposure(action="set", entity_ids=["light.living_room_lights"], should_expose=True)`

## 2. Adding Natural-Language Aliases

If Assist struggles with cryptic device names like `switch.coffee_maker_plug` or `light.living_room_floor_lamp`, add **aliases** directly in the Entity Registry or Area Registry so voice/chat assistants recognize natural everyday phrases (including local-language equivalents if desired):
- **Entity Aliases**:
  - `ha_update_entity_registry(entity_id="switch.coffee_maker_plug", updates={"aliases": ["Coffee maker", "Espresso machine"]})`
- **Area Aliases**:
  - `ha_ws_command(msg_type="config/area_registry/update", payload={"area_id": "hallway", "aliases": ["Hall", "Entryway"]})`

## 3. Entity & Device Registry Cleanup

1. **Run a Setup Audit**:
   - `ha_audit_setup`
   - Identifies which integrations generate the most entity bloat (for example, large numbers of `device_tracker` entities), which integrations have `unavailable` entities, and which batteries are low.
2. **Assign Missing Areas or Disable Unused Entities**:
   - Assign unassigned entities to their proper `area_id`, or disable noisy entities (`"disabled_by": "user"`) via `ha_update_entity_registry` (which automatically backs up the previous registry entry to `/data/backups/`).

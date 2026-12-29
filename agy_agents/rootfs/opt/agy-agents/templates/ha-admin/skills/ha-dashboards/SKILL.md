---
name: ha-dashboards
description: >-
  Use this skill when listing, reading, designing, or updating Home Assistant
  Lovelace dashboards, views, sections, and cards via the WebSocket API.
---

# Home Assistant Lovelace Dashboards Skill (`ha-dashboards`)

Use this skill to inspect and update UI-managed Lovelace dashboards over Home Assistant's WebSocket API (`lovelace/dashboards/list`, `lovelace/config`, `lovelace/config/save`).

## Workflow

1. **List Available Dashboards**:
   - `ha_lovelace_dashboard(action="list")`
   - Note: The default "Overview" dashboard has `url_path: null` (omit `url_path` when calling `get` or `save` for the default dashboard, or specify `url_path` such as `"lovelace-mobile"` or `"energy"` for custom dashboards).

2. **Fetch Current Dashboard Configuration**:
   - Always fetch the latest dashboard config before proposing or making edits:
     - `ha_lovelace_dashboard(action="get", url_path="...")`

3. **Verify All Referenced Entity IDs**:
   - Before adding or modifying cards (`tile`, `sections`, `grid`, `entities`, `thermostat`, `weather-forecast`, `history-graph`, `mushroom-*`), verify that every `entity` / `entity_id` exists in `$AGY_AGENT_WORKSPACE/context/home_map.md` or via `ha_search_entities`.

4. **Save Updated Dashboard Configuration (Auto-Backed Up)**:
   - `ha_lovelace_dashboard(action="save", url_path="...", config={...})`
   - Saving automatically writes a full JSON snapshot of the prior dashboard configuration to `/data/backups/YYYY-MM-DD/<timestamp>_lovelace_<id>.json` (with 90-day retention).

## Modern Home Assistant Dashboard Best Practices

- Prefer modern **`sections`** view layout (`"type": "sections"`) and **`tile`** cards (`"type": "tile"`) for clean, responsive mobile + desktop layouts in Home Assistant 2024+.
- Keep backups untouched in `/data/backups/`; to revert a dashboard edit, load the previous JSON snapshot from `/data/backups/` and pass it back to `ha_lovelace_dashboard(action="save", ...)`.

---
name: ha-discovery
description: >-
  Use this skill when discovering Home Assistant entities, devices, rooms/areas,
  floors, inspecting sensor states and attributes, refreshing the local topology
  map ($AGY_AGENT_WORKSPACE/context/home_map.md), or evaluating Jinja2 templates
  against live home state.
---

# Home Assistant Discovery & Topology Skill (`ha-discovery`)

Use this skill to quickly locate entities, understand room/area relationships, inspect attributes, and evaluate Jinja2 templates without flooding the context window.

## Workflow

1. **Check the Local Home Map First**:
   - Inspect `$AGY_AGENT_WORKSPACE/context/home_map.md` to see Floors, Areas, People, and primary Entity IDs.
   - If the file is missing, says "Not Yet Synced", or devices were recently added or renamed, call `ha_sync_topology` to regenerate it.

2. **Targeted Entity Search**:
   - Filter by area, domain, device class, or name regex instead of fetching all states:
     - `ha_search_entities(area="kitchen", domain="light")`
   - Common `device_class` filters: `temperature`, `humidity`, `battery`, `motion`, `occupancy`, `door`, `window`, `power`, `energy`.

3. **Inspect Full Entity Attributes**:
   - Once you have a specific `entity_id`, inspect its full attributes (supported color modes, presets, media state, etc.):
     - `ha_get_state(entity_id="climate.living_room")`

4. **Live Jinja2 Template Queries**:
   - For complex aggregations (for example, *"Which lights are currently on and what is their brightness?"* or *"Which entities belong to the bedroom area?"*), evaluate a Home Assistant Jinja2 template directly:
     - `ha_eval_template(template="{{ states.light | selectattr('state', 'eq', 'on') | map(attribute='entity_id') | list }}")`

## Useful Home Assistant Jinja2 Snippets

- **List all areas**: `{{ areas() | map('area_name') | list }}`
- **All entities in an area**: `{{ area_entities('Living Room') }}`
- **All lights currently on**:
  ```jinja2
  {% for l in states.light | selectattr('state', 'eq', 'on') -%}
  {{ l.entity_id }} ({{ l.name }}): brightness={{ l.attributes.brightness | default('n/a') }}
  {% endfor %}
  ```
- **Low batteries (<20%)**:
  ```jinja2
  {% for s in states.sensor | selectattr('attributes.device_class', 'defined') | selectattr('attributes.device_class', 'eq', 'battery') -%}
    {% if s.state | is_number and (s.state | float) < 20 -%}
      {{ s.entity_id }} ({{ s.name }}): {{ s.state }}%
    {% endif -%}
  {% endfor %}
  ```

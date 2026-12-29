---
name: ha-automations
description: >-
  Use this skill when listing, inspecting, creating, editing, deleting, or
  debugging Home Assistant automations, scripts, or scenes via the UI/API,
  including inspecting execution traces.
---

# Home Assistant UI/API Automations, Scripts & Scenes Skill (`ha-automations`)

Automations, scripts, and scenes are managed via the **Home Assistant UI/API** (`/api/config/<domain>/config/<id>`). Use this skill to design, update, and debug them safely with automatic backups.

## Workflow for Creating or Editing Automations

1. **Inspect Existing Automations**:
   - List automations to find their `entity_id` and internal `config_id`:
     - `ha_list_automations(domain="automation")`
   - Fetch the current UI/API JSON config before editing:
     - `ha_get_automation(identifier="automation.evening_lights")`

2. **Test Any Jinja2 Templates First**:
   - If the automation uses `template` triggers, `template` conditions, or templated `data`, test the template live using `ha_eval_template` to ensure zero syntax or attribute errors.

3. **Structure Modern Home Assistant UI/API JSON**:
   - Modern Home Assistant UI/API automations use plural keys (`triggers`, `conditions`, `actions` — though `trigger`, `condition`, `action` are also accepted):
     ```json
     {
       "id": "1729238400000",
       "alias": "Evening Living Room Lights",
       "description": "Turn on warm living room lights 20 minutes before sunset when someone is home",
       "triggers": [
         {
           "trigger": "sun",
           "event": "sunset",
           "offset": "-00:20:00"
         }
       ],
       "conditions": [
         {
           "condition": "state",
           "entity_id": "zone.home",
           "state": "0",
           "negate": true
         }
       ],
       "actions": [
         {
           "action": "light.turn_on",
           "target": {
             "entity_id": "light.living_room"
           },
           "data": {
             "brightness_pct": 70,
             "color_temp_kelvin": 2700
           }
         }
       ],
       "mode": "single"
     }
     ```
   - When creating a **brand-new** automation, generate a unique timestamp/slug ID (for example, `"1760772000001"` or `"evening_living_room_lights"`) and pass it as `identifier` and `"id"` in the config object.

4. **Save with Automatic Pre-Mutation Backup**:
   - `ha_save_automation(identifier="<config_id>", domain="automation", config={...})`
   - `ha_save_automation` automatically saves the previous version to `/data/backups/YYYY-MM-DD/` (with 90-day retention) and reloads the domain.

5. **Assign Appropriate Category and Labels**:
   - Whenever creating a new automation, script, or scene (or editing one that lacks them), assign an appropriate category and relevant labels if configured in the instance.
   - **Categories (scoped by domain: `automation`, `script`, `scene`)**:
     - Query registered categories: `ha_ws_command(msg_type="config/category_registry/list", payload={"scope": "<domain>"})`.
     - Example categories: `Vacuum & Cleaning`, `Lighting`, `Presence & Routines`, `Climate & Comfort`, `Media & Entertainment`, `Security`, `Safety & Hazards`, `AI & Smart Assistant`, `System & Maintenance`, `Seasonal & Holiday`.
   - **Labels (global across all domains)**:
     - Query registered labels: `ha_ws_command(msg_type="config/label_registry/list")`.
     - Example labels: `notification`, `schedule`, `sync`, `audio_media`, `guest_aware`, `critical`, `physical_button`, `experimental`.
   - **Applying Category & Labels via Entity Registry**:
     - Use `ha_ws_command` with `config/entity_registry/update`:
       ```json
       {
         "msg_type": "config/entity_registry/update",
         "payload": {
           "entity_id": "<domain>.<name>",
           "categories": { "<domain>": "<category_id>" },
           "labels": ["<label_id>"]
         }
       }
       ```

## Workflow for Debugging Automations via Execution Traces

When asked *"Why didn't automation X run?"* or *"What turned off the light?"*:
1. **List Recent Traces**:
   - `ha_list_traces(domain="automation", item_id="automation.evening_lights")`
2. **Inspect Full Step-by-Step Trace**:
   - `ha_get_trace(domain="automation", item_id="automation.evening_lights", run_id="<run_id>")`
   - Look at `trace` steps (`trigger/0`, `condition/0`, `action/0`), `result`, `error`, and `changed_variables` to see exactly which condition evaluated to `false` or which service failed.

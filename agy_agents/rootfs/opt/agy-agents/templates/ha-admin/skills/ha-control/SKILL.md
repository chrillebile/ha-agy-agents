---
name: ha-control
description: >-
  Use this skill when controlling Home Assistant devices or services, including
  lights, switches, climate/thermostats, media players, covers/blinds, fans,
  vacuums, scenes, scripts, notifications, or security devices.
---

# Home Assistant Device & Service Control Skill (`ha-control`)

Use this skill to execute Home Assistant service calls accurately while respecting entity capabilities and safety tiers.

## Workflow

1. **Resolve Target Entities & Capabilities**:
   - Check `$AGY_AGENT_WORKSPACE/context/home_map.md` or call `ha_search_entities` to find the exact `entity_id`.
   - For climate, media, or color/temperature lights, call `ha_get_state` first if you need to check valid `hvac_modes`, `preset_modes`, `source_list`, or `min_color_temp_kelvin` / `max_color_temp_kelvin`.

2. **Check Safety Tier Before Executing**:
   - **Tier 1 (Autonomous)**: `light.*`, `switch.*`, `fan.*`, `media_player.*`, `scene.turn_on`, `vacuum.*`, `notify.*`, window blinds/shades (`cover.*` without garage/gate/door/entry/carport keywords).
   - **Tier 2 (Standard Write)**: `climate.*`, `input_*`, `timer.*`.
   - **Tier 3 (Confirmation & Admin Guard Required)**: `lock.*`, `alarm_control_panel.*`, security/garage covers (`garage`, `gate`, `entry`, `front_door`, `back_door`, `carport`), `homeassistant.restart` / `stop`, `hassio.host_reboot` / `host_shutdown`.
     - If a request triggers Tier 3 and the user has not explicitly confirmed it, ask first. Note that the add-on `PreToolUse` guard also blocks Tier-3 actions unless `allow_dangerous_ha: true` is enabled on this agent.

3. **Execute the Service Call**:
   ```json
   {
     "domain": "light",
     "service": "turn_on",
     "service_data": {
       "entity_id": ["light.living_room_main", "light.living_room_lamp"],
       "brightness_pct": 60,
       "kelvin": 2700
     }
   }
   ```
   Call `ha_call_service` with the structured parameters above.

4. **Verify State Transition**:
   - Review the `changed_states` returned by `ha_call_service` or call `ha_get_state` to confirm the device responded.

## Common Service Payloads Reference

- **Lights (`light.turn_on` / `light.turn_off`)**:
  - `brightness_pct`: `0`–`100`
  - `color_temp_kelvin` (or `kelvin`): for example `2700` (warm) to `6500` (daylight)
  - `rgb_color`: `[r, g, b]`
  - `transition`: seconds (for example `2`)
- **Climate (`climate.set_temperature`, `climate.set_hvac_mode`, `climate.set_preset_mode`)**:
  - `temperature`: target float (for example `21.5`)
  - `hvac_mode`: `"heat"`, `"cool"`, `"heat_cool"`, `"off"`, `"auto"`
  - `preset_mode`: `"away"`, `"eco"`, `"comfort"`, `"boost"`
- **Covers (`cover.open_cover`, `cover.close_cover`, `cover.set_cover_position`)**:
  - `position`: `0` (closed) to `100` (fully open)
- **Media Players (`media_player.volume_set`, `media_player.media_play_pause`, `media_player.select_source`)**:
  - `volume_level`: `0.0` to `1.0`

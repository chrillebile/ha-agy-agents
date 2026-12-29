---
name: ha-diagnostics
description: >-
  Use this skill when auditing Home Assistant health, troubleshooting errors,
  finding unavailable/offline devices or low batteries, inspecting system logs,
  or analyzing entity state history over time.
---

# Home Assistant Diagnostics, Logs & History Skill (`ha-diagnostics`)

Use this skill to diagnose smart home issues, inspect historical state changes, check error logs, and audit device health.

## Diagnostic Workflows

1. **System Error & Warning Logs**:
   - Inspect structured system log entries (including integration tracebacks, occurrence counts, and timestamps):
     - `ha_get_logs(limit=50)`

2. **Unavailable / Offline Entity Audit**:
   - Find entities that are currently `unavailable` or `unknown`:
     - `ha_search_entities(state="unavailable", limit=150)`
   - Group findings by integration or area to distinguish between a single offline Zigbee/Z-Wave sensor vs. an entire integration going offline.

3. **Low Battery Audit**:
   - Search all battery sensors and flag any below 20%:
     - `ha_search_entities(device_class="battery", limit=150)`

4. **Entity State History Timeline**:
   - Inspect when a sensor, door, lock, or climate entity changed states over the last N hours:
     - `ha_get_history(entity_ids=["binary_sensor.front_door", "light.hallway"], hours=24)`

5. **Comprehensive Setup Audit**:
   - Call `ha_audit_setup` for a concise summary of entity bloat per integration, unavailable entities, and low-battery devices.

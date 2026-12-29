# ha-agy-agents — Multi-Agent Google Antigravity Add-on for Home Assistant

[![Add Repository to My Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fchrillebile%2Fha-agy-agents)
[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=chrillebile&repository=ha-agy-agents&category=integration)

> [!NOTE]
> **AI-Built & Maintained:** This project is fully built and maintained by **Google Antigravity** (an unofficial community project, not affiliated with or endorsed by Google, Ubiquiti, or Home Assistant / Nabu Casa).

Run multiple **isolated Google Antigravity (`agy` CLI) agents** directly from Home Assistant automations and webhooks using your existing Antigravity subscription (no separate `GEMINI_API_KEY` billing). Includes a built-in Home Assistant Ingress Web UI to create, edit, clone, test, and delete agents without hand-editing container files.

Supports both **`amd64`** and **`aarch64`** via multi-arch GHCR images (`ghcr.io/chrillebile/ha-agy-agents`). *(`amd64` is tested live on Home Assistant OS; `aarch64` is CI-built and not yet verified on physical ARM hardware.)*

---

## Architecture & Dual-Port Security

```text
HA Admin (Browser) ──► HA Ingress (:8099, Supervisor IP only)
                         ├── Zero-build SPA (Dashboard, Editor, Test Bench, History, Auth)
                         ├── Agent CRUD + Write-only masked secrets (secrets.env 0600)
                         └── HTTP/WS proxy ──► Internal ttyd (127.0.0.1:7681) for `agy login`

HA / UniFi Webhook ──► Trigger API (:8120, Bearer token required, internal by default)
                         ├── POST /api/webhooks/{id}   (sanitize + dedup + 202 async)
                         ├── POST /api/agents/{id}/run (sync or async)
                         └── GET  /api/health
```

| Port | Access | Capabilities |
| :--- | :--- | :--- |
| `8099` | HA Ingress only (`172.30.32.2`) | Full Web UI, agent management, secret updates, test runs, usage/quotas, OAuth terminal. |
| `8120` | Internal Docker network (`null` host mapping by default), Bearer auth | Trigger-only endpoints. Cannot modify agents, read secrets, or access the terminal. |

---

## Trust Tiers & Built-in Starter Templates

Every agent runs in its own `/data/agents/<id>/` directory with isolated `HOME`, `settings.generated.json`, `secrets.env` (`0600`), and a fail-closed `PreToolUse` hook (`pre_tool_guard.py`) — sharing only the OAuth token symlink under `/data/.auth/`. Starter templates seed once and never overwrite user modifications.

| Template | Trust Tier | Purpose |
| :--- | :--- | :--- |
| `security` | `restricted` | Investigates **UniFi Cloud Gateway Max** IPS/IDS alerts via GET-only UniFi Network API v11.1.65 (`unifi_readonly.py` with bare-hex MAC, `--mac`/device fallback, `zone.networkIds`, and partial firewall warning resilience) and VirusTotal (`vt_readonly.py` with 404/429 handling + zero-key RDAP/PTR fallback). No `SUPERVISOR_TOKEN`; deterministic Python sends HA notifications/events. |
| `camera-vision` | `ha-readonly` | Analyzes `/media` (and `extra_dirs`) camera snapshots/clips plus live HA `camera_proxy` frames using `--sandbox --add-dir /media` and read-only HA helper (`ha_readonly.py` with `media`, `snapshot`, `context`, `history`, and compact `states`). All file writes and mutating HA calls blocked. |
| `ha-admin` | `ha-admin` | Home Assistant engineering assistant with `/homeassistant` cwd, bundled `hai-mcp` (19 UI/API engineering tools + built-in HA `/api/mcp`), 6 HA skills (`ha-discovery`, `ha-automations`, `ha-control`, `ha-dashboards`, `ha-diagnostics`, `ha-assist-registry`), `context/home_map.md` topology sync, 90-day rotating backups under `/data/backups/`, and Tier-3 safety hook blocking lock/alarm/security-cover/delete/restart actions unless explicitly allowed. |
| `blank` | `restricted` | Minimal starter template for custom agents. |

---

## Quick Start

1. **Install Add-on:** Click the **Add Repository to My Home Assistant** badge above (or add `https://github.com/chrillebile/ha-agy-agents` in **Settings → Add-ons → Add-on Store → Repositories**), then install and start **Antigravity Agents**.
2. **Sign In Once:** Open **AGY Agents** in the sidebar → **System & Auth** → use the embedded terminal to run `agy login --no-browser` and complete Google OAuth. Verify **SIGNED IN** and quota bars.
3. **Configure Secrets (e.g., UniFi Security Agent):** Edit **Security Analyst (UniFi IPS) → Secrets** and set `UNIFI_HOST`, `UNIFI_API_KEY` (dedicated View-Only local account, API v11.1.65), optional `UNIFI_VERIFY_SSL=false` or `UNIFI_CA_BUNDLE`, and optional `VT_API_KEY`.
4. **Verify in Test Bench:** Open **Test Bench & Run History**, load the sample UniFi IPS alert JSON, run the test, and inspect the structured verdict JSON.
5. **Connect Home Assistant:** Relay UniFi Alarm Manager webhooks using the companion integration (`agy_agents.webhook`) or `rest_command` (full UniFi Alarm Manager and HA guide in [agy_agents/DOCS.md](agy_agents/DOCS.md)).
6. **Optional — Per-Agent Remote Control:** Enable **Antigravity Remote Control** on any agent (off by default) in **Edit → General** to steer that isolated agent from `antigravity.google.com` or Antigravity Mobile. Uses a PTY-supervised `agy --remote-control` session with zero local ports and full `--sandbox`, `--settings`, and `PreToolUse` enforcement.

### Minimal Home Assistant YAML

#### Option A — With Companion Integration (`agy_agents.webhook`, Recommended)

No `secrets.yaml` or `rest_command` needed, and port `8120` stays unmapped:

```yaml
# automations.yaml
- alias: "UniFi Threat → AGY Security Agent"
  mode: parallel
  max: 10
  triggers:
    - trigger: webhook
      webhook_id: unifi_ips_threat_replace_with_random_id
      allowed_methods:
        - POST
      local_only: true
  actions:
    - action: agy_agents.webhook
      data:
        agent_id: security
        payload: >-
          {{ trigger.json if trigger.json is defined and trigger.json is mapping
             else {'raw': trigger.data | default('')} }}
```

#### Option B — YAML-only (`rest_command` + `agy_agent_completed`)

```yaml
# configuration.yaml
rest_command:
  agy_security_webhook:
    url: "http://<addon-hostname>:8120/api/webhooks/security"
    method: POST
    headers:
      Authorization: !secret agy_agents_bearer # "Bearer agy_..."
      Content-Type: application/json
    payload: "{{ payload }}"

# automations.yaml
- alias: "Notify on High/Critical AGY Security Verdict"
  trigger:
    - trigger: event
      event_type: agy_agent_completed
  condition:
    - condition: template
      value_template: >-
        {{ trigger.event.data.agent_id == 'security'
           and trigger.event.data.severity in ['high', 'critical']
           and not trigger.event.data.likely_false_positive }}
  action:
    - action: persistent_notification.create
      data:
        title: "Security Alert ({{ trigger.event.data.severity | upper }})"
        message: "{{ (trigger.event.data.verdict or {}).get('summary', trigger.event.data.response_summary) }}"
```

---

## Companion Home Assistant Integration (Optional)

This repository also ships a zero-dependency Home Assistant custom integration at `custom_components/agy_agents/` (with `hacs.json` for HA **Settings → Marketplace** / HACS):

[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=chrillebile&repository=ha-agy-agents&category=integration)
[![Open your Home Assistant instance and start setting up a new integration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=agy_agents)

1. **Install:** Click the **Marketplace** button above (or add `https://github.com/chrillebile/ha-agy-agents` in **Settings → Marketplace → Add from link** / HACS on HA < 2026.11), or copy `custom_components/agy_agents/` into `/config/custom_components/agy_agents` and restart HA.
2. **Configure:** Click the **Add Integration** button above (or go to **Settings → Devices & Services → Add Integration → Antigravity Agents**), then enter `http://<addon-hostname>:8120` and the Bearer token from **System & Auth** in the Ingress UI.
3. **What you get:**
   - **Hub & Per-Agent Devices:** Automatically synced when you add, edit, or delete agents in Ingress (stale devices pruned automatically).
   - **Entities:** Auth connectivity binary sensor, active runs / agent count / quota remaining % sensors, per-agent last status / severity (with `verdict` + `summary` attributes) / last run timestamp sensors, and `select.antigravity_hub_active_agent` to switch the active agent from dashboards.
   - **Native Assist Chat (`conversation.*`):** One `ConversationEntity` per agent plus an **Active agent** router entity selectable inside HA Assist / Voice Pipelines.
   - **Native Actions (with `response_variable`):** `agy_agents.run` (pick `agent_device`, pass `agent_id`, or fall back to the active selector), `agy_agents.webhook`, and `agy_agents.refresh_agents`.

The integration talks strictly to Bearer-authenticated `:8120` using two read-only discovery routes (`GET /api/integration/agents` and `GET /api/integration/status`) that never expose secrets, prompts, or admin write controls.

---

## Local Development & Testing

### Run Tests & Linting

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r agy_agents/requirements.txt pytest ruff websocket-client playwright
playwright install chromium

ruff check . && ruff format --check .
PYTHONPATH=.:agy_agents/rootfs/opt/agy-agents pytest -v
```

### Run Locally Against a Real `agy` CLI (macOS / Linux)

```bash
export DATA_DIR=/tmp/ha-agy-dev
export AGY_BIN="$(command -v agy)"
export INGRESS_ALLOW_ALL=true
export INGRESS_PORT=8099
export TRIGGER_PORT=8120
PYTHONPATH=agy_agents/rootfs/opt/agy-agents python3 -m app.main
```

Then open `http://127.0.0.1:8099` for the Web UI and run a smoke test against the real `agy` CLI from the Test Bench (or `POST http://127.0.0.1:8120/api/agents/security/run` with the Bearer token printed in `/tmp/ha-agy-dev/bearer_token`).

---

## Security & Disclaimer

- **Security Policy:** See [SECURITY.md](SECURITY.md) for the security model and private vulnerability reporting via GitHub Security Advisories.
- **Network Exposure:** Never expose port `8120` to the public internet. Keep `8120/tcp` unmapped (default) and relay webhooks through Home Assistant automations with `local_only: true`.
- **Unofficial Project:** This is an independent, unofficial community project and is not affiliated with, endorsed by, or sponsored by Google, Ubiquiti, or Home Assistant / Nabu Casa. Use at your own risk — especially the optional `ha-admin` trust tier, which grants write access to `/homeassistant`.

---

## License

MIT License — see [LICENSE](LICENSE).
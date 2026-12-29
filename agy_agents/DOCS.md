# Antigravity Agents — Documentation

Run multiple isolated Google Antigravity (`agy` CLI) agents from Home Assistant automations and webhooks using your existing Antigravity subscription — no separate `GEMINI_API_KEY` billing required.

---

## Configuration Options

Configure these in **Settings → Add-ons → Antigravity Agents → Configuration**:

| Option | Default | Range / Values | Description |
| :--- | :--- | :--- | :--- |
| `max_concurrent_runs` | `2` | `1–8` | Maximum number of `agy` subprocesses allowed to execute simultaneously. |
| `max_remote_control_agents` | `3` | `0–10` | Maximum number of concurrent PTY-supervised Remote Control sessions (`0` disables Remote Control). |
| `default_timeout_seconds` | `180` | `30–900` | Default per-run `--print-timeout` applied when an agent does not override it. |
| `default_model` | `""` | optional string | Default model slug applied when an agent leaves its model blank (see `agy models`). |
| `log_level` | `info` | `debug`, `info`, `warning`, `error` | Log verbosity for both `ha-agy-agents` and the internal `uvicorn` servers. |

### Network Ports

| Port | Exposure | Purpose |
| :--- | :--- | :--- |
| `8099/tcp` | **Ingress only** (never mapped to host) | Built-in Web UI, agent CRUD, write-only secret editor, Test Bench, run history, and proxied `ttyd` OAuth terminal. |
| `8120/tcp` | Internal Docker network by default (`null`) | Trigger-only API (`GET /api/health`, `POST /api/agents/{id}/run`, `POST /api/webhooks/{id}`). Bearer token required. |

Leave `8120/tcp` unset for maximum security (Home Assistant `rest_command` calls the add-on over the internal Docker network). Only map `8120/tcp` on your LAN if external systems such as UniFi Alarm Manager need to POST directly to the add-on.

---

## First-Time Google OAuth Sign-In

1. Start the add-on and open **AGY Agents** in the Home Assistant sidebar (Ingress).
2. Navigate to **System & Auth**.
3. Open the embedded **Sign-In Terminal** (`ttyd`, bound strictly to `127.0.0.1:7681` and proxied over Ingress).
4. Press **Enter** (or run `agy login --no-browser`).
5. Open the printed Google OAuth URL in your browser, approve access with your Antigravity account, and paste the redirect URL or authorization code back into the terminal.
6. Click **Refresh** on **System & Auth** to confirm **SIGNED IN** status and view live quota usage bars (`agy usage --json`).

> **Persistence:** Credentials are stored under `/data/.auth/home` (both unified `agy` 1.6.x OAuth files such as `.gemini/antigravity-cli/antigravity-oauth-token-unified`, its session markers, and `.config/antigravity/credential-user-scope`, as well as the legacy `antigravity-oauth-token` file) and symlinked into each agent's isolated `HOME`. Setting `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` and `SSH_CONNECTION` ensures headless file-based storage rather than D-Bus keyring lookup, so your sign-in persists across add-on restarts and updates.

---

## UniFi Cloud Gateway Max Setup (UniFi Network API v11.1.65)

The built-in **Security Analyst (`security`)** template queries your **UniFi Cloud Gateway Max** over the **Local Connection** API (`https://<gateway-ip>/proxy/network/integration/v1`) using read-only `GET` requests only.

### 1. Create a View-Only Local Account & API Key

1. In UniFi OS (**Control Plane → Admins & Users**), create a dedicated **local-only** account (no UI cloud login) with **View Only** permissions for **Network**.
2. Sign in to the UniFi Network application with that View-Only account (or open **Network → Settings → Control Plane → Integrations** as an admin managing API keys for local integrations).
3. Create an **Integration API Key**, copy it once, and store it safely.
4. Confirm the gateway LAN IP or hostname (e.g., `192.168.1.1`).

Reference: [UniFi Network API v11.1.65 Getting Started](https://developer.ui.com/network/v11.1.65/gettingstarted).

### 2. Configure Secrets on the `security` Agent

Open **AGY Agents → Agents → Security Analyst (UniFi IPS) → Edit → Secrets**:

| Secret Key | Example Value | Required | Notes |
| :--- | :--- | :--- | :--- |
| `UNIFI_HOST` | `192.168.1.1` | Yes | Gateway IP or hostname (or set `UNIFI_BASE_URL` for a custom URL). |
| `UNIFI_API_KEY` | `<your-api-key>` | Yes | Sent via `X-API-KEY` header; redacted in error output. |
| `UNIFI_VERIFY_SSL` | `false` | Optional | Defaults to `true`. Set `false` if using the gateway's self-signed TLS cert. |
| `UNIFI_CA_BUNDLE` | `/share/unifi-ca.pem` | Optional | Path to a custom CA PEM file when keeping `UNIFI_VERIFY_SSL=true`. |
| `VT_API_KEY` | `<virustotal-key>` | Optional | Enables read-only VirusTotal v3 reputation lookups via `vt_readonly.py`. |

Secrets are stored in `/data/agents/security/secrets.env` (`0600`) and are **write-only** in the Web UI — the API never returns saved secret values in plaintext.

### 3. Connect UniFi Alarm Manager Webhooks

Choose either option:

#### Option A — Zero Exposed Ports (Recommended)
Keep `8120/tcp` unmapped and let Home Assistant receive the webhook first, then relay it to the add-on over the internal Docker network:

1. In Home Assistant, create a webhook automation targeting `/api/webhook/<your-random-id>` using either **`agy_agents.webhook`** (with the companion integration, recommended) or **`rest_command.agy_security_webhook`** below.
2. In **UniFi Network** on your Cloud Gateway Max, open **Alarm Manager → Create Alarm**:
   - **Trigger:** **Security → Intrusion Prevention / Threat Detected** (and optionally **Honeypot** or **Suspicious Activity**).
   - **Scope:** Select your gateway / network-wide.
   - **Action:** **Webhook → Custom Webhook** (`POST`, Default JSON) pointing to:
     ```text
     http://<ha-ip>:8123/api/webhook/<your-random-id>
     ```

#### Option B — Direct LAN Webhook (Optional Port Mapping)
1. In the add-on **Network** settings, map container port `8120/tcp` to host port `8120` (restrict to your LAN firewall; do **not** expose to the internet).
2. Grab the Bearer token from **System & Auth** in the Ingress UI.
3. Configure UniFi **Alarm Manager → Webhook** to `POST` to:
   ```text
   http://<ha-ip>:8120/api/webhooks/security
   ```
   with header:
   ```text
   Authorization: Bearer <YOUR_BEARER_TOKEN>
   ```

The endpoint sanitizes untrusted strings, deduplicates noisy repeats (default 20-minute cooldown on `src_ip`, `dst_ip`, `signature`), returns `202 Accepted` immediately, runs `agy -p` in the background, applies `min_notify_severity` and false-positive suppression, dispatches configured `notify.*` services, and fires `agy_agent_completed`.

---

## Home Assistant YAML Examples

### Recommended: Companion Integration (`agy_agents.webhook`)

No `secrets.yaml` or `rest_command` required when `custom_components/agy_agents` is installed:

```yaml
# automations.yaml
- id: unifi_alarm_manager_relay_integration
  alias: "UniFi Threat → AGY Security Agent"
  mode: parallel
  max: 10
  triggers:
    - trigger: webhook
      webhook_id: unifi_ips_alert_replace_me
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

### Alternative: YAML-only (`rest_command`)

Find your exact `<addon-hostname>` on the add-on Info page (typically `<repo-hash>-agy-agents`, e.g. `local-agy-agents` for local installs).

### `secrets.yaml`

Copy the Bearer token from **System & Auth → Reveal** (or rotate it at any time):

```yaml
agy_agents_bearer: "Bearer agy_replace_with_your_token"
```

### `configuration.yaml`

```yaml
rest_command:
  # Relay UniFi Alarm Manager JSON payloads (Option A, YAML-only)
  agy_security_webhook:
    url: "http://<addon-hostname>:8120/api/webhooks/security"
    method: POST
    headers:
      Authorization: !secret agy_agents_bearer
      Content-Type: application/json
    payload: "{{ payload }}"

  # Analyze camera snapshots/recordings stored under /media
  agy_camera_vision:
    url: "http://<addon-hostname>:8120/api/agents/camera-vision/run"
    method: POST
    headers:
      Authorization: !secret agy_agents_bearer
      Content-Type: application/json
    payload: >-
      {"prompt": "{{ prompt }}", "async": true}

  # Run full HA engineering/troubleshooting agent (ha-admin tier)
  agy_ha_admin:
    url: "http://<addon-hostname>:8120/api/agents/ha-admin/run"
    method: POST
    headers:
      Authorization: !secret agy_agents_bearer
      Content-Type: application/json
    payload: >-
      {"prompt": "{{ prompt }}", "async": true}
```

### `automations.yaml`

```yaml
- id: unifi_alarm_manager_relay
  alias: "Relay UniFi IPS Alert to AGY Security Agent"
  trigger:
    - trigger: webhook
      webhook_id: unifi_ips_alert_replace_me
      allowed_methods:
        - POST
      local_only: true
  action:
    - action: rest_command.agy_security_webhook
      data:
        payload: "{{ trigger.json | to_json }}"

- id: agy_agent_completed_handler
  alias: "Handle AGY Agent Completion Events"
  trigger:
    - trigger: event
      event_type: agy_agent_completed
  condition:
    - condition: template
      value_template: >-
        {{ trigger.event.data.severity in ['high', 'critical']
           and not trigger.event.data.likely_false_positive }}
  action:
    - action: persistent_notification.create
      data:
        title: "AGY {{ trigger.event.data.agent_id }} ({{ trigger.event.data.severity | upper }})"
        message: >-
          Run {{ trigger.event.data.run_id }} finished with status {{ trigger.event.data.status }}.
          {{ (trigger.event.data.verdict or {}).get('summary', trigger.event.data.response_summary) }}
```

Event payload fields emitted on `agy_agent_completed`:
`run_id`, `agent_id`, `agent_name`, `trust_tier`, `trigger_type`, `status`, `severity`, `likely_false_positive`, `duration_seconds`, `verdict`, `response_summary`, `error`.

---

## Companion Home Assistant Integration (`custom_components/agy_agents`)

For native device pickers, dashboard sensors, HA Assist chat (`conversation.*`), and `response_variable` actions without hand-editing `rest_command` YAML:

1. Install the integration from this same repository via **Settings → Marketplace** (or HACS on HA < 2026.11), or copy `custom_components/agy_agents/` into `/config/custom_components/agy_agents` and restart Home Assistant.
2. Add **Antigravity Agents** under **Settings → Devices & Services**, entering `http://<addon-hostname>:8120` and your Bearer token from **System & Auth**.
3. Use:
   - **Entities:** Hub auth connectivity binary sensor, active runs, agent count, quota remaining %, `select` active agent picker, and per-agent `last_status`, `last_severity` (with `summary` and full `verdict` JSON attributes), and `last_run` timestamp sensors.
   - **Assist Chat:** Select any individual agent entity or the Hub **Active agent** conversation entity directly inside HA Assist / Voice Pipelines.
   - **Actions:** `agy_agents.run` (supports `response_variable`), `agy_agents.webhook`, and `agy_agents.refresh_agents`.

---

## Security Architecture & Trust Tiers

### Dual-Port Separation
- **Port `8099` (Ingress only):** Accepts connections solely from the Home Assistant Supervisor Ingress proxy (`172.30.32.2`). Hosts the Web UI, CRUD API, write-only secrets endpoint, Test Bench, and `ttyd` proxy.
- **Port `8120` (Trigger & read-only integration API):** Requires a valid constant-time-verified Bearer token (`0600` at `/data/bearer_token`). Exposes trigger endpoints (`POST /api/agents/{id}/run`, `POST /api/webhooks/{id}`) and strictly read-only integration discovery routes (`GET /api/integration/agents`, `GET /api/integration/status`) — never exposes secrets, prompts, edits, deletes, or the terminal.

### Per-Agent Isolation & Trust Tiers

Each agent executes inside its own directory (`/data/agents/<id>/`) with isolated `agent.yaml`, `GEMINI.md`, `mcp_config.json`, `secrets.env` (`0600`), `workspace/`, and `HOME=/data/agents/<id>/home` (symlinking only the shared OAuth token file). `agy` is **never** invoked with `--dangerously-skip-permissions`.

Every agent attaches a fail-closed `PreToolUse` hook (`pre_tool_guard.py`) in `$HOME/.gemini/config/hooks.json` (which always exits `0` with explicit JSON `deny` on errors or violations):

| Trust Tier | Default Template | `SUPERVISOR_TOKEN` | Working Dir | Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| `restricted` | `security` | Stripped (none) | `/data/agents/<id>/workspace` | Runs with `--sandbox --no-server`. Only enabled read-only CLI tools allowed (`unifi_readonly.py` with MAC/device/zone resilience, `vt_readonly.py` with 404/429 handling + zero-key RDAP/PTR fallback). Blocks `/homeassistant`, `/backup`, `/data/agents/*`, and shell metacharacters. Deterministic Python sends HA notifications/events. |
| `ha-readonly` | `camera-vision` | Stripped (none) | `/data/agents/<id>/workspace` | Runs with `--sandbox --no-server --add-dir /media`. Read-only HA/media helper (`ha_readonly.py`: `media`, `snapshot`, `context`, `history`, compact `states`) plus read/list access inside `/media` and safe `extra_dirs`; all file writes and mutating HA calls are blocked. |
| `ha-admin` | `ha-admin` | Provided | `/homeassistant` | Full HA engineering with bundled `hai-mcp` (19 UI/API tools), built-in HA MCP (`/api/mcp`), 6 bundled HA skills, `context/home_map.md` topology sync, and 90-day rotating JSON/YAML backups under `/data/backups/`. Tier-3 safety hook blocks unlocking locks, disarming alarms, security covers, deleting automations/scripts/scenes, and host/core restarts unless `allow_dangerous_ha: true` is set. |

---

## Per-Agent Antigravity Remote Control

Any agent can optionally enable built-in **Antigravity Remote Control** (**Edit → General → Enable Antigravity Remote Control**) to steer that isolated agent from **antigravity.google.com** or **Antigravity Mobile**:

- **Off by default:** Remote Control is disabled unless you explicitly enable it on an agent (and is automatically reset to disabled when cloning an agent so clones never spawn duplicate sessions).
- **Auto-start & live controls:** Enabled agents with **Auto-start Remote Control on add-on boot** checked start automatically when signed in. Each enabled agent card shows a live status pill (`Starting…`, `Connected`, `Reconnecting`, `Error`, or `Stopped`), session hostname, a clickable **Open Remote** link (`https://antigravity.google.com/r/...`), **Copy Link**, and **Start / Restart / Stop** controls.
- **How it runs safely:** The add-on supervises a PTY-managed `agy --remote-control` session per enabled agent inside that agent's isolated `HOME`, scrubbed `env`, `cwd`, `GEMINI.md`, MCP servers (including `hai-mcp` for `ha-admin`), skills, `--sandbox` (for `restricted` / `ha-readonly`), `--settings`, and fail-closed `PreToolUse` hook — with **zero** extra local HTTP ports. Remote Control management endpoints exist only on Ingress (`:8099`), never on Trigger API (`:8120`).
- **Resource budget:** Each active Remote Control session keeps an `agy` process running (~150–300 MB RAM). Adjust `max_remote_control_agents` (default `3`, range `0–10`; `0` disables Remote Control globally) in add-on configuration.

---

## Troubleshooting

- **Auth shows "NOT SIGNED IN":** Reopen **System & Auth → Sign-In Terminal** and run `agy login --status` or `agy login --no-browser`.
- **UniFi TLS certificate error:** Set `UNIFI_VERIFY_SSL=false` or mount/place your CA certificate under `/share` and set `UNIFI_CA_BUNDLE`.
- **Duplicate alerts skipped:** Inspect **Test Bench & Run History** to see `DEDUPLICATED` records; adjust cooldown seconds or dedup keys per agent.
- **Backups:** Hot backups exclude `*.pyc`, `agents/*/tmp/*`, `agents/*/home/.gemini/antigravity-cli/brain/*`, and `agents/*/remote_control.log` to keep snapshots small.

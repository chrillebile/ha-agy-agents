# Security Policy

## Supported Versions

Security fixes are released for the latest `0.1.x` release published on GitHub Releases and `ghcr.io/chrillebile/ha-agy-agents`.

| Version | Supported |
| :--- | :--- |
| Latest `0.1.x` | Yes |
| Older releases | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories**:

- https://github.com/chrillebile/ha-agy-agents/security/advisories/new

Include as much detail as possible (affected version, trust tier, reproduction steps, and impact) so we can reproduce and coordinate a fix before public disclosure.

## Security Model & Safe Deployment Practices

`ha-agy-agents` is designed around defense-in-depth and strict separation of administrative and trigger surfaces:

- **Dual-Port Separation:**
  - **Port `8099` (HA Ingress UI):** Accepts requests solely from the Home Assistant Supervisor Ingress proxy (`172.30.32.2`). Hosts the Web UI, agent CRUD API, write-only masked secret updates, Test Bench, and the internal `ttyd` OAuth sign-in terminal (`127.0.0.1:7681`).
  - **Port `8120` (Trigger & read-only integration API):** Left **unmapped** on the host network by default (`null` in `config.yaml`). Requires a constant-time-verified Bearer token stored at `/data/bearer_token` (`0600`). It cannot modify agents, read secrets, or access the terminal.
- **Never expose port `8120` to the public internet:** Keep `8120/tcp` unmapped and relay external or LAN webhooks (for example from UniFi Alarm Manager) through a Home Assistant webhook automation with `local_only: true`. If you choose to map `8120/tcp` directly on your LAN, restrict access with your firewall and rotate the Bearer token regularly.
- **Trust Tiers & Least Privilege:**
  - `restricted` (default for `security` and `blank`): Runs `agy` with `--sandbox --no-server`, strips `SUPERVISOR_TOKEN` and sensitive host env vars, locks `cwd` to `/data/agents/<id>/workspace`, and permits only explicitly enabled read-only tool scripts.
  - `ha-readonly` (default for `camera-vision`): Runs with `--sandbox --no-server --add-dir /media`; blocks file writes, `secrets.yaml`/`secrets.env`, and mutating HA calls.
  - `ha-admin` (default for `ha-admin`): Grants `/homeassistant` write access and `SUPERVISOR_TOKEN` for HA MCP. Every YAML edit is backed up to `/data/backups/`, and the fail-closed `PreToolUse` hook (`pre_tool_guard.py`) blocks lock unlocks, alarm disarms, core YAML deletions, and host/core restarts unless `allow_dangerous_ha: true` is explicitly set.
- **Credential Handling:**
  - Google OAuth credentials live under `/data/.auth/home` (`0700`/`0600`) and are symlinked into isolated agent `HOME` directories with `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`.
  - Per-agent secrets are stored in `/data/agents/<id>/secrets.env` (`0600`) and are write-only via the Ingress API (never returned in plaintext).
  - Never commit or paste `bearer_token`, `secrets.env`, OAuth tokens, or API keys into issues or logs.
- **Prompt-Injection Guardrails:**
  - Incoming webhook payloads are sanitized, size-capped, and wrapped inside `<untrusted_webhook_data>` delimiters.
  - `pre_tool_guard.py` always exits `0` and emits an explicit JSON `deny` decision on any parse or runtime error (fail-closed behavior for Antigravity hooks).
- **Opt-In Per-Agent Remote Control:**
  - Disabled by default on every agent and reset to disabled when cloning an agent.
  - Managed exclusively via the Ingress-only API (`:8099`) and never exposed or controllable from the Trigger API (`:8120`).
  - Runs as a PTY-supervised `agy --remote-control` session (zero extra local HTTP ports) honoring each agent's isolated `HOME`, scrubbed `env`, `--sandbox` (for non-admin tiers), `--settings`, and fail-closed `PreToolUse` hook, capped by `max_remote_control_agents` (default `3`, `0` disables).

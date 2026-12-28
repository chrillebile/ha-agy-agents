# Changelog

## 0.1.0

- Initial release of Antigravity Agents Home Assistant OS Add-on (`amd64` + `aarch64`).
- Dual-port architecture: HA Ingress Web UI (`:8099`) and Bearer-authenticated trigger-only API (`:8120`).
- Per-agent isolation across `restricted`, `ha-readonly`, and `ha-admin` trust tiers with scrubbed environments, generated `settings.generated.json`, and fail-closed `PreToolUse` guard hooks (`$HOME/.gemini/config/hooks.json`).
- Shared subscription-backed Google OAuth sign-in persisted under `/data/.auth/` with embedded `ttyd` login terminal and automatic token sync-back.
- GET-only `unifi_readonly.py` (UniFi Network API v11.1.65 local connection), `vt_readonly.py` (VirusTotal v3), and `ha_readonly.py` CLI tools.
- Four built-in starter templates (`security`, `ha-admin`, `camera-vision`, `blank`) that never overwrite user edits.
- Zero-build dark/light HA Ingress Web UI with Agents Dashboard, Agent Editor (write-only masked secrets), Test Bench & Run History, and System & Auth / Quota bars.

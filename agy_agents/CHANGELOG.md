# Changelog

## [0.3.0](https://github.com/chrillebile/ha-agy-agents/compare/v0.2.0...v0.3.0) (2026-12-29)


### Features

* add per-agent opt-in Antigravity Remote Control ([#24](https://github.com/chrillebile/ha-agy-agents/issues/24)) ([ea1b9c6](https://github.com/chrillebile/ha-agy-agents/commit/ea1b9c6841e3cf63a0e1956f04a45076f3df8eb4))

## [0.2.0](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.6...v0.2.0) (2026-12-29)


### Features

* prepare public release and upgrade all 3 starter agents ([#21](https://github.com/chrillebile/ha-agy-agents/issues/21)) ([51a8378](https://github.com/chrillebile/ha-agy-agents/commit/51a83780af12e3f23f81f1c949b4aee17ae7a65b))

## [0.1.6](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.5...v0.1.6) (2026-12-29)


### Bug Fixes

* **guard:** allow internal finish tool for structured output and extract fenced JSON fallback ([#19](https://github.com/chrillebile/ha-agy-agents/issues/19)) ([64b92b0](https://github.com/chrillebile/ha-agy-agents/commit/64b92b040f2bcce49d63b368cb65509c073e2d42))

## [0.1.5](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.4...v0.1.5) (2026-12-29)


### Bug Fixes

* **auth:** sync agy 1.6 unified OAuth credential files and force file token storage ([#17](https://github.com/chrillebile/ha-agy-agents/issues/17)) ([997dcc3](https://github.com/chrillebile/ha-agy-agents/commit/997dcc35c41e3f2c8e015ad163aaddeb737029b1))

## [0.1.4](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.3...v0.1.4) (2026-12-28)


### Bug Fixes

* **ttyd:** fix gzip response handling and ws frame reassembly in ttyd proxy ([#15](https://github.com/chrillebile/ha-agy-agents/issues/15)) ([67172ca](https://github.com/chrillebile/ha-agy-agents/commit/67172caddb7a17c9b97e1ebc566acc08d6feef2f))

## [0.1.3](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.2...v0.1.3) (2026-12-28)


### Bug Fixes

* **ingress:** disable uvicorn proxy_headers so Supervisor peer IP is preserved ([#13](https://github.com/chrillebile/ha-agy-agents/issues/13)) ([5fac36e](https://github.com/chrillebile/ha-agy-agents/commit/5fac36e615cbf873c60149b996239d3f5142695c))

## [0.1.2](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.1...v0.1.2) (2026-12-28)


### Bug Fixes

* **s6:** rename exported LOG_LEVEL to AGY_LOG_LEVEL to avoid bashio crash ([#11](https://github.com/chrillebile/ha-agy-agents/issues/11)) ([3c75140](https://github.com/chrillebile/ha-agy-agents/commit/3c75140eae61b9a9bfcf85e80bcd28dffdd41799))

## [0.1.1](https://github.com/chrillebile/ha-agy-agents/compare/v0.1.0...v0.1.1) (2026-12-28)


### Bug Fixes

* **docker:** install static ttyd binary on Debian Trixie and build on PRs ([#7](https://github.com/chrillebile/ha-agy-agents/issues/7)) ([757ad45](https://github.com/chrillebile/ha-agy-agents/commit/757ad4566ce704c7e06bdcdc89cf290d08c773b2))


### Dependencies

* Update aiofiles requirement from &lt;26.0,&gt;=24.1 to &gt;=25.1.0,&lt;26.0 in /agy_agents ([#4](https://github.com/chrillebile/ha-agy-agents/issues/4)) ([86c9c3e](https://github.com/chrillebile/ha-agy-agents/commit/86c9c3eb1911b5972f06e4f570c0c808fa80d68a))
* Update fastapi requirement from &lt;1.0,&gt;=0.115 to &gt;=0.168.4,&lt;1.0 in /agy_agents ([#3](https://github.com/chrillebile/ha-agy-agents/issues/3)) ([e4a689c](https://github.com/chrillebile/ha-agy-agents/commit/e4a689c25bf76b5a86110c97be633af6952bac37))
* Update pydantic requirement from &lt;3.0,&gt;=2.9 to &gt;=2.14.4,&lt;3.0 in /agy_agents ([#2](https://github.com/chrillebile/ha-agy-agents/issues/2)) ([36776a7](https://github.com/chrillebile/ha-agy-agents/commit/36776a7074f3a13697bb24863d32d2c8c0478dda))
* Update uvicorn requirement from &lt;1.0,&gt;=0.30 to &gt;=0.58.0,&lt;1.0 in /agy_agents ([#6](https://github.com/chrillebile/ha-agy-agents/issues/6)) ([d4bcc0b](https://github.com/chrillebile/ha-agy-agents/commit/d4bcc0bbb3e6b44994ad7bea2ead594e4462aac0))
* Update wsproto requirement from &lt;2.0,&gt;=1.2 to &gt;=1.3.2,&lt;2.0 in /agy_agents ([#5](https://github.com/chrillebile/ha-agy-agents/issues/5)) ([f4acc35](https://github.com/chrillebile/ha-agy-agents/commit/f4acc358690382c10d0642d87c942471e1a90abb))

## 0.1.0

- Initial release of Antigravity Agents Home Assistant OS Add-on (`amd64` + `aarch64`).
- Dual-port architecture: HA Ingress Web UI (`:8099`) and Bearer-authenticated trigger-only API (`:8120`).
- Per-agent isolation across `restricted`, `ha-readonly`, and `ha-admin` trust tiers with scrubbed environments, generated `settings.generated.json`, and fail-closed `PreToolUse` guard hooks (`$HOME/.gemini/config/hooks.json`).
- Shared subscription-backed Google OAuth sign-in persisted under `/data/.auth/` with embedded `ttyd` login terminal and automatic token sync-back.
- GET-only `unifi_readonly.py` (UniFi Network API v11.1.65 local connection), `vt_readonly.py` (VirusTotal v3), and `ha_readonly.py` CLI tools.
- Four built-in starter templates (`security`, `ha-admin`, `camera-vision`, `blank`) that never overwrite user edits.
- Zero-build dark/light HA Ingress Web UI with Agents Dashboard, Agent Editor (write-only masked secrets), Test Bench & Run History, and System & Auth / Quota bars.

#!/command/with-contenv bashio
# shellcheck shell=bash
set -euo pipefail

bashio::log.info "Initializing ha-agy-agents persistent state under /data..."

mkdir -p \
    /data/agents \
    /data/backups \
    /data/.auth/home/.gemini/antigravity-cli \
    /data/.auth/home/.gemini/config \
    /data/.auth/home/.config/antigravity

chmod 700 \
    /data/agents \
    /data/backups \
    /data/.auth \
    /data/.auth/home \
    /data/.auth/home/.gemini \
    /data/.auth/home/.gemini/antigravity-cli \
    /data/.auth/home/.gemini/config \
    /data/.auth/home/.config \
    /data/.auth/home/.config/antigravity

# Ensure a strong Bearer token exists for the trigger-only API (:8120)
PYTHON_BIN="/opt/agy-venv/bin/python3"
if [[ ! -x "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="$(command -v python3)"
fi
if [[ ! -s /data/bearer_token ]]; then
    "${PYTHON_BIN}" -c 'import secrets, os; p="/data/bearer_token"; fd=os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600); os.write(fd, (f"agy_{secrets.token_urlsafe(32)}\n").encode()); os.close(fd)'
    bashio::log.info "Generated initial Trigger API Bearer token at /data/bearer_token"
fi
chmod 600 /data/bearer_token

# Export add-on options for downstream s6-rc services
MAX_CONCURRENT_RUNS="$(bashio::config 'max_concurrent_runs' '2')"
MAX_REMOTE_CONTROL_AGENTS="$(bashio::config 'max_remote_control_agents' '3')"
DEFAULT_TIMEOUT_SECONDS="$(bashio::config 'default_timeout_seconds' '180')"
DEFAULT_MODEL=""
if bashio::config.has_value 'default_model'; then
    DEFAULT_MODEL="$(bashio::config 'default_model')"
fi
AGY_LOG_LEVEL="$(bashio::config 'log_level' 'info')"

mkdir -p /run/s6/container_environment
printf '%s' "${MAX_CONCURRENT_RUNS}" > /run/s6/container_environment/MAX_CONCURRENT_RUNS
printf '%s' "${MAX_REMOTE_CONTROL_AGENTS}" > /run/s6/container_environment/MAX_REMOTE_CONTROL_AGENTS
printf '%s' "${DEFAULT_TIMEOUT_SECONDS}" > /run/s6/container_environment/DEFAULT_TIMEOUT_SECONDS
printf '%s' "${DEFAULT_MODEL}" > /run/s6/container_environment/DEFAULT_MODEL
printf '%s' "${AGY_LOG_LEVEL}" > /run/s6/container_environment/AGY_LOG_LEVEL
rm -f /run/s6/container_environment/LOG_LEVEL
printf '%s' "/opt/agy-venv/bin/python3" > /run/s6/container_environment/AGY_PYTHON_BIN
printf '%s' "/usr/local/bin/agy" > /run/s6/container_environment/AGY_BIN
printf '%s' "127.0.0.1 1 127.0.0.1 22" > /run/s6/container_environment/SSH_CONNECTION
printf '%s' "true" > /run/s6/container_environment/AGY_CLI_FORCE_FILE_TOKEN_STORAGE
printf '%s' "true" > /run/s6/container_environment/AGY_CLI_DISABLE_AUTO_UPDATE

# Refresh unified + legacy OAuth credential symlinks for any existing agent workspaces
AUTH_HOME="/data/.auth/home"
LEGACY_REL=".gemini/antigravity-cli/antigravity-oauth-token"
UNIFIED_REL=".gemini/antigravity-cli/antigravity-oauth-token-unified"
AUTH_REL_PATHS=(
    "${UNIFIED_REL}"
    ".gemini/antigravity-cli/antigravity-oauth-token-unified-session"
    "${LEGACY_REL}"
    ".gemini/antigravity-unified-session"
    ".config/antigravity/credential-user-scope"
)
HAS_UNIFIED=0
if [[ -e "${AUTH_HOME}/${UNIFIED_REL}" ]]; then
    HAS_UNIFIED=1
fi
for agent_dir in /data/agents/*; do
    [[ -d "${agent_dir}" ]] || continue
    agent_home="${agent_dir}/home"
    mkdir -p "${agent_home}/.gemini/antigravity-cli" "${agent_home}/.config/antigravity"
    for rel in "${AUTH_REL_PATHS[@]}"; do
        canonical="${AUTH_HOME}/${rel}"
        link_path="${agent_home}/${rel}"
        if [[ -e "${canonical}" ]]; then
            ln -sfn "${canonical}" "${link_path}"
        elif [[ "${rel}" == "${LEGACY_REL}" && "${HAS_UNIFIED}" -eq 0 ]]; then
            ln -sfn "${canonical}" "${link_path}"
        elif [[ -L "${link_path}" ]]; then
            rm -f "${link_path}"
        fi
    done
done

# One-time template seeding is executed safely by AgentStore.sync_default_templates()
# on server startup (guarded by /data/.templates_initialized so user edits are never overwritten).
bashio::log.info "Initialization complete."

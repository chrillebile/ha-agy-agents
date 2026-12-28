#!/command/with-contenv bashio
# shellcheck shell=bash
set -euo pipefail

bashio::log.info "Initializing ha-agy-agents persistent state under /data..."

mkdir -p \
    /data/agents \
    /data/backups \
    /data/.auth/home/.gemini/antigravity-cli \
    /data/.auth/home/.gemini/config

chmod 700 \
    /data/agents \
    /data/backups \
    /data/.auth \
    /data/.auth/home \
    /data/.auth/home/.gemini \
    /data/.auth/home/.gemini/antigravity-cli \
    /data/.auth/home/.gemini/config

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
DEFAULT_TIMEOUT_SECONDS="$(bashio::config 'default_timeout_seconds' '180')"
DEFAULT_MODEL=""
if bashio::config.has_value 'default_model'; then
    DEFAULT_MODEL="$(bashio::config 'default_model')"
fi
AGY_LOG_LEVEL="$(bashio::config 'log_level' 'info')"

mkdir -p /run/s6/container_environment
printf '%s' "${MAX_CONCURRENT_RUNS}" > /run/s6/container_environment/MAX_CONCURRENT_RUNS
printf '%s' "${DEFAULT_TIMEOUT_SECONDS}" > /run/s6/container_environment/DEFAULT_TIMEOUT_SECONDS
printf '%s' "${DEFAULT_MODEL}" > /run/s6/container_environment/DEFAULT_MODEL
printf '%s' "${AGY_LOG_LEVEL}" > /run/s6/container_environment/AGY_LOG_LEVEL
rm -f /run/s6/container_environment/LOG_LEVEL
printf '%s' "/opt/agy-venv/bin/python3" > /run/s6/container_environment/AGY_PYTHON_BIN
printf '%s' "/usr/local/bin/agy" > /run/s6/container_environment/AGY_BIN
printf '%s' "127.0.0.1 1 127.0.0.1 22" > /run/s6/container_environment/SSH_CONNECTION
printf '%s' "true" > /run/s6/container_environment/AGY_CLI_DISABLE_AUTO_UPDATE

# Refresh OAuth token symlinks for any existing agent workspaces
CANONICAL_TOKEN="/data/.auth/home/.gemini/antigravity-cli/antigravity-oauth-token"
for agent_dir in /data/agents/*; do
    [[ -d "${agent_dir}" ]] || continue
    cli_dir="${agent_dir}/home/.gemini/antigravity-cli"
    mkdir -p "${cli_dir}"
    ln -sfn "${CANONICAL_TOKEN}" "${cli_dir}/antigravity-oauth-token"
done

# One-time template seeding is executed safely by AgentStore.sync_default_templates()
# on server startup (guarded by /data/.templates_initialized so user edits are never overwritten).
bashio::log.info "Initialization complete."

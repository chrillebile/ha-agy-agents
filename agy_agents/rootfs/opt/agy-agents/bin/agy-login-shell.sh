#!/usr/bin/env bash
set -euo pipefail

export HOME="/data/.auth/home"
export SSH_CONNECTION="127.0.0.1 1 127.0.0.1 22"
export AGY_CLI_FORCE_FILE_TOKEN_STORAGE="true"
export AGY_CLI_DISABLE_AUTO_UPDATE="true"
export TERM="xterm-256color"

mkdir -p "${HOME}/.gemini/antigravity-cli" "${HOME}/.gemini/config" "${HOME}/.config/antigravity"
chmod 700 "${HOME}" "${HOME}/.gemini" "${HOME}/.gemini/antigravity-cli" "${HOME}/.gemini/config" "${HOME}/.config" "${HOME}/.config/antigravity"

cat <<'EOF'
==========================================================
  Antigravity Agents — One-Time Google OAuth Sign-In
==========================================================
  Credentials are stored under /data/.auth/home and
  shared via symlink with isolated agent workspaces.

  Commands:
    1) Sign in (headless):  agy login --no-browser
    2) Check status:        agy login --status
    3) Check quota usage:   agy usage
    4) List models:         agy models
    5) Sign out:            agy logout
==========================================================
EOF

if command -v agy >/dev/null 2>&1; then
    echo "Checking current status..."
    if agy login --status >/dev/null 2>&1; then
        echo "Status: SIGNED IN"
    else
        echo "Status: NOT SIGNED IN (starting 'agy login --no-browser' helper prompt)"
        echo "Press Enter to launch 'agy login --no-browser', or Ctrl+C for a shell."
        if read -r _; then
            agy login --no-browser || true
        fi
    fi
else
    echo "WARNING: agy CLI binary is not found on PATH."
fi

exec /bin/bash -l

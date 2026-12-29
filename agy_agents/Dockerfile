# hadolint ignore=DL3006
ARG BUILD_FROM=ghcr.io/home-assistant/base-debian:trixie
FROM ${BUILD_FROM}

ARG BUILD_ARCH
# x-release-please-start-version
ARG BUILD_VERSION="0.1.6"
# x-release-please-end
ARG TARGETARCH
ARG HA_CLI_VERSION="6.2.0"
ARG TTYD_VERSION="1.7.7"

LABEL \
    io.hass.version="${BUILD_VERSION}" \
    io.hass.type="addon" \
    io.hass.arch="${BUILD_ARCH:-${TARGETARCH:-amd64}}" \
    org.opencontainers.image.title="Antigravity Agents" \
    org.opencontainers.image.description="Isolated multi-agent Google Antigravity CLI add-on for Home Assistant" \
    org.opencontainers.image.source="https://github.com/chrillebile/ha-agy-agents"

# Boolean flag (not a secret); substring "TOKEN" triggers hadolint DL3064
# hadolint ignore=DL3064
ENV \
    LANG="C.UTF-8" \
    LC_ALL="C.UTF-8" \
    PIP_NO_CACHE_DIR="1" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1" \
    AGY_CLI_FORCE_FILE_TOKEN_STORAGE="true" \
    AGY_CLI_DISABLE_AUTO_UPDATE="true" \
    PATH="/opt/agy-venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        jq \
        procps \
        python3 \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt

RUN python3 -m venv /opt/agy-venv \
    && /opt/agy-venv/bin/pip install --no-cache-dir --requirement /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

# Install Home Assistant CLI (amd64 / aarch64)
RUN ARCH_RAW="${BUILD_ARCH:-${TARGETARCH:-amd64}}" \
    && case "${ARCH_RAW}" in \
        amd64|x86_64) HA_ARCH="amd64" ;; \
        aarch64|arm64) HA_ARCH="aarch64" ;; \
        *) echo "Unsupported architecture: ${ARCH_RAW}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
        "https://github.com/home-assistant/cli/releases/download/${HA_CLI_VERSION}/ha_${HA_ARCH}" \
        -o /usr/local/bin/ha \
    && chmod 0755 /usr/local/bin/ha

# Install static ttyd binary (Debian Trixie does not ship a ttyd apt package)
RUN ARCH_RAW="${BUILD_ARCH:-${TARGETARCH:-amd64}}" \
    && case "${ARCH_RAW}" in \
        amd64|x86_64) TTYD_ARCH="x86_64" ;; \
        aarch64|arm64) TTYD_ARCH="aarch64" ;; \
        *) echo "Unsupported architecture: ${ARCH_RAW}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
        "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/ttyd.${TTYD_ARCH}" \
        -o "/tmp/ttyd.${TTYD_ARCH}" \
    && curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
        "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/SHA256SUMS" \
        -o /tmp/ttyd.SHA256SUMS \
    && EXPECTED_SHA256="$(awk -v f="ttyd.${TTYD_ARCH}" '$2 == f {print $1}' /tmp/ttyd.SHA256SUMS)" \
    && test -n "${EXPECTED_SHA256}" \
    && printf '%s  %s\n' "${EXPECTED_SHA256}" "/tmp/ttyd.${TTYD_ARCH}" | sha256sum -c - \
    && mv "/tmp/ttyd.${TTYD_ARCH}" /usr/local/bin/ttyd \
    && chmod 0755 /usr/local/bin/ttyd \
    && rm -f /tmp/ttyd.SHA256SUMS

# Install Google Antigravity CLI (agy) system-wide so isolated agent HOME dirs find it on PATH
RUN export HOME="/tmp/agy-install-home" \
    && mkdir -p "${HOME}" \
    && curl -fsSL --compressed --retry 5 --retry-delay 2 --retry-all-errors \
        https://antigravity.google/cli/install.sh \
        | bash \
    && if [ -x "${HOME}/.local/bin/agy" ]; then \
        cp -L "${HOME}/.local/bin/agy" /usr/local/bin/agy; \
    elif command -v agy >/dev/null 2>&1; then \
        cp -L "$(command -v agy)" /usr/local/bin/agy; \
    else \
        echo "agy binary not found after installer" >&2; exit 1; \
    fi \
    && chmod 0755 /usr/local/bin/agy \
    && rm -rf "${HOME}"

COPY rootfs /

RUN chmod a+x \
    /etc/s6-overlay/scripts/init-agy-agents.sh \
    /etc/s6-overlay/s6-rc.d/agy-hub/run \
    /etc/s6-overlay/s6-rc.d/agy-hub/finish \
    /etc/s6-overlay/s6-rc.d/ttyd/run \
    /etc/s6-overlay/s6-rc.d/ttyd/finish \
    /opt/agy-agents/bin/agy-login-shell.sh \
    /opt/agy-agents/bin/hai-mcp \
    /opt/agy-agents/tools/*.py

WORKDIR /opt/agy-agents

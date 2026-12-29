"""Phase 4 tests verifying HA Add-on packaging, s6-overlay v3.2+, CI, and docs."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import yaml
from app.main import resolve_log_level

REPO_ROOT = Path(__file__).resolve().parent.parent
ADDON_DIR = REPO_ROOT / "agy_agents"
ROOTFS = ADDON_DIR / "rootfs"
S6_ROOT = ROOTFS / "etc" / "s6-overlay"
TOOLS_DIR = ROOTFS / "opt" / "agy-agents" / "tools"


def test_repository_and_addon_config_yaml() -> None:
    repo_data = yaml.safe_load((REPO_ROOT / "repository.yaml").read_text(encoding="utf-8"))
    assert isinstance(repo_data, dict)
    for key in ("name", "url", "maintainer"):
        assert repo_data.get(key), f"Missing repository.yaml key: {key}"

    cfg = yaml.safe_load((ADDON_DIR / "config.yaml").read_text(encoding="utf-8"))
    assert isinstance(cfg, dict)
    assert cfg["slug"] == "agy_agents"
    assert {"amd64", "aarch64"}.issubset(set(cfg["arch"]))
    assert cfg["init"] is False
    assert cfg["ingress"] is True
    assert cfg["ingress_port"] == 8099
    assert cfg["ports"]["8120/tcp"] is None
    assert cfg["watchdog"] == "http://[HOST]:8120/api/health"
    assert cfg["backup"] == "hot"
    assert isinstance(cfg["backup_exclude"], list)
    assert len(cfg["backup_exclude"]) >= 1
    assert cfg["homeassistant_api"] is True
    assert cfg["hassio_api"] is True
    assert "agents/*/remote_control.log" in cfg["backup_exclude"]
    assert cfg["options"]["max_remote_control_agents"] == 3
    assert cfg["schema"]["max_remote_control_agents"] == "int(0,10)"
    assert set(cfg["options"].keys()) == set(cfg["schema"].keys())


def test_s6_overlay_v3_layout_and_scripts() -> None:
    s6_rc = S6_ROOT / "s6-rc.d"
    bundle_contents = S6_ROOT / "user-bundles.d" / "user" / "contents.d"
    services = ("init-agy-agents", "agy-hub", "ttyd")

    for name in services:
        assert (s6_rc / name).is_dir(), f"Missing s6-rc.d service dir: {name}"
        assert (bundle_contents / name).is_file(), f"Missing user-bundles.d marker: {name}"

    init_dir = s6_rc / "init-agy-agents"
    assert (init_dir / "type").read_text(encoding="utf-8").strip() == "oneshot"
    assert (init_dir / "up").read_text(
        encoding="utf-8"
    ).strip() == "/etc/s6-overlay/scripts/init-agy-agents.sh"
    assert (init_dir / "dependencies.d" / "base").is_file()

    for svc in ("agy-hub", "ttyd"):
        svc_dir = s6_rc / svc
        assert (svc_dir / "type").read_text(encoding="utf-8").strip() == "longrun"
        assert (svc_dir / "dependencies.d" / "init-agy-agents").is_file()
        assert (svc_dir / "run").is_file()
        assert (svc_dir / "finish").is_file()

    ttyd_run = (s6_rc / "ttyd" / "run").read_text(encoding="utf-8")
    assert "-i 127.0.0.1" in ttyd_run
    assert "-p 7681" in ttyd_run
    assert "-W" in ttyd_run

    init_script = (S6_ROOT / "scripts" / "init-agy-agents.sh").read_text(encoding="utf-8")
    assert "/run/s6/container_environment/AGY_LOG_LEVEL" in init_script
    assert "/run/s6/container_environment/MAX_REMOTE_CONTROL_AGENTS" in init_script
    assert "> /run/s6/container_environment/LOG_LEVEL" not in init_script
    assert "/run/s6/container_environment/AGY_CLI_FORCE_FILE_TOKEN_STORAGE" in init_script
    assert "antigravity-oauth-token-unified" in init_script
    assert "credential-user-scope" in init_script

    login_shell = (ROOTFS / "opt" / "agy-agents" / "bin" / "agy-login-shell.sh").read_text(
        encoding="utf-8"
    )
    assert 'AGY_CLI_FORCE_FILE_TOKEN_STORAGE="true"' in login_shell

    shell_scripts = [
        S6_ROOT / "scripts" / "init-agy-agents.sh",
        s6_rc / "agy-hub" / "run",
        s6_rc / "agy-hub" / "finish",
        s6_rc / "ttyd" / "run",
        s6_rc / "ttyd" / "finish",
        ROOTFS / "opt" / "agy-agents" / "bin" / "agy-login-shell.sh",
        ROOTFS / "opt" / "agy-agents" / "bin" / "hai-mcp",
    ]
    tool_scripts = sorted(TOOLS_DIR.glob("*.py"))
    assert tool_scripts

    for path in [*shell_scripts, *tool_scripts]:
        assert path.is_file(), f"Missing script: {path}"
        assert os.access(path, os.X_OK), f"Script not executable: {path}"
        raw = path.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {path}"

    for script in shell_scripts:
        result = subprocess.run(
            ["bash", "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"bash -n failed for {script}: {result.stderr}"


def test_dockerfile_and_workflows() -> None:
    dockerfile = (ADDON_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "ghcr.io/home-assistant/base-debian:trixie" in dockerfile
    assert "amd64" in dockerfile
    assert "aarch64" in dockerfile
    assert "/usr/local/bin/agy" in dockerfile
    assert "tsl0922/ttyd/releases/download" in dockerfile
    assert "SHA256SUMS" in dockerfile
    assert "/usr/local/bin/ttyd" in dockerfile
    assert "--compressed" in dockerfile
    apt_start = dockerfile.index("apt-get install")
    apt_end = dockerfile.index("rm -rf /var/lib/apt/lists/*", apt_start)
    assert "ttyd" not in dockerfile[apt_start:apt_end]
    assert "COPY rootfs /" in dockerfile
    assert "# hadolint ignore=DL3008" in dockerfile
    assert "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" in dockerfile
    assert "AGY_CLI_DISABLE_AUTO_UPDATE" in dockerfile
    assert "chmod a+x" in dockerfile
    assert "/opt/agy-agents/bin/hai-mcp" in dockerfile

    import re

    pinned_re = re.compile(
        r"^\s*-?\s*uses:\s+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}\s+#\s+v?\d+\.\d+\.\d+\s*$"
    )
    for wf_name in ("ci.yaml", "build.yaml", "release-please.yaml"):
        wf_text = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
        uses_lines = [line for line in wf_text.splitlines() if re.match(r"^\s*-?\s*uses:\s+", line)]
        assert uses_lines, f"No uses: lines found in {wf_name}"
        for line in uses_lines:
            assert pinned_re.match(line), f"Unpinned action in {wf_name}: {line!r}"

    ci_wf = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yaml").read_text("utf-8"))
    assert isinstance(ci_wf, dict)
    assert "python-tests-and-lint" in ci_wf["jobs"]
    assert "shell-and-yaml-lint" in ci_wf["jobs"]
    assert "dockerfile-lint" in ci_wf["jobs"]
    assert "hassfest" in ci_wf["jobs"]
    assert ci_wf["jobs"]["python-tests-and-lint"]["runs-on"] == "ubuntu-slim"
    assert ci_wf["jobs"]["shell-and-yaml-lint"]["runs-on"] == "ubuntu-slim"
    assert ci_wf["jobs"]["dockerfile-lint"]["runs-on"] == "ubuntu-latest"
    assert ci_wf["jobs"]["hassfest"]["runs-on"] == "ubuntu-latest"

    setup_python_steps = [
        step
        for job in ci_wf["jobs"].values()
        for step in job.get("steps", [])
        if str(step.get("uses", "")).startswith("actions/setup-python")
    ]
    assert len(setup_python_steps) == 2
    for step in setup_python_steps:
        step_with = step["with"]
        assert step_with["python-version-file"] == "pyproject.toml"
        assert "python-version" not in step_with
        assert step_with["cache"] == "pip"
        assert "agy_agents/requirements.txt" in step_with["cache-dependency-path"]

    build_wf = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "build.yaml").read_text("utf-8")
    )
    assert isinstance(build_wf, dict)
    triggers = build_wf.get(True) or build_wf.get("on")
    assert isinstance(triggers, dict)
    assert "pull_request" in triggers
    assert build_wf["jobs"]["build-and-push"]["runs-on"] == "ubuntu-latest"
    build_steps = build_wf["jobs"]["build-and-push"]["steps"]
    meta_step = next(
        s for s in build_steps if str(s.get("uses", "")).startswith("docker/metadata-action")
    )
    assert "ghcr.io/" in meta_step["with"]["images"]
    assert "type=ref,event=pr" in meta_step["with"]["tags"]
    assert "type=semver,pattern={{version}}" in meta_step["with"]["tags"]
    assert "type=semver,pattern={{major}}.{{minor}}" in meta_step["with"]["tags"]
    assert "type=raw" not in meta_step["with"]["tags"]
    login_step = next(
        s for s in build_steps if str(s.get("uses", "")).startswith("docker/login-action")
    )
    login_if = str(login_step.get("if", ""))
    assert "dependabot[bot]" in login_if
    assert "head.repo.full_name == github.repository" in login_if
    push_step = next(
        s for s in build_steps if str(s.get("uses", "")).startswith("docker/build-push-action")
    )
    assert push_step["with"]["platforms"] == "linux/amd64,linux/arm64"
    assert "BUILD_VERSION=${{ steps.addon.outputs.version }}" in push_step["with"]["build-args"]
    assert push_step["with"]["tags"] == "${{ steps.meta.outputs.tags }}"
    assert push_step["with"]["labels"] == "${{ steps.meta.outputs.labels }}"
    assert "dependabot[bot]" in str(push_step["with"]["push"])

    import json
    import tomllib

    rp_wf = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "release-please.yaml").read_text("utf-8")
    )
    assert isinstance(rp_wf, dict)
    assert rp_wf["permissions"] == {}
    assert rp_wf["jobs"]["release-please"]["runs-on"] == "ubuntu-slim"
    assert rp_wf["jobs"]["release-please"]["environment"] == "release-please"
    rp_steps = rp_wf["jobs"]["release-please"]["steps"]
    app_token_step = next(
        s for s in rp_steps if str(s.get("uses", "")).startswith("actions/create-github-app-token")
    )
    assert app_token_step["with"]["client-id"] == "${{ vars.RELEASE_PLEASE_APP_CLIENT_ID }}"
    assert app_token_step["with"]["private-key"] == "${{ secrets.RELEASE_PLEASE_APP_PRIVATE_KEY }}"
    rp_action_step = next(
        s for s in rp_steps if str(s.get("uses", "")).startswith("googleapis/release-please-action")
    )
    assert rp_action_step["with"]["token"] == "${{ steps.app-token.outputs.token }}"
    assert rp_action_step["with"]["config-file"] == "release-please-config.json"
    assert rp_action_step["with"]["manifest-file"] == ".release-please-manifest.json"

    rp_config = json.loads((REPO_ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    assert rp_config["release-type"] == "simple"
    root_pkg = rp_config["packages"]["."]
    assert root_pkg["changelog-path"] == "agy_agents/CHANGELOG.md"
    extra_paths = {entry["path"] for entry in root_pkg["extra-files"]}
    assert extra_paths == {
        "agy_agents/config.yaml",
        "custom_components/agy_agents/manifest.json",
        "pyproject.toml",
        "agy_agents/Dockerfile",
    }

    rp_manifest = json.loads(
        (REPO_ROOT / ".release-please-manifest.json").read_text(encoding="utf-8")
    )
    version = rp_manifest["."]
    config_text = (ADDON_DIR / "config.yaml").read_text(encoding="utf-8")
    config_data = yaml.safe_load(config_text)
    assert config_data["version"] == version
    version_match = re.search(r'^version:\s*["\']?([^"\'\s]+)["\']?\s*$', config_text, re.MULTILINE)
    assert version_match and version_match.group(1) == version

    manifest_data = json.loads(
        (REPO_ROOT / "custom_components" / "agy_agents" / "manifest.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest_data["version"] == version

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    pyproject_data = tomllib.loads(pyproject_text)
    assert pyproject_data["project"]["version"] == version

    build_ver_match = re.search(
        r'^ARG BUILD_VERSION="([^"]+)"$',
        dockerfile,
        re.MULTILINE,
    )
    assert build_ver_match and build_ver_match.group(1) == version

    for text in (config_text, pyproject_text, dockerfile):
        assert "x-release-please-start-version" in text
        assert "x-release-please-end" in text

    dependabot = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text("utf-8"))
    assert dependabot["version"] == 2
    ecosystems = {(u["package-ecosystem"], u["directory"]) for u in dependabot["updates"]}
    assert {
        ("github-actions", "/"),
        ("pip", "/agy_agents"),
        ("docker", "/agy_agents"),
    }.issubset(ecosystems)

    docs_text = (ADDON_DIR / "DOCS.md").read_text(encoding="utf-8")
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for text in (docs_text, readme_text):
        assert "v11.1.65" in text
        assert "View-Only" in text or "View Only" in text
        assert "8099" in text
        assert "8120" in text
        assert "agy_agent_completed" in text
        assert "rest_command" in text
        assert "agy_agents.webhook" in text

    assert "SECURITY.md" in readme_text
    assert "MIT" in readme_text
    assert (
        "my.home-assistant.io/redirect/hacs_repository/"
        "?owner=chrillebile&repository=ha-agy-agents&category=integration"
    ) in readme_text
    assert "my.home-assistant.io/redirect/config_flow_start/?domain=agy_agents" in readme_text

    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "Christian Bilevits" in license_text

    security_text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "8120" in security_text

    import struct

    def _png_size(path: Path) -> tuple[int, int]:
        raw = path.read_bytes()
        assert raw[:8] == b"\x89PNG\r\n\x1a\n", f"Not a valid PNG: {path}"
        width, height = struct.unpack(">II", raw[16:24])
        return width, height

    assert _png_size(ADDON_DIR / "icon.png") == (256, 256)
    assert _png_size(ADDON_DIR / "logo.png") == (500, 200)


def test_main_log_level_env(monkeypatch: object) -> None:
    for level in ("debug", "info", "warning", "error"):
        assert resolve_log_level(level) == level
        assert resolve_log_level(f"  {level.upper()}  ") == level
    assert resolve_log_level("trace") == "info"
    assert resolve_log_level("") == "info"
    monkeypatch.delenv("AGY_LOG_LEVEL", raising=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("LOG_LEVEL", "WARNING")  # type: ignore[attr-defined]
    assert resolve_log_level() == "warning"
    monkeypatch.setenv("AGY_LOG_LEVEL", "DEBUG")  # type: ignore[attr-defined]
    assert resolve_log_level() == "debug"
    monkeypatch.setenv("AGY_LOG_LEVEL", "ERROR")  # type: ignore[attr-defined]
    assert resolve_log_level() == "error"
    monkeypatch.delenv("AGY_LOG_LEVEL", raising=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("LOG_LEVEL", "bogus")  # type: ignore[attr-defined]
    assert resolve_log_level() == "info"

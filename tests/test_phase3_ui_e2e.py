"""Phase 3 end-to-end UI tests using headless Playwright Chromium."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from app.models import SECRET_MASK
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_DIR = REPO_ROOT / "agy_agents" / "rootfs" / "opt" / "agy-agents" / "app" / "ui"


def test_ui_uses_strictly_relative_urls() -> None:
    """HA Ingress serves under /api/hassio_ingress/<token>/; leading '/' breaks routing."""
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    js = (UI_DIR / "app.js").read_text(encoding="utf-8")

    # Check HTML href/src attributes (allow fragment or relative ./)
    for attr in re.findall(r'(?:href|src)="([^"]+)"', html):
        assert not attr.startswith("/"), f"Absolute path found in index.html: {attr}"
        assert not attr.startswith("http"), f"External URL found in index.html: {attr}"

    # Check JS fetch/api calls and iframe src assignments
    assert not re.search(r'api\(\s*["\']/', js), "Leading slash found in api() call"
    assert not re.search(r'fetch\(\s*["\']/', js), "Leading slash found in fetch() call"
    assert not re.search(r'\.src\s*=\s*[`"\']/', js), "Leading slash found in iframe src"


def test_ingress_ui_full_e2e_flow(dual_servers: dict[str, Any]) -> None:
    base_url = dual_servers["ingress_url"]
    console_errors: list[str] = []
    page_errors: list[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, chromium_sandbox=False)
        context = browser.new_context(viewport={"width": 1280, "height": 900})
        page = context.new_page()

        # Ignore expected ttyd 502 error from iframe (no ttyd process in unit test env)
        page.on(
            "console",
            lambda msg: (
                console_errors.append(msg.text)
                if msg.type == "error" and "ttyd" not in msg.text and "502" not in msg.text
                else None
            ),
        )
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        # 1. Dashboard renders all 4 seeded starter agents
        page.goto(base_url, wait_until="networkidle")
        page.wait_for_selector(".agent-card[data-agent-id='security']")
        for aid in ("security", "ha-admin", "camera-vision", "blank"):
            assert page.locator(f".agent-card[data-agent-id='{aid}']").is_visible()
        assert page.locator("#kpi-agents").inner_text() == "4"

        # 2. Open Webhook / HA YAML modal on security card
        page.locator(".agent-card[data-agent-id='security'] button[data-act='snippets']").click()
        page.wait_for_selector("#dlg-snippets[open]")
        assert "/api/webhooks/security" in page.locator("#snip-webhook").inner_text()
        assert "rest_command:" in page.locator("#snip-yaml").inner_text()
        page.locator("#btn-snippets-close").click()

        # 3. Create a new agent from template with custom prompt & write-only secret
        page.locator("#btn-new-agent").click()
        page.wait_for_selector("#view-editor.is-active")
        page.fill("#f-id", "iot-sec")
        page.fill("#f-name", "IoT Security Watcher")
        page.locator(".subtab[data-etab='prompt']").click()
        page.fill("#f-prompt", "# Custom IoT Security Prompt\nInvestigate VLAN 30.")
        page.locator(".subtab[data-etab='secrets']").click()
        page.fill(".secret-key-in", "UNIFI_API_KEY")
        page.fill(".secret-val-in", "super-secret-ui-token-xyz")
        page.locator("#btn-editor-save").click()
        page.wait_for_selector(".agent-card[data-agent-id='iot-sec']")

        # Verify secret masking on edit reload (never plaintext!)
        page.locator(".agent-card[data-agent-id='iot-sec'] button[data-act='edit']").click()
        page.wait_for_selector("#view-editor.is-active")
        page.locator(".subtab[data-etab='secrets']").click()
        secret_text = page.locator("#secrets-existing-list").inner_text()
        assert "UNIFI_API_KEY" in secret_text
        assert SECRET_MASK in secret_text
        assert "super-secret-ui-token-xyz" not in page.content()
        page.locator("#btn-editor-cancel").click()
        page.wait_for_selector("#view-dashboard.is-active")

        # 4. Clone and delete via native <dialog>
        page.locator(".agent-card[data-agent-id='iot-sec'] button[data-act='clone']").click()
        page.wait_for_selector("#dlg-clone[open]")
        page.fill("#clone-id", "iot-sec-2")
        page.fill("#clone-name", "IoT Security Clone")
        page.locator("#clone-form button[type='submit']").click()
        page.wait_for_selector(".agent-card[data-agent-id='iot-sec-2']")

        page.locator(".agent-card[data-agent-id='iot-sec-2'] button[data-act='delete']").click()
        page.wait_for_selector("#dlg-delete[open]")
        page.locator("#dlg-delete button[value='confirm']").click()
        page.wait_for_selector(".agent-card[data-agent-id='iot-sec-2']", state="detached")

        # 5. Test Bench with UniFi IPS sample alert -> Verdict card + Run History
        page.locator(".agent-card[data-agent-id='security'] button[data-act='test']").click()
        page.wait_for_selector("#view-testbench.is-active")
        page.locator("#btn-load-sample").click()
        page.locator("#btn-run-test").click()
        page.wait_for_selector(".verdict-card", timeout=10000)
        verdict_text = page.locator("#tb-result-body").inner_text()
        assert "SUCCESS" in verdict_text
        assert "VirusTotal" in verdict_text
        assert "185.220.101.42:443" in verdict_text

        page.wait_for_selector("#history-tbody tr[data-run-id]")
        assert "security" in page.locator("#history-tbody").inner_text()

        # 6. System & Auth view: auth status, quota bars, ttyd iframe, token rotation
        page.locator(".nav-btn[data-view='system']").click()
        page.wait_for_selector("#view-system.is-active")
        page.wait_for_selector("#usage-bars .quota-row")
        page.wait_for_function(
            "() => !document.querySelector('#sys-auth-badge').textContent.includes('Checking')"
        )
        assert page.locator("#sys-auth-badge").inner_text().upper() == "SIGNED IN"
        assert "Gemini Models" in page.locator("#usage-bars").inner_text()
        assert page.locator("#ttyd-iframe").get_attribute("src") == "./ttyd/"

        old_token = dual_servers["token"]
        page.locator("#btn-reveal-token").click()
        page.wait_for_function(
            "(mask) => !document.querySelector('#sys-bearer-display').textContent.includes(mask)",
            arg=SECRET_MASK,
        )
        assert page.locator("#sys-bearer-display").inner_text() == old_token

        page.locator("#btn-rotate-token").click()
        page.wait_for_selector("#dlg-rotate[open]")
        page.locator("#dlg-rotate button[value='confirm']").click()
        page.wait_for_function(
            "(prev) => document.querySelector('#sys-bearer-display').textContent !== prev",
            arg=old_token,
        )
        new_token = page.locator("#sys-bearer-display").inner_text()
        assert new_token.startswith("agy_") and new_token != old_token

        # 7. Per-agent opt-in Remote Control: enable -> Connected -> Open Remote -> Stop -> Disable
        page.locator(".nav-btn[data-view='dashboard']").click()
        page.wait_for_selector("#view-dashboard.is-active")
        page.locator(".agent-card[data-agent-id='ha-admin'] button[data-act='edit']").click()
        page.wait_for_selector("#view-editor.is-active")
        page.check("#f-rc-enabled")
        page.wait_for_selector("#rc-callout:not(.is-hidden)")
        page.locator("#btn-editor-save").click()
        page.wait_for_selector(
            ".agent-card[data-agent-id='ha-admin'] .rc-strip[data-rc-status='connected']",
            timeout=10000,
        )
        rc_link = page.locator(".agent-card[data-agent-id='ha-admin'] a[data-rc-link]")
        assert rc_link.is_visible()
        href = rc_link.get_attribute("href") or ""
        assert href.startswith("https://antigravity.google.com/r/")

        page.locator(".agent-card[data-agent-id='ha-admin'] button[data-act='rc-stop']").click()
        page.wait_for_selector(
            ".agent-card[data-agent-id='ha-admin'] .rc-strip[data-rc-status='stopped']",
            timeout=10000,
        )

        # Disable again so state stays clean
        page.locator(".agent-card[data-agent-id='ha-admin'] button[data-act='edit']").click()
        page.wait_for_selector("#view-editor.is-active")
        page.uncheck("#f-rc-enabled")
        page.locator("#btn-editor-save").click()
        page.wait_for_selector(
            ".agent-card[data-agent-id='ha-admin'] .rc-strip",
            state="detached",
            timeout=10000,
        )

        browser.close()

    assert console_errors == [], f"Console errors: {console_errors}"
    assert page_errors == [], f"Page errors: {page_errors}"

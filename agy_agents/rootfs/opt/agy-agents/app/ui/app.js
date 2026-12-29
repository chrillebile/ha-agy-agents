/* Zero-build SPA for ha-agy-agents HA Ingress Web UI.
 * All API and asset paths are strictly relative (./api/..., ./ttyd/) so HA Ingress
 * subpaths like /api/hassio_ingress/<token>/ resolve cleanly.
 */

(() => {
  "use strict";

  const TIER_INFO = {
    restricted:
      "Runs with --sandbox --no-server, completely scrubbed env (no SUPERVISOR_TOKEN), cwd locked to workspace, write_file denied, and PreToolUse allowing only enabled read-only CLI tools.",
    "ha-readonly":
      "Runs with --sandbox --no-server and read-only /media access. File writes and mutating HA calls are blocked by settings.json and PreToolUse.",
    "ha-admin":
      "Runs inside /homeassistant with Home Assistant MCP, SUPERVISOR_TOKEN, automatic pre-edit YAML backups, and Tier-3 guard blocking lock unlocks, alarm disarms, core file deletes, and host reboots.",
  };

  const DEFAULT_UNIFI_SAMPLE = {
    timestamp: "2026-12-28T12:15:00Z",
    src_ip: "185.220.101.42",
    src_port: 51422,
    dst_ip: "192.168.10.25",
    dst_port: 443,
    protocol: "TCP",
    signature: "ET MALWARE Observed Malicious SSL Cert (Cobalt Strike)",
    category: "A Network Trojan was detected",
    action: "blocked",
    alarm: {
      name: "IPS Blocked Threat",
      triggers: [{ key: "intrusion", device: "74ACB99F4E24" }],
      conditions: [{ condition: { type: "blocked", source: "ips" } }],
    },
  };

  const state = {
    agents: [],
    templates: [],
    models: [],
    notifyTargets: ["notify.persistent_notification"],
    editingId: null, // null = create mode
    editingSecrets: [],
    pendingDeleteId: null,
    pendingCloneId: null,
    tbMode: "webhook",
    revealedToken: null,
    maskedToken: "••••••••",
    rcPollTimer: null,
    stats: { total_runs: 0, deduplicated_runs: 0, error_runs: 0 },
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(message, kind = "info") {
    const el = document.createElement("div");
    el.className = `toast ${kind === "error" ? "is-error" : kind === "ok" ? "is-ok" : ""}`;
    el.textContent = message;
    $("#toast-container").appendChild(el);
    window.setTimeout(() => el.remove(), 4200);
  }

  async function api(path, options = {}) {
    const url = path.startsWith("./") ? path : `./${path}`;
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    const init = { ...options, headers };
    if (init.body && typeof init.body !== "string") {
      init.body = JSON.stringify(init.body);
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, init);
    let data = null;
    const text = await resp.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { detail: text };
      }
    }
    if (!resp.ok) {
      const msg = (data && (data.detail || data.error)) || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function formatRelativeTime(iso) {
    if (!iso) return "Never";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    const diffSec = Math.max(0, Math.round((Date.now() - dt.getTime()) / 1000));
    if (diffSec < 60) return `${diffSec}s ago`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return dt.toLocaleDateString();
  }

  function statusBadgeClass(status) {
    switch (String(status || "").toUpperCase()) {
      case "SUCCESS":
      case "OK":
        return "badge-ok";
      case "DEDUPLICATED":
      case "QUEUED":
      case "RUNNING":
        return "badge-info";
      case "ERROR":
      case "TIMEOUT":
      case "CRITICAL":
      case "HIGH":
        return "badge-danger";
      case "MEDIUM":
      case "LOW":
        return "badge-warn";
      default:
        return "";
    }
  }

  function tierBadgeClass(tier) {
    if (tier === "ha-admin") return "badge-tier-ha-admin";
    if (tier === "ha-readonly") return "badge-tier-ha-readonly";
    return "badge-tier-restricted";
  }

  // ------------------------------------------------------------------
  // Navigation & Theme
  // ------------------------------------------------------------------

  function initTheme() {
    const saved = window.localStorage.getItem("agy_theme") || "auto";
    $("#theme-select").value = saved;
    applyTheme(saved);
    $("#theme-select").addEventListener("change", (ev) => {
      const val = ev.target.value;
      window.localStorage.setItem("agy_theme", val);
      applyTheme(val);
    });
  }

  function applyTheme(mode) {
    const root = document.documentElement;
    if (mode === "light" || mode === "dark") {
      root.setAttribute("data-theme", mode);
    } else {
      root.removeAttribute("data-theme");
    }
  }

  function isSafeRemoteUrl(url) {
    return typeof url === "string" && url.startsWith("https://antigravity.google.com/r/");
  }

  function remoteControlBadgeMeta(rc) {
    const st = String((rc && rc.status) || "disabled").toLowerCase();
    switch (st) {
      case "connected":
        return { label: "Remote: Connected", cls: "badge-ok" };
      case "starting":
        return { label: "Remote: Starting…", cls: "badge-info" };
      case "reconnecting":
        return { label: "Remote: Reconnecting", cls: "badge-warn" };
      case "error":
        return { label: "Remote: Error", cls: "badge-danger" };
      default:
        return { label: "Remote: Stopped", cls: "" };
    }
  }

  function stopRcPolling() {
    if (state.rcPollTimer !== null) {
      window.clearTimeout(state.rcPollTimer);
      state.rcPollTimer = null;
    }
  }

  function scheduleRcPollingIfNeeded() {
    stopRcPolling();
    const dashboardActive = $("#view-dashboard").classList.contains("is-active");
    if (!dashboardActive) return;
    const transitioning = state.agents.some((item) => {
      const st = item.remote_control_status && item.remote_control_status.status;
      return st === "starting" || st === "reconnecting";
    });
    if (transitioning) {
      state.rcPollTimer = window.setTimeout(() => {
        state.rcPollTimer = null;
        if ($("#view-dashboard").classList.contains("is-active")) {
          loadDashboard();
        }
      }, 1500);
    }
  }

  function switchView(viewName) {
    if (viewName !== "dashboard") {
      stopRcPolling();
    }
    $$(".nav-btn").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.view === viewName);
    });
    $$(".view").forEach((sec) => {
      sec.classList.toggle("is-active", sec.id === `view-${viewName}`);
    });
    if (viewName === "dashboard") {
      loadDashboard();
    } else if (viewName === "testbench") {
      populateAgentSelects();
      loadHistory();
    } else if (viewName === "system") {
      loadSystemStatus();
      loadUsage();
    }
  }

  function switchEditorTab(tabName) {
    $$(".subtab").forEach((btn) => {
      const active = btn.dataset.etab === tabName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    $$(".editor-panel").forEach((panel) => {
      panel.classList.toggle("is-active", panel.dataset.epanel === tabName);
    });
  }

  // ------------------------------------------------------------------
  // View 1: Dashboard
  // ------------------------------------------------------------------

  async function loadDashboard() {
    try {
      const [agentsResp, statusResp] = await Promise.all([
        api("./api/agents"),
        api("./api/system/status"),
      ]);
      state.agents = agentsResp.agents || [];
      state.stats = agentsResp.stats || state.stats;
      const auth = statusResp.auth || {};
      $("#kpi-agents").textContent = String(state.agents.length);
      $("#kpi-runs").textContent = String(state.stats.total_runs || 0);
      $("#kpi-dedup").textContent = String(state.stats.deduplicated_runs || 0);
      const authEl = $("#kpi-auth");
      if (auth.authenticated) {
        authEl.textContent = "Signed In";
        authEl.style.color = "var(--ok)";
      } else {
        authEl.textContent = auth.agy_available ? "Sign-In Required" : "CLI Missing";
        authEl.style.color = "var(--warn)";
      }
      renderAgentCards();
      populateAgentSelects();
      scheduleRcPollingIfNeeded();
    } catch (err) {
      toast(`Failed to load dashboard: ${err.message}`, "error");
    }
  }

  function renderAgentCards() {
    const grid = $("#agent-grid");
    if (!state.agents.length) {
      grid.innerHTML = `<div class="panel empty-state">No agents configured yet. Click <strong>+ New Agent</strong> to create one from a starter template.</div>`;
      return;
    }
    grid.innerHTML = state.agents
      .map((item) => {
        const cfg = item.config;
        const lr = item.last_run;
        const rc =
          item.remote_control_status ||
          (cfg.remote_control && cfg.remote_control.enabled
            ? {
                agent_id: cfg.id,
                enabled: true,
                auto_start: cfg.remote_control.auto_start !== false,
                running: false,
                status: "stopped",
              }
            : null);
        const toolsHtml = (cfg.tools || [])
          .map((t) => `<span class="badge">${esc(t)}</span>`)
          .join("");
        const lastRunHtml = lr
          ? `<span class="badge ${statusBadgeClass(lr.status)}">${esc(lr.status)}</span> ${esc(formatRelativeTime(lr.created_at))}`
          : "No runs yet";
        const modelLabel = cfg.model || "default model";
        const effortLabel = cfg.effort ? ` · ${cfg.effort}` : "";
        let rcBadgeHtml = "";
        let rcStripHtml = "";
        if (rc && rc.enabled) {
          const meta = remoteControlBadgeMeta(rc);
          rcBadgeHtml = `<span class="badge ${meta.cls}">${esc(meta.label)}</span>`;
          const idText = rc.hostname
            ? `Host: <code>${esc(rc.hostname)}</code>`
            : rc.instance_id
              ? `Instance: <code>${esc(rc.instance_id.slice(0, 12))}</code>`
              : rc.running
                ? "Connecting to Remote Control…"
                : "Session stopped";
          const errHtml = rc.last_error ? `<span class="rc-error">${esc(rc.last_error)}</span>` : "";
          const safeUrl = isSafeRemoteUrl(rc.url) ? rc.url : "";
          const linkBtns = safeUrl
            ? `<a class="btn btn-primary btn-xs" href="${esc(safeUrl)}" target="_blank" rel="noopener noreferrer" data-rc-link>Open Remote</a>
               <button type="button" class="btn btn-ghost btn-xs" data-act="rc-copy" data-url="${esc(safeUrl)}">Copy Link</button>`
            : "";
          const ctrlBtns = rc.running
            ? `<button type="button" class="btn btn-secondary btn-xs" data-act="rc-restart" data-id="${esc(cfg.id)}">Restart</button>
               <button type="button" class="btn btn-secondary btn-xs" data-act="rc-stop" data-id="${esc(cfg.id)}">Stop</button>`
            : cfg.enabled
              ? `<button type="button" class="btn btn-secondary btn-xs" data-act="rc-start" data-id="${esc(cfg.id)}">Start Remote</button>`
              : "";
          rcStripHtml = `
            <div class="rc-strip" data-rc-status="${esc(rc.status)}">
              <div class="rc-meta">
                <span>${idText}</span>
                ${errHtml}
              </div>
              <div class="rc-actions">${linkBtns}${ctrlBtns}</div>
            </div>
          `;
        }
        return `
          <article class="agent-card ${cfg.enabled ? "" : "is-disabled"}" data-agent-id="${esc(cfg.id)}">
            <div class="agent-card-head">
              <div>
                <h3 class="agent-title">${esc(cfg.name)}</h3>
                <div class="agent-id">${esc(cfg.id)}</div>
              </div>
              <span class="badge ${tierBadgeClass(cfg.trust_tier)}">${esc(cfg.trust_tier)}</span>
            </div>
            <p class="agent-desc">${esc(cfg.description || "No description provided.")}</p>
            <div class="pill-row">
              <span class="badge">${esc(modelLabel + effortLabel)}</span>
              ${cfg.enabled ? "" : '<span class="badge badge-warn">Disabled</span>'}
              ${rcBadgeHtml}
              ${cfg.dedup && cfg.dedup.enabled ? `<span class="badge">Dedup ${esc(cfg.dedup.cooldown_seconds)}s</span>` : ""}
              ${toolsHtml}
            </div>
            ${rcStripHtml}
            <div class="agent-meta">
              <span>${lastRunHtml}</span>
              <span>${esc(item.secret_keys.length)} secret(s)</span>
            </div>
            <div class="card-actions">
              <button type="button" class="btn btn-primary btn-sm" data-act="test" data-id="${esc(cfg.id)}">Test</button>
              <button type="button" class="btn btn-secondary btn-sm" data-act="edit" data-id="${esc(cfg.id)}">Edit</button>
              <button type="button" class="btn btn-secondary btn-sm" data-act="clone" data-id="${esc(cfg.id)}">Clone</button>
              <button type="button" class="btn btn-secondary btn-sm" data-act="snippets" data-id="${esc(cfg.id)}">Webhook / YAML</button>
              <button type="button" class="btn btn-danger btn-sm" data-act="delete" data-id="${esc(cfg.id)}">Delete</button>
            </div>
          </article>
        `;
      })
      .join("");
  }

  // ------------------------------------------------------------------
  // View 2: Agent Editor
  // ------------------------------------------------------------------

  async function ensureCatalogsLoaded() {
    const [tplResp, modelResp, notifyResp] = await Promise.all([
      api("./api/templates"),
      api("./api/system/models"),
      api("./api/system/ha/notify-targets"),
    ]);
    state.templates = tplResp.templates || [];
    state.models = modelResp.models || [{ slug: "", label: "Account Default" }];
    state.notifyTargets = notifyResp.targets || ["notify.persistent_notification"];

    const tplSelect = $("#template-select");
    tplSelect.innerHTML = state.templates
      .map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.trust_tier)})</option>`)
      .join("");

    const modelSelect = $("#f-model");
    modelSelect.innerHTML = state.models
      .map((m) => `<option value="${esc(m.slug)}">${esc(m.label)}${m.slug ? ` — ${esc(m.slug)}` : ""}</option>`)
      .join("");
  }

  function updateTierCallout() {
    const tier = $("#f-tier").value;
    $("#tier-callout").textContent = TIER_INFO[tier] || "";
    $("#wrap-dangerous-ha").classList.toggle("is-hidden", tier !== "ha-admin");
  }

  function updateRemoteControlCallout() {
    const enabled = $("#f-rc-enabled").checked;
    $("#wrap-rc-autostart").classList.toggle("is-hidden", !enabled);
    const callout = $("#rc-callout");
    callout.classList.toggle("is-hidden", !enabled);
    if (enabled) {
      callout.textContent =
        "Runs an isolated PTY-managed `agy --remote-control` session with zero local HTTP ports. Honors this agent's trust tier (--sandbox for non-admin), --settings, GEMINI.md, MCP config, skills, and PreToolUse guard. Uses ~150–300 MB RAM per active session.";
    }
  }

  function renderNotifyCheckboxes(selectedTargets) {
    const selectedSet = new Set(selectedTargets || []);
    const container = $("#notify-targets-list");
    container.innerHTML = state.notifyTargets
      .map(
        (target) => `
          <label class="check-card">
            <input type="checkbox" class="notify-target-cb" value="${esc(target)}" ${selectedSet.has(target) ? "checked" : ""} />
            <span><code>${esc(target)}</code></span>
          </label>
        `,
      )
      .join("");
    const extras = (selectedTargets || []).filter((t) => !state.notifyTargets.includes(t));
    $("#f-notif-custom").value = extras.join(", ");
  }

  function renderSecretsExisting() {
    const box = $("#secrets-existing-list");
    if (!state.editingSecrets.length) {
      box.innerHTML = `<p class="hint">No secrets saved for this agent yet.</p>`;
      return;
    }
    box.innerHTML = state.editingSecrets
      .map(
        (s) => `
          <div class="secret-existing-row" data-secret-key="${esc(s.key)}">
            <div>
              <code>${esc(s.key)}</code>
              <span class="muted"> · stored (${esc(s.length)} chars)</span>
            </div>
            <div class="row-actions">
              <span class="badge">${esc(s.masked)}</span>
              <button type="button" class="btn btn-danger btn-xs" data-del-secret="${esc(s.key)}">Remove</button>
            </div>
          </div>
        `,
      )
      .join("");
  }

  function addSecretRow(key = "", val = "") {
    const row = document.createElement("div");
    row.className = "secret-row";
    row.innerHTML = `
      <input type="text" class="secret-key-in" placeholder="UNIFI_API_KEY" value="${esc(key)}" autocomplete="off" />
      <input type="password" class="secret-val-in" placeholder="New secret value (write-only)" value="${esc(val)}" autocomplete="new-password" />
      <button type="button" class="btn btn-ghost btn-xs" data-remove-row>✕</button>
    `;
    row.querySelector("[data-remove-row]").addEventListener("click", () => row.remove());
    $("#secrets-new-rows").appendChild(row);
  }

  function fillEditorForm(detail, isCreate) {
    const cfg = detail.config;
    $("#f-id").value = isCreate ? "" : cfg.id;
    $("#f-id").disabled = !isCreate;
    $("#f-name").value = cfg.name || "";
    $("#f-description").value = cfg.description || "";
    $("#f-tier").value = cfg.trust_tier || "restricted";
    $("#f-timeout").value = String(cfg.timeout_seconds || 180);
    $("#f-effort").value = cfg.effort || "";
    $("#f-enabled").checked = cfg.enabled !== false;
    $("#f-ephemeral").checked = cfg.ephemeral !== false;
    $("#f-dangerous-ha").checked = Boolean(cfg.allow_dangerous_ha);
    const rcCfg = cfg.remote_control || {};
    $("#f-rc-enabled").checked = Boolean(rcCfg.enabled);
    $("#f-rc-autostart").checked = rcCfg.auto_start !== false;
    updateRemoteControlCallout();

    const knownSlugs = new Set(state.models.map((m) => m.slug));
    if (knownSlugs.has(cfg.model || "")) {
      $("#f-model").value = cfg.model || "";
      $("#f-model-custom").value = "";
    } else {
      $("#f-model").value = "";
      $("#f-model-custom").value = cfg.model || "";
    }

    $("#f-prompt").value = detail.prompt || "";
    const toolSet = new Set(cfg.tools || []);
    $$("#tool-checkboxes input[type=checkbox]").forEach((cb) => {
      cb.checked = toolSet.has(cb.value);
    });
    $("#f-allow-rules").value = (cfg.permissions?.allow || []).join("\n");
    $("#f-deny-rules").value = (cfg.permissions?.deny || []).join("\n");
    $("#f-extra-dirs").value = (cfg.extra_dirs || []).join("\n");
    $("#f-mcp-config").value = JSON.stringify(detail.mcp_config || { mcpServers: {} }, null, 2);
    $("#f-json-schema").value = detail.json_schema
      ? JSON.stringify(detail.json_schema, null, 2)
      : "";

    const dedup = cfg.dedup || {};
    $("#f-webhook-enabled").checked = cfg.webhook_enabled !== false;
    $("#f-dedup-enabled").checked = Boolean(dedup.enabled);
    $("#f-dedup-cooldown").value = String(dedup.cooldown_seconds ?? 1200);
    $("#f-dedup-keys").value = (dedup.keys || []).join(", ");

    const notif = cfg.notifications || {};
    $("#f-notif-enabled").checked = notif.enabled !== false;
    $("#f-notif-suppress-fp").checked = notif.suppress_false_positives !== false;
    $("#f-notif-min-sev").value = notif.min_notify_severity || "medium";
    $("#f-notif-event").value = notif.event_name || "agy_agent_completed";
    renderNotifyCheckboxes(notif.notify_targets || []);

    state.editingSecrets = detail.secret_keys || [];
    renderSecretsExisting();
    $("#secrets-new-rows").innerHTML = "";
    addSecretRow("UNIFI_API_KEY");
    $("#secrets-hint-new").classList.toggle("is-hidden", !isCreate);

    updateTierCallout();
  }

  async function openCreateEditor() {
    state.editingId = null;
    $("#heading-editor").textContent = "Create Agent";
    $("#editor-subtitle").textContent = "Start from a built-in template or customize every security setting.";
    $("#nav-editor-btn").textContent = "Create Agent";
    $("#template-picker-wrap").classList.remove("is-hidden");
    try {
      await ensureCatalogsLoaded();
      const blankTpl = state.templates.find((t) => t.id === "security") || state.templates[0];
      if (blankTpl) {
        $("#template-select").value = blankTpl.id;
        fillEditorForm(blankTpl, true);
      }
      switchEditorTab("general");
      switchView("editor");
    } catch (err) {
      toast(`Could not load templates: ${err.message}`, "error");
    }
  }

  async function openEditEditor(agentId) {
    state.editingId = agentId;
    $("#heading-editor").textContent = `Edit Agent: ${agentId}`;
    $("#editor-subtitle").textContent = `Isolated directory: /data/agents/${agentId}/`;
    $("#nav-editor-btn").textContent = "Edit Agent";
    $("#template-picker-wrap").classList.add("is-hidden");
    try {
      await ensureCatalogsLoaded();
      const detail = await api(`./api/agents/${encodeURIComponent(agentId)}`);
      fillEditorForm(detail, false);
      switchEditorTab("general");
      switchView("editor");
    } catch (err) {
      toast(`Failed to load agent: ${err.message}`, "error");
    }
  }

  function collectEditorPayload() {
    const id = (state.editingId || $("#f-id").value).trim();
    const customModel = $("#f-model-custom").value.trim();
    const model = customModel || $("#f-model").value;
    const tools = $$("#tool-checkboxes input[type=checkbox]:checked").map((cb) => cb.value);
    const allow = $("#f-allow-rules")
      .value.split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    const deny = $("#f-deny-rules")
      .value.split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    const extraDirs = $("#f-extra-dirs")
      .value.split("\n")
      .map((s) => s.trim())
      .filter(Boolean);

    let mcpConfig = { mcpServers: {} };
    const mcpRaw = $("#f-mcp-config").value.trim();
    if (mcpRaw) {
      mcpConfig = JSON.parse(mcpRaw);
    }

    let jsonSchema = null;
    let clearSchema = false;
    const schemaRaw = $("#f-json-schema").value.trim();
    if (schemaRaw) {
      jsonSchema = JSON.parse(schemaRaw);
    } else if (state.editingId) {
      clearSchema = true;
    }

    const checkedNotify = $$(".notify-target-cb:checked").map((cb) => cb.value);
    const customNotify = $("#f-notif-custom")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    return {
      config: {
        id,
        name: $("#f-name").value.trim(),
        description: $("#f-description").value.trim(),
        trust_tier: $("#f-tier").value,
        enabled: $("#f-enabled").checked,
        model,
        effort: $("#f-effort").value,
        timeout_seconds: Number($("#f-timeout").value) || 180,
        ephemeral: $("#f-ephemeral").checked,
        tools,
        extra_dirs: extraDirs,
        permissions: { allow, deny, ask: [] },
        dedup: {
          enabled: $("#f-dedup-enabled").checked,
          cooldown_seconds: Number($("#f-dedup-cooldown").value) || 0,
          keys: $("#f-dedup-keys")
            .value.split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        },
        notifications: {
          enabled: $("#f-notif-enabled").checked,
          notify_targets: [...new Set([...checkedNotify, ...customNotify])],
          min_notify_severity: $("#f-notif-min-sev").value,
          suppress_false_positives: $("#f-notif-suppress-fp").checked,
          event_name: $("#f-notif-event").value.trim() || "agy_agent_completed",
        },
        webhook_enabled: $("#f-webhook-enabled").checked,
        allow_dangerous_ha: $("#f-dangerous-ha").checked,
        remote_control: {
          enabled: $("#f-rc-enabled").checked,
          auto_start: $("#f-rc-autostart").checked,
        },
      },
      prompt: $("#f-prompt").value,
      mcp_config: mcpConfig,
      json_schema: jsonSchema,
      clear_schema: clearSchema,
    };
  }

  function collectNewSecretsMap() {
    const setMap = {};
    $$("#secrets-new-rows .secret-row").forEach((row) => {
      const k = row.querySelector(".secret-key-in").value.trim();
      const v = row.querySelector(".secret-val-in").value;
      if (k && v) {
        setMap[k] = v;
      }
    });
    return setMap;
  }

  async function saveAgentForm(ev) {
    ev.preventDefault();
    let payload;
    try {
      payload = collectEditorPayload();
    } catch (err) {
      toast(`Invalid JSON in MCP or Schema editor: ${err.message}`, "error");
      return;
    }
    if (!payload.config.id || !payload.config.name) {
      switchEditorTab("general");
      toast("Agent ID and Display Name are required.", "error");
      return;
    }

    const btn = $("#btn-editor-save");
    btn.disabled = true;
    try {
      if (state.editingId) {
        await api(`./api/agents/${encodeURIComponent(state.editingId)}`, {
          method: "PUT",
          body: payload,
        });
        toast(`Saved agent '${state.editingId}'.`, "ok");
      } else {
        await api("./api/agents", {
          method: "POST",
          body: {
            config: payload.config,
            prompt: payload.prompt,
            mcp_config: payload.mcp_config,
            json_schema: payload.json_schema,
          },
        });
        state.editingId = payload.config.id;
        const pendingSecrets = collectNewSecretsMap();
        if (Object.keys(pendingSecrets).length) {
          await api(`./api/agents/${encodeURIComponent(state.editingId)}/secrets`, {
            method: "PUT",
            body: { set: pendingSecrets, delete: [] },
          });
        }
        toast(`Created agent '${payload.config.id}'.`, "ok");
      }
      await loadDashboard();
      switchView("dashboard");
    } catch (err) {
      toast(`Save failed: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function saveSecretsNow() {
    if (!state.editingId) {
      toast("Save the agent first to persist secrets.", "error");
      return;
    }
    const setMap = collectNewSecretsMap();
    if (!Object.keys(setMap).length) {
      toast("Enter at least one key and value to save.", "error");
      return;
    }
    try {
      const resp = await api(`./api/agents/${encodeURIComponent(state.editingId)}/secrets`, {
        method: "PUT",
        body: { set: setMap, delete: [] },
      });
      state.editingSecrets = resp.secret_keys || [];
      renderSecretsExisting();
      $("#secrets-new-rows").innerHTML = "";
      addSecretRow();
      toast("Secrets updated (stored write-only, mode 0600).", "ok");
    } catch (err) {
      toast(`Secret update failed: ${err.message}`, "error");
    }
  }

  // ------------------------------------------------------------------
  // View 3: Test Bench & History
  // ------------------------------------------------------------------

  function populateAgentSelects() {
    const tbSel = $("#tb-agent");
    const histSel = $("#hist-agent");
    const prevTb = tbSel.value;
    const prevHist = histSel.value;

    tbSel.innerHTML = state.agents
      .map((a) => `<option value="${esc(a.config.id)}">${esc(a.config.name)} (${esc(a.config.id)})</option>`)
      .join("");
    histSel.innerHTML =
      `<option value="">All agents</option>` +
      state.agents.map((a) => `<option value="${esc(a.config.id)}">${esc(a.config.name)}</option>`).join("");

    if (prevTb && state.agents.some((a) => a.config.id === prevTb)) {
      tbSel.value = prevTb;
    }
    if (prevHist && state.agents.some((a) => a.config.id === prevHist)) {
      histSel.value = prevHist;
    }
  }

  function setTestMode(mode) {
    state.tbMode = mode;
    $("#tb-mode-webhook").classList.toggle("is-active", mode === "webhook");
    $("#tb-mode-prompt").classList.toggle("is-active", mode === "prompt");
    $("#tb-webhook-wrap").classList.toggle("is-hidden", mode !== "webhook");
    $("#tb-prompt-wrap").classList.toggle("is-hidden", mode !== "prompt");
  }

  function renderRunResult(run, container) {
    const v = run.structured_output;
    const usage = run.usage || {};
    const statusCls = statusBadgeClass(run.status);
    let html = `<div class="verdict-card">`;
    html += `<div class="verdict-head">`;
    html += `<span class="badge ${statusCls}">${esc(run.status)}</span>`;
    if (v && v.severity) {
      html += `<span class="badge ${statusBadgeClass(v.severity)}">Severity: ${esc(v.severity)}</span>`;
    }
    if (v && typeof v.likely_false_positive === "boolean") {
      html += `<span class="badge ${v.likely_false_positive ? "badge-info" : "badge-warn"}">${v.likely_false_positive ? "Likely False Positive" : "Needs Attention"}</span>`;
    }
    if (run.duration_seconds != null) {
      html += `<span class="badge">${esc(run.duration_seconds)}s</span>`;
    }
    if (usage.total_tokens != null) {
      html += `<span class="badge">${esc(usage.total_tokens)} tokens</span>`;
    }
    html += `</div>`;

    if (run.error) {
      html += `<div class="security-banner" style="border-color: var(--danger); color: var(--danger);">${esc(run.error)}</div>`;
    }
    if (v) {
      if (v.summary) html += `<p class="verdict-summary">${esc(v.summary)}</p>`;
      html += `<div class="verdict-grid">`;
      if (v.direction) html += `<div class="verdict-cell"><span>Direction</span>${esc(v.direction)}</div>`;
      if (v.internal_device) html += `<div class="verdict-cell"><span>Internal Device</span>${esc(v.internal_device)}</div>`;
      if (v.external_target) html += `<div class="verdict-cell"><span>External Target</span>${esc(v.external_target)}</div>`;
      if (v.vt_summary) html += `<div class="verdict-cell"><span>VirusTotal</span>${esc(v.vt_summary)}</div>`;
      if (v.recommended_action) html += `<div class="verdict-cell" style="grid-column: 1 / -1;"><span>Recommended Action</span>${esc(v.recommended_action)}</div>`;
      html += `</div>`;
    } else if (run.response_text) {
      html += `<pre class="code-block">${esc(run.response_text)}</pre>`;
    }

    if (run.notify_detail) {
      html += `<p class="hint"><strong>Notification:</strong> ${esc(run.notify_detail)}</p>`;
    }
    html += `<details><summary class="hint" style="cursor:pointer;">Raw run record JSON</summary><pre class="code-block">${esc(JSON.stringify(run, null, 2))}</pre></details>`;
    html += `</div>`;
    container.innerHTML = html;
  }

  async function runTestBench() {
    const agentId = $("#tb-agent").value;
    if (!agentId) {
      toast("Select an agent first.", "error");
      return;
    }
    const body = {
      mode: state.tbMode,
      bypass_cooldown: $("#tb-bypass-cooldown").checked,
      dry_run_notify: $("#tb-dry-run").checked,
    };
    if (state.tbMode === "webhook") {
      try {
        body.payload = JSON.parse($("#tb-payload").value || "{}");
      } catch (err) {
        toast(`Invalid webhook JSON: ${err.message}`, "error");
        return;
      }
    } else {
      body.prompt = $("#tb-prompt").value.trim();
      if (!body.prompt) {
        toast("Enter a prompt to test.", "error");
        return;
      }
    }

    const btn = $("#btn-run-test");
    btn.disabled = true;
    $("#tb-status-text").textContent = "Running isolated agent…";
    try {
      const record = await api(`./api/agents/${encodeURIComponent(agentId)}/test`, {
        method: "POST",
        body,
      });
      renderRunResult(record, $("#tb-result-body"));
      $("#tb-status-text").textContent = `Finished (${record.status})`;
      loadHistory();
    } catch (err) {
      $("#tb-status-text").textContent = "Failed";
      toast(`Test failed: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function loadHistory() {
    const params = new URLSearchParams({ limit: "60" });
    if ($("#hist-agent").value) params.set("agent_id", $("#hist-agent").value);
    if ($("#hist-status").value) params.set("status", $("#hist-status").value);
    if ($("#hist-trigger").value) params.set("trigger_type", $("#hist-trigger").value);
    try {
      const resp = await api(`./api/runs?${params.toString()}`);
      const runs = resp.runs || [];
      const tbody = $("#history-tbody");
      if (!runs.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="muted">No matching runs found.</td></tr>`;
        return;
      }
      tbody.innerHTML = runs
        .map(
          (r) => `
            <tr data-run-id="${esc(r.id)}">
              <td>${esc(formatRelativeTime(r.created_at))}</td>
              <td><code>${esc(r.agent_id)}</code></td>
              <td>${esc(r.trigger_type)}</td>
              <td><span class="badge ${statusBadgeClass(r.status)}">${esc(r.status)}</span></td>
              <td>${r.duration_seconds != null ? `${esc(r.duration_seconds)}s` : "—"}</td>
              <td>${esc((r.input_summary || r.notify_detail || "").slice(0, 120))}</td>
            </tr>
          `,
        )
        .join("");
    } catch (err) {
      toast(`Failed to load run history: ${err.message}`, "error");
    }
  }

  // ------------------------------------------------------------------
  // View 4: System & Auth
  // ------------------------------------------------------------------

  async function loadSystemStatus() {
    try {
      const data = await api("./api/system/status");
      const auth = data.auth || {};
      const badge = $("#sys-auth-badge");
      badge.className = `badge ${auth.authenticated ? "badge-ok" : "badge-warn"}`;
      badge.textContent = auth.authenticated ? "Signed In" : "Not Signed In";
      $("#sys-agy-version").textContent = auth.agy_available
        ? auth.agy_version || "Installed"
        : "Not installed";
      $("#sys-auth-detail").textContent = auth.detail || "—";
      $("#sys-token-file").textContent = auth.token_file_present ? "Present (/data/.auth)" : "Not created yet";
      $("#sys-concurrency").textContent = String(data.max_concurrent_runs || 2);
      const rcActive = data.active_remote_control_count ?? 0;
      const rcMax = data.max_remote_control_agents ?? 3;
      $("#sys-rc-summary").textContent = `${rcActive} / ${rcMax} active`;
      $("#sys-trigger-port").textContent = String(data.trigger_port || 8120);
      state.maskedToken = data.bearer_token_masked || "••••••••";
      state.revealedToken = null;
      $("#sys-bearer-display").textContent = state.maskedToken;
      $("#btn-reveal-token").textContent = "Reveal";
    } catch (err) {
      toast(`Failed to load system status: ${err.message}`, "error");
    }
  }

  async function loadUsage() {
    const container = $("#usage-bars");
    try {
      const data = await api("./api/system/usage");
      const items = data.items || [];
      if (!data.available || !items.length) {
        container.innerHTML = `<p class="hint">${esc(data.error || "Quota data unavailable until signed in.")}</p>`;
        return;
      }
      container.innerHTML = items
        .map((q) => {
          const pct = typeof q.remaining_percent === "number" ? Math.max(0, Math.min(100, q.remaining_percent)) : 0;
          const cls = pct <= 15 ? "is-crit" : pct <= 35 ? "is-low" : "";
          const resetText = q.resets_at ? ` · resets ${q.resets_at}` : "";
          return `
            <div class="quota-row">
              <div class="quota-label">
                <span><strong>${esc(q.group)}</strong> — ${esc(q.limit_name)}${esc(resetText)}</span>
                <span>${esc(q.remaining_label || `${pct}%`)} left</span>
              </div>
              <div class="quota-track" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100">
                <div class="quota-fill ${cls}" style="width: ${pct}%"></div>
              </div>
            </div>
          `;
        })
        .join("");
    } catch (err) {
      container.innerHTML = `<p class="hint">Unable to fetch usage: ${esc(err.message)}</p>`;
    }
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast("Copied to clipboard.", "ok");
    } catch {
      toast("Clipboard unavailable; please select and copy manually.", "error");
    }
  }

  // ------------------------------------------------------------------
  // Event Wiring
  // ------------------------------------------------------------------

  function bindEvents() {
    $$(".nav-btn").forEach((btn) =>
      btn.addEventListener("click", () => {
        if (btn.dataset.view === "editor") {
          if (state.editingId) {
            openEditEditor(state.editingId);
          } else {
            openCreateEditor();
          }
        } else {
          switchView(btn.dataset.view);
        }
      }),
    );

    $("#btn-new-agent").addEventListener("click", () => openCreateEditor());
    $("#btn-refresh-dashboard").addEventListener("click", () => loadDashboard());
    $("#btn-editor-cancel").addEventListener("click", () => switchView("dashboard"));
    $("#agent-editor-form").addEventListener("submit", saveAgentForm);

    $$(".subtab").forEach((btn) =>
      btn.addEventListener("click", () => switchEditorTab(btn.dataset.etab)),
    );

    $("#f-tier").addEventListener("change", updateTierCallout);
    $("#f-rc-enabled").addEventListener("change", updateRemoteControlCallout);

    $("#btn-apply-template").addEventListener("click", () => {
      const tplId = $("#template-select").value;
      const tpl = state.templates.find((t) => t.id === tplId);
      if (tpl) {
        fillEditorForm(tpl, true);
        toast(`Applied '${tpl.name}' template.`, "ok");
      }
    });

    $("#btn-format-mcp").addEventListener("click", () => {
      try {
        $("#f-mcp-config").value = JSON.stringify(JSON.parse($("#f-mcp-config").value || "{}"), null, 2);
        toast("MCP JSON is valid.", "ok");
      } catch (err) {
        toast(`Invalid MCP JSON: ${err.message}`, "error");
      }
    });

    $("#btn-format-schema").addEventListener("click", () => {
      const raw = $("#f-json-schema").value.trim();
      if (!raw) {
        toast("Schema cleared (free-text mode).", "info");
        return;
      }
      try {
        $("#f-json-schema").value = JSON.stringify(JSON.parse(raw), null, 2);
        toast("JSON Schema is valid.", "ok");
      } catch (err) {
        toast(`Invalid Schema JSON: ${err.message}`, "error");
      }
    });

    $("#btn-add-secret-row").addEventListener("click", () => addSecretRow());
    $("#btn-save-secrets").addEventListener("click", saveSecretsNow);
    $("#secrets-existing-list").addEventListener("click", async (ev) => {
      const delKey = ev.target.dataset?.delSecret;
      if (!delKey || !state.editingId) return;
      try {
        const resp = await api(`./api/agents/${encodeURIComponent(state.editingId)}/secrets`, {
          method: "PUT",
          body: { set: {}, delete: [delKey] },
        });
        state.editingSecrets = resp.secret_keys || [];
        renderSecretsExisting();
        toast(`Removed secret ${delKey}.`, "ok");
      } catch (err) {
        toast(`Failed to remove secret: ${err.message}`, "error");
      }
    });

    $("#btn-refresh-notify").addEventListener("click", async () => {
      try {
        const cur = $$(".notify-target-cb:checked").map((cb) => cb.value);
        const resp = await api("./api/system/ha/notify-targets");
        state.notifyTargets = resp.targets || ["notify.persistent_notification"];
        renderNotifyCheckboxes(cur);
        toast("Refreshed HA notify targets.", "ok");
      } catch (err) {
        toast(`Notify refresh failed: ${err.message}`, "error");
      }
    });

    // Agent card actions
    $("#agent-grid").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-act]");
      if (!btn) return;
      const { act, id } = btn.dataset;
      if (act === "edit") {
        openEditEditor(id);
      } else if (act === "test") {
        switchView("testbench");
        $("#tb-agent").value = id;
        const agent = state.agents.find((a) => a.config.id === id);
        if (agent && agent.config.sample_payload) {
          setTestMode("webhook");
          $("#tb-payload").value = JSON.stringify(agent.config.sample_payload, null, 2);
        }
      } else if (act === "clone") {
        state.pendingCloneId = id;
        $("#clone-id").value = `${id}-copy`;
        $("#clone-name").value = `${id} Copy`;
        $("#dlg-clone").showModal();
      } else if (act === "delete") {
        state.pendingDeleteId = id;
        $("#dlg-delete-text").textContent = `Delete agent '${id}' and all its isolated files and secrets?`;
        $("#dlg-delete").showModal();
      } else if (act === "snippets") {
        try {
          const snip = await api(`./api/agents/${encodeURIComponent(id)}/snippets`);
          $("#dlg-snippets-title").textContent = `Integration Snippets: ${id}`;
          $("#snip-webhook").textContent = snip.webhook_url;
          $("#snip-curl").textContent = snip.curl;
          $("#snip-yaml").textContent = snip.ha_yaml;
          $("#dlg-snippets").showModal();
        } catch (err) {
          toast(`Failed to fetch snippets: ${err.message}`, "error");
        }
      } else if (act === "rc-copy") {
        const url = btn.dataset.url || "";
        if (isSafeRemoteUrl(url)) {
          copyText(url);
        }
      } else if (act === "rc-start" || act === "rc-stop" || act === "rc-restart") {
        const op = act.slice(3);
        btn.disabled = true;
        try {
          await api(`./api/agents/${encodeURIComponent(id)}/remote-control/${op}`, {
            method: "POST",
          });
          toast(`Remote Control ${op} requested for '${id}'.`, "ok");
          await loadDashboard();
        } catch (err) {
          toast(`Remote Control ${op} failed: ${err.message}`, "error");
          btn.disabled = false;
        }
      }
    });

    // Dialog handlers
    $("#dlg-delete").addEventListener("close", async () => {
      const dlg = $("#dlg-delete");
      if (dlg.returnValue !== "confirm" || !state.pendingDeleteId) return;
      const id = state.pendingDeleteId;
      state.pendingDeleteId = null;
      try {
        await api(`./api/agents/${encodeURIComponent(id)}`, { method: "DELETE" });
        toast(`Deleted agent '${id}'.`, "ok");
        loadDashboard();
      } catch (err) {
        toast(`Delete failed: ${err.message}`, "error");
      }
    });

    $("#btn-clone-cancel").addEventListener("click", () => $("#dlg-clone").close());
    $("#clone-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!state.pendingCloneId) return;
      try {
        await api(`./api/agents/${encodeURIComponent(state.pendingCloneId)}/clone`, {
          method: "POST",
          body: {
            new_id: $("#clone-id").value.trim(),
            new_name: $("#clone-name").value.trim(),
          },
        });
        $("#dlg-clone").close();
        toast("Cloned agent (secrets left empty).", "ok");
        loadDashboard();
      } catch (err) {
        toast(`Clone failed: ${err.message}`, "error");
      }
    });

    $("#btn-snippets-close").addEventListener("click", () => $("#dlg-snippets").close());
    $("#dlg-snippets").addEventListener("click", (ev) => {
      const targetId = ev.target.dataset?.copyTarget;
      if (targetId) {
        copyText($(`#${targetId}`).textContent || "");
      }
    });

    $("#btn-run-close").addEventListener("click", () => $("#dlg-run").close());

    // Test Bench & History
    $("#tb-mode-webhook").addEventListener("click", () => setTestMode("webhook"));
    $("#tb-mode-prompt").addEventListener("click", () => setTestMode("prompt"));
    $("#btn-load-sample").addEventListener("click", () => {
      setTestMode("webhook");
      const agent = state.agents.find((a) => a.config.id === $("#tb-agent").value);
      const sample = (agent && agent.config.sample_payload) || DEFAULT_UNIFI_SAMPLE;
      $("#tb-payload").value = JSON.stringify(sample, null, 2);
    });
    $("#btn-run-test").addEventListener("click", runTestBench);
    $("#btn-refresh-history").addEventListener("click", loadHistory);
    $("#hist-agent").addEventListener("change", loadHistory);
    $("#hist-status").addEventListener("change", loadHistory);
    $("#hist-trigger").addEventListener("change", loadHistory);

    $("#history-tbody").addEventListener("click", async (ev) => {
      const row = ev.target.closest("tr[data-run-id]");
      if (!row) return;
      try {
        const rec = await api(`./api/runs/${encodeURIComponent(row.dataset.runId)}`);
        $("#dlg-run-title").textContent = `Run ${rec.id.slice(0, 10)} — ${rec.agent_id}`;
        renderRunResult(rec, $("#dlg-run-body"));
        $("#dlg-run").showModal();
      } catch (err) {
        toast(`Failed to load run details: ${err.message}`, "error");
      }
    });

    // System & Auth
    $("#btn-refresh-system").addEventListener("click", () => {
      loadSystemStatus();
      loadUsage();
    });
    $("#btn-refresh-usage").addEventListener("click", loadUsage);
    $("#btn-reload-ttyd").addEventListener("click", () => {
      const frame = $("#ttyd-iframe");
      frame.src = `./ttyd/?ts=${Date.now()}`;
    });

    $("#btn-reveal-token").addEventListener("click", async () => {
      if (state.revealedToken) {
        state.revealedToken = null;
        $("#sys-bearer-display").textContent = state.maskedToken;
        $("#btn-reveal-token").textContent = "Reveal";
        return;
      }
      try {
        const resp = await api("./api/system/token/reveal");
        state.revealedToken = resp.bearer_token;
        $("#sys-bearer-display").textContent = state.revealedToken;
        $("#btn-reveal-token").textContent = "Hide";
      } catch (err) {
        toast(`Failed to reveal token: ${err.message}`, "error");
      }
    });

    $("#btn-copy-token").addEventListener("click", async () => {
      try {
        const tok = state.revealedToken || (await api("./api/system/token/reveal")).bearer_token;
        copyText(tok);
      } catch (err) {
        toast(`Failed to copy token: ${err.message}`, "error");
      }
    });

    $("#btn-rotate-token").addEventListener("click", () => $("#dlg-rotate").showModal());
    $("#dlg-rotate").addEventListener("close", async () => {
      if ($("#dlg-rotate").returnValue !== "confirm") return;
      try {
        const resp = await api("./api/system/token/rotate", { method: "POST" });
        state.maskedToken = resp.bearer_token_masked;
        state.revealedToken = resp.bearer_token;
        $("#sys-bearer-display").textContent = resp.bearer_token;
        $("#btn-reveal-token").textContent = "Hide";
        toast("Bearer token rotated. Update your HA secrets and webhooks.", "ok");
      } catch (err) {
        toast(`Token rotation failed: ${err.message}`, "error");
      }
    });
  }

  // Init
  initTheme();
  bindEvents();
  $("#tb-payload").value = JSON.stringify(DEFAULT_UNIFI_SAMPLE, null, 2);
  loadDashboard();
})();

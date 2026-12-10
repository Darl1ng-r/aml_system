/**
 * AML Sentinel — Enterprise Admin Control Plane UI (Section 15)
 * =============================================================
 * Powers the unified tabbed Enterprise Control Plane inside `/admin/health`:
 *   - Overview KPIs & WORM Enterprise Audit Feed
 *   - Organizations & Multi-Tenant Lifecycle
 *   - Feature Flags (rollouts & live evaluation) & A/B Experiments (z-test uplift)
 *   - Subscription Plans, Proration Preview, Fixed-Point Billing & Usage Quotas
 *   - Sandboxed AML Plugins (enable/configure/test) & Webhook Health
 *
 * Security & Accessibility:
 *   - Strictly XSS-safe DOM rendering (`textContent`, zero raw `innerHTML` with API strings)
 *   - CSP-compliant event delegation (zero inline `onclick` attributes)
 *   - Full ARIA `tablist`/`tab`/`tabpanel` keyboard arrow navigation
 */
(function () {
  "use strict";

  const API_BASE = "/api/v1/enterprise";

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (k === "className") {
          node.className = attrs[k];
        } else if (k === "style" && typeof attrs[k] === "object") {
          Object.assign(node.style, attrs[k]);
        } else {
          node.setAttribute(k, String(attrs[k]));
        }
      });
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function notify(msg) {
    if (typeof window.showToast === "function") {
      window.showToast(msg);
    }
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ credentials: "include", headers: {} }, options || {});
    if (opts.body && !opts.headers["Content-Type"]) {
      opts.headers["Content-Type"] = "application/json";
    }
    if (opts.method && opts.method !== "GET" && opts.method !== "HEAD") {
      opts.headers["X-CSRF-Protection"] = "1";
    }
    const res = await fetch(`${API_BASE}${path}`, opts);
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        detail = errBody.detail || detail;
      } catch (_) {
        /* ignore */
      }
      throw new Error(detail);
    }
    return res.json();
  }

  function setupTabs() {
    const tabList = document.getElementById("adminWorkspaceTabs");
    if (!tabList) return;
    const tabs = Array.from(tabList.querySelectorAll('[role="tab"]'));
    const panels = tabs
      .map((t) => document.getElementById(t.getAttribute("aria-controls")))
      .filter(Boolean);

    function activate(tab) {
      tabs.forEach((t) => {
        const selected = t === tab;
        t.setAttribute("aria-selected", selected ? "true" : "false");
        t.tabIndex = selected ? 0 : -1;
        t.classList.toggle("active", selected);
      });
      panels.forEach((p) => {
        p.hidden = p.id !== tab.getAttribute("aria-controls");
      });
      if (tab.id === "tab-enterprise-control" && !tab.dataset.loaded) {
        tab.dataset.loaded = "1";
        loadEnterpriseControlPlane();
      }
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activate(tab));
      tab.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
          ev.preventDefault();
          const dir = ev.key === "ArrowRight" ? 1 : -1;
          const next = tabs[(idx + dir + tabs.length) % tabs.length];
          next.focus();
          activate(next);
        }
      });
    });
  }

  function renderOverviewKPIs(overview) {
    const grid = document.getElementById("entOverviewKpis");
    if (!grid) return;
    clearNode(grid);

    const sub = overview.subscription || {};
    const counts = overview.counts || {};
    const billing = overview.billing_summary || {};
    const tenant = overview.tenant || {};

    const cards = [
      { label: "Tenant & Region", val: `${tenant.name || "—"}`, meta: `${tenant.status || "ACTIVE"} • ${tenant.data_region || "us-east-1"}` },
      { label: "Active Plan", val: `${sub.plan_code || "STARTER"}`, meta: `$${sub.monthly_price_usd || "0.00"}/mo • ${sub.billing_cycle || "MONTHLY"}` },
      { label: "Billing Ledger", val: `$${billing.paid_total_usd || "0.00"} paid`, meta: `$${billing.open_balance_usd || "0.00"} open • ${counts.invoices_total || 0} invoices` },
      { label: "Flags & Experiments", val: `${counts.feature_flags_enabled || 0}/${counts.feature_flags_total || 0} flags`, meta: `${counts.experiments_running || 0} running A/B tests` },
      { label: "Plugins & Webhooks", val: `${counts.plugins_enabled || 0} plugins`, meta: `${counts.webhooks_total || 0} hooks • ${counts.webhook_deliveries_failed || 0} failed` },
      { label: "Hierarchy Scope", val: `${counts.organizations || 0} orgs`, meta: `${counts.tenants || 1} tenant(s)` },
    ];

    cards.forEach((c) => {
      const card = el("div", { className: "service-card" });
      card.appendChild(el("div", { className: "ent-kpi-label" }, c.label));
      card.appendChild(el("div", { className: "ent-kpi-value" }, c.val));
      card.appendChild(el("div", { className: "ent-kpi-meta" }, c.meta));
      grid.appendChild(card);
    });
  }

  function renderQuotas(quotas) {
    const wrap = document.getElementById("entQuotasGrid");
    if (!wrap) return;
    clearNode(wrap);
    const metrics = (quotas && quotas.metrics) || {};
    Object.keys(metrics).forEach((key) => {
      const m = metrics[key];
      const row = el("div", { className: "ent-quota-item" });
      const head = el("div", { className: "metric-row" });
      head.appendChild(el("span", { className: "metric-lbl" }, key.replace(/_/g, " ")));
      head.appendChild(
        el(
          "span",
          { className: "metric-val" },
          `${Number(m.used).toLocaleString()} / ${Number(m.limit).toLocaleString()} (${m.utilization_pct}%)`
        )
      );
      const track = el("div", { className: "ent-quota-track" });
      const bar = el("div", {
        className: `ent-quota-fill ${m.status === "EXCEEDED_100" ? "is-danger" : m.status === "WARNING_80" ? "is-warn" : ""}`,
        style: { width: `${Math.min(100, Number(m.utilization_pct) || 0)}%` },
      });
      track.appendChild(bar);
      row.appendChild(head);
      row.appendChild(track);
      wrap.appendChild(row);
    });
  }

  function renderFeatureFlags(flags) {
    const tbody = document.getElementById("entFlagsBody");
    if (!tbody) return;
    clearNode(tbody);
    if (!flags.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "5", style: { textAlign: "center", color: "var(--text-dim)" } }, "No tenant feature flags configured yet."));
      tbody.appendChild(tr);
      return;
    }
    flags.forEach((f) => {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, f.flag_key));
      tr.appendChild(el("td", null, f.name));
      tr.appendChild(el("td", { className: "mono" }, `${f.rollout_percentage}%`));
      const badge = el("span", { className: `status-dot ${f.enabled ? "dot-up" : "dot-down"}` }, f.enabled ? "● ON" : "● OFF");
      const statusTd = el("td");
      statusTd.appendChild(badge);
      tr.appendChild(statusTd);

      const actionTd = el("td");
      const toggleBtn = el("button", { className: "ent-btn-sm", type: "button" }, f.enabled ? "Disable" : "Enable");
      toggleBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/feature-flags/${encodeURIComponent(f.flag_key)}`, {
            method: "PATCH",
            body: JSON.stringify({ enabled: !f.enabled }),
          });
          notify(`Flag '${f.flag_key}' ${!f.enabled ? "enabled" : "disabled"}.`);
          loadEnterpriseControlPlane();
        } catch (err) {
          notify(`Flag update failed: ${err.message}`);
        }
      });
      actionTd.appendChild(toggleBtn);
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    });
  }

  function renderExperiments(experiments) {
    const tbody = document.getElementById("entExperimentsBody");
    if (!tbody) return;
    clearNode(tbody);
    if (!experiments.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "5", style: { textAlign: "center", color: "var(--text-dim)" } }, "No A/B experiments configured yet."));
      tbody.appendChild(tr);
      return;
    }
    experiments.forEach((exp) => {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, exp.experiment_key));
      tr.appendChild(el("td", null, exp.name));
      tr.appendChild(el("td", { className: "mono" }, exp.primary_metric));
      tr.appendChild(el("td", null, (exp.variants || []).map((v) => `${v.key}:${v.weight}%`).join(" / ")));
      tr.appendChild(el("td", { className: "mono" }, exp.status));
      tbody.appendChild(tr);
    });
  }

  function renderPlugins(plugins) {
    const tbody = document.getElementById("entPluginsBody");
    if (!tbody) return;
    clearNode(tbody);
    plugins.forEach((p) => {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, p.plugin_key));
      tr.appendChild(el("td", null, p.name));
      tr.appendChild(el("td", { className: "mono" }, (p.supported_hooks || []).join(", ")));
      tr.appendChild(el("td", { className: "mono" }, `${p.execution_count} ok / ${p.error_count} err`));

      const actTd = el("td", { style: { display: "flex", gap: "0.4rem" } });
      const toggleBtn = el("button", { className: "ent-btn-sm", type: "button" }, p.enabled ? "Disable" : "Enable");
      toggleBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/plugins/${encodeURIComponent(p.plugin_key)}`, {
            method: "PUT",
            body: JSON.stringify({ enabled: !p.enabled, config: p.config || p.default_config }),
          });
          notify(`Plugin '${p.plugin_key}' ${!p.enabled ? "enabled" : "disabled"}.`);
          loadEnterpriseControlPlane();
        } catch (err) {
          notify(`Plugin update failed: ${err.message}`);
        }
      });
      const testBtn = el("button", { className: "ent-btn-sm", type: "button" }, "Dry-Run");
      testBtn.addEventListener("click", async () => {
        const hook = (p.supported_hooks && p.supported_hooks[0]) || "on_transaction_pre_score";
        try {
          const out = await apiFetch(`/plugins/${encodeURIComponent(p.plugin_key)}/test`, {
            method: "POST",
            body: JSON.stringify({
              hook,
              payload: { origin_country: "KP", destination_country: "US", risk_score: 0.92, sar_id: "SAR-TEST-1" },
            }),
          });
          notify(`Plugin '${p.plugin_key}' (${hook}): ${out.status} in ${out.duration_ms}ms`);
          loadEnterpriseControlPlane();
        } catch (err) {
          notify(`Plugin test failed: ${err.message}`);
        }
      });
      actTd.appendChild(toggleBtn);
      actTd.appendChild(testBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderInvoices(invoices) {
    const tbody = document.getElementById("entInvoicesBody");
    if (!tbody) return;
    clearNode(tbody);
    if (!invoices.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", style: { textAlign: "center", color: "var(--text-dim)" } }, "No invoices issued yet."));
      tbody.appendChild(tr);
      return;
    }
    invoices.forEach((inv) => {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, inv.invoice_number));
      tr.appendChild(el("td", { className: "mono" }, inv.plan_code));
      tr.appendChild(el("td", { className: "mono" }, `$${inv.subtotal_usd}`));
      tr.appendChild(el("td", { className: "mono" }, `$${inv.overage_usd}`));
      tr.appendChild(el("td", { className: "mono", style: { fontWeight: "600" } }, `$${inv.total_usd}`));
      const stTd = el("td");
      stTd.appendChild(el("span", { className: `status-dot ${inv.status === "PAID" ? "dot-up" : "dot-down"}` }, inv.status));
      tr.appendChild(stTd);
      tbody.appendChild(tr);
    });
  }

  function renderAuditFeed(events) {
    const tbody = document.getElementById("entAuditBody");
    if (!tbody) return;
    clearNode(tbody);
    if (!events || !events.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "5", style: { textAlign: "center", color: "var(--text-dim)" } }, "No recent WORM audit events."));
      tbody.appendChild(tr);
      return;
    }
    events.forEach((ev) => {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, ev.created_at ? new Date(ev.created_at).toLocaleString() : "—"));
      tr.appendChild(el("td", null, `${ev.actor_username || "system"} (${ev.actor_role || "ADMIN"})`));
      tr.appendChild(el("td", { className: "mono" }, ev.action));
      tr.appendChild(el("td", { className: "mono" }, ev.resource_type));
      tr.appendChild(el("td", { className: "mono" }, ev.resource_id));
      tbody.appendChild(tr);
    });
  }

  async function loadEnterpriseControlPlane() {
    try {
      const [overview, flags, experiments, plugins, invoices] = await Promise.all([
        apiFetch("/admin/overview"),
        apiFetch("/feature-flags"),
        apiFetch("/experiments"),
        apiFetch("/plugins"),
        apiFetch("/billing/invoices"),
      ]);
      renderOverviewKPIs(overview);
      renderQuotas(overview.quotas);
      renderFeatureFlags(flags);
      renderExperiments(experiments);
      renderPlugins(plugins);
      renderInvoices(invoices);
      renderAuditFeed(overview.recent_audit_events);
    } catch (err) {
      notify(`Enterprise Control Plane load warning: ${err.message}`);
    }
  }

  function setupActionButtons() {
    const refreshBtn = document.getElementById("btnRefreshEnterprise");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", loadEnterpriseControlPlane);
    }
    const genInvBtn = document.getElementById("btnGenerateInvoice");
    if (genInvBtn) {
      genInvBtn.addEventListener("click", async () => {
        try {
          const inv = await apiFetch("/billing/invoices", {
            method: "POST",
            body: JSON.stringify({ tax_rate_pct: 0 }),
          });
          notify(`Issued invoice ${inv.invoice_number} ($${inv.total_usd}).`);
          loadEnterpriseControlPlane();
        } catch (err) {
          notify(`Invoice generation failed: ${err.message}`);
        }
      });
    }
    const flagForm = document.getElementById("entNewFlagForm");
    if (flagForm) {
      flagForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const keyInput = document.getElementById("entFlagKey");
        const nameInput = document.getElementById("entFlagName");
        const pctInput = document.getElementById("entFlagRollout");
        if (!keyInput || !nameInput || !pctInput) return;
        try {
          await apiFetch("/feature-flags", {
            method: "POST",
            body: JSON.stringify({
              flag_key: keyInput.value.trim(),
              name: nameInput.value.trim(),
              enabled: true,
              rollout_percentage: Number(pctInput.value) || 0,
            }),
          });
          keyInput.value = "";
          nameInput.value = "";
          notify("Feature flag saved.");
          loadEnterpriseControlPlane();
        } catch (err) {
          notify(`Feature flag save failed: ${err.message}`);
        }
      });
    }
  }

  window.loadEnterpriseControlPlane = loadEnterpriseControlPlane;
  window.addEventListener("DOMContentLoaded", () => {
    setupTabs();
    setupActionButtons();
  });
})();

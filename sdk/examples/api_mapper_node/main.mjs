#!/usr/bin/env node
// Example Kibo IPC Extension (Node.js ESM): API Endpoint Mapper with delta row streaming.
import { KiboExtension, ui } from "../../node/kibo_sdk.mjs";

const ext = new KiboExtension();
const endpoints = new Map();
let totalRequests = 0;
let inScopeOnly = false;
let hostFilter = "";

function extractParams(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const keys = [...new Set([...parsed.searchParams.keys()])];
    return keys.length ? keys.join(", ") : "-";
  } catch {
    return "-";
  }
}

function buildRows() {
  const q = hostFilter.trim().toLowerCase();
  const rows = [];
  for (const ep of endpoints.values()) {
    if (inScopeOnly && !ep.inScope) continue;
    if (q && !`${ep.host} ${ep.path} ${ep.params}`.toLowerCase().includes(q)) continue;
    rows.push({
      id: ep.id,
      cells: [ep.method, ep.host, ep.path, String(ep.lastStatus), ep.params, String(ep.hits)],
      tone: ep.lastStatus >= 500 ? "danger" : ep.lastStatus >= 400 ? "warning" : "success",
    });
  }
  return rows;
}

function renderFull() {
  const rows = buildRows();
  const ratio = Math.min(1, endpoints.size / 50);
  const root = ui.column(
    [
      ui.row([
        ui.heading("API Endpoint Mapper (Node.js)", 2),
        ui.badge(`${endpoints.size} unique endpoints`, "info"),
        ui.badge(`${totalRequests} JSON requests`, "neutral"),
      ]),
      ui.keyValue([
        { key: "Active Project", value: ext.projectName || "Untitled" },
        { key: "Profile", value: ext.projectProfile || "standard" },
      ]),
      ui.progress(ratio, `Discovery coverage (${endpoints.size}/50 target endpoints)`),
      ui.row([
        ui.textInput("host_filter", hostFilter, "Filter host, path, or query param..."),
        ui.toggler("in_scope", "In-scope only", inScopeOnly),
        ui.button("reset", "Reset map"),
      ]),
      ui.divider(),
      ui.table(
        "api_table",
        [
          { id: "method", label: "Method", width: 72 },
          { id: "host", label: "Host", width: 160 },
          { id: "path", label: "Path", width: 210 },
          { id: "status", label: "Status", width: 64 },
          { id: "params", label: "Query Params", width: 150 },
          { id: "hits", label: "Hits", width: 52 },
        ],
        rows,
        "No JSON API traffic observed yet."
      ),
    ],
    8
  );
  ext.render(root, { surfaceId: "main", title: "API Endpoint Mapper" });
}

function restoreState(saved) {
  endpoints.clear();
  totalRequests = 0;
  if (saved && Array.isArray(saved.endpoints)) {
    for (const ep of saved.endpoints.slice(-300)) {
      if (ep && ep.id) endpoints.set(ep.id, ep);
    }
    totalRequests = Number(saved.totalRequests || endpoints.size);
  }
}

function saveState() {
  ext.setProjectState({
    totalRequests,
    endpoints: [...endpoints.values()].slice(-300),
  });
}

ext.onInit((params) => {
  restoreState(params.saved_state);
  ext.log(`API Endpoint Mapper (Node.js) started for project '${ext.projectName}'`);
  renderFull();
});

ext.onProjectSwitched((params) => {
  restoreState(params.saved_state);
  renderFull();
});

ext.onHttpCompleted((ev) => {
  totalRequests += 1;
  const key = `${ev.method}:${ev.host}${ev.path}`;
  const params = extractParams(ev.url || "");
  const existing = endpoints.get(key);
  if (existing) {
    existing.hits += 1;
    existing.lastStatus = ev.status || 0;
    if (params !== "-" && !existing.params.includes(params)) {
      existing.params = existing.params === "-" ? params : `${existing.params}, ${params}`;
    }
    saveState();
    renderFull();
    return;
  }

  const ep = {
    id: key,
    method: ev.method || "GET",
    host: ev.host || "",
    path: ev.path || "/",
    lastStatus: ev.status || 0,
    params,
    hits: 1,
    inScope: Boolean(ev.in_scope),
  };
  endpoints.set(key, ep);
  saveState();

  // Stream new row via delta append if no active filter hides it.
  if (!hostFilter.trim() && (!inScopeOnly || ep.inScope)) {
    ext.appendTableRows("api_table", [
      {
        id: ep.id,
        cells: [ep.method, ep.host, ep.path, String(ep.lastStatus), ep.params, String(ep.hits)],
        tone: ep.lastStatus >= 500 ? "danger" : ep.lastStatus >= 400 ? "warning" : "success",
      },
    ]);
  } else {
    renderFull();
  }
});

ext.onUiEvent((ev) => {
  if (ev.action_id === "host_filter") {
    hostFilter = ev.value || "";
    renderFull();
  } else if (ev.action_id === "in_scope") {
    inScopeOnly = Boolean(ev.checked);
    renderFull();
  } else if (ev.action_id === "reset") {
    endpoints.clear();
    totalRequests = 0;
    saveState();
    ext.toast("API Endpoint Mapper cleared", "info");
    renderFull();
  }
});

ext.run();

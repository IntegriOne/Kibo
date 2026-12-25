// Zero-dependency Node.js (ESM) SDK for building Kibo out-of-process IPC extensions.
import readline from "node:readline";

export const ui = {
  column: (children, gap = 8) => ({ type: "column", gap, children }),
  row: (children, gap = 8) => ({ type: "row", gap, children }),
  card: (children, title = undefined) => ({
    type: "card",
    ...(title !== undefined ? { title } : {}),
    children,
  }),
  scrollable: (child, maxHeight = undefined) => ({
    type: "scrollable",
    ...(maxHeight !== undefined ? { max_height: maxHeight } : {}),
    child,
  }),
  splitPane: (left, right, ratio = 0.5) => ({
    type: "split_pane",
    left,
    right,
    ratio,
  }),
  text: (value, { muted = false, monospace = false } = {}) => ({
    type: "text",
    value,
    muted,
    monospace,
  }),
  heading: (value, level = 2) => ({ type: "heading", value, level }),
  badge: (label, tone = "neutral") => ({ type: "badge", label, tone }),
  button: (id, label, { primary = false, disabled = false } = {}) => ({
    type: "button",
    id,
    label,
    primary,
    disabled,
  }),
  textInput: (id, value = "", placeholder = "") => ({
    type: "text_input",
    id,
    value,
    placeholder,
  }),
  checkbox: (id, label, checked = false) => ({
    type: "checkbox",
    id,
    label,
    checked,
  }),
  toggler: (id, label, checked = false) => ({
    type: "toggler",
    id,
    label,
    checked,
  }),
  table: (id, columns, rows, emptyText = undefined) => ({
    type: "table",
    id,
    columns,
    rows,
    ...(emptyText !== undefined ? { empty_text: emptyText } : {}),
  }),
  codeBlock: (content, maxLines = undefined) => ({
    type: "code_block",
    content,
    ...(maxLines !== undefined ? { max_lines: maxLines } : {}),
  }),
  keyValue: (items) => ({ type: "key_value", items }),
  progress: (value, label = undefined) => ({
    type: "progress",
    value,
    ...(label !== undefined ? { label } : {}),
  }),
  divider: () => ({ type: "divider" }),
};

export class KiboExtension {
  constructor() {
    this.handlers = new Map();
    this.projectName = "";
    this.projectProfile = "standard";
    this.savedState = null;
  }

  onInit(fn) {
    this.handlers.set("kibo.init", fn);
    return this;
  }

  onHttpCompleted(fn) {
    this.handlers.set("event.http_completed", fn);
    return this;
  }

  onProjectSwitched(fn) {
    this.handlers.set("event.project_switched", fn);
    return this;
  }

  onUiEvent(fn) {
    this.handlers.set("ui.event", fn);
    return this;
  }

  onHttpHook(fn) {
    this.handlers.set("hook.http_request", fn);
    return this;
  }

  _write(obj) {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  }

  notify(method, params) {
    this._write({ jsonrpc: "2.0", method, params });
  }

  render(root, { surfaceId = "main", title = "" } = {}) {
    this.notify("ui.render", { surface_id: surfaceId, title, root });
  }

  appendTableRows(tableId, rows, { surfaceId = "main", maxRows = undefined } = {}) {
    this.notify("ui.append_table_rows", {
      surface_id: surfaceId,
      table_id: tableId,
      rows,
      ...(maxRows !== undefined ? { max_rows: maxRows } : {}),
    });
  }

  toast(message, level = "info") {
    this.notify("ui.toast", { level, message });
  }

  log(message) {
    this.notify("log.output", { message });
  }

  logError(message) {
    this.notify("log.error", { message });
  }

  addIssue(issue) {
    this.notify("issues.add", issue);
  }

  sendToRepeater(req) {
    this.notify("repeater.send", req);
  }

  addOrganizerItem(item) {
    this.notify("organizer.add", item);
  }

  setProjectState(value) {
    this.savedState = value;
    this.notify("project.set_state", { value });
  }

  run() {
    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
    });
    rl.on("line", async (raw) => {
      const line = raw.trim();
      if (!line) return;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (err) {
        this.logError(`Invalid JSON from host: ${err.message}`);
        return;
      }
      const { method, params = {}, id } = msg;
      if (method === "kibo.init" || method === "event.project_switched") {
        this.projectName = params.project_name || "";
        this.projectProfile = params.project_profile || "standard";
        this.savedState = params.saved_state ?? null;
      }
      const handler = this.handlers.get(method);
      if (!handler) {
        if (id !== undefined) {
          this._write({ jsonrpc: "2.0", id, result: { action: "pass" } });
        }
        return;
      }
      try {
        const result = await handler(params);
        if (id !== undefined) {
          this._write({ jsonrpc: "2.0", id, result });
        }
      } catch (err) {
        this.logError(`Handler error for ${method}: ${err.message}`);
        if (id !== undefined) {
          this._write({
            jsonrpc: "2.0",
            id,
            error: { code: -32000, message: String(err.message || err) },
          });
        }
      }
    });
  }
}

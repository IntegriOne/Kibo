#!/usr/bin/env python3
"""Example Kibo IPC Extension: Passive Security Header Auditor."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Set

# Resolve sdk/python/kibo_sdk.py relative to this example directory.
SDK_DIR = Path(__file__).resolve().parents[2] / "python"
sys.path.insert(0, str(SDK_DIR))

from kibo_sdk import KiboExtension, ui  # noqa: E402

BASE_REQUIRED_HEADERS = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
]

ext = KiboExtension()
findings: List[Dict[str, Any]] = []
seen_keys: Set[str] = set()
filter_query = ""
in_scope_only = False
auto_report = True


def render_ui() -> None:
    q = filter_query.strip().lower()
    rows = []
    for item in findings:
        if in_scope_only and not item.get("in_scope", True):
            continue
        haystack = f"{item['host']} {item['path']} {item['missing']}".lower()
        if q and q not in haystack:
            continue
        rows.append(
            {
                "id": item["id"],
                "cells": [
                    item["method"],
                    item["host"],
                    item["path"],
                    str(item["status"]),
                    item["missing"],
                ],
                "tone": "warning" if item["count"] >= 3 else "info",
            }
        )

    root = ui.column(
        [
            ui.row(
                [
                    ui.heading("Security Header Auditor", level=2),
                    ui.badge(f"{len(rows)} shown / {len(findings)} total", tone="warning" if rows else "success"),
                    ui.badge(f"Project: {ext.project_name or 'Untitled'}", tone="neutral"),
                ],
                gap=8,
            ),
            ui.row(
                [
                    ui.text_input("filter", value=filter_query, placeholder="Filter host, path, or missing header..."),
                    ui.toggler("in_scope_only", "In-scope only", checked=in_scope_only),
                    ui.toggler("auto_report", "Auto-add to Kibo Issues", checked=auto_report),
                    ui.button("clear", "Clear findings"),
                ],
                gap=8,
            ),
            ui.divider(),
            ui.table(
                id="findings_table",
                columns=[
                    {"id": "method", "label": "Method", "width": 70},
                    {"id": "host", "label": "Host", "width": 170},
                    {"id": "path", "label": "Path", "width": 200},
                    {"id": "status", "label": "Status", "width": 64},
                    {"id": "missing", "label": "Missing Headers"},
                ],
                rows=rows,
                empty_text="No missing security headers detected yet. Browse through Kibo Proxy or click 'Scan history'.",
            ),
        ],
        gap=8,
    )
    ext.render(root, surface_id="main", title="Security Header Auditor")


def restore_state(saved: Any) -> None:
    global findings, seen_keys
    findings = []
    seen_keys = set()
    if isinstance(saved, dict) and isinstance(saved.get("findings"), list):
        for item in saved["findings"][-200:]:
            if isinstance(item, dict) and "id" in item:
                findings.append(item)
                seen_keys.add(item["id"])


@ext.on_init
def handle_init(params: Dict[str, Any]) -> None:
    restore_state(params.get("saved_state"))
    ext.log(f"Security Header Auditor initialized for project '{ext.project_name}' (pid={os.getpid()})")
    render_ui()


@ext.on_project_switched
def handle_project_switched(params: Dict[str, Any]) -> None:
    restore_state(params.get("saved_state"))
    ext.log(f"Switched project to '{ext.project_name}', restored {len(findings)} finding(s)")
    render_ui()


@ext.on_http_completed
def handle_http(event: Dict[str, Any]) -> None:
    url = event.get("url", "")
    headers = {k.lower(): v for k, v in event.get("response_headers", [])}
    required = list(BASE_REQUIRED_HEADERS)
    # Only require HSTS on HTTPS responses to avoid false positives on plaintext HTTP.
    if url.lower().startswith("https://"):
        required.insert(1, "strict-transport-security")

    missing = [h for h in required if h not in headers]
    if not missing:
        return

    host = event.get("host", "")
    path = event.get("path", "/")
    method = event.get("method", "GET")
    status = event.get("status", 0)
    in_scope = bool(event.get("in_scope", False))
    key = f"{method}:{host}{path}"
    if key in seen_keys:
        return
    seen_keys.add(key)

    missing_csv = ", ".join(missing)
    entry = {
        "id": key,
        "method": method,
        "host": host,
        "path": path,
        "status": status,
        "missing": missing_csv,
        "count": len(missing),
        "in_scope": in_scope,
    }
    findings.append(entry)
    ext.set_project_state({"findings": findings[-200:]})

    if auto_report and (not in_scope_only or in_scope):
        ext.add_issue(
            title=f"Missing security headers ({len(missing)})",
            severity="low" if len(missing) < 3 else "medium",
            confidence="firm",
            url=url,
            path=path,
            detail=f"Response from {url} is missing recommended security headers: {missing_csv}.",
            remediation="Configure Content-Security-Policy, Strict-Transport-Security (HTTPS), X-Frame-Options, and X-Content-Type-Options on responses.",
            evidence=f"Missing: {missing_csv}",
        )

    render_ui()


@ext.on_ui_event
def handle_ui_event(event: Dict[str, Any]) -> None:
    global filter_query, auto_report, in_scope_only
    action_id = event.get("action_id")
    if action_id == "filter":
        filter_query = event.get("value") or ""
        render_ui()
    elif action_id == "in_scope_only":
        in_scope_only = bool(event.get("checked", False))
        render_ui()
    elif action_id == "auto_report":
        auto_report = bool(event.get("checked", True))
        render_ui()
    elif action_id == "clear":
        findings.clear()
        seen_keys.clear()
        ext.set_project_state({"findings": []})
        ext.toast("Cleared Security Header Auditor findings", level="info")
        render_ui()


if __name__ == "__main__":
    ext.run()

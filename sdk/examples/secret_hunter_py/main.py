#!/usr/bin/env python3
"""Example Kibo IPC Extension: Secret & JWT Leak Hunter with SplitPane + Repeater/Organizer actions."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SDK_DIR = Path(__file__).resolve().parents[2] / "python"
sys.path.insert(0, str(SDK_DIR))

from kibo_sdk import KiboExtension, ui  # noqa: E402

PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("AWS Access Key", "high", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GitHub Token", "high", re.compile(r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Stripe Live Key", "high", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")),
    ("Slack Token", "high", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("Google API Key", "medium", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    (
        "JWT Token",
        "medium",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
    ),
    (
        "Private Key Block",
        "high",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"),
    ),
    (
        "Generic API Secret",
        "medium",
        re.compile(
            r"""(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-/.]{16,})["']"""
        ),
    ),
]

ext = KiboExtension()
leaks: List[Dict[str, Any]] = []
selected_id: Optional[str] = None
search_filter = ""
in_scope_only = False
auto_issue = True


def redact(secret: str) -> str:
    if len(secret) <= 12:
        return secret[:3] + "***"
    return f"{secret[:6]}...{secret[-4:]}"


def current_leak() -> Optional[Dict[str, Any]]:
    for item in leaks:
        if item["id"] == selected_id:
            return item
    return leaks[0] if leaks else None


def render_ui() -> None:
    q = search_filter.strip().lower()
    rows = []
    for item in leaks:
        if in_scope_only and not item.get("in_scope", True):
            continue
        haystack = f"{item['kind']} {item['host']} {item['path']} {item['preview']} {item.get('location', '')}".lower()
        if q and q not in haystack:
            continue
        rows.append(
            {
                "id": item["id"],
                "cells": [
                    item["kind"],
                    item["severity"].upper(),
                    item["host"],
                    item["preview"],
                ],
                "tone": "danger" if item["severity"] == "high" else "warning",
            }
        )

    left = ui.column(
        [
            ui.row(
                [
                    ui.text_input("search", value=search_filter, placeholder="Filter secret type or host..."),
                    ui.checkbox("in_scope_only", "In-scope", checked=in_scope_only),
                    ui.checkbox("auto_issue", "Report Issues", checked=auto_issue),
                    ui.button("clear", "Clear"),
                ],
                gap=8,
            ),
            ui.table(
                id="leaks_table",
                columns=[
                    {"id": "kind", "label": "Type", "width": 130},
                    {"id": "sev", "label": "Sev", "width": 64},
                    {"id": "host", "label": "Host", "width": 140},
                    {"id": "preview", "label": "Redacted Match"},
                ],
                rows=rows,
                empty_text="No secrets or JWTs detected yet. Browse through Proxy or click 'Scan history'.",
            ),
        ],
        gap=8,
    )

    sel = current_leak()
    if sel is None:
        right = ui.card(
            [
                ui.text("Select a detected secret on the left to inspect redacted evidence and send to Kibo tools.", muted=True)
            ],
            title="Finding Inspector",
        )
    else:
        right = ui.card(
            [
                ui.key_value(
                    [
                        {"key": "Type", "value": sel["kind"]},
                        {"key": "Severity", "value": sel["severity"].upper()},
                        {"key": "Location", "value": sel.get("location", "Response Body")},
                        {"key": "URL", "value": sel["url"]},
                        {"key": "Match", "value": sel["preview"]},
                    ]
                ),
                ui.code_block(sel["snippet"], max_lines=10),
                ui.row(
                    [
                        ui.button("send_repeater", "Send to Repeater", primary=True),
                        ui.button("save_organizer", "Save to Organizer"),
                    ],
                    gap=8,
                ),
            ],
            title="Finding Inspector",
        )

    root = ui.column(
        [
            ui.row(
                [
                    ui.heading("Secret & JWT Leak Hunter", level=2),
                    ui.badge(
                        f"{len(rows)} shown / {len(leaks)} total",
                        tone="danger" if any(l["severity"] == "high" for l in leaks) else ("warning" if leaks else "success"),
                    ),
                ],
                gap=8,
            ),
            ui.split_pane(left, right, ratio=0.58),
        ],
        gap=8,
    )
    ext.render(root, surface_id="main", title="Secret & JWT Leak Hunter")


def restore_state(saved: Any) -> None:
    global leaks, selected_id
    leaks = []
    selected_id = None
    if isinstance(saved, dict) and isinstance(saved.get("leaks"), list):
        leaks = [x for x in saved["leaks"][-150:] if isinstance(x, dict) and "id" in x]
        if leaks:
            selected_id = leaks[0]["id"]


@ext.on_init
def handle_init(params: Dict[str, Any]) -> None:
    restore_state(params.get("saved_state"))
    ext.log("Secret & JWT Leak Hunter ready.")
    render_ui()


@ext.on_project_switched
def handle_project_switched(params: Dict[str, Any]) -> None:
    restore_state(params.get("saved_state"))
    render_ui()


@ext.on_http_completed
def handle_http(event: Dict[str, Any]) -> None:
    global selected_id
    url = event.get("url", "")
    host = event.get("host", "")
    path = event.get("path", "/")
    in_scope = bool(event.get("in_scope", False))
    raw_req = event.get("request_preview") or f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    index = event.get("index", 0)

    sources: List[Tuple[str, str]] = []
    resp_body = event.get("response_preview") or ""
    if resp_body:
        sources.append(("Response Body", resp_body))
    resp_hdrs = "\n".join(f"{k}: {v}" for k, v in event.get("response_headers", []))
    if resp_hdrs:
        sources.append(("Response Header", resp_hdrs))

    changed = False
    for location, text in sources:
        for kind, severity, regex in PATTERNS:
            m = regex.search(text)
            if not m:
                continue
            matched = m.group(1)
            preview = redact(matched)
            item_id = f"{kind}:{host}{path}:{preview}"
            if any(existing["id"] == item_id for existing in leaks):
                continue

            start = max(0, m.start() - 40)
            end = min(len(text), m.end() + 40)
            snippet = text[start:end].replace(matched, preview)

            entry = {
                "id": item_id,
                "kind": kind,
                "severity": severity,
                "location": location,
                "url": url,
                "host": host,
                "path": path,
                "preview": preview,
                "snippet": snippet,
                "raw_request": raw_req,
                "entry_index": index,
                "in_scope": in_scope,
            }
            leaks.insert(0, entry)
            if selected_id is None:
                selected_id = item_id
            changed = True

            if auto_issue and (not in_scope_only or in_scope):
                ext.add_issue(
                    title=f"Exposed {kind}",
                    severity=severity,
                    confidence="firm",
                    url=url,
                    path=path,
                    detail=f"Detected potential {kind} ({preview}) in {location} from {url}.",
                    remediation="Rotate the exposed credential immediately and remove secrets from client-facing responses.",
                    evidence=snippet,
                )

    if changed:
        ext.set_project_state({"leaks": leaks[:150]})
        render_ui()


@ext.on_ui_event
def handle_ui_event(event: Dict[str, Any]) -> None:
    global search_filter, auto_issue, in_scope_only, selected_id
    action_id = event.get("action_id")
    if action_id == "search":
        search_filter = event.get("value") or ""
        render_ui()
    elif action_id == "in_scope_only":
        in_scope_only = bool(event.get("checked", False))
        render_ui()
    elif action_id == "auto_issue":
        auto_issue = bool(event.get("checked", True))
        render_ui()
    elif action_id == "leaks_table" and event.get("row_id"):
        selected_id = event["row_id"]
        render_ui()
    elif action_id == "send_repeater":
        sel = current_leak()
        if sel:
            ext.send_to_repeater(
                raw_request=sel["raw_request"],
                name=f"Secret: {sel['kind']}",
                target_origin=f"https://{sel['host']}" if sel["host"] else None,
            )
            ext.toast(f"Sent {sel['kind']} request to Repeater", level="info")
    elif action_id == "save_organizer":
        sel = current_leak()
        if sel:
            ext.add_organizer_item(
                notes=f"[Secret Hunter] {sel['kind']} ({sel['preview']}) in {sel.get('location', 'Response')} at {sel['url']}",
                entry_index=sel.get("entry_index"),
                collection="Candidates",
            )
            ext.toast("Saved leak evidence to Organizer (Candidates)", level="info")
    elif action_id == "clear":
        leaks.clear()
        selected_id = None
        ext.set_project_state({"leaks": []})
        ext.toast("Cleared Secret Hunter findings", level="info")
        render_ui()


if __name__ == "__main__":
    ext.run()

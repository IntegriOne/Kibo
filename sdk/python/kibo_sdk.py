"""Zero-dependency Python 3 SDK for building Kibo out-of-process IPC extensions."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, Dict, List, Optional


class ui:
    """Declarative UI node builders matching Kibo's native Iced renderer."""

    @staticmethod
    def column(children: List[Dict[str, Any]], gap: int = 8) -> Dict[str, Any]:
        return {"type": "column", "gap": gap, "children": children}

    @staticmethod
    def row(children: List[Dict[str, Any]], gap: int = 8) -> Dict[str, Any]:
        return {"type": "row", "gap": gap, "children": children}

    @staticmethod
    def card(children: List[Dict[str, Any]], title: Optional[str] = None) -> Dict[str, Any]:
        node: Dict[str, Any] = {"type": "card", "children": children}
        if title is not None:
            node["title"] = title
        return node

    @staticmethod
    def scrollable(child: Dict[str, Any], max_height: Optional[int] = None) -> Dict[str, Any]:
        node: Dict[str, Any] = {"type": "scrollable", "child": child}
        if max_height is not None:
            node["max_height"] = max_height
        return node

    @staticmethod
    def split_pane(
        left: Dict[str, Any], right: Dict[str, Any], ratio: float = 0.5
    ) -> Dict[str, Any]:
        return {"type": "split_pane", "left": left, "right": right, "ratio": ratio}

    @staticmethod
    def text(value: str, muted: bool = False, monospace: bool = False) -> Dict[str, Any]:
        return {"type": "text", "value": value, "muted": muted, "monospace": monospace}

    @staticmethod
    def heading(value: str, level: int = 2) -> Dict[str, Any]:
        return {"type": "heading", "value": value, "level": level}

    @staticmethod
    def badge(label: str, tone: str = "neutral") -> Dict[str, Any]:
        return {"type": "badge", "label": label, "tone": tone}

    @staticmethod
    def button(
        id: str, label: str, primary: bool = False, disabled: bool = False
    ) -> Dict[str, Any]:
        return {
            "type": "button",
            "id": id,
            "label": label,
            "primary": primary,
            "disabled": disabled,
        }

    @staticmethod
    def text_input(id: str, value: str = "", placeholder: str = "") -> Dict[str, Any]:
        return {
            "type": "text_input",
            "id": id,
            "value": value,
            "placeholder": placeholder,
        }

    @staticmethod
    def checkbox(id: str, label: str, checked: bool = False) -> Dict[str, Any]:
        return {"type": "checkbox", "id": id, "label": label, "checked": checked}

    @staticmethod
    def toggler(id: str, label: str, checked: bool = False) -> Dict[str, Any]:
        return {"type": "toggler", "id": id, "label": label, "checked": checked}

    @staticmethod
    def table(
        id: str,
        columns: List[Dict[str, Any]],
        rows: List[Dict[str, Any]],
        empty_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        node: Dict[str, Any] = {
            "type": "table",
            "id": id,
            "columns": columns,
            "rows": rows,
        }
        if empty_text is not None:
            node["empty_text"] = empty_text
        return node

    @staticmethod
    def code_block(content: str, max_lines: Optional[int] = None) -> Dict[str, Any]:
        node: Dict[str, Any] = {"type": "code_block", "content": content}
        if max_lines is not None:
            node["max_lines"] = max_lines
        return node

    @staticmethod
    def key_value(items: List[Dict[str, str]]) -> Dict[str, Any]:
        return {"type": "key_value", "items": items}

    @staticmethod
    def progress(value: float, label: Optional[str] = None) -> Dict[str, Any]:
        node: Dict[str, Any] = {"type": "progress", "value": value}
        if label is not None:
            node["label"] = label
        return node

    @staticmethod
    def divider() -> Dict[str, Any]:
        return {"type": "divider"}


class KiboExtension:
    """NDJSON JSON-RPC 2.0 extension host client."""

    def __init__(self) -> None:
        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {}
        self._req_id = 0
        self.project_name: str = ""
        self.project_profile: str = "standard"
        self.saved_state: Any = None

    def on_init(self, fn: Callable[[Dict[str, Any]], None]):
        self._handlers["kibo.init"] = fn
        return fn

    def on_http_completed(self, fn: Callable[[Dict[str, Any]], None]):
        self._handlers["event.http_completed"] = fn
        return fn

    def on_project_switched(self, fn: Callable[[Dict[str, Any]], None]):
        self._handlers["event.project_switched"] = fn
        return fn

    def on_ui_event(self, fn: Callable[[Dict[str, Any]], None]):
        self._handlers["ui.event"] = fn
        return fn

    def on_http_hook(self, fn: Callable[[Dict[str, Any]], Dict[str, Any]]):
        self._handlers["hook.http_request"] = fn
        return fn

    def _write(self, obj: Dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params})

    def render(
        self, root: Dict[str, Any], surface_id: str = "main", title: str = ""
    ) -> None:
        self.notify(
            "ui.render",
            {"surface_id": surface_id, "title": title, "root": root},
        )

    def append_table_rows(
        self,
        table_id: str,
        rows: List[Dict[str, Any]],
        surface_id: str = "main",
        max_rows: Optional[int] = None,
    ) -> None:
        params: Dict[str, Any] = {
            "surface_id": surface_id,
            "table_id": table_id,
            "rows": rows,
        }
        if max_rows is not None:
            params["max_rows"] = max_rows
        self.notify("ui.append_table_rows", params)

    def toast(self, message: str, level: str = "info") -> None:
        self.notify("ui.toast", {"level": level, "message": message})

    def log(self, message: str) -> None:
        self.notify("log.output", {"message": message})

    def log_error(self, message: str) -> None:
        self.notify("log.error", {"message": message})

    def add_issue(
        self,
        title: str,
        severity: str = "information",
        confidence: str = "firm",
        url: Optional[str] = None,
        path: Optional[str] = None,
        detail: str = "",
        remediation: str = "",
        evidence: str = "",
    ) -> None:
        payload: Dict[str, Any] = {
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "detail": detail,
            "remediation": remediation,
            "evidence": evidence,
        }
        if url is not None:
            payload["url"] = url
        if path is not None:
            payload["path"] = path
        self.notify("issues.add", payload)

    def send_to_repeater(
        self,
        raw_request: str,
        name: Optional[str] = None,
        target_origin: Optional[str] = None,
    ) -> None:
        payload: Dict[str, Any] = {"raw_request": raw_request}
        if name is not None:
            payload["name"] = name
        if target_origin is not None:
            payload["target_origin"] = target_origin
        self.notify("repeater.send", payload)

    def add_organizer_item(
        self,
        notes: str,
        entry_index: Optional[int] = None,
        collection: Optional[str] = None,
    ) -> None:
        payload: Dict[str, Any] = {"notes": notes}
        if entry_index is not None:
            payload["entry_index"] = entry_index
        if collection is not None:
            payload["collection"] = collection
        self.notify("organizer.add", payload)

    def set_project_state(self, value: Any) -> None:
        self.saved_state = value
        self.notify("project.set_state", {"value": value})

    def run(self) -> None:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                self.log_error(f"Invalid JSON from host: {exc}")
                continue

            method = msg.get("method")
            params = msg.get("params") or {}
            msg_id = msg.get("id")

            if method == "kibo.init":
                self.project_name = params.get("project_name", "")
                self.project_profile = params.get("project_profile", "standard")
                self.saved_state = params.get("saved_state")
            elif method == "event.project_switched":
                self.project_name = params.get("project_name", "")
                self.project_profile = params.get("project_profile", "standard")
                self.saved_state = params.get("saved_state")

            handler = self._handlers.get(method)
            if handler is None:
                if msg_id is not None:
                    self._write(
                        {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {"action": "pass"},
                        }
                    )
                continue

            try:
                result = handler(params)
                if msg_id is not None:
                    self._write({"jsonrpc": "2.0", "id": msg_id, "result": result})
            except Exception as exc:  # pragma: no cover - defensive runtime guard
                self.log_error(f"Handler error for {method}: {exc}")
                if msg_id is not None:
                    self._write(
                        {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {"code": -32000, "message": str(exc)},
                        }
                    )

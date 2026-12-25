// Package kibosdk provides a zero-dependency Go SDK for building Kibo
// out-of-process IPC extensions over line-delimited JSON-RPC 2.0 (NDJSON).
package kibosdk

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

const (
	JSONRPCVersion = "2.0"

	// MaxFrameBytes matches large HTTP preview/UI payloads safely.
	MaxFrameBytes = 16 * 1024 * 1024
)

// BadgeTone controls visual styling of badges and table rows in Kibo's UI.
type BadgeTone string

const (
	ToneNeutral BadgeTone = "neutral"
	ToneInfo    BadgeTone = "info"
	ToneSuccess BadgeTone = "success"
	ToneWarning BadgeTone = "warning"
	ToneDanger  BadgeTone = "danger"
)

// TableColumn defines a column in a declarative Table node.
type TableColumn struct {
	ID    string  `json:"id"`
	Label string  `json:"label"`
	Width *uint16 `json:"width,omitempty"`
}

// TableRow defines a row in a declarative Table node.
type TableRow struct {
	ID    string    `json:"id"`
	Cells []string  `json:"cells"`
	Tone  BadgeTone `json:"tone,omitempty"`
}

// KeyValueItem represents one key-value pair in a KeyValue node.
type KeyValueItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// UiNode represents a serialized declarative UI node for Kibo's Iced renderer.
type UiNode map[string]any

// Uint16Ptr returns a pointer to v (useful for optional TableColumn.Width).
func Uint16Ptr(v uint16) *uint16 { return &v }

// Column creates a vertical layout container.
func Column(children []UiNode, gap uint16) UiNode {
	if gap == 0 {
		gap = 8
	}
	return UiNode{"type": "column", "gap": gap, "children": children}
}

// Row creates a horizontal layout container.
func Row(children []UiNode, gap uint16) UiNode {
	if gap == 0 {
		gap = 8
	}
	return UiNode{"type": "row", "gap": gap, "children": children}
}

// Card creates a titled or untitled card container.
func Card(children []UiNode, title string) UiNode {
	n := UiNode{"type": "card", "children": children}
	if title != "" {
		n["title"] = title
	}
	return n
}

// Scrollable wraps a child node in a scrollable viewport.
func Scrollable(child UiNode, maxHeight uint16) UiNode {
	n := UiNode{"type": "scrollable", "child": child}
	if maxHeight > 0 {
		n["max_height"] = maxHeight
	}
	return n
}

// SplitPane creates a side-by-side split pane with left/right ratio in (0..1).
func SplitPane(left, right UiNode, ratio float32) UiNode {
	if ratio <= 0 || ratio >= 1 {
		ratio = 0.5
	}
	return UiNode{"type": "split_pane", "left": left, "right": right, "ratio": ratio}
}

// Text renders plain, muted, or monospace text.
func Text(value string, muted, monospace bool) UiNode {
	return UiNode{"type": "text", "value": value, "muted": muted, "monospace": monospace}
}

// Heading renders a heading (level 1-3).
func Heading(value string, level uint8) UiNode {
	if level == 0 {
		level = 2
	}
	return UiNode{"type": "heading", "value": value, "level": level}
}

// Badge renders a colored pill badge.
func Badge(label string, tone BadgeTone) UiNode {
	if tone == "" {
		tone = ToneNeutral
	}
	return UiNode{"type": "badge", "label": label, "tone": tone}
}

// Button renders an interactive button emitting ui.event with action_id == id.
func Button(id, label string, primary, disabled bool) UiNode {
	return UiNode{"type": "button", "id": id, "label": label, "primary": primary, "disabled": disabled}
}

// TextInput renders an editable single-line text field.
func TextInput(id, value, placeholder string) UiNode {
	return UiNode{"type": "text_input", "id": id, "value": value, "placeholder": placeholder}
}

// Checkbox renders a checkbox control.
func Checkbox(id, label string, checked bool) UiNode {
	return UiNode{"type": "checkbox", "id": id, "label": label, "checked": checked}
}

// Toggler renders a switch/toggle control.
func Toggler(id, label string, checked bool) UiNode {
	return UiNode{"type": "toggler", "id": id, "label": label, "checked": checked}
}

// Table renders a selectable data table.
func Table(id string, columns []TableColumn, rows []TableRow, emptyText string) UiNode {
	if rows == nil {
		rows = []TableRow{}
	}
	n := UiNode{"type": "table", "id": id, "columns": columns, "rows": rows}
	if emptyText != "" {
		n["empty_text"] = emptyText
	}
	return n
}

// CodeBlock renders a monospace code/HTTP evidence block.
func CodeBlock(content string, maxLines int) UiNode {
	n := UiNode{"type": "code_block", "content": content}
	if maxLines > 0 {
		n["max_lines"] = maxLines
	}
	return n
}

// KeyValue renders a list of key-value metadata pairs.
func KeyValue(items []KeyValueItem) UiNode {
	return UiNode{"type": "key_value", "items": items}
}

// Progress renders a normalized progress bar (0.0..=1.0).
func Progress(value float32, label string) UiNode {
	if value < 0 {
		value = 0
	}
	if value > 1 {
		value = 1
	}
	n := UiNode{"type": "progress", "value": value}
	if label != "" {
		n["label"] = label
	}
	return n
}

// Divider renders a horizontal divider line.
func Divider() UiNode {
	return UiNode{"type": "divider"}
}

// InitParams is sent by Kibo on extension startup (`kibo.init`).
type InitParams struct {
	APIVersion     uint32          `json:"api_version"`
	KiboVersion    string          `json:"kibo_version"`
	ExtensionID    string          `json:"extension_id"`
	ProjectName    string          `json:"project_name"`
	ProjectProfile string          `json:"project_profile"`
	SavedState     json.RawMessage `json:"saved_state"`
}

// ProjectSwitchedEvent is sent when the user switches Kibo projects.
type ProjectSwitchedEvent struct {
	ProjectName    string          `json:"project_name"`
	ProjectProfile string          `json:"project_profile"`
	SavedState     json.RawMessage `json:"saved_state"`
}

// HttpExchangeEvent is emitted asynchronously for completed HTTP traffic (`event.http_completed`).
type HttpExchangeEvent struct {
	Index           int        `json:"index"`
	TransactionID   *string    `json:"transaction_id,omitempty"`
	Method          string     `json:"method"`
	URL             string     `json:"url"`
	Host            string     `json:"host"`
	Path            string     `json:"path"`
	Status          uint16     `json:"status"`
	ContentType     string     `json:"content_type"`
	ResponseBytes   int        `json:"response_bytes"`
	InScope         bool       `json:"in_scope"`
	SourceTool      string     `json:"source_tool"`
	RequestHeaders  [][]string `json:"request_headers"`
	ResponseHeaders [][]string `json:"response_headers"`
	RequestPreview  string     `json:"request_preview"`
	ResponsePreview string     `json:"response_preview"`
}

// UiEventParams is emitted when the user interacts with a UI widget (`ui.event`).
type UiEventParams struct {
	SurfaceID string  `json:"surface_id"`
	ActionID  string  `json:"action_id"`
	Kind      string  `json:"kind"`
	Value     *string `json:"value,omitempty"`
	Checked   *bool   `json:"checked,omitempty"`
	RowID     *string `json:"row_id,omitempty"`
}

// HttpHookParams is sent for synchronous `hook.http_request` requests.
type HttpHookParams struct {
	URL     string     `json:"url"`
	Method  string     `json:"method"`
	Headers [][]string `json:"headers"`
	Body    string     `json:"body"`
}

// HttpHookResult is returned in reply to `hook.http_request`.
type HttpHookResult struct {
	Action  string     `json:"action"` // "pass", "modify", or "drop"
	Headers [][]string `json:"headers,omitempty"`
	Body    *string    `json:"body,omitempty"`
}

// ExtIssue submits a finding to Kibo's Issues panel via `issues.add`.
type ExtIssue struct {
	Title       string `json:"title"`
	Severity    string `json:"severity,omitempty"`
	Confidence  string `json:"confidence,omitempty"`
	URL         string `json:"url,omitempty"`
	Path        string `json:"path,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
}

// ExtRepeaterRequest creates a Repeater tab via `repeater.send`.
type ExtRepeaterRequest struct {
	Name         string `json:"name,omitempty"`
	TargetOrigin string `json:"target_origin,omitempty"`
	RawRequest   string `json:"raw_request"`
}

// ExtOrganizerItem saves a note/item into Kibo's Organizer via `organizer.add`.
type ExtOrganizerItem struct {
	EntryIndex *int   `json:"entry_index,omitempty"`
	Collection string `json:"collection,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

type rpcInbound struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Extension manages the JSON-RPC 2.0 NDJSON loop and host notifications.
type Extension struct {
	ProjectName    string
	ProjectProfile string
	SavedState     json.RawMessage

	mu  sync.Mutex
	out io.Writer

	onInit            func(InitParams)
	onProjectSwitched func(ProjectSwitchedEvent)
	onHttpCompleted   func(HttpExchangeEvent)
	onUiEvent         func(UiEventParams)
	onHttpHook        func(HttpHookParams) (HttpHookResult, error)
}

// New creates a new Kibo extension runtime writing to stdout by default.
func New() *Extension {
	return &Extension{
		ProjectProfile: "standard",
		out:            os.Stdout,
	}
}

func (e *Extension) OnInit(fn func(InitParams))                           { e.onInit = fn }
func (e *Extension) OnProjectSwitched(fn func(ProjectSwitchedEvent))      { e.onProjectSwitched = fn }
func (e *Extension) OnHttpCompleted(fn func(HttpExchangeEvent))           { e.onHttpCompleted = fn }
func (e *Extension) OnUiEvent(fn func(UiEventParams))                     { e.onUiEvent = fn }
func (e *Extension) OnHttpHook(fn func(HttpHookParams) (HttpHookResult, error)) { e.onHttpHook = fn }

func (e *Extension) writeFrame(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	b = append(b, '\n')
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.out != nil {
		_, _ = e.out.Write(b)
	}
}

// Notify sends a JSON-RPC 2.0 notification to Kibo.
func (e *Extension) Notify(method string, params any) {
	e.writeFrame(rpcNotification{
		JSONRPC: JSONRPCVersion,
		Method:  method,
		Params:  params,
	})
}

// Render replaces the declarative UI tree for surfaceID (defaults to "main").
func (e *Extension) Render(root UiNode, surfaceID, title string) {
	if surfaceID == "" {
		surfaceID = "main"
	}
	e.Notify("ui.render", map[string]any{
		"surface_id": surfaceID,
		"title":      title,
		"root":       root,
	})
}

// AppendTableRows delta-appends rows to a named table without resending the full tree.
func (e *Extension) AppendTableRows(tableID string, rows []TableRow, surfaceID string, maxRows int) {
	if surfaceID == "" {
		surfaceID = "main"
	}
	payload := map[string]any{
		"surface_id": surfaceID,
		"table_id":   tableID,
		"rows":       rows,
	}
	if maxRows > 0 {
		payload["max_rows"] = maxRows
	}
	e.Notify("ui.append_table_rows", payload)
}

// Toast shows a status notification in Kibo ("info", "success", "warning", "danger").
func (e *Extension) Toast(message, level string) {
	if level == "" {
		level = "info"
	}
	e.Notify("ui.toast", map[string]string{"level": level, "message": message})
}

// Log appends a line to the extension's Output tab.
func (e *Extension) Log(message string) {
	e.Notify("log.output", map[string]string{"message": message})
}

// LogError appends a line to the extension's Errors tab.
func (e *Extension) LogError(message string) {
	e.Notify("log.error", map[string]string{"message": message})
}

// AddIssue submits a finding to Kibo's Issues panel.
func (e *Extension) AddIssue(issue ExtIssue) {
	e.Notify("issues.add", issue)
}

// SendToRepeater opens a new draft request tab in Kibo's Repeater.
func (e *Extension) SendToRepeater(req ExtRepeaterRequest) {
	e.Notify("repeater.send", req)
}

// AddOrganizerItem saves a note/item in Kibo's Organizer.
func (e *Extension) AddOrganizerItem(item ExtOrganizerItem) {
	e.Notify("organizer.add", item)
}

// SetProjectState persists arbitrary JSON state inside the active Kibo project.
func (e *Extension) SetProjectState(value any) {
	if raw, err := json.Marshal(value); err == nil {
		e.SavedState = raw
	}
	e.Notify("project.set_state", map[string]any{"value": value})
}

// Run starts the blocking stdin/stdout JSON-RPC loop.
func (e *Extension) Run() error {
	return e.RunIO(os.Stdin, os.Stdout)
}

// RunIO runs the JSON-RPC loop against custom streams (handy for unit tests).
func (e *Extension) RunIO(r io.Reader, w io.Writer) error {
	e.mu.Lock()
	e.out = w
	e.mu.Unlock()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), MaxFrameBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg rpcInbound
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			e.LogError(fmt.Sprintf("Invalid JSON from host: %v", err))
			continue
		}
		e.dispatch(msg)
	}
	return scanner.Err()
}

func (e *Extension) dispatch(msg rpcInbound) {
	hasID := len(msg.ID) > 0 && string(msg.ID) != "null"

	switch msg.Method {
	case "kibo.init":
		var p InitParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			e.LogError(fmt.Sprintf("Invalid kibo.init params: %v", err))
			return
		}
		e.ProjectName = p.ProjectName
		if p.ProjectProfile != "" {
			e.ProjectProfile = p.ProjectProfile
		}
		e.SavedState = p.SavedState
		if e.onInit != nil {
			e.onInit(p)
		}

	case "event.project_switched":
		var p ProjectSwitchedEvent
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			e.LogError(fmt.Sprintf("Invalid event.project_switched params: %v", err))
			return
		}
		e.ProjectName = p.ProjectName
		if p.ProjectProfile != "" {
			e.ProjectProfile = p.ProjectProfile
		}
		e.SavedState = p.SavedState
		if e.onProjectSwitched != nil {
			e.onProjectSwitched(p)
		}

	case "event.http_completed":
		if e.onHttpCompleted == nil {
			return
		}
		var ev HttpExchangeEvent
		if err := json.Unmarshal(msg.Params, &ev); err != nil {
			e.LogError(fmt.Sprintf("Invalid event.http_completed params: %v", err))
			return
		}
		e.onHttpCompleted(ev)

	case "ui.event":
		if e.onUiEvent == nil {
			return
		}
		var ev UiEventParams
		if err := json.Unmarshal(msg.Params, &ev); err != nil {
			e.LogError(fmt.Sprintf("Invalid ui.event params: %v", err))
			return
		}
		e.onUiEvent(ev)

	case "hook.http_request":
		if !hasID {
			return
		}
		if e.onHttpHook == nil {
			e.writeFrame(rpcResponse{
				JSONRPC: JSONRPCVersion,
				ID:      msg.ID,
				Result:  HttpHookResult{Action: "pass"},
			})
			return
		}
		var p HttpHookParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			e.writeFrame(rpcResponse{
				JSONRPC: JSONRPCVersion,
				ID:      msg.ID,
				Error:   &rpcError{Code: -32602, Message: err.Error()},
			})
			return
		}
		res, err := e.onHttpHook(p)
		if err != nil {
			e.writeFrame(rpcResponse{
				JSONRPC: JSONRPCVersion,
				ID:      msg.ID,
				Error:   &rpcError{Code: -32000, Message: err.Error()},
			})
			return
		}
		if res.Action == "" {
			res.Action = "pass"
		}
		e.writeFrame(rpcResponse{
			JSONRPC: JSONRPCVersion,
			ID:      msg.ID,
			Result:  res,
		})

	default:
		if hasID {
			e.writeFrame(rpcResponse{
				JSONRPC: JSONRPCVersion,
				ID:      msg.ID,
				Result:  HttpHookResult{Action: "pass"},
			})
		}
	}
}

// Example Kibo IPC Extension (Go): Passive CORS & Cookie Misconfiguration Auditor.
package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	kibosdk "github.com/integrione/kibo/sdk/go"
)

const maxStoredFindings = 300

type Finding struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"` // "high", "medium", "low"
	Confidence  string `json:"confidence"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Summary     string `json:"summary"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
	Evidence    string `json:"evidence"`
	EntryIndex  int    `json:"entry_index"`
	InScope     bool   `json:"in_scope"`
}

type PersistedState struct {
	AuditedResponses int       `json:"audited_responses"`
	Findings         []Finding `json:"findings"`
}

type Auditor struct {
	ext              *kibosdk.Extension
	findings         []Finding
	seen             map[string]struct{}
	auditedResponses int
	selectedID       string
	searchFilter     string
	inScopeOnly      bool
	autoIssue        bool
}

func NewAuditor(ext *kibosdk.Extension) *Auditor {
	a := &Auditor{
		ext:       ext,
		seen:      make(map[string]struct{}),
		autoIssue: true,
	}
	ext.OnInit(a.handleInit)
	ext.OnProjectSwitched(a.handleProjectSwitched)
	ext.OnHttpCompleted(a.handleHttpCompleted)
	ext.OnUiEvent(a.handleUiEvent)
	return a
}

func (a *Auditor) handleInit(p kibosdk.InitParams) {
	a.restoreState(p.SavedState)
	a.ext.Log(fmt.Sprintf("CORS & Cookie Auditor (Go) started for project '%s'", a.ext.ProjectName))
	a.render()
}

func (a *Auditor) handleProjectSwitched(p kibosdk.ProjectSwitchedEvent) {
	a.restoreState(p.SavedState)
	a.render()
}

func (a *Auditor) restoreState(raw json.RawMessage) {
	a.findings = nil
	a.seen = make(map[string]struct{})
	a.auditedResponses = 0
	a.selectedID = ""
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	a.auditedResponses = st.AuditedResponses
	start := 0
	if len(st.Findings) > maxStoredFindings {
		start = len(st.Findings) - maxStoredFindings
	}
	for _, f := range st.Findings[start:] {
		if f.ID == "" {
			continue
		}
		a.findings = append(a.findings, f)
		a.seen[f.ID] = struct{}{}
	}
	if len(a.findings) > 0 {
		a.selectedID = a.findings[0].ID
	}
}

func (a *Auditor) saveState() {
	list := a.findings
	if len(list) > maxStoredFindings {
		list = list[len(list)-maxStoredFindings:]
	}
	a.ext.SetProjectState(PersistedState{
		AuditedResponses: a.auditedResponses,
		Findings:         list,
	})
}

func headerValues(headers [][]string, target string) []string {
	var out []string
	for _, kv := range headers {
		if len(kv) >= 2 && strings.EqualFold(strings.TrimSpace(kv[0]), target) {
			out = append(out, strings.TrimSpace(kv[1]))
		}
	}
	return out
}

func firstHeader(headers [][]string, target string) string {
	vals := headerValues(headers, target)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// InspectExchange passively evaluates a single HTTP exchange for CORS and cookie issues.
func InspectExchange(ev kibosdk.HttpExchangeEvent) []Finding {
	var out []Finding
	host := ev.Host
	if host == "" {
		if parsed, err := url.Parse(ev.URL); err == nil {
			host = parsed.Host
		}
	}
	path := ev.Path
	if path == "" {
		path = "/"
	}
	method := ev.Method
	if method == "" {
		method = "GET"
	}

	reqOrigin := firstHeader(ev.RequestHeaders, "Origin")
	acao := firstHeader(ev.ResponseHeaders, "Access-Control-Allow-Origin")
	acac := strings.EqualFold(firstHeader(ev.ResponseHeaders, "Access-Control-Allow-Credentials"), "true")

	// 1. CORS misconfigurations
	if acao != "" {
		switch {
		case acao == "*" && acac:
			out = append(out, Finding{
				ID:          fmt.Sprintf("cors-wildcard-creds|%s|%s", host, path),
				Kind:        "CORS Wildcard + Credentials",
				Severity:    "high",
				Confidence:  "certain",
				Host:        host,
				Path:        path,
				Method:      method,
				URL:         ev.URL,
				Summary:     "ACAO: * with ACAC: true",
				Detail:      fmt.Sprintf("%s %s returns Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.", method, ev.URL),
				Remediation: "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins when credentials are enabled.",
				Evidence:    fmt.Sprintf("Access-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: true", acao),
				EntryIndex:  ev.Index,
				InScope:     ev.InScope,
			})
		case strings.EqualFold(acao, "null"):
			sev := "medium"
			if acac {
				sev = "high"
			}
			out = append(out, Finding{
				ID:          fmt.Sprintf("cors-null|%s|%s", host, path),
				Kind:        "CORS Trusts null Origin",
				Severity:    sev,
				Confidence:  "firm",
				Host:        host,
				Path:        path,
				Method:      method,
				URL:         ev.URL,
				Summary:     fmt.Sprintf("ACAO: null (credentials=%t)", acac),
				Detail:      fmt.Sprintf("%s %s trusts the 'null' origin, which can be forged from sandboxed iframes.", method, ev.URL),
				Remediation: "Reject the 'null' origin and validate Origin against an exact allowlist.",
				Evidence:    fmt.Sprintf("Origin: %s\nAccess-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: %t", reqOrigin, acao, acac),
				EntryIndex:  ev.Index,
				InScope:     ev.InScope,
			})
		case acac && reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !sameOriginHost(reqOrigin, host):
			out = append(out, Finding{
				ID:          fmt.Sprintf("cors-reflected-creds|%s|%s", host, path),
				Kind:        "Reflected CORS Origin + Credentials",
				Severity:    "high",
				Confidence:  "firm",
				Host:        host,
				Path:        path,
				Method:      method,
				URL:         ev.URL,
				Summary:     fmt.Sprintf("Reflects %s with credentials", reqOrigin),
				Detail:      fmt.Sprintf("%s %s reflected cross-site Origin '%s' with Access-Control-Allow-Credentials: true.", method, ev.URL, reqOrigin),
				Remediation: "Never blindly reflect the request Origin header. Validate it against a strict server-side allowlist.",
				Evidence:    fmt.Sprintf("Request Origin: %s\nAccess-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: true", reqOrigin, acao),
				EntryIndex:  ev.Index,
				InScope:     ev.InScope,
			})
		}
	}

	// 2. Insecure Set-Cookie flags on session/auth-like cookies
	for _, rawCookie := range headerValues(ev.ResponseHeaders, "Set-Cookie") {
		name, attrs := parseCookieHeader(rawCookie)
		if name == "" {
			continue
		}
		var missing []string
		if !attrs["httponly"] {
			missing = append(missing, "HttpOnly")
		}
		if strings.HasPrefix(strings.ToLower(ev.URL), "https://") && !attrs["secure"] {
			missing = append(missing, "Secure")
		}
		if !attrs["samesite"] {
			missing = append(missing, "SameSite")
		}
		if len(missing) == 0 {
			continue
		}
		sev := "low"
		if isSensitiveCookieName(name) && (!attrs["httponly"] || !attrs["secure"]) {
			sev = "medium"
		}
		redacted := redactCookieValue(rawCookie)
		out = append(out, Finding{
			ID:          fmt.Sprintf("cookie-flags|%s|%s", host, strings.ToLower(name)),
			Kind:        "Cookie Missing Security Flags",
			Severity:    sev,
			Confidence:  "certain",
			Host:        host,
			Path:        path,
			Method:      method,
			URL:         ev.URL,
			Summary:     fmt.Sprintf("%s missing %s", name, strings.Join(missing, ", ")),
			Detail:      fmt.Sprintf("Cookie '%s' set by %s is missing: %s.", name, ev.URL, strings.Join(missing, ", ")),
			Remediation: "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on session and authentication cookies.",
			Evidence:    fmt.Sprintf("Set-Cookie: %s", redacted),
			EntryIndex:  ev.Index,
			InScope:     ev.InScope,
		})
	}

	return out
}

func sameOriginHost(origin, targetHost string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), strings.Split(targetHost, ":")[0])
}

func parseCookieHeader(raw string) (string, map[string]bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return "", nil
	}
	nameVal := strings.TrimSpace(parts[0])
	eq := strings.IndexByte(nameVal, '=')
	if eq <= 0 {
		return "", nil
	}
	name := strings.TrimSpace(nameVal[:eq])
	attrs := make(map[string]bool)
	for _, p := range parts[1:] {
		k := strings.ToLower(strings.TrimSpace(p))
		if idx := strings.IndexByte(k, '='); idx >= 0 {
			k = strings.TrimSpace(k[:idx])
		}
		if k != "" {
			attrs[k] = true
		}
	}
	return name, attrs
}

func isSensitiveCookieName(name string) bool {
	l := strings.ToLower(name)
	for _, kw := range []string{"sess", "sid", "auth", "token", "jwt", "csrf", "xsrf", "login"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

func redactCookieValue(raw string) string {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return raw
	}
	eq := strings.IndexByte(parts[0], '=')
	if eq <= 0 {
		return raw
	}
	name := strings.TrimSpace(parts[0][:eq])
	val := strings.TrimSpace(parts[0][eq+1:])
	if len(val) > 8 {
		val = val[:4] + "***" + val[len(val)-2:]
	} else if len(val) > 0 {
		val = "***"
	}
	parts[0] = name + "=" + val
	return strings.Join(parts, ";")
}

func (a *Auditor) handleHttpCompleted(ev kibosdk.HttpExchangeEvent) {
	a.auditedResponses++
	detected := InspectExchange(ev)
	added := 0
	for _, f := range detected {
		if _, exists := a.seen[f.ID]; exists {
			continue
		}
		a.seen[f.ID] = struct{}{}
		a.findings = append([]Finding{f}, a.findings...)
		if len(a.findings) > maxStoredFindings {
			a.findings = a.findings[:maxStoredFindings]
		}
		if a.selectedID == "" {
			a.selectedID = f.ID
		}
		added++
		if a.autoIssue {
			a.ext.AddIssue(kibosdk.ExtIssue{
				Title:       fmt.Sprintf("%s (%s)", f.Kind, f.Host),
				Severity:    f.Severity,
				Confidence:  f.Confidence,
				URL:         f.URL,
				Path:        f.Path,
				Detail:      f.Detail,
				Remediation: f.Remediation,
				Evidence:    f.Evidence,
			})
		}
	}
	if added > 0 || a.auditedResponses%10 == 0 {
		a.saveState()
		a.render()
	}
}

func (a *Auditor) currentFinding() *Finding {
	for i := range a.findings {
		if a.findings[i].ID == a.selectedID {
			return &a.findings[i]
		}
	}
	if len(a.findings) > 0 {
		return &a.findings[0]
	}
	return nil
}

func severityTone(sev string) kibosdk.BadgeTone {
	switch strings.ToLower(sev) {
	case "high":
		return kibosdk.ToneDanger
	case "medium":
		return kibosdk.ToneWarning
	default:
		return kibosdk.ToneInfo
	}
}

func (a *Auditor) render() {
	q := strings.ToLower(strings.TrimSpace(a.searchFilter))
	rows := make([]kibosdk.TableRow, 0, len(a.findings))
	highCount := 0
	for _, f := range a.findings {
		if f.Severity == "high" {
			highCount++
		}
		if a.inScopeOnly && !f.InScope {
			continue
		}
		hay := strings.ToLower(fmt.Sprintf("%s %s %s %s", f.Kind, f.Host, f.Path, f.Summary))
		if q != "" && !strings.Contains(hay, q) {
			continue
		}
		rows = append(rows, kibosdk.TableRow{
			ID:    f.ID,
			Cells: []string{strings.ToUpper(f.Severity), f.Kind, f.Host, f.Summary},
			Tone:  severityTone(f.Severity),
		})
	}

	left := kibosdk.Column([]kibosdk.UiNode{
		kibosdk.Row([]kibosdk.UiNode{
			kibosdk.TextInput("search", a.searchFilter, "Filter host, cookie, or CORS issue..."),
			kibosdk.Toggler("in_scope", "In-scope only", a.inScopeOnly),
			kibosdk.Checkbox("auto_issue", "Auto-report Issues", a.autoIssue),
			kibosdk.Button("clear", "Clear", false, len(a.findings) == 0),
		}, 8),
		kibosdk.Table(
			"findings_table",
			[]kibosdk.TableColumn{
				{ID: "sev", Label: "Sev", Width: kibosdk.Uint16Ptr(62)},
				{ID: "kind", Label: "Finding", Width: kibosdk.Uint16Ptr(185)},
				{ID: "host", Label: "Host", Width: kibosdk.Uint16Ptr(145)},
				{ID: "summary", Label: "Details"},
			},
			rows,
			"No CORS or cookie misconfigurations observed yet. Browse through Proxy to audit live traffic.",
		),
	}, 8)

	sel := a.currentFinding()
	var right kibosdk.UiNode
	if sel == nil {
		right = kibosdk.Card([]kibosdk.UiNode{
			kibosdk.Text("Select a finding on the left to inspect evidence, send a CORS PoC to Repeater, or save to Organizer.", true, false),
		}, "Finding Inspector")
	} else {
		right = kibosdk.Card([]kibosdk.UiNode{
			kibosdk.Row([]kibosdk.UiNode{
				kibosdk.Heading(sel.Kind, 3),
				kibosdk.Badge(strings.ToUpper(sel.Severity), severityTone(sel.Severity)),
			}, 8),
			kibosdk.KeyValue([]kibosdk.KeyValueItem{
				{Key: "Endpoint", Value: fmt.Sprintf("%s %s", sel.Method, sel.URL)},
				{Key: "Summary", Value: sel.Summary},
				{Key: "Confidence", Value: sel.Confidence},
			}),
			kibosdk.Text(sel.Detail, false, false),
			kibosdk.CodeBlock(sel.Evidence, 12),
			kibosdk.Text("Remediation: "+sel.Remediation, true, false),
			kibosdk.Row([]kibosdk.UiNode{
				kibosdk.Button("send_repeater", "Send CORS PoC to Repeater", true, false),
				kibosdk.Button("save_organizer", "Save to Organizer", false, false),
				kibosdk.Button("report_issue", "Report Issue", false, false),
			}, 8),
		}, "Finding Inspector")
	}

	root := kibosdk.Column([]kibosdk.UiNode{
		kibosdk.Row([]kibosdk.UiNode{
			kibosdk.Heading("CORS & Cookie Auditor (Go)", 2),
			kibosdk.Badge(fmt.Sprintf("%d findings", len(a.findings)), kibosdk.ToneInfo),
			kibosdk.Badge(fmt.Sprintf("%d high", highCount), severityTone("high")),
			kibosdk.Badge(fmt.Sprintf("%d audited", a.auditedResponses), kibosdk.ToneNeutral),
		}, 8),
		kibosdk.Divider(),
		kibosdk.SplitPane(left, right, 0.56),
	}, 8)

	a.ext.Render(root, "main", "CORS & Cookie Auditor")
}

func buildCorsPocRequest(f *Finding) (origin, raw string) {
	u, err := url.Parse(f.URL)
	if err != nil || u.Host == "" {
		return "", fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://evil.example\r\n\r\n", f.Method, f.Path, f.Host)
	}
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	origin = fmt.Sprintf("%s://%s", u.Scheme, u.Host)
	raw = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://evil.example\r\nUser-Agent: Kibo-CORS-Auditor-Go/1.0\r\n\r\n", f.Method, reqPath, u.Host)
	return origin, raw
}

func (a *Auditor) handleUiEvent(ev kibosdk.UiEventParams) {
	switch ev.ActionID {
	case "search":
		if ev.Value != nil {
			a.searchFilter = *ev.Value
		} else {
			a.searchFilter = ""
		}
		a.render()
	case "in_scope":
		if ev.Checked != nil {
			a.inScopeOnly = *ev.Checked
		}
		a.render()
	case "auto_issue":
		if ev.Checked != nil {
			a.autoIssue = *ev.Checked
		}
		a.render()
	case "findings_table":
		if ev.RowID != nil && *ev.RowID != "" {
			a.selectedID = *ev.RowID
			a.render()
		}
	case "clear":
		a.findings = nil
		a.seen = make(map[string]struct{})
		a.selectedID = ""
		a.saveState()
		a.ext.Toast("CORS & Cookie Auditor findings cleared", "info")
		a.render()
	case "send_repeater":
		if sel := a.currentFinding(); sel != nil {
			origin, raw := buildCorsPocRequest(sel)
			a.ext.SendToRepeater(kibosdk.ExtRepeaterRequest{
				Name:         fmt.Sprintf("CORS PoC %s%s", sel.Host, sel.Path),
				TargetOrigin: origin,
				RawRequest:   raw,
			})
			a.ext.Toast("Sent CORS PoC request to Repeater", "success")
		}
	case "save_organizer":
		if sel := a.currentFinding(); sel != nil {
			idx := sel.EntryIndex
			a.ext.AddOrganizerItem(kibosdk.ExtOrganizerItem{
				EntryIndex: &idx,
				Collection: "CORS & Cookies",
				Notes:      fmt.Sprintf("[%s] %s — %s\n%s", strings.ToUpper(sel.Severity), sel.Kind, sel.Summary, sel.Evidence),
			})
			a.ext.Toast("Saved finding to Organizer", "success")
		}
	case "report_issue":
		if sel := a.currentFinding(); sel != nil {
			a.ext.AddIssue(kibosdk.ExtIssue{
				Title:       fmt.Sprintf("%s (%s)", sel.Kind, sel.Host),
				Severity:    sel.Severity,
				Confidence:  sel.Confidence,
				URL:         sel.URL,
				Path:        sel.Path,
				Detail:      sel.Detail,
				Remediation: sel.Remediation,
				Evidence:    sel.Evidence,
			})
			a.ext.Toast("Reported finding to Issues", "success")
		}
	}
}

func main() {
	ext := kibosdk.New()
	NewAuditor(ext)
	if err := ext.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "cors_auditor_go error: %v\n", err)
		os.Exit(1)
	}
}

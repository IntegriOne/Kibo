package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	kibosdk "github.com/integrione/kibo/sdk/go"
)

func TestInspectExchangeDetectsCorsAndCookies(t *testing.T) {
	ev := kibosdk.HttpExchangeEvent{
		Index:   7,
		Method:  "GET",
		URL:     "https://api.example.test/v1/profile",
		Host:    "api.example.test",
		Path:    "/v1/profile",
		Status:  200,
		InScope: true,
		RequestHeaders: [][]string{
			{"Origin", "https://attacker.example"},
		},
		ResponseHeaders: [][]string{
			{"Access-Control-Allow-Origin", "https://attacker.example"},
			{"Access-Control-Allow-Credentials", "true"},
			{"Set-Cookie", "session_id=supersecretvalue12345; Path=/"},
		},
	}

	findings := InspectExchange(ev)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (reflected CORS + insecure session cookie), got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != "Reflected CORS Origin + Credentials" || findings[0].Severity != "high" {
		t.Errorf("unexpected CORS finding: %+v", findings[0])
	}
	if findings[1].Kind != "Cookie Missing Security Flags" || findings[1].Severity != "medium" {
		t.Errorf("unexpected cookie finding: %+v", findings[1])
	}
	if strings.Contains(findings[1].Evidence, "supersecretvalue12345") {
		t.Errorf("cookie value must be redacted in evidence, got: %s", findings[1].Evidence)
	}
}

func TestJsonRpcLifecycleAndUiActions(t *testing.T) {
	ext := kibosdk.New()
	NewAuditor(ext)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"kibo.init","params":{"api_version":1,"kibo_version":"0.0.1","extension_id":"kibo.cors-auditor-go","project_name":"Demo","project_profile":"standard","saved_state":null}}`,
		`{"jsonrpc":"2.0","method":"event.http_completed","params":{"index":12,"method":"GET","url":"https://app.example.test/me","host":"app.example.test","path":"/me","status":200,"in_scope":true,"response_headers":[["Access-Control-Allow-Origin","*"],["Access-Control-Allow-Credentials","true"]]}}`,
		`{"jsonrpc":"2.0","method":"ui.event","params":{"surface_id":"main","action_id":"send_repeater","kind":"click"}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ext.RunIO(strings.NewReader(input), &out); err != nil {
		t.Fatalf("RunIO failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	methods := map[string]int{}
	for _, line := range lines {
		var frame struct {
			JSONRPC string `json:"jsonrpc"`
			Method  string `json:"method"`
		}
		if err := json.Unmarshal([]byte(line), &frame); err != nil {
			t.Fatalf("invalid NDJSON output line %q: %v", line, err)
		}
		if frame.JSONRPC != "2.0" {
			t.Errorf("expected jsonrpc 2.0, got %q", frame.JSONRPC)
		}
		methods[frame.Method]++
	}

	for _, required := range []string{"log.output", "ui.render", "issues.add", "project.set_state", "repeater.send", "ui.toast"} {
		if methods[required] == 0 {
			t.Errorf("expected at least one %q notification, got counts: %+v", required, methods)
		}
	}
}

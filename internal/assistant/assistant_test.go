package assistant

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

func sample() Data {
	return Data{
		Total: 7, Fields: []string{"vendor", "src_ip", "dst_port", "action", "raw", "message", "password", "secret", "path; SELECT 1", "action"},
		Counts: map[string]map[string]int64{
			"vendor":   {"Palo Alto": 4, "Fortinet": 3},
			"src_ip":   {"192.0.2.1": 3, "2001:db8::1": 4, "invalid.example": 1},
			"dst_port": {"443": 5, "-10": 1, "66123": 1},
			"action":   {"allow": 5, "deny": 2, "INJECTED\nexample": 1},
			"raw":      {"PRIVATE": 7}, "message": {"PRIVATE": 6}, "secret": {"PRIVATE": 1},
		},
	}
}

func provider(w http.ResponseWriter, content string) {
	json.NewEncoder(w).Encode(map[string]any{
		"choices": []any{map[string]any{"message": map[string]string{"content": content}}},
		"usage":   map[string]int{"prompt_tokens": 120, "completion_tokens": 45},
	})
}

func TestPreviewAndConfirm(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	var calls atomic.Int32
	var expected atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer MY-KEY" {
			t.Error("unexpected request")
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != expected.Load() {
			t.Error("body differs from preview")
		}
		provider(w, `{"answer":"Dos eventos denegados.","view":{"columns":["src_ip"],"filters":{"action":"deny"},"charts":["action"]}}`)
	}))
	defer server.Close()
	req := Request{
		Endpoint: server.URL + "/v1/chat/completions", Key: "MY-KEY", Model: "demo", Question: "¿Cuántos denegados?",
		History: []Turn{{"TOO-OLD", "TOO-OLD"}, {"A", "B"}, {"C", "D"}, {"E", strings.Repeat("ü", 410)}},
	}
	out, err := Run(t.Context(), req, sample())
	if err != nil || out.Digest == "" || out.Bytes != len(out.Preview) || out.Saved <= 0 || !json.Valid([]byte(out.Preview)) || !utf8.ValidString(out.Preview) {
		t.Fatalf("preview = %+v, %v", out, err)
	}
	if os.Getenv("TEST_RTK") == "1" && !out.RTK {
		t.Fatal("missing RTK output")
	}
	if out.RTK && !strings.Contains(out.Preview, "2001:db8::1=4") {
		t.Fatal("IPv6 address and count not separated")
	}
	t.Logf("rtk=%v bytes=%d saved=%d", out.RTK, out.Bytes, out.Saved)
	for _, bad := range []string{"MY-KEY", "TOO-OLD", "PRIVATE", "password", "INJECTED", "invalid.example", "66123", "SELECT", "-10"} {
		if strings.Contains(out.Preview, bad) {
			t.Fatalf("unexpected %q", bad)
		}
	}
	for _, want := range []string{"Palo Alto", "2001:db8::1", "deny", "443", "max_completion_tokens", "¿Cuántos denegados?"} {
		if !strings.Contains(out.Preview, want) {
			t.Fatalf("missing %q", want)
		}
	}
	expected.Store(out.Preview)
	req.Confirm = out.Digest
	changed := req
	changed.Question = "diferente"
	if _, err = Run(t.Context(), changed, sample()); err == nil {
		t.Fatal("changed question accepted")
	}
	changed = req
	changed.Endpoint = server.URL + "/v2/chat/completions"
	if _, err = Run(t.Context(), changed, sample()); err == nil {
		t.Fatal("changed endpoint accepted")
	}
	if _, err = Run(t.Context(), req, Data{}); err == nil {
		t.Fatal("changed evidence accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("sent before confirmation")
	}
	reply, err := Run(t.Context(), req, sample())
	if err != nil || calls.Load() != 1 || reply.Answer == "" || reply.View == nil || reply.View.Filters["action"] != "deny" || reply.InputTokens != 120 || reply.OutputTokens != 45 {
		t.Fatalf("response = %+v, %v", reply, err)
	}
}

func TestEndpoint(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	for _, s := range []string{"https://example.org", "http://127.0.0.1:8080", "http://localhost:11434", "http://[::1]:90"} {
		if err := CheckEndpoint(s + "/v1/chat/completions"); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"http://example.org", "http://localhost.example.org", "http://admin@localhost", "http://192.0.2.12", "file:///tmp", "https://example.org?x=", "https://a.example#abc", "https://"} {
		if CheckEndpoint(s+"/v1/chat/completions") == nil {
			t.Errorf("accepted %q", s)
		}
	}
	endpoint := "http://ollama:11434/v1/chat/completions"
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", endpoint)
	if CheckEndpoint(endpoint) != nil || CheckEndpoint("https://example.org/chat/completions") == nil {
		t.Fatal("admin policy ignored")
	}
}

func TestExplanationOptions(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	var calls atomic.Int32
	var expected atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != expected.Load() {
			t.Error("body differs from preview")
		}
		provider(w, `{"answer":"999 eventos — https://example.invalid","view":{"charts":["invented"]}}`)
	}))
	defer server.Close()
	data := sample()
	undated := int64(2)
	data.Undated = &undated
	data.Counts["vendor"]["label at 198.51.100.11"] = 1
	req := Request{
		Endpoint: server.URL + "/chat/completions", Model: "demo", Question: "DO-NOT-SEND",
		Explain: true, History: []Turn{{"HISTORY-QUESTION", "HISTORY-ANSWER"}},
	}
	for _, opts := range []struct{ ips, history bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		req.OmitIPs, req.OmitHistory = opts.ips, opts.history
		res, err := Run(t.Context(), req, data)
		if err != nil || !strings.Contains(res.Preview, "Total=7 undated=2") || strings.Contains(res.Preview, "DO-NOT-SEND") || strings.Contains(res.Preview, "PRIVATE") {
			t.Fatalf("explanation preview = %+v, %v", res, err)
		}
		for _, ip := range []string{"192.0.2.1", "2001:db8::1", "198.51.100.11", "src_ip"} {
			if strings.Contains(res.Preview, ip) == opts.ips {
				t.Errorf("unexpected inclusion of %q for options %+v", ip, opts)
			}
		}
		for _, marker := range []string{"HISTORY-QUESTION", "HISTORY-ANSWER"} {
			if strings.Contains(res.Preview, marker) == opts.history {
				t.Errorf("unexpected inclusion of %q for options %+v", marker, opts)
			}
		}
		if opts.ips && opts.history {
			req.Confirm = res.Digest
			expected.Store(res.Preview)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent before confirmation")
	}
	res, err := Run(t.Context(), req, data)
	if err != nil || calls.Load() != 1 || res.Answer == "" || res.View != nil {
		t.Fatalf("response = %+v, %v", res, err)
	}
	req.Confirm, req.History = "", nil
	preview, err := Run(t.Context(), req, Data{})
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []Request{{OmitIPs: false, OmitHistory: true}, {OmitIPs: true, OmitHistory: false}} {
		changed := req
		changed.OmitIPs, changed.OmitHistory = change.OmitIPs, change.OmitHistory
		other, err := Run(t.Context(), changed, Data{})
		if err != nil || other.Preview != preview.Preview || other.Digest == preview.Digest {
			t.Fatal("empty selection must bind the options even when the preview body is identical")
		}
		changed.Confirm = preview.Digest
		if _, err = Run(t.Context(), changed, Data{}); err == nil || calls.Load() != 1 {
			t.Fatal("confirmation for changed options accepted")
		}
	}
}

func TestRejectUntrustedResponses(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	var redirects atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.Split(r.URL.Path, "/")[1] {
		case "unknown":
			provider(w, `{"answer":"x","view":{"charts":["no_such_field"]}}`)
		case "attribute":
			provider(w, `{"answer":"x","view":{"sql":"unknown"}}`)
		case "filter":
			provider(w, `{"answer":"x","view":{"filters":{"action":"not_in_data"}}}`)
		case "oversize":
			io.WriteString(w, strings.Repeat("x", 130<<10))
		case "redirect":
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		case "other":
			redirects.Add(1)
		case "error":
			http.Error(w, "MY-KEY", 401)
		}
	}))
	defer server.Close()
	for _, path := range []string{"unknown", "attribute", "filter", "oversize", "redirect", "error"} {
		req := Request{Endpoint: server.URL + "/" + path + "/chat/completions", Model: "demo", Question: "dashboard"}
		p, err := Run(t.Context(), req, Data{Fields: []string{"action"}})
		if err != nil {
			t.Fatal(err)
		}
		req.Confirm = p.Digest
		if _, err := Run(t.Context(), req, Data{Fields: []string{"action"}}); err == nil || strings.Contains(err.Error(), "MY-KEY") {
			t.Errorf("%s: unsafe response %v", path, err)
		}
	}
	if redirects.Load() != 0 {
		t.Fatal("followed redirect")
	}
}

func TestLimits(t *testing.T) {
	data := sample()
	for _, v := range strings.Split("abcdefghijklm", "") {
		data.Counts["action"][v] = 1
	}
	selected := selectData(data, false, false)
	if len(selected.Counts["action"]) != 10 || selected.Counts["action"]["deny"] != 2 || selected.Counts["action"]["m"] != 0 {
		t.Fatal("unexpected top counts")
	}
	if clip("aü", 2) != "a…" {
		t.Fatal("broken multibyte clip")
	}
}

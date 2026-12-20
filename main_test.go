package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/cases"
)

func TestWebCase(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	srv := app{store: cases.Store{Root: t.TempDir()}, secret: "test-access", remote: true}
	handler := srv.handler()
	call := func(path, body, auth string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/"+path, strings.NewReader(body))
		if strings.HasPrefix(path, "export") {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: HTTP %d: %.200s", path, w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cache header")
		}
		return w.Body.String()
	}
	for _, p := range []string{"list", "new", "add", "import", "info", "members", "search", "save", "run", "summary", "coverage", "ai", "ai-settings", "export"} {
		call(p, "{}", "", 401)
	}
	var id string
	if err := json.Unmarshal([]byte(call("new", `{"name":"web"}`, srv.secret, 200)), &id); err != nil {
		t.Fatal(err)
	}
	sid := "?id=" + id
	call("add"+sid+"&name=web.log", "logid=5 devid=FGT srcip=192.0.2.1 action=deny\nlogid=5 devid=FGT srcip=192.0.2.2 action=allow", srv.secret, 200)
	for _, op := range []string{"info", "list"} {
		if !strings.Contains(call(op+sid, "{}", srv.secret, 200), `"Total":2`) {
			t.Fatal(op)
		}
	}
	call("save"+sid, `{"View":{"Notes":"Case notes"}}`, srv.secret, 200)
	if got := call("run"+sid, `{"Rule":{"name":"denied","kind":"sigma","source":"detection: {a: {action: deny}, condition: a}"}}`, srv.secret, 200); strings.TrimSpace(got) != "1" {
		t.Fatal(got)
	}
	if got := call("run"+sid, `{"WithAuthor":true,"Rule":{"name":"renamed","author":"other","kind":"sigma","source":"author: Original\ndetection: {a: {action: deny}, condition: a}"}}`, srv.secret, 200); strings.TrimSpace(got) != `{"Author":"Original","Count":1}` {
		t.Fatal(got)
	}
	f := `{"Query":{"filter":{"Rule":"denied"}}}`
	if !strings.Contains(call("summary"+sid, f, srv.secret, 200), `"Total":1`) {
		t.Fatal("summary")
	}
	var coverage cases.Coverage
	got := call("coverage"+sid, `{"Library":true,"Query":{"After":200,"Filter":{"Rule":"denied"}}}`, srv.secret, 200)
	if err := json.Unmarshal([]byte(got), &coverage); err != nil || coverage.Total != 1 ||
		coverage.Fields["action|blocked"].NonEmpty != 1 || coverage.Fields["query"].Absent != 1 {
		t.Fatalf("coverage: %s (%v)", got, err)
	}
	if p := call("search"+sid, f, srv.secret, 200); !strings.Contains(p, "192.0.2.1") || strings.Contains(p, "192.0.2.2") {
		t.Fatal(p)
	}
	call("ai"+sid, "{}", srv.secret, 400)
	z := call("export"+sid, "key="+srv.secret, "", 200)
	if _, err := zip.NewReader(bytes.NewReader([]byte(z)), int64(len(z))); err != nil {
		t.Fatal(err)
	}
	copyID := strings.TrimSpace(call("import", z, srv.secret, 200))
	if copyID == `"`+id+`"` || !strings.Contains(call("info?id="+strings.Trim(copyID, `"`), "{}", srv.secret, 200), "Case notes") {
		t.Fatal("restore")
	}
	call("info?id=../unknown", "{}", srv.secret, 400)
	call("add"+sid+"&name=empty", "", srv.secret, 400)
}

func TestAISettings(t *testing.T) {
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(provider.Close)
	endpoint := provider.URL + "/v1/chat/completions"
	otherEndpoint := provider.URL + "/other/chat/completions"
	const defaultModel = "server-default"
	t.Setenv("LOGANALYSIS_AI_MODEL", defaultModel)
	for _, check := range []struct {
		name, pin, endpoint, model string
		remote                     bool
		want                       int
	}{
		{"local", "", endpoint, "test-model", false, 200},
		{"missing endpoint", "", "", "test-model", false, 400},
		{"invalid endpoint", "", provider.URL, "test-model", false, 400},
		{"missing model", "", endpoint, " ", false, 400},
		{"model too long", "", endpoint, strings.Repeat("a", 161), false, 400},
		{"local pin", endpoint, otherEndpoint, "test-model", false, 400},
		{"remote without pin", "", endpoint, "test-model", true, 400},
		{"remote invalid pin", provider.URL, endpoint, "test-model", true, 400},
		{"remote pinned", endpoint, endpoint, "test-model", true, 200},
		{"remote different destination", endpoint, otherEndpoint, "test-model", true, 400},
	} {
		t.Run(check.name, func(t *testing.T) {
			t.Setenv("LOGANALYSIS_AI_ENDPOINT", check.pin)
			srv := app{store: cases.Store{Root: t.TempDir()}, secret: "test-access", remote: check.remote}
			handler := srv.handler()
			call := func(op, body string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, "/api/"+op, strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+srv.secret)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			body, err := json.Marshal(map[string]any{"AI": map[string]string{"endpoint": check.endpoint, "model": check.model}})
			if err != nil {
				t.Fatal(err)
			}
			w := call("ai-settings", string(body))
			if w.Code != check.want || (w.Code == 200 && strings.TrimSpace(w.Body.String()) != "true") {
				t.Fatalf("ai-settings: HTTP %d: %s", w.Code, w.Body.String())
			}
			w = call("list", "{}")
			var catalog struct {
				Endpoint, Model string
				EndpointManaged bool
			}
			err = json.Unmarshal(w.Body.Bytes(), &catalog)
			wantEndpoint := ""
			if check.pin == endpoint {
				wantEndpoint = endpoint
			}
			if w.Code != 200 || err != nil || catalog.Endpoint != wantEndpoint || catalog.Model != defaultModel || catalog.EndpointManaged != (check.pin != "") {
				t.Fatalf("list: HTTP %d: %s (%v)", w.Code, w.Body.String(), err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("validation contacted the provider %d time(s)", got)
	}
}

func TestModelDiscoveryAPI(t *testing.T) {
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/local/models" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected provider request: %s %s", r.Method, r.URL)
		}
		w.Write([]byte(`{"data":[{"id":"local-model"}]}`))
	}))
	defer provider.Close()
	endpoint := provider.URL + "/local/chat/completions"
	const access = "test-access"
	for _, test := range []struct {
		name, pin, bearer string
		remote            bool
		status            int
	}{
		{"local before opening a case", "", access, false, 200},
		{"requires authorization", "", "", false, 401},
		{"shared instance requires pin", "", access, true, 400},
		{"shared instance allows its loopback pin", endpoint, access, true, 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("LOGANALYSIS_AI_ENDPOINT", test.pin)
			handler := app{store: cases.Store{Root: t.TempDir()}, secret: access, remote: test.remote}.handler()
			r := httptest.NewRequest(http.MethodPost, "/api/ai-models", strings.NewReader(`{"AI":{"endpoint":"`+endpoint+`","key":"dummy"}}`))
			r.Header.Set("Authorization", "Bearer "+test.bearer)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != test.status || (w.Code == 200 && strings.TrimSpace(w.Body.String()) != `[{"id":"local-model"}]`) {
				t.Fatalf("ai-models: HTTP %d: %s", w.Code, w.Body.String())
			}
		})
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("%d provider requests, want 2", got)
	}
}

func TestStaticUI(t *testing.T) {
	handler := app{}.handler()
	for _, url := range []string{"/", "/app.js", "/mark.svg", "/style.css", "/api/list"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		want := 200
		if url == "/api/list" {
			want = 405
		}
		if w.Code != want || w.Body.Len() == 0 || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatal(url, w.Code)
		}
	}
}

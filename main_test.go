package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	for _, p := range []string{"list", "new", "add", "import", "info", "members", "search", "save", "run", "summary", "coverage", "ai", "export"} {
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

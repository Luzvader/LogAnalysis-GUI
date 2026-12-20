package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/cases"
	"github.com/Luzvader/LogAnalysis-GUI/internal/quickfilters"
)

func TestQuickFilters(t *testing.T) {
	var calls atomic.Int32
	type counts struct {
		Values         map[string]int
		Other, Missing int
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		var envelope struct {
			Model    string
			Messages []struct{ Content string }
		}
		var part struct {
			Partition, Events, Total int
			Fields                   map[string]counts
		}
		b, _ := io.ReadAll(r.Body)
		if json.Unmarshal(b, &envelope) != nil || envelope.Model != "synthetic-model" || len(envelope.Messages) != 2 ||
			json.Unmarshal([]byte(envelope.Messages[1].Content), &part) != nil || strings.Contains(string(b), "CANARY") ||
			r.Header.Get("Authorization") != "Bearer CANARY-provider-key" || r.URL.Path != "/v1/chat/completions" {
			t.Error("invalid provider request")
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		if part.Total != 4300 || part.Partition != int(call) || len(part.Fields) != 3 || call == 1 && part.Events != 4096 || call == 2 && part.Events != 204 {
			t.Errorf("unexpected partition %d with %d events out of %d", part.Partition, part.Events, part.Total)
		}
		for k, field := range part.Fields {
			sum := field.Missing + field.Other
			for _, n := range field.Values {
				sum += n
			}
			if sum != part.Events {
				t.Errorf("incomplete %s counts in partition %d", k, part.Partition)
			}
		}
		const empty = `{"suggestions":[]}`
		reply := empty
		if call == 2 {
			if part.Fields["dst_port"].Values["4444"] != 3 || part.Fields["action"].Other != 1 || part.Fields["action"].Missing != 1 {
				t.Error("tail, unknown and missing events must be accounted for")
			}
			reply = `{"suggestions":[{"filters":{"action":"deny","dst_port":"4444"}},{"filters":{"raw":"CANARY"}},{"filters":{"action":"accept","dst_port":"4444"}},{"filters":{"dst_port":"9"}}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": reply}}}})
	}))
	defer provider.Close()
	ep := provider.URL + "/v1/chat/completions"
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", ep)
	t.Setenv("LOGANALYSIS_AI_MODEL", "synthetic-model")
	t.Setenv("LOGANALYSIS_AI_KEY", "CANARY-provider-key")
	srv := app{store: cases.Store{Root: t.TempDir()}, secret: "test"}.handler()
	var id string
	call := func(op, payload string, code int, out any) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/"+op+"?id="+id, strings.NewReader(payload))
		if op == "add" {
			r.URL.RawQuery += "&name=CANARY.log"
		}
		r.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s: HTTP %d: %s", op, w.Code, w.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	state := func() (s quickfilters.State) {
		call("quick-filters", "{}", 200, &s)
		return s
	}
	var expected = map[string]string{"dst_port": "4444", "action": "deny"}
	call("new", `{"Name":"synthetic-case"}`, 200, &id)
	base := "devid=FGT logid=1 proto=6 action=accept dstport=443 msg=CANARY-raw\n"
	tail := "devid=FGT logid=2 proto=6 action=deny dstport=4444 msg=CANARY-raw\n"
	call("add", strings.Repeat(base, 4295)+strings.Repeat(tail, 3)+
		"devid=FGT logid=3 action=CANARY-action dstport=53\ndevid=FGT logid=5 dstport=80\n", 200, nil)
	call("save", `{"View":{"Notes":"CANARY-notes"}}`, 200, nil)
	s := state()
	if s.Scope == "" || s.Consent || calls.Load() != 0 {
		t.Fatal("analysis ran before consent or configuration not visible")
	}
	consent := fmt.Sprintf(`{"Quick":{"Scope":%q,"Consent":true}}`, s.Scope)
	call("quick-filters-consent", consent, 200, nil)
	call("quick-filters-consent", consent, 200, nil)
	for deadline := time.Now().Add(15 * time.Second); ; {
		s = state()
		if s.Phase != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("analysis timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.Phase != "ready" || s.Result == "" || s.Processed != 4300 || s.Total != 4300 || s.Sent != 2 || s.Partitions != 2 || len(s.Suggestions) != 1 || calls.Load() != 2 {
		t.Fatalf("unexpected result: %+v, calls %d", s, calls.Load())
	}
	apply := fmt.Sprintf(`{"Quick":{"Scope":%q,"Result":%q,"Version":%d,"Index":0}}`, s.Scope, s.Result, s.Version)
	var got quickfilters.Suggestion
	call("quick-filters-apply", apply, 200, &got)
	if got.Count != 3 || !reflect.DeepEqual(got.Filters, expected) {
		t.Fatalf("unexpected filter: %+v", got)
	}
	var page cases.Page
	call("search", `{"Query":{"Filter":{"Equals":{"action":"deny","dst_port":"4444"}}}}`, 200, &page)
	if len(page.Rows) != 3 {
		t.Fatalf("filter returned %d rows", len(page.Rows))
	}
	call("quick-filters-consent", fmt.Sprintf(`{"Quick":{"Scope":%q}}`, s.Scope), 200, nil)
	call("quick-filters-apply", apply, 400, nil)
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "http://127.0.0.1:65536/v1/chat/completions")
	if state().Scope != "" || calls.Load() != 2 {
		t.Fatal("invalid configuration still enabled or duplicate sends")
	}
	call("quick-filters-consent", consent, 400, nil)
}

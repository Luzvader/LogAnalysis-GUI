package assistant

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalModels(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	for _, test := range []struct {
		name, list, running string
		want                []LocalModel
		calls               int32
	}{
		{"Ollama", `{"data":[{"id":"alpaca:latest"},{"id":"qwen:4b"},{"id":"qwen:4b"},{"id":""}]}`,
			`{"models":[{"name":"qwen:4b","model":"qwen:4b"}]}`, []LocalModel{{ID: "qwen:4b", Loaded: true}, {ID: "alpaca:latest"}}, 2},
		{"compatible provider", `{"data":[{"id":"loaded-model"}]}`, "", []LocalModel{{ID: "loaded-model"}}, 2},
		{"empty", `{"data":[]}`, "", []LocalModel{}, 1},
		{"missing data", `{"object":"list"}`, "", nil, 1},
		{"large response", strings.Repeat(" ", 512<<10) + `{"data":[]}`, "", nil, 1},
		{"redirect", "", "", nil, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.ContentLength != 0 || !strings.HasPrefix(r.Host, "localhost:") {
					t.Errorf("unexpected catalog request: %s %s", r.Method, r.URL)
				}
				switch r.URL.Path {
				case "/local/v1/models":
					if test.list == "" {
						http.Redirect(w, r, "/unexpected", http.StatusFound)
						return
					}
					io.WriteString(w, test.list)
				case "/local/api/ps":
					if test.running == "" {
						http.NotFound(w, r)
						return
					}
					io.WriteString(w, test.running)
				default:
					t.Errorf("unexpected request path %q", r.URL.Path)
				}
			}))
			defer server.Close()
			endpoint := strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/local/v1/chat/completions"
			got, err := LocalModels(t.Context(), endpoint)
			if (test.want == nil) != (err != nil) || !slices.Equal(got, test.want) || (test.want != nil && got == nil) {
				t.Fatalf("LocalModels = %#v, %v; want %#v", got, err, test.want)
			}
			if got := calls.Load(); got != test.calls {
				t.Fatalf("%d provider requests, want %d", got, test.calls)
			}
		})
	}
}

func TestLocalModelsDestinationPolicy(t *testing.T) {
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "")
	if _, err := LocalModels(t.Context(), "https://models.example/v1/chat/completions"); err == nil {
		t.Fatal("accepted remote provider")
	}
	t.Setenv("LOGANALYSIS_AI_ENDPOINT", "http://127.0.0.1:11434/v1/chat/completions")
	if _, err := LocalModels(t.Context(), "http://127.0.0.1:1234/v1/chat/completions"); err == nil || !strings.Contains(err.Error(), "administrador") {
		t.Fatalf("admin pin ignored: %v", err)
	}
}

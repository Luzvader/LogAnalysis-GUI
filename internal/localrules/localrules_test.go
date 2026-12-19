package localrules_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/cases"
	"github.com/Luzvader/LogAnalysis-GUI/internal/firewall"
	"github.com/Luzvader/LogAnalysis-GUI/internal/localrules"
	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

func TestTemplates(t *testing.T) {
	const logs = `action=DENY proto=6 dstport=22
action=accept proto=6 dstport=22
action=accept proto=17 dstport=3389
action=accept proto=17 dstport=22
action=accept sentbyte=104857599 rcvdbyte=1
action=pass bytes=104857599
action=accept proto=6 srcip=10.4.0.8 dstip=203.0.113.8 dstport=445
action=accept proto=6 srcip=10.4.0.8 dstip=172.31.0.8 dstport=445
action=accept proto=6 srcip=10.4.0.8 dstport=445
action=allow proto=17 srcip=fd00::7 dstip=2001:db8::53 dstport=53
action=allow proto=17 srcip=fd00::7 dstip=fe80::1 dstport=53
action=permit proto=6 srcip=192.168.1.40 dstip=198.51.100.4 dstport=853
msg="Administrator LOGIN FAILED"
msg="Successful login"
action=drop proto=17 srcip=fd00::7 dstip=2001:db8::53 dstport=53
action=allow protocol=17 srcip=10.4.0.8 dstip=192.0.2.7 dstport=53
action=allow protocol=6 srcip=10.4.0.8 dstip=192.0.2.7 dstport=445
action=allow protocol=6 dstport=22
action=allow protocol=17 dstport=3389
action=allow protocol=17 dstport=22`
	expected := map[string][]int64{
		"Denegaciones de red":         {1, 15},
		"Acceso remoto permitido":     {2, 3, 18, 19},
		"Sesión de gran volumen":      {5},
		"SMB fuera de redes privadas": {7, 17},
		"DNS fuera de redes privadas": {10, 12, 16},
		"Fallos de autenticación":     {13},
	}
	for _, r := range localrules.List() {
		if r.Origin != "LogAnalysis" {
			continue // The public corpora have dedicated event-level tests in internal/rules.
		}
		if r.Description == "" || len(expected[r.Name]) == 0 {
			t.Fatal("missing or duplicate template", r.Name)
		}
		run, err := rules.Compile(r.Kind, r.Source)
		if err != nil {
			t.Fatal(r.Name, err)
		}
		var matched []int64
		err = firewall.Parse(strings.NewReader(logs), func(ev firewall.Event) error {
			ok, e := run(ev.Raw, ev.Fields)
			if ok {
				matched = append(matched, ev.Line)
			}
			return e
		})
		if err != nil || !slices.Equal(matched, expected[r.Name]) {
			t.Errorf("%s matched %v, want %v, err %v", r.Name, matched, expected[r.Name], err)
		}
		delete(expected, r.Name)
	}
	if len(expected) != 0 {
		t.Fatal("missing templates", expected)
	}
}

func TestInstalledLibrary(t *testing.T) {
	names := map[string]bool{}
	counts := map[string]int{}
	for _, r := range localrules.List() {
		if r.Name == "" || len(r.Name) > 160 || r.Description == "" || names[r.Name] {
			t.Fatalf("invalid or duplicate template %q", r.Name)
		}
		names[r.Name] = true
		counts[r.Origin]++
		if _, err := rules.Compile(r.Kind, r.Source); err != nil {
			t.Errorf("%s: %v", r.Name, err)
		}
		if r.Origin != "LogAnalysis" {
			if r.Author == "" || !strings.Contains(r.Source, "https://github.com/") || !strings.Contains(r.Source, "DRL") {
				t.Errorf("missing credit or provenance for %q", r.Name)
			}
			if r.Kind == "sigma" && len(r.Fields) == 0 {
				t.Errorf("no field hints for %q", r.Name)
			}
		}
	}
	if counts["LogAnalysis"] != 6 || counts["SigmaHQ"] != 9 || counts["signature-base"] != 5 || len(names) != 20 {
		t.Fatal(counts)
	}
}

// The UCI export has no transport protocol or addresses. Do not infer either from ports.
func TestUCIRules(t *testing.T) {
	path := os.Getenv("LOGANALYSIS_UCI")
	if path == "" {
		t.Skip("se requiere LOGANALYSIS_UCI para la prueba con el ZIP de UCI")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx := t.Context()
	store := cases.Store{Root: t.TempDir()}
	id, err := store.Create(ctx, "Prueba UCI", cases.View{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	src, err := cases.Add(ctx, filepath.Join(store.Root, id), db, "uci.zip", f, "9865aa2f47a269b4d76c48ea33f30c3a050da855b9ab7a5d218fe560eff9470a")
	if err != nil || src.Count != 65532 {
		t.Fatal(src, err)
	}
	expected := map[string]int64{"Denegaciones de red": 14987 + 12851, "Sesión de gran volumen": 8, "Puertos de protocolos en texto claro": 4306}
	for _, r := range localrules.List() {
		run, err := rules.Compile(r.Kind, r.Source)
		if err != nil {
			t.Fatal(err)
		}
		n, err := cases.Run(ctx, db, cases.Rule{Name: r.Name, Kind: r.Kind, Source: r.Source}, run)
		if err != nil || n != expected[r.Name] {
			t.Fatalf("%s matched %d, want %d, err %v", r.Name, n, expected[r.Name], err)
		}
		summary, err := cases.Summarize(ctx, db, cases.Query{Filter: cases.Filter{Rule: r.Name}})
		if err != nil || summary.Total != n {
			t.Fatalf("%s filter %d, want %d, err %v", r.Name, summary.Total, n, err)
		}
	}
}

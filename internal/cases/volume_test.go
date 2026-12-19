package cases

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

// Runs only via go test -bench=Volume -benchtime=1x. Requires 20+ GiB free.
func BenchmarkVolume(b *testing.B) {
	store := Store{Root: b.TempDir()}
	ctx := context.Background()
	id, err := store.Create(ctx, "volume", View{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	db, err := store.Open(id)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	line := "date=2026-01-02 time=12:14:00 devname=FW01 devid=FGT100D type=traffic subtype=forward srcip=192.0.2.7 dstip=203.0.113.18 srcport=56938 dstport=443 proto=6 action=deny msg="
	line += strings.Repeat("x", 2047-len(line)) + "\n"
	const n = 20 << 30
	b.SetBytes(n)
	start := time.Now()
	for b.Loop() {
		s, e := Add(ctx, filepath.Join(store.Root, id), db, "large.log", io.LimitReader(repeating(line), n), "")
		if e != nil || s.Size != n || s.Count != n/2048 {
			b.Fatal(s, e)
		}
	}
	var count int64
	if err = db.QueryRow("SELECT SUM(n) FROM blocks").Scan(&count); err != nil || count != n/2048 {
		b.Fatal(count, err)
	}
	info, err := os.Stat(filepath.Join(store.Root, id, "index.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Logf("%d events in %s, db %d bytes", count, time.Since(start), info.Size())
	start = time.Now()
	q := Query{Filter: Filter{Equals: map[string]string{"action": "deny"}}, Charts: []string{"src_ip"}}
	summary, err := Summarize(ctx, db, q)
	if err != nil || summary.Total != count || summary.Counts["src_ip"]["192.0.2.7"] != count {
		b.Fatal(summary, err)
	}
	b.Logf("Filtered count and IP aggregation in %s", time.Since(start))
	q.After = count - 10
	p, err := Search(ctx, db, q)
	if err != nil || p.More || len(p.Rows) != 10 || p.Rows[9].ID != count || p.Rows[9].Raw != strings.TrimSuffix(line, "\n") {
		b.Fatal("last page", len(p.Rows), err)
	}
	for _, rule := range []Rule{
		{Name: "Blocked HTTPS", Kind: "sigma", Source: "detection:\n  selection:\n    action: deny\n    dst_port: 443\n  condition: selection"},
		{Name: "Denied raw", Kind: "yara", Source: `rule Denied { strings: $d = "action=deny" nocase condition: $d }`},
	} {
		match, err := rules.Compile(rule.Kind, rule.Source)
		if err != nil {
			b.Fatal(err)
		}
		start = time.Now()
		n, err := Run(ctx, db, rule, match)
		if err != nil || n != count {
			b.Fatal(rule.Kind, n, err)
		}
		b.Logf("%s: %d matches in %s", rule.Kind, n, time.Since(start))
		result, err := Summarize(ctx, db, Query{Filter: Filter{Rule: rule.Name}})
		if err != nil || result.Total != count {
			b.Fatal(rule.Kind, result, err)
		}
	}
}

type repeating string

func (r repeating) Read(p []byte) (int, error) {
	n := 0
	for len(p)-n >= len(r) {
		n += copy(p[n:], r)
	}
	return n, nil
}

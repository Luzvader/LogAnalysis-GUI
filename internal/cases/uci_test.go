package cases

import (
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// Internet Firewall Data [Dataset], UCI Machine Learning Repository (2019), CC BY 4.0.
// https://archive.ics.uci.edu/dataset/542/internet+firewall+data · DOI 10.24432/C5131M.
// Independent CSV count: 37,640 allow + 14,987 deny + 12,851 drop + 54 reset-both = 65,532.
// Set LOGANALYSIS_UCI to the original ZIP. No dataset or derived event is bundled.
func TestUCIFirewall(t *testing.T) {
	path := os.Getenv("LOGANALYSIS_UCI")
	if path == "" {
		t.Skip("LOGANALYSIS_UCI no definido, se requiere el ZIP original de UCI")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	store, id, db := testCase(t)
	ctx := t.Context()
	const digest = "9865aa2f47a269b4d76c48ea33f30c3a050da855b9ab7a5d218fe560eff9470a"
	src, err := Add(ctx, filepath.Join(store.Root, id), db, "uci.zip", f, digest)
	if err != nil {
		t.Fatal(err)
	}
	if src.SHA256 != digest || src.Count != 65532 {
		t.Fatalf("UCI source: %+v", src)
	}

	aliases := map[string]string{"action": "Action", "src_port": "Source Port", "dst_port": "Destination Port", "bytes": "Bytes"}
	var q Query
	for alias, key := range aliases {
		q.Charts = append(q.Charts, alias, key)
	}
	totals, err := Summarize(ctx, db, q)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int64{"allow": 37640, "deny": 14987, "drop": 12851, "reset-both": 54}
	if totals.Total != src.Count || totals.Undated != src.Count || !maps.Equal(totals.Counts["action"], actions) {
		t.Fatalf("UCI total=%d undated=%d actions=%v", totals.Total, totals.Undated, totals.Counts["action"])
	}
	for alias, key := range aliases {
		if len(totals.Counts[alias]) == 0 || !maps.Equal(totals.Counts[alias], totals.Counts[key]) {
			t.Fatalf("UCI alias %s differs from %s", alias, key)
		}
	}
	var after, transferred int64
	for {
		page, err := Search(ctx, db, Query{After: after})
		if err != nil || len(page.Rows) == 0 {
			t.Fatalf("UCI page after %d: %v", after, err)
		}
		for _, row := range page.Rows {
			if row.ID != after+1 || row.Line != row.ID+1 || row.Member != "log2.csv" {
				t.Fatalf("UCI discontinuity after %d", after)
			}
			for alias, key := range aliases {
				if row.Fields[alias] == "" || row.Fields[alias] != row.Fields[key] {
					t.Fatalf("UCI %s at line %d", alias, row.Line)
				}
			}
			n, err := strconv.ParseInt(row.Fields["bytes"], 10, 64)
			if err != nil {
				t.Fatalf("UCI byte count at line %d", row.Line)
			}
			transferred += n
			after = row.ID
		}
		if !page.More {
			break
		}
	}
	if after != src.Count || transferred != 6364726697 {
		t.Fatalf("UCI rows=%d bytes=%d", after, transferred)
	}
	dst := totals.Counts["dst_port"]
	if dst["53"] != 15414 || dst["445"] != 12891 || dst["443"] != 11684 || totals.Counts["src_port"]["58638"] != 840 {
		t.Fatalf("UCI port frequencies: src=%v dst=%v", totals.Counts["src_port"], dst)
	}
	for _, test := range []struct {
		filters map[string]string
		want    int64
	}{
		{map[string]string{"dst_port": "445", "action": "deny"}, 40},
		{map[string]string{"dst_port": "443", "action": "deny"}, 7},
		{map[string]string{"src_port": "0", "action": "allow"}, 85},
		{map[string]string{"dst_port": "0"}, 173},
		{map[string]string{"dst_port": "65536"}, 0},
	} {
		s, err := Summarize(ctx, db, Query{Filter: Filter{Equals: test.filters}})
		if err != nil || s.Total != test.want {
			t.Fatalf("UCI filter %v = %d, %v; want %d", test.filters, s.Total, err, test.want)
		}
	}
}

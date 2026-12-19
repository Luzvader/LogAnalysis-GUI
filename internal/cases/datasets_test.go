package cases

import (
	"bufio"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// See docs/DATASETS.md for provenance. These tests never download data.
func TestPublicDatasets(t *testing.T) {
	dir := os.Getenv("LOGANALYSIS_DATASETS")
	if dir == "" {
		t.Skip("LOGANALYSIS_DATASETS no definido")
	}
	for _, tc := range []struct {
		name, digest, vendor string
		n, undated           int64
		filters              map[string]string
		hits                 int64
	}{
		{"dataset_ready.csv", "48c2267b439a8c4bdf63651dc78ab838d243b0216aefc9177570b8f921950697", "Palo Alto", 160742, 160742, map[string]string{"action": "2", "dst_port": "445"}, 539},
		{"labeled_cicflow_genelen.csv", "2e1498a3f1825a2a43589a8a24a2a91d0e7144ae6725a6ab2c0840f8147bc0d5", "Generic", 49515, 0, map[string]string{"Label": "NeedManualLabel", "label": "Normal", "dst_port": "443"}, 93},
		{"iptables-logs.log", "2057ff4e1b1fd961e8c6a9147d26db86e103d9ee2b0def498d2aa398bab9eb1e", "Netfilter", 4, 4, map[string]string{"protocol": "UDP", "dst_port": "53"}, 1},
		{"iptables-scan-multi-port.log", "d7de7cd585037131c0bfb95820ef6c0408ce0c10bd9c8a643d7d9a75747be6fa", "Netfilter", 49, 49, map[string]string{"protocol": "TCP", "src_port": "50616"}, 32},
		{"proxmox-iptables.log", "9c535e2b3c415e34bc4bb2203187a7ee865ff6c776679abef4de6ff014426d99", "Proxmox", 10, 0, map[string]string{"action": "DROP"}, 2},
		{"pfsense-rfc5424-filterlog.log", "ed93121179f82e7c278fbe41912faf11f62c7ea24e85b85612ae42349fc682c9", "pfSense", 4, 0, map[string]string{"rule": "621", "ip_version": "6", "dst_port": "443"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, id, db := testCase(t)
			ctx := t.Context()
			f, err := os.Open(filepath.Join(dir, tc.name))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			src, err := Add(ctx, filepath.Join(store.Root, id), db, tc.name, f, tc.digest)
			if err != nil {
				t.Fatal(err)
			}
			all, err := Summarize(ctx, db, Query{Charts: []string{"vendor"}})
			if err != nil || src.Count != tc.n || all.Total != tc.n || all.Undated != tc.undated || all.Counts["vendor"][tc.vendor] != tc.n {
				t.Fatalf("rows=%d undated=%d vendor=%v err=%v", all.Total, all.Undated, all.Counts["vendor"], err)
			}
			q := Query{Filter: Filter{Equals: tc.filters}}
			subset, err := Summarize(ctx, db, q)
			if err != nil || subset.Total != tc.hits {
				t.Fatalf("filter total=%d want=%d err=%v", subset.Total, tc.hits, err)
			}
			if filepath.Ext(tc.name) != ".log" {
				return
			}
			page, err := Search(ctx, db, Query{})
			if err != nil || page.More || int64(len(page.Rows)) != tc.n {
				t.Fatalf("rows=%d more=%t err=%v", len(page.Rows), page.More, err)
			}
			if _, err = f.Seek(0, 0); err != nil {
				t.Fatal(err)
			}
			scanner := bufio.NewScanner(f)
			for i, r := range page.Rows {
				if !scanner.Scan() || scanner.Text() != r.Raw || r.Line != int64(i+1) {
					t.Fatalf("raw mismatch at line %d", i+1)
				}
				for _, k := range []string{"src_ip", "dst_ip", "src_port", "dst_port", "bytes"} {
					if r.Fields[k] == "" {
						t.Errorf("missing %s at line %d", k, r.Line)
					}
				}
			}
		})
	}
}

func TestCyberCzech(t *testing.T) {
	path := os.Getenv("LOGANALYSIS_CYBER_CZECH")
	if path == "" {
		t.Skip("LOGANALYSIS_CYBER_CZECH no definido")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const digest = "761ffa831d85a59ded945cc7e31b65b887c5f75e7fdaa858ef63358500a536e6"
	store, id, db := testCase(t)
	ctx := t.Context()
	src, err := Add(ctx, filepath.Join(store.Root, id), db, "data.json.gz", f, digest)
	if err != nil {
		t.Fatal(err)
	}
	all, err := Summarize(ctx, db, Query{Charts: []string{"severity"}})
	levels := map[string]int64{"1": 99482, "2": 273, "3": 33716, "4": 59421, "5": 181270, "6": 5685341, "7": 23906}
	if err != nil || src.Count != 6083409 || all.Total != src.Count || all.Undated != 0 || !maps.Equal(all.Counts["severity"], levels) {
		t.Fatalf("total=%d undated=%d levels=%v err=%v", all.Total, all.Undated, all.Counts["severity"], err)
	}
	filtered, err := Summarize(ctx, db, Query{Filter: Filter{Equals: map[string]string{"programname": "sshd", "severity": "3"}}})
	if err != nil || filtered.Total != 11323 {
		t.Fatalf("sshd severity 3 total=%d err=%v", filtered.Total, err)
	}
}
